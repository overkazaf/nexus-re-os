#include "ui_shell.h"
#include "drivers.h"
#include "re_core.h"
#include "ssa_ir.h"
#include "vuln_audit.h"
#include "typelib_sig.h"
#include "sandbox.h"
#include "paging_ring3.h"
#include "gdb_stub.h"
#include "plugin_mgr.h"
#include "ata_disk.h"
#include "timetravel.h"
#include "pe_win64.h"
#include "smp.h"
#include "project_db.h"
#include "bindiff.h"
#include "callgraph_report.h"
#include "coverage.h"
#include "fuzzer.h"
#include "cpp_rtti_vtable.h"
#include "scale_index.h"
#include "unwind_plt.h"
#include "so_rebuilder.h"
#include "exec_trace.h"
#include "angr_engine.h"
#include "artifact_bundler.h"
#include "func_slicer.h"
#include "host_io_stealth.h"
#include "minidump_loader.h"
#include "frida_dsl.h"
#include "vclock_smc.h"
#include "cross_arch.h"
#include "tarfs.h"
#include "memory.h"
#include "arch_x86_64.h"
#include "klibc.h"

// ============================================================================
// NEXUS-RE OS v9.0 HYPERION // Multi-Arch & SMP Ring-0/Ring-3 Interactive RE Shell
// ============================================================================

extern "C" void ui_console_clear(void);

#define ANSI_RESET   "\x1b[0m"
#define ANSI_DIM     "\x1b[90m"
#define ANSI_RED     "\x1b[91m"
#define ANSI_GREEN   "\x1b[92m"
#define ANSI_AMBER   "\x1b[93m"
#define ANSI_BLUE    "\x1b[94m"
#define ANSI_MAGENTA "\x1b[95m"
#define ANSI_CYAN    "\x1b[96m"
#define ANSI_WHITE   "\x1b[97m"

#define SHELL_LINE_MAX    512
#define SHELL_HISTORY_CAP 16
#define SHELL_MAX_ARGS    32

namespace {

// Static .bss buffers for CLI Pseudo-C Decompiler (`pdc` / `decomp`)
re_decomp_line_t g_cli_decomp_lines[DECOMP_MAX_LINES];
char             g_cli_decomp_sig[128];

char g_history[SHELL_HISTORY_CAP][SHELL_LINE_MAX];
int  g_history_count = 0;
int  g_history_head  = 0;

void history_push(const char *line) {
    if (!line || line[0] == '\0') {
        return;
    }
    // Deduplicate consecutive identical command
    if (g_history_count > 0) {
        int last_idx = (g_history_head + g_history_count - 1) % SHELL_HISTORY_CAP;
        if (kstrcmp(g_history[last_idx], line) == 0) {
            return;
        }
    }
    int slot = 0;
    if (g_history_count < SHELL_HISTORY_CAP) {
        slot = (g_history_head + g_history_count) % SHELL_HISTORY_CAP;
        g_history_count++;
    } else {
        slot = g_history_head;
        g_history_head = (g_history_head + 1) % SHELL_HISTORY_CAP;
    }
    kstrncpy(g_history[slot], line, SHELL_LINE_MAX - 1);
    g_history[slot][SHELL_LINE_MAX - 1] = '\0';
}

const char *history_get(int idx) {
    if (idx < 0 || idx >= g_history_count) {
        return "";
    }
    int slot = (g_history_head + idx) % SHELL_HISTORY_CAP;
    return g_history[slot];
}

bool str_contains_ci(const char *haystack, const char *needle) {
    if (!needle || needle[0] == '\0') return true;
    if (!haystack) return false;
    size_t nlen = kstrlen(needle);
    for (size_t i = 0; haystack[i] != '\0'; ++i) {
        size_t j = 0;
        while (j < nlen && haystack[i + j] != '\0' &&
               ktolower(haystack[i + j]) == ktolower(needle[j])) {
            ++j;
        }
        if (j == nlen) {
            return true;
        }
    }
    return false;
}

bool is_pure_decimal(const char *s) {
    if (!s || s[0] == '\0') return false;
    for (size_t i = 0; s[i] != '\0'; ++i) {
        if (!kisdigit(s[i])) return false;
    }
    return true;
}

bool is_pure_hex(const char *s) {
    if (!s || s[0] == '\0') return false;
    for (size_t i = 0; s[i] != '\0'; ++i) {
        if (!kisxdigit(s[i])) return false;
    }
    return true;
}

bool parse_base_token(const char *tok, uint64_t *out_addr) {
    if (!tok || !tok[0] || !out_addr) {
        return false;
    }

    if (kstrcmp(tok, ".") == 0 || kstrcmp(tok, "$") == 0) {
        *out_addr = g_ui.disasm_cursor;
        return true;
    }
    if (kstrcasecmp(tok, "rip") == 0 || kstrcasecmp(tok, "$rip") == 0) {
        *out_addr = g_sandbox.regs.rip;
        return true;
    }
    if (kstrcasecmp(tok, "rsp") == 0 || kstrcasecmp(tok, "$rsp") == 0) {
        *out_addr = g_sandbox.regs.rsp;
        return true;
    }
    if (kstrcasecmp(tok, "rbp") == 0 || kstrcasecmp(tok, "$rbp") == 0) {
        *out_addr = g_sandbox.regs.rbp;
        return true;
    }
    if (kstrcasecmp(tok, "rax") == 0 || kstrcasecmp(tok, "$rax") == 0) {
        *out_addr = g_sandbox.regs.rax;
        return true;
    }
    if (kstrcasecmp(tok, "rdi") == 0 || kstrcasecmp(tok, "$rdi") == 0) {
        *out_addr = g_sandbox.regs.rdi;
        return true;
    }
    if (kstrcasecmp(tok, "rsi") == 0 || kstrcasecmp(tok, "$rsi") == 0) {
        *out_addr = g_sandbox.regs.rsi;
        return true;
    }
    if (kstrcasecmp(tok, "rcx") == 0 || kstrcasecmp(tok, "$rcx") == 0) {
        *out_addr = g_sandbox.regs.rcx;
        return true;
    }
    if (kstrcasecmp(tok, "rdx") == 0 || kstrcasecmp(tok, "$rdx") == 0) {
        *out_addr = g_sandbox.regs.rdx;
        return true;
    }
    if (kstrcasecmp(tok, "r8") == 0 || kstrcasecmp(tok, "$r8") == 0) {
        *out_addr = g_sandbox.regs.r8;
        return true;
    }
    if (kstrcasecmp(tok, "r9") == 0 || kstrcasecmp(tok, "$r9") == 0) {
        *out_addr = g_sandbox.regs.r9;
        return true;
    }
    if (g_target.loaded && kstrcasecmp(tok, "entry") == 0) {
        *out_addr = g_target.entry_vaddr;
        return true;
    }
    if (g_target.loaded && kstrcasecmp(tok, "base") == 0) {
        *out_addr = g_target.base_vaddr;
        return true;
    }

    // Explicit 0x... hex address
    if (tok[0] == '0' && (tok[1] == 'x' || tok[1] == 'X') && kisxdigit(tok[2])) {
        const char *end = nullptr;
        uint64_t val = kstrtoull(tok + 2, &end, 16);
        if (end && *end == '\0') {
            *out_addr = val;
            return true;
        }
    }

    // Exact symbol name lookup (checked before bare hex so symbols like 'add' or 'dead' match)
    if (g_target.loaded && re_find_symbol(tok, out_addr)) {
        return true;
    }

    // Also check discovered functions, Win64 IAT imports, & section names (e.g. '.text', '.rdata')
    if (g_target.loaded) {
        for (int i = 0; i < g_target.function_count; ++i) {
            if (kstrcmp(g_target.functions[i].name, tok) == 0) {
                *out_addr = g_target.functions[i].start_addr;
                return true;
            }
        }
        if (g_target.is_pe64) {
            for (int i = 0; i < g_target.import_count; ++i) {
                if (kstrcasecmp(g_target.imports[i].func_name, tok) == 0) {
                    *out_addr = g_target.imports[i].thunk_vaddr;
                    return true;
                }
            }
        }
        for (int i = 0; i < g_target.section_count; ++i) {
            if (kstrcmp(g_target.sections[i].name, tok) == 0 && g_target.sections[i].vaddr != 0) {
                *out_addr = g_target.sections[i].vaddr;
                return true;
            }
        }
    }

    // Bare hex address without 0x prefix (e.g. 4001000)
    if (is_pure_hex(tok)) {
        const char *end = nullptr;
        uint64_t val = kstrtoull(tok, &end, 16);
        if (end && *end == '\0') {
            *out_addr = val;
            return true;
        }
    }

    return false;
}

// Accepts hex ('0x4001000' or '4001000'), symbol ('verify_license', '_start'),
// 'rip', 'rsp', '.', or expressions like 'verify_license+0x14' / '.+16'!
bool parse_addr_or_sym(const char *tok, uint64_t *out_addr) {
    if (!tok || !tok[0] || !out_addr) {
        return false;
    }

    if (parse_base_token(tok, out_addr)) {
        return true;
    }

    // Check base+offset or base-offset
    const char *op_pos = kstrchr(tok + 1, '+');
    int sign = 1;
    if (!op_pos) {
        op_pos = kstrchr(tok + 1, '-');
        sign = -1;
    }
    if (op_pos && op_pos[1] != '\0') {
        size_t blen = (size_t)(op_pos - tok);
        if (blen > 0 && blen < 64) {
            char base_str[64];
            kmemcpy(base_str, tok, blen);
            base_str[blen] = '\0';

            uint64_t base_addr = 0;
            if (parse_base_token(base_str, &base_addr)) {
                const char *off_s = op_pos + 1;
                const char *end   = nullptr;
                int radix = (off_s[0] == '0' && (off_s[1] == 'x' || off_s[1] == 'X')) ? 16 : 16;
                if (is_pure_decimal(off_s)) {
                    radix = 10;
                }
                uint64_t delta = kstrtoull(off_s, &end, radix);
                if (end && *end == '\0') {
                    *out_addr = (sign > 0) ? (base_addr + delta) : (base_addr - delta);
                    return true;
                }
            }
        }
    }

    return false;
}

bool require_loaded_target(void) {
    if (!g_target.loaded) {
        kprintf_color(COLOR_NEON_RED, ANSI_RED,
                      "[!] No target ELF64/PE32+ binary loaded. Use 'ls' then 'open samples/<name>'.\n");
        return false;
    }
    return true;
}

void format_sym_offset(uint64_t addr, char *out_buf, size_t cap) {
    if (g_target.loaded && g_target.is_pe64) {
        for (int i = 0; i < g_target.import_count; ++i) {
            const auto &imp = g_target.imports[i];
            if (addr == imp.thunk_vaddr || addr == imp.iat_vaddr) {
                ksnprintf(out_buf, cap, "<%s!%s>", imp.dll_name, imp.func_name);
                return;
            }
        }
    }
    char sname[48];
    uint64_t delta = 0;
    if (g_target.loaded && re_symbol_at(addr, sname, sizeof(sname), &delta) && sname[0] != '\0') {
        if (delta == 0) {
            ksnprintf(out_buf, cap, "<%s>", sname);
            return;
        }
        if (delta < 0x2000ULL) {
            ksnprintf(out_buf, cap, "<%s+0x%llx>", sname, (unsigned long long)delta);
            return;
        }
    }
    out_buf[0] = '\0';
}

void get_mnemonic_style(const nexus_insn_t &insn, uint32_t *out_fg, const char **out_ansi) {
    const char *m = insn.mnemonic;
    if (insn.is_call ||
        kstrcmp(m, "call") == 0 || kstrcmp(m, "callq") == 0 ||
        kstrcmp(m, "bl") == 0 || kstrcmp(m, "blr") == 0 ||
        kstrcmp(m, "jal") == 0 || kstrcmp(m, "jalr") == 0 ||
        kstrcmp(m, "c.jal") == 0 || kstrcmp(m, "c.jalr") == 0) {
        *out_fg   = COLOR_NEON_GREEN;
        *out_ansi = ANSI_GREEN;
        return;
    }
    if (kstrncmp(m, "ret", 3) == 0 ||
        kstrcmp(m, "svc") == 0 || kstrcmp(m, "brk") == 0 ||
        kstrcmp(m, "ecall") == 0 || kstrcmp(m, "ebreak") == 0 || kstrcmp(m, "c.ebreak") == 0 ||
        kstrcmp(m, "syscall") == 0 || kstrcmp(m, "sysret") == 0 ||
        kstrcmp(m, "int") == 0 || kstrcmp(m, "int3") == 0 || kstrncmp(m, "int", 3) == 0 ||
        kstrcmp(m, "rdtsc") == 0 || kstrcmp(m, "ud2") == 0 || kstrcmp(m, "hlt") == 0) {
        *out_fg   = COLOR_NEON_MAGENTA;
        *out_ansi = ANSI_MAGENTA;
        return;
    }
    if (kstrcmp(m, "b") == 0 || kstrcmp(m, "br") == 0 ||
        kstrcmp(m, "j") == 0 || kstrcmp(m, "jr") == 0 ||
        kstrcmp(m, "c.j") == 0 || kstrcmp(m, "c.jr") == 0 ||
        kstrcmp(m, "jmp") == 0 || kstrcmp(m, "jmpq") == 0) {
        *out_fg   = COLOR_NEON_CYAN;
        *out_ansi = ANSI_CYAN;
        return;
    }
    if (insn.is_ret || insn.is_trap_or_priv) {
        *out_fg   = COLOR_NEON_MAGENTA;
        *out_ansi = ANSI_MAGENTA;
        return;
    }
    if (insn.is_cond_branch ||
        kstrncmp(m, "b.", 2) == 0 ||
        kstrcmp(m, "cbz") == 0 || kstrcmp(m, "cbnz") == 0 ||
        kstrcmp(m, "tbz") == 0 || kstrcmp(m, "tbnz") == 0 ||
        kstrcmp(m, "beq") == 0 || kstrcmp(m, "bne") == 0 ||
        kstrcmp(m, "beqz") == 0 || kstrcmp(m, "bnez") == 0 ||
        kstrcmp(m, "blt") == 0 || kstrcmp(m, "bge") == 0 ||
        kstrcmp(m, "bltu") == 0 || kstrcmp(m, "bgeu") == 0 ||
        kstrcmp(m, "blez") == 0 || kstrcmp(m, "bgtz") == 0 ||
        kstrcmp(m, "bltz") == 0 || kstrcmp(m, "bgez") == 0 ||
        kstrcmp(m, "c.beqz") == 0 || kstrcmp(m, "c.bnez") == 0 ||
        (m[0] == 'j' && m[1] != '\0')) {
        *out_fg   = COLOR_NEON_AMBER;
        *out_ansi = ANSI_AMBER;
        return;
    }
    if (insn.is_branch) {
        *out_fg   = COLOR_NEON_CYAN;
        *out_ansi = ANSI_CYAN;
        return;
    }
    if (kstrncmp(m, "nop", 3) == 0 || kstrcmp(m, "c.nop") == 0 || kstrcmp(m, "endbr64") == 0) {
        *out_fg   = COLOR_FG_DIM;
        *out_ansi = ANSI_DIM;
        return;
    }
    *out_fg   = COLOR_FG_PRIMARY;
    *out_ansi = ANSI_WHITE;
}

void print_disasm_one_line(uint64_t addr, int *out_step) {
    char sym_name[48];
    uint64_t sym_delta = 0;
    if (re_symbol_at(addr, sym_name, sizeof(sym_name), &sym_delta) &&
        sym_delta == 0 && sym_name[0] != '\0') {
        kprintf_color(COLOR_NEON_GREEN, ANSI_GREEN, "\n<%s>:\n", sym_name);
    }

    bool has_bp = (sandbox_find_sw_bp(addr) != nullptr);
    for (int s = 0; s < 4; ++s) {
        if (hw_debug_is_enabled(s) && hw_debug_get_addr(s) == addr) {
            has_bp = true;
        }
    }
    bool is_rip = (g_sandbox.regs.rip == addr && g_sandbox.regs.rip != 0);

    nexus_insn_t insn;
    kmemset(&insn, 0, sizeof(insn));
    int len = re_disasm_one(addr, &insn);
    if (len <= 0) {
        uint8_t raw_b = 0;
        if (re_read_vmem(addr, &raw_b, 1)) {
            bool p = re_is_byte_patched(addr, nullptr);
            kprintf("  %c%c 0x%08llx: %-21s db      0x%02x%s\n",
                    has_bp ? '*' : ' ',
                    is_rip ? '>' : ' ',
                    (unsigned long long)addr,
                    p ? "[PATCH]" : "",
                    (unsigned)raw_b,
                    p ? " ; [PATCHED]" : "");
        } else {
            kprintf_color(COLOR_FG_DIM, ANSI_DIM,
                          "     0x%08llx: ??                    <unmapped>\n",
                          (unsigned long long)addr);
        }
        if (out_step) *out_step = 1;
        return;
    }

    char bytes_col[32];
    int  bpos        = 0;
    bool any_patched = false;
    int  show_n      = (insn.len > 7) ? 7 : (int)insn.len;
    for (int i = 0; i < show_n; ++i) {
        bool p = re_is_byte_patched(addr + (uint64_t)i, nullptr);
        if (p) any_patched = true;
        bpos += ksnprintf(bytes_col + bpos, sizeof(bytes_col) - (size_t)bpos,
                          "%02X%c", (unsigned)insn.bytes[i], p ? '*' : ' ');
    }
    if (insn.len > 7 && (size_t)bpos + 2 < sizeof(bytes_col)) {
        bytes_col[bpos++] = '+';
        bytes_col[bpos]   = '\0';
    }

    char ops_col[88];
    kstrncpy(ops_col, insn.operands, sizeof(ops_col) - 1);
    ops_col[sizeof(ops_col) - 1] = '\0';
    if (insn.has_target && kstrchr(ops_col, '<') == nullptr) {
        char thint[48];
        format_sym_offset(insn.target_addr, thint, sizeof(thint));
        if (thint[0] != '\0' && kstrlen(ops_col) + kstrlen(thint) + 2 < sizeof(ops_col)) {
            kstrcat(ops_col, " ");
            kstrcat(ops_col, thint);
        }
    }

    const char *cmt = re_get_comment(addr);
    uint32_t mnem_fg = COLOR_FG_PRIMARY;
    const char *mnem_ansi = ANSI_WHITE;
    get_mnemonic_style(insn, &mnem_fg, &mnem_ansi);

    kprintf(" %c%c 0x%08llx: ",
            has_bp ? 'B' : ' ',
            is_rip ? '>' : ' ',
            (unsigned long long)addr);

    if (any_patched) {
        kprintf_color(COLOR_NEON_MAGENTA, ANSI_MAGENTA, "%-22s", bytes_col);
    } else {
        kprintf_color(COLOR_FG_DIM, ANSI_DIM, "%-22s", bytes_col);
    }

    kprintf_color(mnem_fg, mnem_ansi, "%-8s", insn.mnemonic);

    if (cmt && cmt[0] != '\0') {
        kprintf("%-28s ", ops_col);
        kprintf_color(COLOR_NEON_YELLOW, ANSI_AMBER, "; %s\n", cmt);
    } else {
        kprintf("%s\n", ops_col);
    }

    if (out_step) {
        *out_step = len;
    }
}

void print_sandbox_stop_summary(void) {
    switch (g_sandbox.state) {
        case SANDBOX_IDLE:
            kprintf_color(COLOR_FG_DIM, ANSI_DIM,
                          "[SANDBOX] State: IDLE @ RIP=0x%08llx\n",
                          (unsigned long long)g_sandbox.regs.rip);
            break;
        case SANDBOX_PAUSED_BP:
            kprintf_color(COLOR_NEON_RED, ANSI_RED,
                          "[SANDBOX] PAUSED @ BREAKPOINT/WATCHPOINT | RIP=0x%08llx | Steps=%llu\n",
                          (unsigned long long)g_sandbox.regs.rip,
                          (unsigned long long)g_sandbox.total_steps_executed);
            print_disasm_one_line(g_sandbox.regs.rip, nullptr);
            break;
        case SANDBOX_PAUSED_STEP:
            kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                          "[SANDBOX] PAUSED @ STEP | RIP=0x%08llx | Steps=%llu\n",
                          (unsigned long long)g_sandbox.regs.rip,
                          (unsigned long long)g_sandbox.total_steps_executed);
            print_disasm_one_line(g_sandbox.regs.rip, nullptr);
            break;
        case SANDBOX_EXITED:
            kprintf_color(COLOR_NEON_GREEN, ANSI_GREEN,
                          "[SANDBOX] EXITED cleanly (exit_code=%d) | Total steps=%llu\n",
                          g_sandbox.exit_code,
                          (unsigned long long)g_sandbox.total_steps_executed);
            break;
        case SANDBOX_FAULTED:
            kprintf_color(COLOR_NEON_MAGENTA, ANSI_MAGENTA,
                          "[SANDBOX] FAULTED (vec=#%llu, addr=0x%08llx) @ RIP=0x%08llx | Steps=%llu\n",
                          (unsigned long long)g_sandbox.last_fault_vector,
                          (unsigned long long)g_sandbox.last_fault_addr,
                          (unsigned long long)g_sandbox.regs.rip,
                          (unsigned long long)g_sandbox.total_steps_executed);
            break;
        default:
            break;
    }
}

void print_changed_registers(void) {
    const cpu_context_t &c = g_sandbox.regs;
    const cpu_context_t &p = g_sandbox.prev_regs;

    struct reg_pair_t {
        const char *name;
        uint64_t    cur;
        uint64_t    prev;
    };
    const reg_pair_t list[] = {
        { "RAX", c.rax, p.rax }, { "RBX", c.rbx, p.rbx },
        { "RCX", c.rcx, p.rcx }, { "RDX", c.rdx, p.rdx },
        { "RSI", c.rsi, p.rsi }, { "RDI", c.rdi, p.rdi },
        { "RBP", c.rbp, p.rbp }, { "RSP", c.rsp, p.rsp },
        { "R8",  c.r8,  p.r8  }, { "R9",  c.r9,  p.r9  },
        { "R10", c.r10, p.r10 }, { "R11", c.r11, p.r11 },
        { "R12", c.r12, p.r12 }, { "R13", c.r13, p.r13 },
        { "R14", c.r14, p.r14 }, { "R15", c.r15, p.r15 }
    };

    char delta_line[256];
    int  pos = 0;
    int  cnt = 0;
    for (size_t i = 0; i < sizeof(list) / sizeof(list[0]); ++i) {
        if (list[i].cur != list[i].prev) {
            pos += ksnprintf(delta_line + pos, sizeof(delta_line) - (size_t)pos,
                             "%s=0x%llx ", list[i].name, (unsigned long long)list[i].cur);
            cnt++;
            if ((size_t)pos + 32 >= sizeof(delta_line)) break;
        }
    }
    if (cnt > 0) {
        kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER, "  [DELTA] %s\n", delta_line);
    }
}

int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

// ============================================================================
// Built-In RE Command Implementations
// ============================================================================

int cmd_help(int argc, char **argv) {
    (void)argc; (void)argv;
    kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                  "=== NEXUS-RE OS v11.0 // MULTI-ARCH & SMP RING-0/RING-3 RE WORKBENCH ===\n");

    kprintf_color(COLOR_NEON_GREEN, ANSI_GREEN, "[v11.0: Multi-Block C99 Slicer, COM2 NXIO Bus, Page-Guard Hooks, CoW TTD & SMT2]\n");
    kprintf("  slice <info|c|verify> <fn> [out]      Lift multi-block/loop/S-Box/SSE2 fn to C99 & differential-verify\n");
    kprintf("  hostio <push|pull|ls> [path]          Zero-ISO-repack COM2 NXIO binary stream into/out of TarFS\n");
    kprintf("  pghook <add|del|list|clear|status>    64-slot zero-byte RO+NX page-guard execution hooks\n");
    kprintf("  cowsnap <base|save|restore|diff|list> 4-KiB incremental dirty-page Copy-on-Write sandbox snapshots\n");
    kprintf("  smt2 export <fn> [--ret <hex>] [out]  Export standard QF_BV SMT-LIB2 constraint script\n");

    kprintf_color(COLOR_NEON_GREEN, ANSI_GREEN, "[v10.0 APEX: Anti-Unidbg 4D Engine (Raw SVC #0, Coherent ProcFS, CNTVCT_EL0 & Honeypot Solver)]\n");
    kprintf("  jnisolve [m] [arg]           Detect honeypot decoy branches & invert BV32/BV64 algebraic guard\n");
    kprintf("  jnivfs [status|cat <path>]   Inspect coherent synthetic ProcFS (/proc/self/{maps,status,cmdline})\n");
    kprintf("  jnirun | jnitrace [m] [arg]  Zero-Mock 236-slot ARM64 JNIEnv + Raw SVC #0 + CNTVCT_EL0 + SMC\n");

    kprintf_color(COLOR_NEON_GREEN, ANSI_GREEN, "[v9.0 HYPERION: Live-Dump Snapshot Bridge, Zero-Footprint Frida DSL, VClock & SMC]\n");
    kprintf("  minidump | coredump <load|status|regions|regs|restore|capture>  Live NXMD / ELF64 ET_CORE bridge\n");
    kprintf("  frida | hook <load|eval|attach|run|list|log|export|clear>       Zero-byte DR0-DR3 Frida Hook DSL\n");
    kprintf("  vclock <on|off|status|step <cyc>|base <hex>|reset>              CR4.TSD Ring-0 virtual RDTSC spoofer\n");
    kprintf("  smc <arm|run|waves|dump <id> <out>|off>                         4-KiB W^X ping-pong SMC wave unpacker\n");

    kprintf_color(COLOR_NEON_GREEN, ANSI_GREEN, "[Core VFS, Multi-Core SMP, Persistent Project DB, Playbooks & HUD Views]\n");
    kprintf("  ls                           List initrd & dynamic TarFS files (samples, plugins, disk)\n");
    kprintf("  cat <path>                   Display text file from TarFS\n");
    kprintf("  script <path.nx>             Execute multi-line .nx RE command playbook (TarFS or /disk)\n");
    kprintf("  smp [status|sweep|bench]     Multi-core APIC vCPU table, parallel sweep & 16-MiB hash bench\n");
    kprintf("  proj <info|save|load>        Persistent .nxproj RE project DB on ATA NXFS (/disk/*.nxproj)\n");
    kprintf("  disk <info|ls|save|load|...> Persistent ATA PIO NXFS volume (save/load/export-c/cat/rm/format)\n");
    kprintf("  view <disasm|ssa|decomp|stack|bookmarks|cov|hex|toggle>  Cycle Pane 1 (F6), Gutter (F3) or Pane 3 (F4)\n");
    kprintf("  clear                        Clear terminal & HUD console buffer\n");
    kprintf("  poweroff | quit | exit       Clean ACPI shutdown of QEMU VM\n");

    kprintf_color(COLOR_NEON_GREEN, ANSI_GREEN, "[v8.1 ENTERPRISE: Artifact Forge, SoFixer, Trace, angr & 65K Scale]\n");
    kprintf("  bundle [pack|script|lib|c|status] [out] [func]  Export Python/C scripts, repaired .so+SDK & .tar bundle\n");
    kprintf("  sofix [status|dump [out.so]] Zero-hook DT_INIT_ARRAY unpack & PT_DYNAMIC -> Elf64_Shdr rebuilder\n");
    kprintf("  trace [func|filter|save|...] Multi-arch (x86_64/ARM64) instruction, reg-delta & memory R/W tracer\n");
    kprintf("  angr [explore|solve|save|..] angr SimManager (--find/--avoid) & Claripy BV64/BV8 SMT solver\n");
    kprintf("  unwind                       Recover stripped -O2 functions (.eh_frame/.pdata) & dynamic @plt stubs\n");
    kprintf("  scale [status|index|bench|find <sym>|funcs [page]]  128MB 65K O(1) hash & 4-Core SMP indexer\n");
    kprintf("  wstrings | exports | modgraph  UTF-16LE wide strings + XREFs, PE/ELF exports & .so/.dll tree\n");

    kprintf_color(COLOR_NEON_GREEN, ANSI_GREEN, "[v7.0 SINGULARITY: Coverage-Guided Snapshot Fuzzer, C++ RTTI/VTable & Demangler]\n");
    kprintf("  fuzz [corpus|iters [seed]]   In-kernel coverage-guided greybox snapshot fuzzer (default 400 AAAA)\n");
    kprintf("  rtti | vtable                Recover Itanium/MSVC C++ RTTI descriptors, vtables & class hierarchy\n");
    kprintf("  demangle <mangled_sym>       Demangle C++ ABI (_Z... / ?...) symbol into readable C++ signature\n");

    kprintf_color(COLOR_NEON_GREEN, ANSI_GREEN, "[v6.0 ZENITH: NXIR SSA Microcode, CWE Taint/Vuln Auditor, SARIF v2.1.0 & TIL]\n");
    kprintf("  ir | ssa [func|addr] [raw|opt]  Lift function to NXIR Medium-Level SSA Microcode (F6)\n");
    kprintf("  audit | vuln                 Static CWE taint sink, stack/integer bounds & W^X audit\n");
    kprintf("  sarif [dest_file.sarif]      Export OASIS SARIF v2.1.0 JSON report to /disk/<file>.sarif\n");
    kprintf("  til [list|apply|sigs|proto]  Commercial .til platform type libraries & prototype recovery\n");

    kprintf_color(COLOR_NEON_GREEN, ANSI_GREEN, "[v5.0 TITAN: BinDiff, Call-Graph, Lighthouse Coverage, Audit Report & Bookmarks]\n");
    kprintf("  bindiff [path_a] [path_b]    Structural CFG & instruction-level diff (pass LIVE for patched image)\n");
    kprintf("  cg | callgraph [root] [dep]  Whole-program caller->callee hierarchy, syscalls & Win64 IAT tree\n");
    kprintf("  report [dest_filename.md]    Export executive Markdown RE audit report to /disk/<file>.md\n");
    kprintf("  cov <run|profile|diff|summary|clear>  Lighthouse code-coverage heatmap & differential profiler (F3)\n");
    kprintf("  bm [list|add <addr> <lbl>|go <idx>]   Manage & jump to active RE bookmarks (Pane 3 F4)\n");

    kprintf_color(COLOR_NEON_GREEN, ANSI_GREEN, "[Multi-Arch (x86_64/ARM64/RISC-V/PE32+) Analysis, Rename, Structs & Hex-Lift]\n");
    kprintf("  open <path>                  Load ELF64, Win64 PE32+ (.exe/.dll) or NXMD/ET_CORE snapshot\n");
    kprintf("  info                         Architecture, format, ImageBase, IAT & security posture\n");
    kprintf("  imports                      List Win64 PE32+ DLL imports, IAT slots & Ring-3 thunks\n");
    kprintf("  sec                          Section table with R/W/X flags & entropy bars\n");
    kprintf("  sym [filter]                 List symbols & Win64 IAT thunks with optional filter\n");
    kprintf("  func                         List discovered functions & instruction counts\n");
    kprintf("  str [filter]                 List extracted ASCII strings & virtual addresses\n");
    kprintf("  ent                          Shannon entropy analysis (flags packed > 6.80)\n");
    kprintf("  s | seek <addr|sym>          Move disassembly & hex memory inspector cursor\n");
    kprintf("  pd | dis [count] [addr|sym]  Disassemble x86_64 / ARM64 / RISC-V 64 with live annotations\n");
    kprintf("  pdc | decomp [addr|sym]      Decompile function to structured Pseudo-C with types/renames (F6)\n");
    kprintf("  rename [var <fn>] <old> <new>  Interactive symbol or Pseudo-C variable/register rename\n");
    kprintf("  struct <list|def|show|bind>  Define C structs, decode memory & bind pointer registers\n");
    kprintf("  px | hex [bytes] [addr|sym]  Hex + ASCII memory dump (highlights patches)\n");
    kprintf("  xref <addr|sym>              Show incoming CALL / BRANCH / DATA cross-refs\n");
    kprintf("  find <hex pattern...>        Wildcard byte scan (e.g. find 48 89 ?? E8 ?\?)\n");

    kprintf_color(COLOR_NEON_GREEN, ANSI_GREEN, "[Live Binary Patching & Mini-Assembler]\n");
    kprintf("  patch <addr|sym> <hex...>    Patch live memory & binary image (e.g. patch . 9090)\n");
    kprintf("  asm <addr|sym> <insn...>     Assemble x86_64 in-place (nop/ret/jmp/mov eax,1)\n");
    kprintf("  save <tarfs_path>            Save patched binary into dynamic TarFS (or use 'disk save')\n");

    kprintf_color(COLOR_NEON_GREEN, ANSI_GREEN, "[Ring-3 W^X Sandbox, Time-Travel Debugging (TTD) & Telescoping Stack]\n");
    kprintf("  sandbox [status|ring3|nx]    Inspect/toggle CPL=3 User-Mode & 4-KiB W^X NX pages\n");
    kprintf("  gdbstub                      Enter Remote GNU GDB RSP server over COM2 (0x2F8)\n");
    kprintf("  bp [set|del|clear] [addr]    Manage software INT3 (0xCC) breakpoints (F2)\n");
    kprintf("  watch [0-3 addr mode|clear]  Manage x86_64 DR0-DR3 hardware watchpoints\n");
    kprintf("  reset [input_arg]            Reset sandbox target context & argv/Win64 cmdline\n");
    kprintf("  run [input_arg]              Reset & execute target until exit/BP/fault (F5)\n");
    kprintf("  cont [max_steps]             Continue paused target execution from RIP\n");
    kprintf("  step [count]                 Hardware single-step via RFLAGS.TF (F7)\n");
    kprintf("  rstep [count]                Time-Travel reverse-step N instructions backwards (F9)\n");
    kprintf("  snap <list|save|restore|diff|ttd>  Named VM snapshots, byte-diffing & TTD control\n");
    kprintf("  bt | stack [slots]           pwndbg Telescoping Stack & Call-Chain Backtrace (F4)\n");
    kprintf("  trace [count]                Record & print instruction execution trace (F8)\n");
    kprintf("  reg                          Dump 64-bit registers, RFLAGS & DR0-DR7 state\n");
    kprintf("  out                          Show captured target stdout / Win64 API output\n");

    kprintf_color(COLOR_NEON_GREEN, ANSI_GREEN, "[Dynamic Ring-0 Plugins (.rpl) & COM2 Hotloader]\n");
    kprintf("  plug [list|load|unload|hotload]  Manage ELF64 .rpl plugins & COM2 injection\n");

    int pcmd_shown = 0;
    for (int i = 0; i < MAX_PLUGIN_COMMANDS; ++i) {
        const plugin_cmd_entry_t *e = plugin_cmd_get(i);
        if (!e || !e->active) continue;
        if (pcmd_shown == 0) {
            kprintf_color(COLOR_NEON_MAGENTA, ANSI_MAGENTA,
                          "[Registered Active Plugin Commands (%d)]\n", plugin_cmd_count());
        }
        kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                      "  %-28s %s\n",
                      (e->usage[0] != '\0') ? e->usage : e->cmd,
                      e->help);
        pcmd_shown++;
    }
    return 0;
}

int cmd_ls(int argc, char **argv) {
    (void)argc; (void)argv;
    int total = tarfs_count();
    kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                  "IDX  MODE   SIZE (BYTES)  PATH\n");
    for (int i = 0; i < total; ++i) {
        const tarfs_entry_t *e = tarfs_get_by_index(i);
        if (!e) continue;
        const bool is_disk = (kstrncmp(e->name, "disk/", 5) == 0);
        const char *badge  = is_disk ? "[DSK]" : (e->is_dynamic ? "[DYN]" : "[ROM]");
        uint32_t col = is_disk ? COLOR_NEON_AMBER :
                       (e->is_dynamic ? COLOR_NEON_MAGENTA :
                       (kstrncmp(e->name, "samples/", 8) == 0 ? COLOR_NEON_GREEN :
                       (kstrncmp(e->name, "plugins/", 8) == 0 ? COLOR_NEON_CYAN : COLOR_FG_PRIMARY)));
        const char *ansi = is_disk ? ANSI_AMBER :
                           (e->is_dynamic ? ANSI_MAGENTA :
                           (kstrncmp(e->name, "samples/", 8) == 0 ? ANSI_GREEN :
                           (kstrncmp(e->name, "plugins/", 8) == 0 ? ANSI_CYAN : ANSI_WHITE)));
        kprintf_color(col, ansi, " %2d  %s  %10llu B  %s\n",
                      i, badge, (unsigned long long)e->size, e->name);
    }
    kprintf_color(COLOR_FG_DIM, ANSI_DIM, "Total TarFS entries: %d\n", total);
    return 0;
}

int cmd_cat(int argc, char **argv) {
    if (argc < 2) {
        kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER, "Usage: cat <tarfs_path>\n");
        return 1;
    }
    const char *path = argv[1];
    while (*path == '/') path++;
    const tarfs_entry_t *e = tarfs_find(path);
    if (!e) {
        kprintf_color(COLOR_NEON_RED, ANSI_RED, "[!] File not found in TarFS: %s\n", argv[1]);
        return 1;
    }
    if (e->size >= 4 && e->data[0] == 'N' && e->data[1] == 'X' &&
        e->data[2] == 'M' && e->data[3] == 'D') {
        kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                      "[!] '%s' is a binary NXMD Live Memory Snapshot (%llu bytes). Use 'minidump load %s' or 'open %s'.\n",
                      e->name, (unsigned long long)e->size, e->name, e->name);
        return 0;
    }
    if (e->size >= 4 && e->data[0] == 0x7FU && e->data[1] == 'E' &&
        e->data[2] == 'L' && e->data[3] == 'F') {
        kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                      "[!] '%s' is a binary ELF64 image (%llu bytes). Use 'open %s' or 'px'.\n",
                      e->name, (unsigned long long)e->size, e->name);
        return 0;
    }
    if (e->size >= 2 && e->data[0] == 'M' && e->data[1] == 'Z') {
        kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                      "[!] '%s' is a Windows PE32+ image (%llu bytes). Use 'open %s' or 'px'.\n",
                      e->name, (unsigned long long)e->size, e->name);
        return 0;
    }

    char line_out[160];
    size_t lpos = 0;
    for (size_t i = 0; i < e->size; ++i) {
        char c = (char)e->data[i];
        if (c == '\r') continue;
        if (c == '\n' || lpos + 2 >= sizeof(line_out)) {
            line_out[lpos] = '\0';
            kprintf("%s\n", line_out);
            lpos = 0;
            if (c != '\n') {
                line_out[lpos++] = c;
            }
        } else if (kisprint(c) || c == '\t') {
            line_out[lpos++] = c;
        } else {
            line_out[lpos++] = '.';
        }
    }
    if (lpos > 0) {
        line_out[lpos] = '\0';
        kprintf("%s\n", line_out);
    }
    return 0;
}

int cmd_open(int argc, char **argv) {
    if (argc < 2) {
        kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER, "Usage: open <tarfs_elf_or_pe_path>\n");
        return 1;
    }
    if (!re_load_target(argv[1])) {
        kprintf_color(COLOR_NEON_RED, ANSI_RED,
                      "[!] Failed to load ELF64/PE32+ target '%s'\n", argv[1]);
        return 1;
    }

    pghook_clear_all();
    til_reset_target();
    til_apply_auto(false);
    fuzz_reset();
    re_cpp_analyze_rtti_vtables(true);

    char msg[96];
    ksnprintf(msg, sizeof(msg), "Loaded %s", g_target.filepath);
    ui_notify(msg);

    const char *arch_str = cross_arch_name(g_target.elf_machine, g_target.is_pe64);
    uint32_t eh = g_target.overall_entropy_hundredths;
    if (g_target.is_pe64) {
        kprintf_color(COLOR_NEON_PURPLE, ANSI_MAGENTA,
                      "[+] Win64 PE32+ Loaded: %s (%llu bytes) | Arch: %s | Entry: 0x%08llx | OrigBase: 0x%llx | Imports: %d | ENT: %u.%02u\n",
                      g_target.filepath,
                      (unsigned long long)g_target.raw_size,
                      arch_str ? arch_str : "PE32+/WIN64",
                      (unsigned long long)g_target.entry_vaddr,
                      (unsigned long long)g_target.orig_image_base,
                      g_target.import_count,
                      eh / 100U, eh % 100U);
    } else {
        uint32_t open_col = (g_target.elf_machine == NEXUS_EM_AARCH64) ? COLOR_NEON_AMBER :
                            ((g_target.elf_machine == NEXUS_EM_RISCV)  ? COLOR_NEON_YELLOW : COLOR_NEON_GREEN);
        const char *open_ansi = (g_target.elf_machine == NEXUS_EM_AARCH64 ||
                                 g_target.elf_machine == NEXUS_EM_RISCV)
                                ? ANSI_AMBER : ANSI_GREEN;
        kprintf_color(open_col, open_ansi,
                      "[+] ELF64 Target Loaded: %s (%llu bytes) | Arch: %s | Entry: 0x%08llx | %s | %s | ENT: %u.%02u\n",
                      g_target.filepath,
                      (unsigned long long)g_target.raw_size,
                      arch_str ? arch_str : "x86_64",
                      (unsigned long long)g_target.entry_vaddr,
                      g_target.is_pie ? "PIE" : "EXEC",
                      g_target.has_nx ? "NX" : "RWX",
                      eh / 100U, eh % 100U);
    }
    kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                  "    Sections: %d | Symbols: %d | Functions: %d | Strings: %d | XREFs: %d | Annotations: %d\n",
                  g_target.section_count, g_target.symbol_count, g_target.function_count,
                  g_target.string_count, g_target.xref_count, g_target.comment_count);
    g_ui.dirty = true;
    return 0;
}

int cmd_info(int argc, char **argv) {
    (void)argc; (void)argv;
    if (!require_loaded_target()) return 1;

    const char *arch_str = cross_arch_name(g_target.elf_machine, g_target.is_pe64);
    uint32_t eh = g_target.overall_entropy_hundredths;
    if (g_target.is_pe64) {
        kprintf_color(COLOR_NEON_PURPLE, ANSI_MAGENTA,
                      "=== PE32+ (WINDOWS X64) TARGET BINARY ANALYSIS SUMMARY ===\n");
        kprintf("  File Path      : %s\n", g_target.filepath);
        kprintf("  File Size      : %llu bytes\n", (unsigned long long)g_target.raw_size);
        kprintf("  Architecture   : %s (Machine: 0x%x)\n",
                arch_str ? arch_str : "PE32+/WIN64",
                (unsigned)(g_target.elf_machine ? g_target.elf_machine : 0x8664U));
        kprintf("  Format / Type  : PE32+ (Windows x64 AMD64) | %s\n",
                g_target.is_pie ? "DYNAMICBASE (.reloc ASLR)" : "FIXED BASE");
        kprintf("  Orig ImageBase : 0x%016llx (Rebased -> 0x%08llx)\n",
                (unsigned long long)g_target.orig_image_base,
                (unsigned long long)g_target.base_vaddr);
        kprintf("  Win64 Imports  : %d imported Win32 API(s) (Thunk Page @ 0x%08llx)\n",
                g_target.import_count,
                (unsigned long long)NEXUS_WINAPI_THUNK_BASE);
    } else {
        kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                      "=== ELF64 TARGET BINARY ANALYSIS SUMMARY ===\n");
        kprintf("  File Path      : %s\n", g_target.filepath);
        kprintf("  File Size      : %llu bytes\n", (unsigned long long)g_target.raw_size);
        kprintf("  Architecture   : %s (Machine: 0x%x / %u)\n",
                arch_str ? arch_str : "x86_64",
                (unsigned)g_target.elf_machine,
                (unsigned)g_target.elf_machine);
        kprintf("  Format / Type  : %s | %s\n",
                g_target.is_elf64 ? "ELF64" : "RAW",
                g_target.is_pie ? "PIE (ET_DYN)" : "EXEC (ET_EXEC)");
    }
    kprintf("  Security       : NX=%s | Stripped=%s\n",
            g_target.has_nx ? "ENABLED" : "DISABLED (RWX)",
            g_target.is_stripped ? "YES" : "NO");
    kprintf("  Entry Point    : 0x%08llx\n", (unsigned long long)g_target.entry_vaddr);
    kprintf("  Mapped Span    : 0x%08llx .. 0x%08llx (Load Bias: 0x%llx)\n",
            (unsigned long long)g_target.base_vaddr,
            (unsigned long long)g_target.end_vaddr,
            (unsigned long long)g_target.load_bias);
    kprintf("  Overall Entropy: %u.%02u bits/byte\n", eh / 100U, eh % 100U);
    kprintf("  Analysis DB    : %d sections, %d segments, %d symbols, %d functions\n",
            g_target.section_count, g_target.segment_count,
            g_target.symbol_count, g_target.function_count);
    kprintf("  Cross-Refs     : %d xrefs, %d strings, %d comments, %d live patches\n",
            g_target.xref_count, g_target.string_count,
            g_target.comment_count, g_target.patch_count);
    return 0;
}

int cmd_sec(int argc, char **argv) {
    (void)argc; (void)argv;
    if (!require_loaded_target()) return 1;

    kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                  "IDX  NAME              VADDR        SIZE       FLG  ENTROPY  PROFILE\n");
    for (int i = 0; i < g_target.section_count; ++i) {
        const re_section_t &s = g_target.sections[i];
        char flg[4];
        flg[0] = (s.sh_flags & 0x2ULL) ? 'R' : '-';
        flg[1] = (s.sh_flags & 0x1ULL) ? 'W' : '-';
        flg[2] = (s.sh_flags & 0x4ULL) ? 'X' : '-';
        flg[3] = '\0';

        uint32_t eh = s.entropy_hundredths;
        char bar[19];
        int filled = (int)((eh * 16U + 400U) / 800U);
        if (filled < 0) filled = 0;
        if (filled > 16) filled = 16;
        bar[0] = '[';
        for (int b = 0; b < 16; ++b) {
            bar[1 + b] = (b < filled) ? '#' : '.';
        }
        bar[17] = ']';
        bar[18] = '\0';

        uint32_t col = (eh > 680U) ? COLOR_NEON_MAGENTA :
                       ((eh >= 500U) ? COLOR_NEON_AMBER : COLOR_NEON_GREEN);
        const char *ansi = (eh > 680U) ? ANSI_MAGENTA :
                           ((eh >= 500U) ? ANSI_AMBER : ANSI_GREEN);

        kprintf_color(col, ansi,
                      " %2d  %-16.16s  0x%08llx  %8llu B  %s  %u.%02u     %s%s\n",
                      i, s.name[0] ? s.name : "<null>",
                      (unsigned long long)s.vaddr,
                      (unsigned long long)s.size,
                      flg, eh / 100U, eh % 100U, bar,
                      (eh > 680U) ? " PACKED!" : "");
    }
    return 0;
}

int cmd_sym(int argc, char **argv) {
    if (!require_loaded_target()) return 1;
    const char *filter = (argc >= 2) ? argv[1] : nullptr;

    kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                  "VADDR        SIZE    BIND   TYPE   SYMBOL NAME\n");
    int shown = 0;
    for (int i = 0; i < g_target.symbol_count; ++i) {
        const re_symbol_t &sym = g_target.symbols[i];
        if (filter && !str_contains_ci(sym.name, filter)) continue;
        const char *tstr = (sym.type == 2) ? "FUNC" : ((sym.type == 1) ? "OBJ " : "NONE");
        const char *bstr = (sym.bind == 1) ? "GLOB" : "LOC ";
        uint32_t col     = (sym.type == 2) ? COLOR_NEON_GREEN : COLOR_FG_PRIMARY;
        const char *ansi = (sym.type == 2) ? ANSI_GREEN       : ANSI_WHITE;
        kprintf_color(col, ansi, "0x%08llx  %5llu B  %s   %s   %s\n",
                      (unsigned long long)sym.vaddr,
                      (unsigned long long)sym.size,
                      bstr, tstr, sym.name);
        shown++;
    }
    kprintf_color(COLOR_FG_DIM, ANSI_DIM, "Symbols matched: %d / %d\n",
                  shown, g_target.symbol_count);
    return 0;
}

int cmd_func(int argc, char **argv) {
    (void)argc; (void)argv;
    if (!require_loaded_target()) return 1;

    kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                  "START..END               INSNS  CFG-BLKS  FUNCTION NAME\n");
    for (int i = 0; i < g_target.function_count; ++i) {
        const re_function_t &fn = g_target.functions[i];
        kprintf_color(COLOR_NEON_GREEN, ANSI_GREEN,
                      "0x%08llx..0x%08llx   %4u      %4u   %s\n",
                      (unsigned long long)fn.start_addr,
                      (unsigned long long)fn.end_addr,
                      fn.insn_count, fn.block_count, fn.name);
    }
    kprintf_color(COLOR_FG_DIM, ANSI_DIM, "Discovered functions: %d\n", g_target.function_count);
    return 0;
}

int cmd_str(int argc, char **argv) {
    if (!require_loaded_target()) return 1;
    const char *filter = (argc >= 2) ? argv[1] : nullptr;

    if (g_target.string_count == 0) {
        re_extract_strings(4);
    }

    kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN, "VADDR        LEN   EXTRACTED STRING\n");
    int shown = 0;
    for (int i = 0; i < g_target.string_count; ++i) {
        const re_string_t &st = g_target.strings[i];
        if (filter && !str_contains_ci(st.value, filter)) continue;
        kprintf("0x%08llx  %4u   \"%s\"\n",
                (unsigned long long)st.vaddr, (unsigned)st.len, st.value);
        shown++;
    }
    kprintf_color(COLOR_FG_DIM, ANSI_DIM, "Strings matched: %d / %d\n",
                  shown, g_target.string_count);
    return 0;
}

int cmd_ent(int argc, char **argv) {
    (void)argc; (void)argv;
    if (!require_loaded_target()) return 1;

    uint32_t ov = g_target.overall_entropy_hundredths;
    kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                  "=== SHANNON ENTROPY & PACKER / ENCRYPTION HEURISTICS ===\n");
    kprintf("Overall Image Entropy: %u.%02u / 8.00 bits/byte\n", ov / 100U, ov % 100U);

    int suspicious = 0;
    for (int i = 0; i < g_target.section_count; ++i) {
        const re_section_t &s = g_target.sections[i];
        if (s.size == 0) continue;

        uint32_t eh = s.entropy_hundredths;
        char bar[27];
        int filled = (int)((eh * 24U + 400U) / 800U);
        if (filled < 0) filled = 0;
        if (filled > 24) filled = 24;
        bar[0] = '[';
        for (int b = 0; b < 24; ++b) {
            bar[1 + b] = (b < filled) ? '#' : '-';
        }
        bar[25] = ']';
        bar[26] = '\0';

        if (eh > 680U) {
            suspicious++;
            kprintf_color(COLOR_NEON_MAGENTA, ANSI_MAGENTA,
                          "  %-14.14s  0x%08llx  %u.%02u  %s  [!] HIGH ENTROPY (PACKED/ENCRYPTED)\n",
                          s.name, (unsigned long long)s.vaddr, eh / 100U, eh % 100U, bar);
        } else if (eh >= 500U) {
            kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                          "  %-14.14s  0x%08llx  %u.%02u  %s  NORMAL EXECUTABLE / DENSE DATA\n",
                          s.name, (unsigned long long)s.vaddr, eh / 100U, eh % 100U, bar);
        } else {
            kprintf_color(COLOR_NEON_GREEN, ANSI_GREEN,
                          "  %-14.14s  0x%08llx  %u.%02u  %s  LOW ENTROPY (PLAINTEXT / SPARSE)\n",
                          s.name, (unsigned long long)s.vaddr, eh / 100U, eh % 100U, bar);
        }
    }

    if (suspicious > 0) {
        kprintf_color(COLOR_NEON_RED, ANSI_RED,
                      "[!] Detected %d high-entropy section(s) (> 6.80 bits/byte)!\n", suspicious);
    }
    return 0;
}

int cmd_seek(int argc, char **argv) {
    if (argc < 2) {
        kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                      "Cursor: disasm=0x%08llx | hex=0x%08llx\n",
                      (unsigned long long)g_ui.disasm_cursor,
                      (unsigned long long)g_ui.hex_cursor);
        return 0;
    }
    uint64_t addr = 0;
    if (!parse_addr_or_sym(argv[1], &addr)) {
        kprintf_color(COLOR_NEON_RED, ANSI_RED, "[!] Invalid address or symbol: %s\n", argv[1]);
        return 1;
    }
    ui_set_cursor(addr);
    char shint[64];
    format_sym_offset(addr, shint, sizeof(shint));
    const re_section_t *sec = g_target.loaded ? re_section_for_vaddr(addr) : nullptr;
    kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                  "[seek] Cursor -> 0x%08llx %s (%s)\n",
                  (unsigned long long)addr,
                  shint,
                  sec ? sec->name : "unmapped");
    return 0;
}

int cmd_disasm(int argc, char **argv) {
    if (!require_loaded_target()) return 1;

    int      count = 16;
    uint64_t addr  = g_ui.disasm_cursor;

    if (argc == 2) {
        // Support both 'pd 20' and 'pd verify_license' / 'pd 0x4001000'!
        uint64_t sym_try = 0;
        if (is_pure_decimal(argv[1]) && kstrlen(argv[1]) <= 3) {
            count = (int)kstrtoull(argv[1], nullptr, 10);
        } else if (parse_addr_or_sym(argv[1], &sym_try)) {
            addr = sym_try;
        } else {
            kprintf_color(COLOR_NEON_RED, ANSI_RED, "[!] Invalid count or symbol: %s\n", argv[1]);
            return 1;
        }
    } else if (argc >= 3) {
        count = (int)kstrtoull(argv[1], nullptr, 10);
        if (!parse_addr_or_sym(argv[2], &addr)) {
            kprintf_color(COLOR_NEON_RED, ANSI_RED, "[!] Invalid address or symbol: %s\n", argv[2]);
            return 1;
        }
    }

    if (count < 1)   count = 1;
    if (count > 128) count = 128;

    g_ui.disasm_cursor = addr;
    g_ui.dirty         = true;

    uint64_t cur = addr;
    for (int i = 0; i < count; ++i) {
        int step = 1;
        print_disasm_one_line(cur, &step);
        if (step <= 0) step = 1;
        cur += (uint64_t)step;
    }
    return 0;
}

int cmd_hex(int argc, char **argv) {
    if (!require_loaded_target()) return 1;

    int      nbytes = 128;
    uint64_t addr   = g_ui.hex_cursor;

    if (argc == 2) {
        uint64_t sym_try = 0;
        if (is_pure_decimal(argv[1]) && kstrlen(argv[1]) <= 4) {
            nbytes = (int)kstrtoull(argv[1], nullptr, 10);
        } else if (parse_addr_or_sym(argv[1], &sym_try)) {
            addr = sym_try;
        } else {
            kprintf_color(COLOR_NEON_RED, ANSI_RED, "[!] Invalid byte count or address: %s\n", argv[1]);
            return 1;
        }
    } else if (argc >= 3) {
        nbytes = (int)kstrtoull(argv[1], nullptr, 10);
        if (!parse_addr_or_sym(argv[2], &addr)) {
            kprintf_color(COLOR_NEON_RED, ANSI_RED, "[!] Invalid address or symbol: %s\n", argv[2]);
            return 1;
        }
    }

    if (nbytes < 1)    nbytes = 16;
    if (nbytes > 1024) nbytes = 1024;

    g_ui.hex_cursor = addr;
    g_ui.dirty      = true;

    for (int off = 0; off < nbytes; off += 16) {
        uint64_t row_addr = addr + (uint64_t)off;
        char     hex_part[72];
        char     asc_part[20];
        int      hpos        = 0;
        bool     row_patched = false;

        for (int b = 0; b < 16; ++b) {
            if (b == 8) {
                hex_part[hpos++] = ' ';
            }
            if (off + b < nbytes) {
                uint8_t val = 0;
                uint64_t ba = row_addr + (uint64_t)b;
                if (re_read_vmem(ba, &val, 1)) {
                    bool p = re_is_byte_patched(ba, nullptr);
                    if (p) row_patched = true;
                    hpos += ksnprintf(hex_part + hpos, sizeof(hex_part) - (size_t)hpos,
                                      "%02X%c", (unsigned)val, p ? '*' : ' ');
                    asc_part[b] = kisprint((char)val) ? (char)val : '.';
                } else {
                    hpos += ksnprintf(hex_part + hpos, sizeof(hex_part) - (size_t)hpos, "?? ");
                    asc_part[b] = '?';
                }
            } else {
                hpos += ksnprintf(hex_part + hpos, sizeof(hex_part) - (size_t)hpos, "   ");
                asc_part[b] = ' ';
            }
        }
        hex_part[hpos] = '\0';
        asc_part[16]   = '\0';

        if (row_patched) {
            kprintf_color(COLOR_NEON_MAGENTA, ANSI_MAGENTA,
                          "0x%08llx:  %s |%s| [PATCHED]\n",
                          (unsigned long long)row_addr, hex_part, asc_part);
        } else {
            kprintf("0x%08llx:  %s |%s|\n",
                    (unsigned long long)row_addr, hex_part, asc_part);
        }
    }
    return 0;
}

int cmd_xref(int argc, char **argv) {
    if (!require_loaded_target()) return 1;
    uint64_t target_addr = g_ui.disasm_cursor;
    if (argc >= 2 && !parse_addr_or_sym(argv[1], &target_addr)) {
        kprintf_color(COLOR_NEON_RED, ANSI_RED, "[!] Invalid address or symbol: %s\n", argv[1]);
        return 1;
    }

    re_xref_t xrefs[64];
    int count = re_get_xrefs_to(target_addr, xrefs, 64);

    char thint[64];
    format_sym_offset(target_addr, thint, sizeof(thint));
    kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                  "=== CROSS-REFERENCES TO 0x%08llx %s (%d found) ===\n",
                  (unsigned long long)target_addr, thint, count);

    for (int i = 0; i < count; ++i) {
        const char *tname = (xrefs[i].type == XREF_CALL)   ? "CALL  " :
                            (xrefs[i].type == XREF_BRANCH) ? "BRANCH" : "DATA  ";
        char caller_sym[64];
        format_sym_offset(xrefs[i].from_addr, caller_sym, sizeof(caller_sym));

        nexus_insn_t insn;
        char dis_buf[72];
        if (re_disasm_one(xrefs[i].from_addr, &insn) > 0) {
            ksnprintf(dis_buf, sizeof(dis_buf), "%s %s", insn.mnemonic, insn.operands);
        } else {
            kstrcpy(dis_buf, "??");
        }

        kprintf("  [%s] from 0x%08llx %-24s | %s\n",
                tname,
                (unsigned long long)xrefs[i].from_addr,
                caller_sym,
                dis_buf);
    }
    return 0;
}

int cmd_find(int argc, char **argv) {
    if (!require_loaded_target()) return 1;
    if (argc < 2) {
        kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                      "Usage: find <hex pattern...>  (e.g. find 48 89 ?? E8 ?? ?? ?? ?\?)\n");
        return 1;
    }

    char pattern[192];
    pattern[0] = '\0';
    for (int i = 1; i < argc; ++i) {
        if (i > 1 && kstrlen(pattern) + 2 < sizeof(pattern)) {
            kstrcat(pattern, " ");
        }
        if (kstrlen(pattern) + kstrlen(argv[i]) + 1 < sizeof(pattern)) {
            kstrcat(pattern, argv[i]);
        }
    }

    uint64_t matches[64];
    int count = re_scan_pattern(pattern, matches, 64);
    kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                  "[find] Pattern '%s' -> %d match(es)\n", pattern, count);

    for (int i = 0; i < count; ++i) {
        uint64_t ma = matches[i];
        const re_section_t *sec = re_section_for_vaddr(ma);
        char shint[64];
        format_sym_offset(ma, shint, sizeof(shint));

        nexus_insn_t insn;
        char preview[64];
        if (re_disasm_one(ma, &insn) > 0) {
            ksnprintf(preview, sizeof(preview), "%s %s", insn.mnemonic, insn.operands);
        } else {
            preview[0] = '\0';
        }

        kprintf_color(COLOR_NEON_GREEN, ANSI_GREEN,
                      "  [%2d] 0x%08llx  (%-8s) %-22s  %s\n",
                      i, (unsigned long long)ma,
                      sec ? sec->name : "seg",
                      shint, preview);
    }
    return 0;
}

int cmd_patch(int argc, char **argv) {
    if (!require_loaded_target()) return 1;
    if (argc < 3) {
        if (g_target.patch_count > 0) {
            kprintf_color(COLOR_NEON_MAGENTA, ANSI_MAGENTA,
                          "Active binary patches (%d):\n", g_target.patch_count);
            for (int i = 0; i < g_target.patch_count; ++i) {
                kprintf("  0x%08llx: %02X -> %02X\n",
                        (unsigned long long)g_target.patches[i].vaddr,
                        (unsigned)g_target.patches[i].orig_byte,
                        (unsigned)g_target.patches[i].new_byte);
            }
        }
        kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                      "Usage: patch <addr|sym> <hexbytes...>  (e.g. patch 0x4001050 90 90)\n");
        return 1;
    }

    uint64_t addr = 0;
    if (!parse_addr_or_sym(argv[1], &addr)) {
        kprintf_color(COLOR_NEON_RED, ANSI_RED, "[!] Invalid address or symbol: %s\n", argv[1]);
        return 1;
    }

    uint8_t patch_bytes[64];
    size_t  patch_len = 0;
    int     hi_nib    = -1;

    for (int a = 2; a < argc; ++a) {
        const char *s = argv[a];
        if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
            s += 2;
        }
        for (size_t i = 0; s[i] != '\0'; ++i) {
            if (s[i] == ' ' || s[i] == '_' || s[i] == ',') continue;
            int nib = hex_nibble(s[i]);
            if (nib < 0) {
                kprintf_color(COLOR_NEON_RED, ANSI_RED,
                              "[!] Invalid hex character '%c' in patch bytes\n", s[i]);
                return 1;
            }
            if (hi_nib < 0) {
                hi_nib = nib;
            } else {
                if (patch_len >= sizeof(patch_bytes)) {
                    kprintf_color(COLOR_NEON_RED, ANSI_RED, "[!] Patch exceeds 64 bytes max\n");
                    return 1;
                }
                patch_bytes[patch_len++] = (uint8_t)((hi_nib << 4) | nib);
                hi_nib = -1;
            }
        }
    }

    if (hi_nib >= 0 || patch_len == 0) {
        kprintf_color(COLOR_NEON_RED, ANSI_RED,
                      "[!] Patch hex string must have an even number of hex digits\n");
        return 1;
    }

    if (!re_write_vmem(addr, patch_bytes, patch_len)) {
        kprintf_color(COLOR_NEON_RED, ANSI_RED,
                      "[!] Failed to write %llu bytes at 0x%08llx\n",
                      (unsigned long long)patch_len, (unsigned long long)addr);
        return 1;
    }

    re_analyze_xrefs_and_functions();
    g_ui.disasm_cursor = addr;
    g_ui.dirty         = true;

    char msg[64];
    ksnprintf(msg, sizeof(msg), "Patched %lluB @ 0x%llx",
              (unsigned long long)patch_len, (unsigned long long)addr);
    ui_notify(msg);

    kprintf_color(COLOR_NEON_MAGENTA, ANSI_MAGENTA,
                  "[PATCH] Applied %llu byte(s) @ 0x%08llx (total patches: %d):\n",
                  (unsigned long long)patch_len, (unsigned long long)addr, g_target.patch_count);
    print_disasm_one_line(addr, nullptr);
    return 0;
}

int cmd_asm(int argc, char **argv) {
    if (!require_loaded_target()) return 1;
    if (argc < 3) {
        kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                      "Usage: asm <addr|sym> <instruction...>  (e.g. asm 0x4001050 mov eax, 1)\n");
        return 1;
    }

    uint64_t addr = 0;
    if (!parse_addr_or_sym(argv[1], &addr)) {
        kprintf_color(COLOR_NEON_RED, ANSI_RED, "[!] Invalid address or symbol: %s\n", argv[1]);
        return 1;
    }

    char asm_text[128];
    asm_text[0] = '\0';
    for (int i = 2; i < argc; ++i) {
        if (i > 2 && kstrlen(asm_text) + 2 < sizeof(asm_text)) {
            kstrcat(asm_text, " ");
        }
        // Resolve symbol target inside jmp/je/jne/jz/jnz/call <sym> if needed!
        uint64_t sym_target = 0;
        if (i == 3 && (kstrcasecmp(argv[2], "jmp") == 0 || kstrcasecmp(argv[2], "je") == 0 ||
                       kstrcasecmp(argv[2], "jne") == 0 || kstrcasecmp(argv[2], "jz") == 0 ||
                       kstrcasecmp(argv[2], "jnz") == 0 || kstrcasecmp(argv[2], "call") == 0) &&
            !(argv[i][0] == '0' && (argv[i][1] == 'x' || argv[i][1] == 'X')) &&
            parse_addr_or_sym(argv[i], &sym_target)) {
            char hex_t[24];
            ksnprintf(hex_t, sizeof(hex_t), "0x%llx", (unsigned long long)sym_target);
            if (kstrlen(asm_text) + kstrlen(hex_t) + 1 < sizeof(asm_text)) {
                kstrcat(asm_text, hex_t);
                continue;
            }
        }
        if (kstrlen(asm_text) + kstrlen(argv[i]) + 1 < sizeof(asm_text)) {
            kstrcat(asm_text, argv[i]);
        }
    }

    uint8_t out_bytes[16];
    int len = re_mini_assemble(addr, asm_text, out_bytes);
    if (len <= 0) {
        kprintf_color(COLOR_NEON_RED, ANSI_RED,
                      "[!] Mini-assembler could not encode '%s'\n", asm_text);
        return 1;
    }

    if (!re_write_vmem(addr, out_bytes, (size_t)len)) {
        kprintf_color(COLOR_NEON_RED, ANSI_RED,
                      "[!] Failed to write assembled instruction at 0x%08llx\n",
                      (unsigned long long)addr);
        return 1;
    }

    re_analyze_xrefs_and_functions();
    g_ui.disasm_cursor = addr;
    g_ui.dirty         = true;

    char hex_enc[56];
    int  hp = 0;
    for (int i = 0; i < len; ++i) {
        hp += ksnprintf(hex_enc + hp, sizeof(hex_enc) - (size_t)hp, "%02X ", (unsigned)out_bytes[i]);
    }

    char msg[64];
    ksnprintf(msg, sizeof(msg), "ASM %dB @ 0x%llx", len, (unsigned long long)addr);
    ui_notify(msg);

    kprintf_color(COLOR_NEON_GREEN, ANSI_GREEN,
                  "[ASM] Encoded '%s' -> %d byte(s): %s\n", asm_text, len, hex_enc);
    print_disasm_one_line(addr, nullptr);
    return 0;
}

int cmd_save(int argc, char **argv) {
    if (!require_loaded_target()) return 1;
    if (argc < 2) {
        kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                      "Usage: save <tarfs_dest_path>  (e.g. save samples/crackme_patched)\n");
        return 1;
    }

    if (!re_save_patched_target(argv[1])) {
        kprintf_color(COLOR_NEON_RED, ANSI_RED,
                      "[!] Failed to save patched ELF64 to TarFS '%s'\n", argv[1]);
        return 1;
    }

    char msg[72];
    ksnprintf(msg, sizeof(msg), "Saved %s", argv[1]);
    ui_notify(msg);

    kprintf_color(COLOR_NEON_GREEN, ANSI_GREEN,
                  "[+] Saved patched ELF64 (%llu bytes, %d patches) -> TarFS '%s' [DYN]\n",
                  (unsigned long long)g_target.raw_size, g_target.patch_count, argv[1]);
    return 0;
}

int cmd_bp(int argc, char **argv) {
    if (argc < 2 || kstrcasecmp(argv[1], "list") == 0) {
        kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                      "SLOT  ADDRESS      ORIG  HITS   SYMBOL\n");
        int active_cnt = 0;
        for (int i = 0; i < SANDBOX_MAX_SW_BPS; ++i) {
            const sw_bp_t &bp = g_sandbox.sw_bps[i];
            if (!bp.active) continue;
            char shint[64];
            format_sym_offset(bp.addr, shint, sizeof(shint));
            kprintf_color(COLOR_NEON_RED, ANSI_RED,
                          " #%2d  0x%08llx   0x%02X  %4u   %s\n",
                          i, (unsigned long long)bp.addr,
                          (unsigned)bp.saved_byte, bp.hit_count, shint);
            active_cnt++;
        }
        if (active_cnt == 0) {
            kprintf_color(COLOR_FG_DIM, ANSI_DIM, "  (no active software INT3 breakpoints)\n");
        }
        return 0;
    }

    if (kstrcasecmp(argv[1], "clear") == 0) {
        sandbox_clear_all_sw_bps();
        ui_notify("Cleared all SW BPs");
        kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER, "[BP] Cleared all software breakpoints.\n");
        return 0;
    }

    if (kstrcasecmp(argv[1], "del") == 0 || kstrcasecmp(argv[1], "rm") == 0) {
        if (argc < 3) {
            kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER, "Usage: bp del <addr|sym>\n");
            return 1;
        }
        uint64_t addr = 0;
        if (!parse_addr_or_sym(argv[2], &addr)) {
            kprintf_color(COLOR_NEON_RED, ANSI_RED, "[!] Invalid address or symbol: %s\n", argv[2]);
            return 1;
        }
        if (sandbox_clear_sw_bp(addr)) {
            ui_notify("Removed SW BP");
            kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                          "[BP] Removed software breakpoint @ 0x%08llx\n",
                          (unsigned long long)addr);
        } else {
            kprintf_color(COLOR_NEON_RED, ANSI_RED,
                          "[!] No active software breakpoint at 0x%08llx\n",
                          (unsigned long long)addr);
        }
        return 0;
    }

    // 'bp set <addr|sym>' or shorthand 'bp <addr|sym>'
    const char *target_tok = (kstrcasecmp(argv[1], "set") == 0)
                             ? ((argc >= 3) ? argv[2] : nullptr)
                             : argv[1];
    if (!target_tok) {
        kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER, "Usage: bp set <addr|sym>\n");
        return 1;
    }
    if (!require_loaded_target()) return 1;

    uint64_t addr = 0;
    if (!parse_addr_or_sym(target_tok, &addr)) {
        kprintf_color(COLOR_NEON_RED, ANSI_RED, "[!] Invalid address or symbol: %s\n", target_tok);
        return 1;
    }
    if (!sandbox_set_sw_bp(addr)) {
        kprintf_color(COLOR_NEON_RED, ANSI_RED,
                      "[!] Could not set INT3 breakpoint @ 0x%08llx\n",
                      (unsigned long long)addr);
        return 1;
    }

    char shint[64];
    format_sym_offset(addr, shint, sizeof(shint));
    char msg[64];
    ksnprintf(msg, sizeof(msg), "BP set @ 0x%llx", (unsigned long long)addr);
    ui_notify(msg);

    kprintf_color(COLOR_NEON_RED, ANSI_RED,
                  "[BP] Software INT3 Breakpoint armed @ 0x%08llx %s\n",
                  (unsigned long long)addr, shint);
    return 0;
}

int cmd_watch(int argc, char **argv) {
    if (argc < 2 || kstrcasecmp(argv[1], "list") == 0) {
        uint64_t dr6 = hw_debug_read_dr6();
        uint64_t dr7 = hw_debug_read_dr7();
        kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                      "=== HARDWARE DEBUG REGISTERS (DR6=0x%08llx, DR7=0x%08llx) ===\n",
                      (unsigned long long)dr6, (unsigned long long)dr7);
        for (int s = 0; s < 4; ++s) {
            bool     en    = hw_debug_is_enabled(s);
            uint64_t daddr = hw_debug_get_addr(s);
            uint32_t rw    = (uint32_t)((dr7 >> (16 + s * 4)) & 0x3ULL);
            const char *m  = (rw == 0) ? "EXEC " : ((rw == 1) ? "WRITE" : ((rw == 2) ? "IO   " : "RW   "));
            char shint[48];
            format_sym_offset(daddr, shint, sizeof(shint));
            kprintf_color(en ? COLOR_NEON_RED : COLOR_FG_DIM,
                          en ? ANSI_RED       : ANSI_DIM,
                          "  DR%d: 0x%016llx  [%s]  mode=%s  %s\n",
                          s, (unsigned long long)daddr, en ? "ENABLED " : "DISABLED", m, shint);
        }
        return 0;
    }

    if (kstrcasecmp(argv[1], "clear") == 0) {
        if (argc >= 3 && is_pure_decimal(argv[2])) {
            int slot = (int)kstrtoull(argv[2], nullptr, 10);
            hw_debug_clear_slot(slot);
            ui_notify("Cleared HW DR slot");
            kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER, "[WATCH] Cleared DR%d.\n", slot);
        } else {
            hw_debug_clear_all();
            ui_notify("Cleared DR0-DR3");
            kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                          "[WATCH] Cleared all DR0-DR3 hardware watchpoints.\n");
        }
        g_ui.dirty = true;
        return 0;
    }

    if (argc < 3) {
        kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                      "Usage: watch <slot 0-3> <addr|sym> [exec|write|rw]  OR  watch clear\n");
        return 1;
    }

    int slot = (int)kstrtoull(argv[1], nullptr, 10);
    if (!is_pure_decimal(argv[1]) || slot < 0 || slot > 3) {
        kprintf_color(COLOR_NEON_RED, ANSI_RED, "[!] Watchpoint slot must be 0..3\n");
        return 1;
    }

    uint64_t addr = 0;
    if (!parse_addr_or_sym(argv[2], &addr)) {
        kprintf_color(COLOR_NEON_RED, ANSI_RED, "[!] Invalid address or symbol: %s\n", argv[2]);
        return 1;
    }

    hw_bp_type_t bptype = HW_BP_WRITE;
    if (argc >= 4) {
        if (kstrcasecmp(argv[3], "exec") == 0 || kstrcasecmp(argv[3], "x") == 0) {
            bptype = HW_BP_EXEC;
        } else if (kstrcasecmp(argv[3], "write") == 0 || kstrcasecmp(argv[3], "w") == 0) {
            bptype = HW_BP_WRITE;
        } else if (kstrcasecmp(argv[3], "rw") == 0 || kstrcasecmp(argv[3], "readwrite") == 0) {
            bptype = HW_BP_READWRITE;
        } else {
            kprintf_color(COLOR_NEON_RED, ANSI_RED,
                          "[!] Unknown watch mode '%s' (expected exec, write, or rw)\n", argv[3]);
            return 1;
        }
    } else if (g_target.loaded) {
        const re_section_t *sec = re_section_for_vaddr(addr);
        if (sec && (sec->sh_flags & 0x4ULL)) {
            bptype = HW_BP_EXEC;
        }
    }

    hw_bp_len_t bplen = HW_BP_LEN_1;
    if (bptype != HW_BP_EXEC) {
        if ((addr & 7ULL) == 0ULL) {
            bplen = HW_BP_LEN_8;
        } else if ((addr & 3ULL) == 0ULL) {
            bplen = HW_BP_LEN_4;
        }
    }

    if (!hw_debug_set_slot(slot, addr, bptype, bplen)) {
        // Fallback to 1-byte length if hardware alignment check rejected wide length
        if (!hw_debug_set_slot(slot, addr, bptype, HW_BP_LEN_1)) {
            kprintf_color(COLOR_NEON_RED, ANSI_RED,
                          "[!] Failed to arm DR%d @ 0x%08llx\n", slot, (unsigned long long)addr);
            return 1;
        }
    }

    const char *mstr = (bptype == HW_BP_EXEC) ? "EXEC" :
                       ((bptype == HW_BP_WRITE) ? "WRITE" : "READ/WRITE");
    char msg[64];
    ksnprintf(msg, sizeof(msg), "DR%d %s @ 0x%llx", slot, mstr, (unsigned long long)addr);
    ui_notify(msg);

    kprintf_color(COLOR_NEON_RED, ANSI_RED,
                  "[WATCH] Armed Hardware Debug DR%d (%s) @ 0x%08llx\n",
                  slot, mstr, (unsigned long long)addr);
    g_ui.dirty = true;
    return 0;
}

void collect_optional_input_arg(int argc, char **argv, int start_idx, char *out_buf, size_t cap) {
    out_buf[0] = '\0';
    for (int i = start_idx; i < argc; ++i) {
        if (i > start_idx && kstrlen(out_buf) + 2 < cap) {
            kstrcat(out_buf, " ");
        }
        if (kstrlen(out_buf) + kstrlen(argv[i]) + 1 < cap) {
            kstrcat(out_buf, argv[i]);
        }
    }
}

int cmd_reset(int argc, char **argv) {
    if (!require_loaded_target()) return 1;
    char input_arg[128];
    collect_optional_input_arg(argc, argv, 1, input_arg, sizeof(input_arg));

    if (!sandbox_reset_target(input_arg)) {
        kprintf_color(COLOR_NEON_RED, ANSI_RED, "[!] Failed to reset sandbox target.\n");
        return 1;
    }
    pghook_sync_pages();

    g_ui.disasm_cursor = g_sandbox.regs.rip;
    g_ui.dirty         = true;
    ui_notify("Sandbox reset to entry");

    kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                  "[SANDBOX] Reset '%s' -> RIP=0x%08llx RSP=0x%08llx arg=\"%s\"\n",
                  g_target.filepath,
                  (unsigned long long)g_sandbox.regs.rip,
                  (unsigned long long)g_sandbox.regs.rsp,
                  input_arg);
    return 0;
}

int cmd_run(int argc, char **argv) {
    if (!require_loaded_target()) return 1;
    char input_arg[128];
    collect_optional_input_arg(argc, argv, 1, input_arg, sizeof(input_arg));

    if (!sandbox_reset_target(input_arg)) {
        kprintf_color(COLOR_NEON_RED, ANSI_RED, "[!] Failed to initialize sandbox for run.\n");
        return 1;
    }
    pghook_sync_pages();

    kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                  "[RUN] Executing '%s' (arg=\"%s\", max_steps=200000)...\n",
                  g_target.filepath, input_arg);

    sandbox_continue(200000U);

    if (g_sandbox.state == SANDBOX_PAUSED_BP ||
        g_sandbox.state == SANDBOX_PAUSED_STEP ||
        g_sandbox.state == SANDBOX_FAULTED) {
        g_ui.disasm_cursor = g_sandbox.regs.rip;
    }
    g_ui.dirty = true;

    print_sandbox_stop_summary();
    if (g_sandbox.stdout_len > 0) {
        kprintf_color(COLOR_NEON_GREEN, ANSI_GREEN,
                      "[CAPTURED STDOUT (%llu B)]: %s%s",
                      (unsigned long long)g_sandbox.stdout_len,
                      g_sandbox.stdout_buf,
                      (g_sandbox.stdout_buf[g_sandbox.stdout_len - 1] == '\n') ? "" : "\n");
    }
    return 0;
}

int cmd_cont(int argc, char **argv) {
    if (!require_loaded_target()) return 1;
    uint32_t max_steps = 200000U;
    if (argc >= 2) {
        uint64_t v = kstrtoull(argv[1], nullptr, 10);
        if (v > 0) max_steps = (uint32_t)v;
    }

    if (g_sandbox.state == SANDBOX_EXITED || g_sandbox.state == SANDBOX_FAULTED) {
        kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                      "[!] Target already %s. Use 'reset [arg]' or 'run [arg]' to restart.\n",
                      (g_sandbox.state == SANDBOX_EXITED) ? "EXITED" : "FAULTED");
        return 1;
    }

    sandbox_continue(max_steps);
    if (g_sandbox.state != SANDBOX_EXITED) {
        g_ui.disasm_cursor = g_sandbox.regs.rip;
    }
    g_ui.dirty = true;
    print_sandbox_stop_summary();
    return 0;
}

int cmd_step(int argc, char **argv) {
    if (!require_loaded_target()) return 1;
    uint32_t count = 1;
    if (argc >= 2) {
        uint64_t v = kstrtoull(argv[1], nullptr, 10);
        if (v >= 1 && v <= 10000) count = (uint32_t)v;
    }

    if (g_sandbox.state == SANDBOX_EXITED || g_sandbox.state == SANDBOX_FAULTED) {
        char saved_arg[128];
        kstrncpy(saved_arg, g_sandbox.arg_input, sizeof(saved_arg) - 1);
        saved_arg[sizeof(saved_arg) - 1] = '\0';
        kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                      "[STEP] Target was %s; auto-resetting to entry 0x%08llx...\n",
                      (g_sandbox.state == SANDBOX_EXITED) ? "EXITED" : "FAULTED",
                      (unsigned long long)g_target.entry_vaddr);
        sandbox_reset_target(saved_arg);
        pghook_sync_pages();
    }

    bool ok = (count == 1) ? sandbox_step_single() : sandbox_step_n(count);
    if (!ok) {
        kprintf_color(COLOR_NEON_RED, ANSI_RED, "[!] Hardware single-step failed.\n");
        return 1;
    }

    if (g_sandbox.regs.rip != 0 && g_sandbox.state != SANDBOX_EXITED) {
        g_ui.disasm_cursor = g_sandbox.regs.rip;
    }
    g_ui.dirty = true;

    if (g_sandbox.state == SANDBOX_EXITED || g_sandbox.state == SANDBOX_FAULTED) {
        print_sandbox_stop_summary();
    } else {
        print_disasm_one_line(g_sandbox.regs.rip, nullptr);
        print_changed_registers();
    }
    return 0;
}

int cmd_trace(int argc, char **argv) {
    if (!require_loaded_target()) return 1;

    // v8.0 Multi-Arch Execution & Memory Dataflow Tracer subcommands:
    //   trace status | summary
    //   trace filter <token> [max_rows]
    //   trace mem [max_rows]
    //   trace save [disk/exec_trace.log]
    //   trace func|run|code <sym_or_addr> [arg_or_hex] [max_steps]
    //   trace <non_decimal_sym_or_addr> [arg_or_hex] [max_steps]
    const bool is_non_native_exec = (g_target.elf_machine != NEXUS_EM_X86_64) ||
                                    g_target.is_pie || g_target.is_pe64;

    if (argc >= 2) {
        const char *sub = argv[1];
        if (kstrcasecmp(sub, "status") == 0 || kstrcasecmp(sub, "summary") == 0 ||
            kstrcasecmp(sub, "info") == 0) {
            trace_print_summary();
            return 0;
        }
        if (kstrcasecmp(sub, "filter") == 0 || kstrcasecmp(sub, "slice") == 0) {
            const char *tok  = (argc >= 3) ? argv[2] : nullptr;
            uint32_t    rows = 32U;
            if (argc >= 4 && is_pure_decimal(argv[3])) {
                rows = (uint32_t)kstrtoull(argv[3], nullptr, 10);
            }
            trace_print_records(rows, tok);
            return 0;
        }
        if (kstrcasecmp(sub, "mem") == 0) {
            uint32_t rows = 32U;
            if (argc >= 3 && is_pure_decimal(argv[2])) {
                rows = (uint32_t)kstrtoull(argv[2], nullptr, 10);
            }
            trace_print_records(rows, "mem");
            return 0;
        }
        if (kstrcasecmp(sub, "save") == 0 || kstrcasecmp(sub, "export") == 0 ||
            kstrcasecmp(sub, "dump") == 0) {
            const char *out_p = (argc >= 3 && argv[2][0] != '\0') ? argv[2] : "disk/exec_trace.log";
            if (!trace_save_log(out_p)) {
                kprintf_color(COLOR_NEON_RED, ANSI_RED,
                              "[TRACE] Failed to export trace log to '%s'.\n", out_p);
                return 1;
            }
            ui_notify("Execution trace exported to NXFS!");
            return 0;
        }
        if (kstrcasecmp(sub, "func") == 0 || kstrcasecmp(sub, "run") == 0 ||
            kstrcasecmp(sub, "code") == 0) {
            const char *fn_tok  = (argc >= 3) ? argv[2] : nullptr;
            const char *arg_tok = (argc >= 4) ? argv[3] : nullptr;
            uint32_t    steps   = 256U;
            if (argc >= 5 && is_pure_decimal(argv[4])) {
                steps = (uint32_t)kstrtoull(argv[4], nullptr, 10);
            }
            exec_trace_stats_t st;
            if (!trace_run_target(fn_tok, arg_tok, steps, TRACE_FLG_ALL, &st)) {
                return 1;
            }
            trace_print_records(32U, nullptr);
            ui_notify("Multi-Arch Code + Mem Trace captured");
            g_ui.dirty = true;
            return 0;
        }
        if (!is_pure_decimal(sub)) {
            const char *arg_tok = (argc >= 3) ? argv[2] : nullptr;
            uint32_t    steps   = 256U;
            if (argc >= 4 && is_pure_decimal(argv[3])) {
                steps = (uint32_t)kstrtoull(argv[3], nullptr, 10);
            }
            exec_trace_stats_t st;
            if (!trace_run_target(sub, arg_tok, steps, TRACE_FLG_ALL, &st)) {
                return 1;
            }
            trace_print_records(32U, nullptr);
            ui_notify("Multi-Arch Code + Mem Trace captured");
            g_ui.dirty = true;
            return 0;
        }
    }

    if (is_non_native_exec) {
        uint32_t steps = 128U;
        if (argc >= 2 && is_pure_decimal(argv[1])) {
            steps = (uint32_t)kstrtoull(argv[1], nullptr, 10);
        }
        exec_trace_stats_t st;
        if (!trace_run_target(nullptr, nullptr, steps, TRACE_FLG_ALL, &st)) {
            return 1;
        }
        trace_print_records(32U, nullptr);
        ui_notify("Multi-Arch Code + Mem Trace captured");
        g_ui.dirty = true;
        return 0;
    }

    // Legacy Ring-3 hardware single-step trace `trace [N]` for ET_EXEC x86_64 targets
    uint32_t count = 25;
    if (argc >= 2) {
        uint64_t v = kstrtoull(argv[1], nullptr, 10);
        if (v >= 1) count = (uint32_t)v;
    }
    if (count > SANDBOX_MAX_TRACE_LOG) {
        count = SANDBOX_MAX_TRACE_LOG;
    }

    if (g_sandbox.state == SANDBOX_EXITED || g_sandbox.state == SANDBOX_FAULTED) {
        char saved_arg[128];
        kstrncpy(saved_arg, g_sandbox.arg_input, sizeof(saved_arg) - 1);
        saved_arg[sizeof(saved_arg) - 1] = '\0';
        kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                      "[TRACE] Target was %s; auto-resetting to entry 0x%08llx...\n",
                      (g_sandbox.state == SANDBOX_EXITED) ? "EXITED" : "FAULTED",
                      (unsigned long long)g_target.entry_vaddr);
        sandbox_reset_target(saved_arg);
        pghook_sync_pages();
    }

    uint64_t base_step_no     = g_sandbox.total_steps_executed;
    bool     prev_recording   = g_sandbox.trace_recording;
    g_sandbox.trace_count     = 0;
    g_sandbox.trace_recording = true;

    sandbox_step_n(count);

    g_sandbox.trace_recording = prev_recording;
    if (g_sandbox.regs.rip != 0 && g_sandbox.state != SANDBOX_EXITED) {
        g_ui.disasm_cursor = g_sandbox.regs.rip;
    }
    g_ui.dirty = true;

    kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                  "#STEP | RIP          | DISASSEMBLY                      | RAX                | RDI                | ZF\n");
    for (int i = 0; i < g_sandbox.trace_count; ++i) {
        const trace_record_t &tr = g_sandbox.trace_log[i];
        int zf = (tr.rflags & RFLAGS_ZF) ? 1 : 0;
        kprintf(" %4llu | 0x%010llx | %-32.32s | 0x%016llx | 0x%016llx |  %d\n",
                (unsigned long long)(base_step_no + (uint64_t)i + 1ULL),
                (unsigned long long)tr.rip,
                tr.disasm,
                (unsigned long long)tr.rax,
                (unsigned long long)tr.rdi,
                zf);
    }

    if (g_sandbox.state == SANDBOX_EXITED || g_sandbox.state == SANDBOX_PAUSED_BP ||
        g_sandbox.state == SANDBOX_FAULTED) {
        print_sandbox_stop_summary();
    }
    return 0;
}

int cmd_reg(int argc, char **argv) {
    (void)argc; (void)argv;
    const cpu_context_t &r = g_sandbox.regs;
    const cpu_context_t &p = g_sandbox.prev_regs;

    kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                  "=== 64-BIT CPU CONTEXT & HARDWARE DEBUG STATE (* = changed) ===\n");
    kprintf("  RAX: 0x%016llx%c   R8 : 0x%016llx%c\n",
            (unsigned long long)r.rax, (r.rax != p.rax) ? '*' : ' ',
            (unsigned long long)r.r8,  (r.r8  != p.r8)  ? '*' : ' ');
    kprintf("  RBX: 0x%016llx%c   R9 : 0x%016llx%c\n",
            (unsigned long long)r.rbx, (r.rbx != p.rbx) ? '*' : ' ',
            (unsigned long long)r.r9,  (r.r9  != p.r9)  ? '*' : ' ');
    kprintf("  RCX: 0x%016llx%c   R10: 0x%016llx%c\n",
            (unsigned long long)r.rcx, (r.rcx != p.rcx) ? '*' : ' ',
            (unsigned long long)r.r10, (r.r10 != p.r10) ? '*' : ' ');
    kprintf("  RDX: 0x%016llx%c   R11: 0x%016llx%c\n",
            (unsigned long long)r.rdx, (r.rdx != p.rdx) ? '*' : ' ',
            (unsigned long long)r.r11, (r.r11 != p.r11) ? '*' : ' ');
    kprintf("  RSI: 0x%016llx%c   R12: 0x%016llx%c\n",
            (unsigned long long)r.rsi, (r.rsi != p.rsi) ? '*' : ' ',
            (unsigned long long)r.r12, (r.r12 != p.r12) ? '*' : ' ');
    kprintf("  RDI: 0x%016llx%c   R13: 0x%016llx%c\n",
            (unsigned long long)r.rdi, (r.rdi != p.rdi) ? '*' : ' ',
            (unsigned long long)r.r13, (r.r13 != p.r13) ? '*' : ' ');
    kprintf("  RBP: 0x%016llx%c   R14: 0x%016llx%c\n",
            (unsigned long long)r.rbp, (r.rbp != p.rbp) ? '*' : ' ',
            (unsigned long long)r.r14, (r.r14 != p.r14) ? '*' : ' ');
    kprintf("  RSP: 0x%016llx%c   R15: 0x%016llx%c\n",
            (unsigned long long)r.rsp, (r.rsp != p.rsp) ? '*' : ' ',
            (unsigned long long)r.r15, (r.r15 != p.r15) ? '*' : ' ');

    kprintf_color(COLOR_NEON_GREEN, ANSI_GREEN,
                  "  RIP: 0x%016llx%c   CS: 0x%02llx  SS: 0x%02llx  STEPS: %llu\n",
                  (unsigned long long)r.rip, (r.rip != p.rip) ? '*' : ' ',
                  (unsigned long long)r.cs, (unsigned long long)r.ss,
                  (unsigned long long)g_sandbox.total_steps_executed);

    kprintf("  RFLAGS: 0x%016llx [ %s%s%s%s%s%s%s%s]\n",
            (unsigned long long)r.rflags,
            (r.rflags & RFLAGS_ZF) ? "ZF " : "zf ",
            (r.rflags & RFLAGS_SF) ? "SF " : "sf ",
            (r.rflags & RFLAGS_CF) ? "CF " : "cf ",
            (r.rflags & RFLAGS_OF) ? "OF " : "of ",
            (r.rflags & RFLAGS_PF) ? "PF " : "pf ",
            (r.rflags & RFLAGS_AF) ? "AF " : "af ",
            (r.rflags & RFLAGS_DF) ? "DF " : "df ",
            (r.rflags & RFLAGS_TF) ? "TF " : "tf ");

    uint64_t dr6 = hw_debug_read_dr6();
    uint64_t dr7 = hw_debug_read_dr7();
    kprintf("  HW DR : DR0=0x%08llx(%s) DR1=0x%08llx(%s) DR2=0x%08llx(%s) DR3=0x%08llx(%s)\n",
            (unsigned long long)hw_debug_get_addr(0), hw_debug_is_enabled(0) ? "ON" : "--",
            (unsigned long long)hw_debug_get_addr(1), hw_debug_is_enabled(1) ? "ON" : "--",
            (unsigned long long)hw_debug_get_addr(2), hw_debug_is_enabled(2) ? "ON" : "--",
            (unsigned long long)hw_debug_get_addr(3), hw_debug_is_enabled(3) ? "ON" : "--");
    kprintf("          DR6=0x%016llx  DR7=0x%016llx\n",
            (unsigned long long)dr6, (unsigned long long)dr7);
    return 0;
}

int cmd_out(int argc, char **argv) {
    (void)argc; (void)argv;
    if (g_sandbox.stdout_len == 0) {
        kprintf_color(COLOR_FG_DIM, ANSI_DIM, "[STDOUT] (empty — 0 bytes captured)\n");
        return 0;
    }
    kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                  "=== CAPTURED TARGET STDOUT (%llu bytes) ===\n",
                  (unsigned long long)g_sandbox.stdout_len);
    kprintf_color(COLOR_NEON_GREEN, ANSI_GREEN, "%s%s",
                  g_sandbox.stdout_buf,
                  (g_sandbox.stdout_buf[g_sandbox.stdout_len - 1] == '\n') ? "" : "\n");
    return 0;
}

int cmd_plug(int argc, char **argv) {
    if (argc < 2 || kstrcasecmp(argv[1], "list") == 0) {
        kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                      "=== ACTIVE RING-0 DYNAMIC ELF64 PLUGINS (%d loaded, %llu KB arena) ===\n",
                      plugin_loaded_count(),
                      (unsigned long long)(memory_plugin_used() / 1024ULL));
        int shown = 0;
        for (int i = 0; i < MAX_LOADED_PLUGINS; ++i) {
            const loaded_plugin_t *p = plugin_get_slot(i);
            if (!p || !p->active) continue;
            kprintf_color(COLOR_NEON_GREEN, ANSI_GREEN,
                          "  [ID %2d] %-16s v%-7s (%llu B @ 0x%08llx) src=%s\n",
                          p->id, p->name, p->version,
                          (unsigned long long)p->arena_size,
                          (unsigned long long)(uintptr_t)p->arena_base,
                          p->source_path);
            kprintf("          Author: %s | %s\n", p->author, p->description);
            shown++;
        }
        if (shown == 0) {
            kprintf_color(COLOR_FG_DIM, ANSI_DIM, "  (no plugins currently loaded)\n");
        }
        return 0;
    }

    if (kstrcasecmp(argv[1], "load") == 0) {
        if (argc < 3) {
            kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                          "Usage: plug load <tarfs_rpl_path>  (e.g. plug load plugins/crypto_find.rpl)\n");
            return 1;
        }
        if (!plugin_load_from_tarfs(argv[2])) {
            kprintf_color(COLOR_NEON_RED, ANSI_RED,
                          "[!] Failed to load plugin from '%s'\n", argv[2]);
            return 1;
        }
        if (g_target.loaded) {
            plugin_run_analyzers();
        }
        g_ui.dirty = true;
        return 0;
    }

    if (kstrcasecmp(argv[1], "unload") == 0) {
        if (argc < 3) {
            kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER, "Usage: plug unload <plugin_name>\n");
            return 1;
        }
        if (!plugin_unload_by_name(argv[2])) {
            kprintf_color(COLOR_NEON_RED, ANSI_RED,
                          "[!] No active plugin named '%s'\n", argv[2]);
            return 1;
        }
        ui_notify("Plugin unloaded");
        g_ui.dirty = true;
        return 0;
    }

    if (kstrcasecmp(argv[1], "hotload") == 0) {
        kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                      "[COM2] Listening on COM2 (0x2F8) for NEXP ELF64 .rpl binary stream...\n");
        ui_notify("COM2: Waiting for .rpl...");
        ui_render_hud("plug hotload");

        if (plugin_hotload_com2(50000000U)) {
            if (g_target.loaded) {
                plugin_run_analyzers();
            }
            ui_notify("COM2 Plugin Hotloaded!");
            g_ui.dirty = true;
            return 0;
        }
        ui_notify("COM2 Hotload Timeout");
        kprintf_color(COLOR_NEON_RED, ANSI_RED,
                      "[COM2] No valid NEXP stream received within timeout window.\n");
        g_ui.dirty = true;
        return 1;
    }

    kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                  "Usage: plug [list | load <path> | unload <name> | hotload]\n");
    return 1;
}

int cmd_comment(int argc, char **argv) {
    if (!require_loaded_target()) return 1;
    if (argc < 3) {
        kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER, "Usage: cmt <addr|sym> <comment text...>\n");
        return 1;
    }
    uint64_t addr = 0;
    if (!parse_addr_or_sym(argv[1], &addr)) {
        kprintf_color(COLOR_NEON_RED, ANSI_RED, "[!] Invalid address or symbol: %s\n", argv[1]);
        return 1;
    }
    char text[80];
    collect_optional_input_arg(argc, argv, 2, text, sizeof(text));
    re_add_comment(addr, text);
    g_ui.dirty = true;
    kprintf_color(COLOR_NEON_YELLOW, ANSI_AMBER,
                  "[+] Added annotation @ 0x%08llx: ; %s\n", (unsigned long long)addr, text);
    return 0;
}

// ============================================================================
// v2.0 Commands: Hex-Lift Pseudo-C Decompiler, View Switcher, Ring-3 W^X & GDB
// ============================================================================

bool cli_is_ident_start(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}

bool cli_is_ident_char(char c) {
    return cli_is_ident_start(c) || (c >= '0' && c <= '9');
}

bool cli_tok_eq(const char *s, size_t len, const char *kw) {
    size_t klen = kstrlen(kw);
    return (len == klen) && (kstrncmp(s, kw, len) == 0);
}

bool cli_is_ctrl_kw(const char *s, size_t len) {
    return cli_tok_eq(s, len, "if")       || cli_tok_eq(s, len, "else")     ||
           cli_tok_eq(s, len, "goto")     || cli_tok_eq(s, len, "return")   ||
           cli_tok_eq(s, len, "while")    || cli_tok_eq(s, len, "for")      ||
           cli_tok_eq(s, len, "do")       || cli_tok_eq(s, len, "break")    ||
           cli_tok_eq(s, len, "continue") || cli_tok_eq(s, len, "switch")   ||
           cli_tok_eq(s, len, "case")     || cli_tok_eq(s, len, "default");
}

bool cli_is_type_kw(const char *s, size_t len) {
    return cli_tok_eq(s, len, "void")      || cli_tok_eq(s, len, "int")       ||
           cli_tok_eq(s, len, "char")      || cli_tok_eq(s, len, "short")     ||
           cli_tok_eq(s, len, "long")      || cli_tok_eq(s, len, "unsigned")  ||
           cli_tok_eq(s, len, "signed")    || cli_tok_eq(s, len, "bool")      ||
           cli_tok_eq(s, len, "size_t")    || cli_tok_eq(s, len, "ssize_t")   ||
           cli_tok_eq(s, len, "int8_t")    || cli_tok_eq(s, len, "int16_t")   ||
           cli_tok_eq(s, len, "int32_t")   || cli_tok_eq(s, len, "int64_t")   ||
           cli_tok_eq(s, len, "uint8_t")   || cli_tok_eq(s, len, "uint16_t")  ||
           cli_tok_eq(s, len, "uint32_t")  || cli_tok_eq(s, len, "uint64_t")  ||
           cli_tok_eq(s, len, "uintptr_t") || cli_tok_eq(s, len, "intptr_t")  ||
           cli_tok_eq(s, len, "const")     || cli_tok_eq(s, len, "volatile")  ||
           cli_tok_eq(s, len, "struct")    || cli_tok_eq(s, len, "static");
}

void cli_append_str(char *dst, size_t cap, size_t *pos, const char *s) {
    if (!s) return;
    while (*s != '\0' && *pos + 1 < cap) {
        dst[(*pos)++] = *s++;
    }
    dst[*pos] = '\0';
}

void cli_append_span(char *dst, size_t cap, size_t *pos,
                     const char *ansi, const char *src, size_t len) {
    if (ansi) {
        cli_append_str(dst, cap, pos, ansi);
    }
    for (size_t i = 0; i < len && *pos + 1 < cap; ++i) {
        dst[(*pos)++] = src[i];
    }
    dst[*pos] = '\0';
}

void format_ansi_pseudo_c(const char *src, char *out, size_t out_cap) {
    if (!out || out_cap == 0) return;
    out[0] = '\0';
    if (!src) return;

    size_t pos = 0;
    size_t i   = 0;

    while (src[i] != '\0' && pos + 16 < out_cap) {
        char c = src[i];

        // Comment // ...
        if (c == '/' && src[i + 1] == '/') {
            const char *cmt = src + i;
            const char *c_ansi = (kstrstr(cmt, "XOR") != nullptr ||
                                  kstrstr(cmt, "KEY") != nullptr ||
                                  kstrstr(cmt, "SYSCALL") != nullptr ||
                                  kstrstr(cmt, "[") != nullptr)
                                 ? ANSI_GREEN : ANSI_DIM;
            cli_append_span(out, out_cap, &pos, c_ansi, cmt, kstrlen(cmt));
            break;
        }

        // String / char literal
        if (c == '"' || c == '\'') {
            char quote = c;
            size_t start = i++;
            while (src[i] != '\0') {
                if (src[i] == '\\' && src[i + 1] != '\0') {
                    i += 2;
                    continue;
                }
                if (src[i++] == quote) {
                    break;
                }
            }
            cli_append_span(out, out_cap, &pos, ANSI_AMBER, src + start, i - start);
            continue;
        }

        // Numeric literal
        if (kisdigit(c)) {
            size_t start = i;
            if (c == '0' && (src[i + 1] == 'x' || src[i + 1] == 'X')) {
                i += 2;
                while (kisxdigit(src[i]) || src[i] == 'U' || src[i] == 'L' ||
                       src[i] == 'u' || src[i] == 'l') {
                    ++i;
                }
            } else {
                while (kisdigit(src[i]) || src[i] == 'U' || src[i] == 'L' ||
                       src[i] == 'u' || src[i] == 'l') {
                    ++i;
                }
            }
            cli_append_span(out, out_cap, &pos, ANSI_AMBER, src + start, i - start);
            continue;
        }

        // Identifier / keyword / call / label
        if (cli_is_ident_start(c)) {
            size_t start = i;
            while (cli_is_ident_char(src[i])) {
                ++i;
            }
            size_t tlen = i - start;
            const char *tok = src + start;
            const char *t_ansi = ANSI_WHITE;

            if (cli_is_ctrl_kw(tok, tlen)) {
                t_ansi = ANSI_MAGENTA;
            } else if (cli_is_type_kw(tok, tlen)) {
                t_ansi = ANSI_CYAN;
            } else if (cli_tok_eq(tok, tlen, "NULL") || cli_tok_eq(tok, tlen, "true") ||
                       cli_tok_eq(tok, tlen, "false")) {
                t_ansi = ANSI_AMBER;
            } else if (src[i] == ':' && src[i + 1] != ':') {
                t_ansi = ANSI_MAGENTA;
            } else if (src[i] == '(') {
                t_ansi = ANSI_GREEN;
            }
            cli_append_span(out, out_cap, &pos, t_ansi, tok, tlen);
            continue;
        }

        if (c == '{' || c == '}') {
            cli_append_span(out, out_cap, &pos, ANSI_MAGENTA, &c, 1);
        } else if (c == '=' || c == '!' || c == '<' || c == '>' ||
                   c == '^' || c == '&' || c == '|' || c == '+' ||
                   c == '-' || c == '*' || c == '%' || c == '~') {
            cli_append_span(out, out_cap, &pos, ANSI_CYAN, &c, 1);
        } else if (c == ' ' || c == '\t') {
            if (pos + 1 < out_cap) {
                out[pos++] = c;
                out[pos]   = '\0';
            }
        } else {
            cli_append_span(out, out_cap, &pos, ANSI_WHITE, &c, 1);
        }
        ++i;
    }
    cli_append_str(out, out_cap, &pos, ANSI_RESET);
}

int cmd_decompile(int argc, char **argv) {
    if (!require_loaded_target()) return 1;

    uint64_t target_addr = g_ui.disasm_cursor;
    if (argc >= 2 && !parse_addr_or_sym(argv[1], &target_addr)) {
        kprintf_color(COLOR_NEON_RED, ANSI_RED,
                      "[!] Invalid function address or symbol: %s\n", argv[1]);
        return 1;
    }

    g_cli_decomp_sig[0] = '\0';
    int line_cnt = re_decompile_function(target_addr,
                                         g_cli_decomp_lines,
                                         DECOMP_MAX_LINES,
                                         g_cli_decomp_sig,
                                         sizeof(g_cli_decomp_sig));
    if (line_cnt <= 0) {
        kprintf_color(COLOR_NEON_RED, ANSI_RED,
                      "[!] Hex-Lift v7.0 could not decompile function @ 0x%08llx\n",
                      (unsigned long long)target_addr);
        return 1;
    }

    // Synchronize 1280x800 Graphical HUD Pane 1 to Pseudo-C Decompiler View!
    g_ui.disasm_cursor        = target_addr;
    g_ui.left_pane_mode       = 2U;
    g_ui.left_pane_decompiler = true;
    g_ui.dirty                = true;
    ui_notify("Pane 1: Hex-Lift v7.0 Pseudo-C");

    kprintf_color(COLOR_NEON_PURPLE, ANSI_MAGENTA,
                  "=== HEX-LIFT v7.0 // STRUCTURED PSEUDO-C DECOMPILER (%d lines @ 0x%08llx) ===\n",
                  line_cnt, (unsigned long long)target_addr);
    if (g_cli_decomp_sig[0] != '\0') {
        kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                      "// Signature: %s\n", g_cli_decomp_sig);
    }
    kprintf_color(COLOR_FG_DIM, ANSI_DIM,
                  " LN   ADDRESS   | STRUCTURED PSEUDO-C SOURCE\n");
    kprintf_color(COLOR_FG_DIM, ANSI_DIM,
                  "----------------+---------------------------------------------------------------\n");

    for (int i = 0; i < line_cnt; ++i) {
        const re_decomp_line_t &dl = g_cli_decomp_lines[i];
        const bool is_rip = (dl.addr != 0 && g_sandbox.regs.rip != 0 &&
                             dl.addr == g_sandbox.regs.rip);

        char addr_col[12];
        if (dl.addr != 0) {
            ksnprintf(addr_col, sizeof(addr_col), "%08llx",
                      (unsigned long long)(dl.addr & 0xFFFFFFFFULL));
        } else {
            kstrcpy(addr_col, "        ");
        }

        char ansi_c[512];
        format_ansi_pseudo_c(dl.text, ansi_c, sizeof(ansi_c));

        uint32_t hud_fg = is_rip ? COLOR_NEON_GREEN
                                 : ((dl.color != 0) ? dl.color : 0xFFD9E5F1U);
        if (hud_fg == COLOR_FG_PRIMARY) {
            hud_fg = 0xFFD9E5F1U; // Preserve explicit line color across gutter ANSI SGR codes
        }

        kprintf_color(hud_fg, nullptr,
                      "\x1b[90m %02d \x1b[92m%c \x1b[%sm%s\x1b[90m | \x1b[0m%s\n",
                      i + 1,
                      is_rip ? '>' : ' ',
                      is_rip ? "92" : "90",
                      addr_col,
                      ansi_c);
    }
    return 0;
}

bool parse_bool_toggle(const char *s, bool *out_val) {
    if (!s || !out_val) return false;
    if (kstrcasecmp(s, "on") == 0 || kstrcasecmp(s, "1") == 0 ||
        kstrcasecmp(s, "true") == 0 || kstrcasecmp(s, "enable") == 0 ||
        kstrcasecmp(s, "enabled") == 0) {
        *out_val = true;
        return true;
    }
    if (kstrcasecmp(s, "off") == 0 || kstrcasecmp(s, "0") == 0 ||
        kstrcasecmp(s, "false") == 0 || kstrcasecmp(s, "disable") == 0 ||
        kstrcasecmp(s, "disabled") == 0) {
        *out_val = false;
        return true;
    }
    return false;
}

int cmd_view(int argc, char **argv) {
    const char *isa_lbl = g_target.loaded
                          ? cross_arch_name(g_target.elf_machine, g_target.is_pe64)
                          : "x86_64";
    const char *pane3_lbl = g_ui.right_mid_stack_view
                            ? "TELESCOPING STACK & CALL-CHAIN"
                            : (g_ui.right_mid_bookmarks_view
                               ? "BOOKMARKS & COVERAGE INTELLIGENCE"
                               : "MEMORY INSPECTOR & ENTROPY");
    uint8_t cur_mode = g_ui.left_pane_mode;
    if (cur_mode == 0U && g_ui.left_pane_decompiler) {
        cur_mode = 2U;
    }
    if (argc < 2) {
        const char *p1_prefix = (cur_mode == 1U)
                                ? "NXIR SSA MICROCODE (O2)"
                                : ((cur_mode == 2U)
                                   ? "PSEUDO-C DECOMPILER (Hex-Lift v7.0)"
                                   : isa_lbl);
        const char *p1_suffix = (cur_mode == 0U) ? " DISASSEMBLY" : "";
        kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                      "[VIEW] Pane 1: %s%s (F6) | Gutter: %s (F3) | Pane 3: %s (F4)\n",
                      p1_prefix,
                      p1_suffix,
                      g_ui.show_cov_gutter ? "COV ON" : "COV OFF",
                      pane3_lbl);
        kprintf_color(COLOR_FG_DIM, ANSI_DIM,
                      "       Usage: view <disasm|ssa|decomp|toggle|stack|bookmarks|cov|hex>\n");
        return 0;
    }

    if (kstrcasecmp(argv[1], "stack") == 0 || kstrcasecmp(argv[1], "bt") == 0) {
        g_ui.right_mid_stack_view     = true;
        g_ui.right_mid_bookmarks_view = false;
        ui_notify("Switched Pane 3 -> Telescoping Stack (F4)");
        g_ui.dirty = true;
        kprintf_color(COLOR_NEON_GREEN, ANSI_GREEN,
                      "[VIEW] Pane 3 -> TELESCOPING STACK & CALL-CHAIN (F4)\n");
        return 0;
    }
    if (kstrcasecmp(argv[1], "bookmarks") == 0 || kstrcasecmp(argv[1], "bm") == 0 ||
        kstrcasecmp(argv[1], "bmarks") == 0) {
        g_ui.right_mid_stack_view     = false;
        g_ui.right_mid_bookmarks_view = true;
        ui_notify("Switched Pane 3 -> Bookmarks & Coverage (F4)");
        g_ui.dirty = true;
        kprintf_color(COLOR_NEON_GREEN, ANSI_GREEN,
                      "[VIEW] Pane 3 -> BOOKMARKS & COVERAGE INTELLIGENCE (F4)\n");
        return 0;
    }
    if (kstrcasecmp(argv[1], "cov") == 0 || kstrcasecmp(argv[1], "coverage") == 0) {
        if (argc >= 3) {
            if (kstrcasecmp(argv[2], "toggle") == 0) {
                g_ui.show_cov_gutter = !g_ui.show_cov_gutter;
            } else {
                bool enable = true;
                if (!parse_bool_toggle(argv[2], &enable)) {
                    kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                                  "Usage: view cov [on|off|toggle]\n");
                    return 1;
                }
                g_ui.show_cov_gutter = enable;
            }
            ui_notify("Toggled Lighthouse Coverage Gutter");
            g_ui.dirty = true;
            kprintf_color(COLOR_NEON_GREEN, ANSI_GREEN,
                          "[VIEW] Lighthouse Coverage Gutter (F3) -> %s\n",
                          g_ui.show_cov_gutter ? "ON" : "OFF");
            return 0;
        }
        g_ui.right_mid_stack_view     = false;
        g_ui.right_mid_bookmarks_view = true;
        g_ui.show_cov_gutter          = true;
        ui_notify("Switched Pane 3 -> Bookmarks & Coverage (F4)");
        g_ui.dirty = true;
        kprintf_color(COLOR_NEON_GREEN, ANSI_GREEN,
                      "[VIEW] Pane 3 -> BOOKMARKS & COVERAGE INTELLIGENCE (CovGutter=ON)\n");
        return 0;
    }
    if (kstrcasecmp(argv[1], "hex") == 0 || kstrcasecmp(argv[1], "mem") == 0) {
        g_ui.right_mid_stack_view     = false;
        g_ui.right_mid_bookmarks_view = false;
        ui_notify("Switched Pane 3 -> Memory & Entropy (F4)");
        g_ui.dirty = true;
        kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                      "[VIEW] Pane 3 -> MEMORY INSPECTOR & ENTROPY (F4)\n");
        return 0;
    }

    if (kstrcasecmp(argv[1], "disasm") == 0 || kstrcasecmp(argv[1], "asm") == 0 ||
        kstrcasecmp(argv[1], "dis") == 0) {
        g_ui.left_pane_mode       = 0U;
        g_ui.left_pane_decompiler = false;
    } else if (kstrcasecmp(argv[1], "ssa") == 0 || kstrcasecmp(argv[1], "ir") == 0 ||
               kstrcasecmp(argv[1], "nxir") == 0) {
        g_ui.left_pane_mode       = 1U;
        g_ui.left_pane_decompiler = false;
    } else if (kstrcasecmp(argv[1], "decomp") == 0 || kstrcasecmp(argv[1], "pdc") == 0 ||
               kstrcasecmp(argv[1], "c") == 0) {
        g_ui.left_pane_mode       = 2U;
        g_ui.left_pane_decompiler = true;
    } else if (kstrcasecmp(argv[1], "toggle") == 0 || kstrcasecmp(argv[1], "cycle") == 0) {
        g_ui.left_pane_mode       = (uint8_t)((cur_mode + 1U) % 3U);
        g_ui.left_pane_decompiler = (g_ui.left_pane_mode == 2U);
    } else {
        kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                      "Usage: view <disasm|ssa|decomp|toggle|stack|bookmarks|cov|hex>\n");
        return 1;
    }

    g_ui.dirty = true;
    if (g_ui.left_pane_mode == 1U) {
        ui_notify("Pane 1: NXIR SSA Microcode (O2)");
        kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                      "[VIEW] Pane 1 -> NXIR SSA MICROCODE (O2)\n");
    } else if (g_ui.left_pane_mode == 2U) {
        ui_notify("Pane 1: Hex-Lift v7.0 Pseudo-C");
        kprintf_color(COLOR_NEON_PURPLE, ANSI_MAGENTA,
                      "[VIEW] Pane 1 -> PSEUDO-C DECOMPILER (Hex-Lift v7.0)\n");
    } else {
        ui_notify("Pane 1: Disassembly");
        kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                      "[VIEW] Pane 1 -> %s DISASSEMBLY\n", isa_lbl);
    }
    return 0;
}

void print_sandbox_security_status(void) {
    const bool ring3 = sandbox_get_ring3_mode();
    const bool nx    = sandbox_get_nx_enforce();

    kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                  "=== NEXUS-RE v3.0 HARDWARE SANDBOX SECURITY POSTURE ===\n");
    kprintf_color(ring3 ? COLOR_NEON_GREEN : COLOR_NEON_AMBER,
                  ring3 ? ANSI_GREEN       : ANSI_AMBER,
                  "  Privilege Mode : %s\n",
                  ring3 ? "Ring-3 Hardware User-Mode (CPL=3, CS=0x33, SS=0x2B, PTE_USER isolated)"
                        : "Ring-0 Supervisor Mode (CPL=0, CS=0x08, SS=0x10)");
    kprintf_color(nx ? COLOR_NEON_CYAN : COLOR_NEON_RED,
                  nx ? ANSI_CYAN       : ANSI_RED,
                  "  W^X / NX Guard : %s\n",
                  nx ? "ENABLED (4-KiB PTE_NX + IA32_EFER.NXE non-executable stack/data)"
                     : "DISABLED (RWX executable stack/data pages permitted)");
    kprintf("  NULL Guard     : 4-KiB unmapped page @ 0x00000000 (traps NULL dereferences)\n");
}

int cmd_sandbox(int argc, char **argv) {
    if (argc < 2 || kstrcasecmp(argv[1], "status") == 0) {
        print_sandbox_security_status();
        return 0;
    }

    if (kstrcasecmp(argv[1], "ring3") == 0 || kstrcasecmp(argv[1], "cpl3") == 0) {
        if (argc < 3) {
            kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                          "Usage: sandbox ring3 <on|off>\n");
            return 1;
        }
        bool enable = true;
        if (!parse_bool_toggle(argv[2], &enable)) {
            kprintf_color(COLOR_NEON_RED, ANSI_RED,
                          "[!] Expected 'on' or 'off', got '%s'\n", argv[2]);
            return 1;
        }
        sandbox_set_ring3_mode(enable);
        ui_notify(enable ? "Sandbox: CPL=3 Ring-3 ON" : "Sandbox: CPL=0 Supervisor");
        g_ui.dirty = true;

        kprintf_color(enable ? COLOR_NEON_GREEN : COLOR_NEON_AMBER,
                      enable ? ANSI_GREEN       : ANSI_AMBER,
                      "[SANDBOX] Ring-3 User-Mode isolation -> %s (%s)\n",
                      enable ? "ON" : "OFF",
                      enable ? "CPL=3 / CS=0x33" : "CPL=0 / CS=0x08");
        return 0;
    }

    if (kstrcasecmp(argv[1], "nx") == 0 || kstrcasecmp(argv[1], "wx") == 0) {
        if (argc < 3) {
            kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                          "Usage: sandbox nx <on|off>\n");
            return 1;
        }
        bool enable = true;
        if (!parse_bool_toggle(argv[2], &enable)) {
            kprintf_color(COLOR_NEON_RED, ANSI_RED,
                          "[!] Expected 'on' or 'off', got '%s'\n", argv[2]);
            return 1;
        }
        sandbox_set_nx_enforce(enable);
        ui_notify(enable ? "Sandbox: W^X Hardware NX ON" : "Sandbox: NX OFF (RWX Stack)");
        g_ui.dirty = true;

        kprintf_color(enable ? COLOR_NEON_CYAN : COLOR_NEON_RED,
                      enable ? ANSI_CYAN       : ANSI_RED,
                      "[SANDBOX] Hardware 4-KiB IA32_EFER.NXE W^X enforcement -> %s\n",
                      enable ? "ON (Non-Executable Stack/Data)" : "OFF (RWX Stack/Data)");
        return 0;
    }

    kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                  "Usage: sandbox [status | ring3 <on|off> | nx <on|off>]\n");
    return 1;
}

int cmd_gdbstub(int argc, char **argv) {
    (void)argc; (void)argv;
    kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                  "[GDB-RSP] Entering x86_64 Remote Serial Protocol server on COM2 (0x2F8)...\n");
    kprintf_color(COLOR_NEON_GREEN, ANSI_GREEN,
                  "[GDB-RSP] Attach GNU GDB: gdb -ex \"target remote /tmp/nexus_com2.sock\"\n");
    kprintf_color(COLOR_FG_DIM, ANSI_DIM,
                  "[GDB-RSP] Use 'detach' in GDB to return control to NEXUS-RE shell.\n");

    ui_notify("COM2: GDB Stub Active");
    ui_render_hud("gdbstub");

    gdb_stub_enter_com2();

    if (g_sandbox.regs.rip != 0 && g_sandbox.state != SANDBOX_EXITED) {
        g_ui.disasm_cursor = g_sandbox.regs.rip;
    }
    ui_notify("GDB Client Detached");
    g_ui.dirty = true;
    kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                  "[GDB-RSP] Remote GDB session detached. Resuming NEXUS-RE interactive shell.\n");
    return 0;
}

// ============================================================================
// v3.0 Commands: Win64 PE32+ Imports, Telescoping Stack/BT, TTD/Snap & ATA Disk
// ============================================================================

bool cli_read_vmem_or_sandbox(uint64_t vaddr, void *out_buf, size_t len) {
    if (!out_buf || len == 0) {
        return false;
    }
    if (vaddr + len < vaddr) {
        return false;
    }
    if (g_target.loaded && re_read_vmem(vaddr, out_buf, len)) {
        return true;
    }
    if (vaddr >= NEXUS_SANDBOX_BASE &&
        (vaddr + len) <= (NEXUS_SANDBOX_BASE + NEXUS_SANDBOX_SIZE)) {
        uint8_t *dst = (uint8_t *)out_buf;
        for (size_t i = 0; i < len; ++i) {
            uint64_t cur = vaddr + i;
            uint8_t  b   = *(const volatile uint8_t *)(uintptr_t)cur;
            if (b == 0xCCU) {
                const sw_bp_t *bp = sandbox_find_sw_bp(cur);
                if (bp && bp->active) {
                    b = bp->saved_byte;
                }
            }
            dst[i] = b;
        }
        return true;
    }
    return false;
}

bool cli_try_read_ascii_str(uint64_t vaddr, char *out_quoted, size_t cap) {
    if (!out_quoted || cap < 8 || vaddr < 0x1000ULL) {
        return false;
    }

    char   raw[56];
    size_t len        = 0;
    bool   terminated = false;

    for (size_t i = 0; i < sizeof(raw) - 1; ++i) {
        uint8_t b = 0;
        if (!cli_read_vmem_or_sandbox(vaddr + (uint64_t)i, &b, 1)) {
            break;
        }
        if (b >= 0x20U && b <= 0x7EU) {
            raw[len++] = (char)b;
        } else if (b == '\0' || b == '\n' || b == '\r') {
            terminated = true;
            break;
        } else {
            break;
        }
    }
    raw[len] = '\0';

    if (len < 3 || (!terminated && len < 8)) {
        return false;
    }

    const size_t max_body = (cap > 10 && cap - 6 < 44) ? (cap - 6) : 44;
    if (len > max_body) {
        raw[max_body - 3] = '\0';
        ksnprintf(out_quoted, cap, "\"%s...\"", raw);
    } else {
        ksnprintf(out_quoted, cap, "\"%s\"", raw);
    }
    return true;
}

bool cli_is_exec_code_addr(uint64_t vaddr) {
    if (!g_target.loaded || vaddr == 0) {
        return false;
    }
    if (g_target.is_pe64 &&
        vaddr >= NEXUS_WINAPI_THUNK_BASE &&
        vaddr < (NEXUS_WINAPI_THUNK_BASE + 0x1000ULL)) {
        return true;
    }
    const re_section_t *sec = re_section_for_vaddr(vaddr);
    if (sec && (sec->sh_flags & 0x4ULL)) {
        return true;
    }
    for (int i = 0; i < g_target.segment_count; ++i) {
        const re_segment_t &seg = g_target.segments[i];
        if ((seg.p_flags & 0x1U) && vaddr >= seg.vaddr && vaddr < seg.vaddr + seg.memsz) {
            return true;
        }
    }
    return false;
}

bool cli_looks_like_return_addr(uint64_t cand) {
    if (!cli_is_exec_code_addr(cand) || cand < 8ULL) {
        return false;
    }
    uint8_t prev[6];
    if (!cli_read_vmem_or_sandbox(cand - 6ULL, prev, 6)) {
        return false;
    }
    // E8 rel32 (5-byte direct near CALL)
    if (prev[1] == 0xE8U) {
        return true;
    }
    // FF 15 disp32 (6-byte RIP-relative indirect CALL — Win64 IAT calls!)
    if (prev[0] == 0xFFU && (prev[1] & 0x38U) == 0x10U) {
        return true;
    }
    // FF D0..D7 (2-byte CALL reg) or REX + FF D0..D7 (3-byte CALL r8..r15)
    if (prev[4] == 0xFFU && (prev[5] & 0xF8U) == 0xD0U) {
        return true;
    }
    if ((prev[3] & 0xF0U) == 0x40U && prev[4] == 0xFFU && (prev[5] & 0xF8U) == 0xD0U) {
        return true;
    }
    // FF /2 disp8 (3-byte CALL [reg+disp8]) or REX + FF /2 disp8 (4-byte)
    if (prev[3] == 0xFFU && (prev[4] & 0x38U) == 0x10U) {
        return true;
    }
    if ((prev[2] & 0xF0U) == 0x40U && prev[3] == 0xFFU && (prev[4] & 0x38U) == 0x10U) {
        return true;
    }
    return false;
}

int cmd_imports(int argc, char **argv) {
    (void)argc; (void)argv;
    if (!require_loaded_target()) return 1;

    if (g_target.import_count <= 0) {
        kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                      "[IMPORTS] Target '%s' (%s) has 0 imported DLL functions.\n",
                      g_target.filepath,
                      g_target.is_pe64 ? "PE32+" : "ELF64");
        return 0;
    }

    kprintf_color(COLOR_NEON_PURPLE, ANSI_MAGENTA,
                  "=== WIN64 PE32+ IMPORT ADDRESS TABLE (%d imports, OrigBase=0x%llx) ===\n",
                  g_target.import_count,
                  (unsigned long long)g_target.orig_image_base);
    kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                  "IDX | DLL                  | FUNCTION                         | IAT VADDR    | THUNK VADDR\n");
    kprintf_color(COLOR_FG_DIM, ANSI_DIM,
                  "----+----------------------+----------------------------------+--------------+-------------\n");

    for (int i = 0; i < g_target.import_count; ++i) {
        const auto &imp = g_target.imports[i];
        kprintf_color(COLOR_NEON_GREEN, ANSI_GREEN,
                      " %2d | %-20.20s | %-32.32s | 0x%010llx | 0x%010llx\n",
                      i,
                      imp.dll_name,
                      imp.func_name,
                      (unsigned long long)imp.iat_vaddr,
                      (unsigned long long)imp.thunk_vaddr);
    }
    return 0;
}

int cmd_stack_bt(int argc, char **argv) {
    if (!require_loaded_target()) return 1;

    int slots = 11;
    if (argc >= 2 && is_pure_decimal(argv[1])) {
        int req = (int)kstrtoull(argv[1], nullptr, 10);
        if (req >= 1 && req <= 64) {
            slots = req;
        }
    }

    // Switch HUD Pane 3 to live Telescoping Stack Inspector too!
    g_ui.right_mid_stack_view = true;
    g_ui.dirty                = true;
    ui_notify("Pane 3 -> Telescoping Stack (F4)");

    const uint64_t rsp = (g_sandbox.regs.rsp != 0)
                         ? g_sandbox.regs.rsp
                         : NEXUS_SANDBOX_STACK_TOP;
    const uint64_t rbp = g_sandbox.regs.rbp;

    kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                  "=== PWNDBG/GEF TELESCOPING STACK INSPECTOR (%d slots @ RSP=0x%016llx) ===\n",
                  slots, (unsigned long long)rsp);

    for (int i = 0; i < slots; ++i) {
        const uint64_t slot_addr = rsp + (uint64_t)(i * 8);
        const char *reg_tag = "     ";
        if (i == 0 && rbp == slot_addr) {
            reg_tag = "SP/BP";
        } else if (i == 0) {
            reg_tag = "RSP->";
        } else if (rbp != 0 && slot_addr == rbp) {
            reg_tag = "RBP->";
        }

        uint64_t qval = 0;
        if (!cli_read_vmem_or_sandbox(slot_addr, &qval, sizeof(qval))) {
            kprintf_color(COLOR_FG_DIM, ANSI_DIM,
                          " %s +%02X: 0x%08llx | 0x???????????????? -> <unmapped>\n",
                          reg_tag, (unsigned)(i * 8), (unsigned long long)slot_addr);
            continue;
        }

        char sym_buf[64];
        format_sym_offset(qval, sym_buf, sizeof(sym_buf));

        char str_buf[64];
        str_buf[0] = '\0';

        if (sym_buf[0] != '\0') {
            kprintf_color(COLOR_NEON_GREEN, ANSI_GREEN,
                          " %s +%02X: 0x%08llx | 0x%016llx -> %s\n",
                          reg_tag, (unsigned)(i * 8),
                          (unsigned long long)slot_addr,
                          (unsigned long long)qval,
                          sym_buf);
        } else if (cli_try_read_ascii_str(qval, str_buf, sizeof(str_buf))) {
            kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                          " %s +%02X: 0x%08llx | 0x%016llx -> %s\n",
                          reg_tag, (unsigned)(i * 8),
                          (unsigned long long)slot_addr,
                          (unsigned long long)qval,
                          str_buf);
        } else if (qval >= 0x05FA0000ULL && qval < 0x06000000ULL) {
            uint64_t hop = 0;
            if (cli_read_vmem_or_sandbox(qval, &hop, sizeof(hop))) {
                char hop_extra[64];
                hop_extra[0] = '\0';
                format_sym_offset(hop, hop_extra, sizeof(hop_extra));
                if (hop_extra[0] == '\0') {
                    cli_try_read_ascii_str(hop, hop_extra, sizeof(hop_extra));
                }
                if (hop_extra[0] != '\0') {
                    kprintf_color(COLOR_NEON_PURPLE, ANSI_MAGENTA,
                                  " %s +%02X: 0x%08llx | 0x%016llx -> [stack] 0x%016llx -> %s\n",
                                  reg_tag, (unsigned)(i * 8),
                                  (unsigned long long)slot_addr,
                                  (unsigned long long)qval,
                                  (unsigned long long)hop,
                                  hop_extra);
                } else {
                    kprintf_color(COLOR_NEON_PURPLE, ANSI_MAGENTA,
                                  " %s +%02X: 0x%08llx | 0x%016llx -> [stack] 0x%016llx\n",
                                  reg_tag, (unsigned)(i * 8),
                                  (unsigned long long)slot_addr,
                                  (unsigned long long)qval,
                                  (unsigned long long)hop);
                }
            } else {
                kprintf_color(COLOR_NEON_PURPLE, ANSI_MAGENTA,
                              " %s +%02X: 0x%08llx | 0x%016llx -> [stack] <unmapped>\n",
                              reg_tag, (unsigned)(i * 8),
                              (unsigned long long)slot_addr,
                              (unsigned long long)qval);
            }
        } else {
            kprintf_color(COLOR_FG_DIM, ANSI_DIM,
                          " %s +%02X: 0x%08llx | 0x%016llx\n",
                          reg_tag, (unsigned)(i * 8),
                          (unsigned long long)slot_addr,
                          (unsigned long long)qval);
        }
    }

    // Call-Chain Backtrace (#0 = RIP, #1..#8 discovered via RBP & stack return-address scan)
    kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                  "--- RETURN-ADDRESS CALL-CHAIN BACKTRACE ---\n");

    const uint64_t cur_rip = (g_sandbox.regs.rip != 0)
                             ? g_sandbox.regs.rip
                             : g_target.entry_vaddr;
    char rip_sym[64];
    format_sym_offset(cur_rip, rip_sym, sizeof(rip_sym));
    nexus_insn_t cur_insn;
    char rip_dis[64];
    if (re_disasm_one(cur_rip, &cur_insn) > 0) {
        ksnprintf(rip_dis, sizeof(rip_dis), "%s %s", cur_insn.mnemonic, cur_insn.operands);
    } else {
        kstrcpy(rip_dis, "??");
    }

    kprintf_color(COLOR_NEON_GREEN, ANSI_GREEN,
                  "  #0  0x%016llx in %-26s | %s\n",
                  (unsigned long long)cur_rip,
                  rip_sym[0] ? rip_sym : "<current_rip>",
                  rip_dis);

    uint64_t seen_addrs[10];
    uint64_t seen_slots[10];
    int      frame_cnt = 1;
    seen_addrs[0] = cur_rip;
    seen_slots[0] = 0;

    // 1) Walk RBP frame-pointer chain if valid inside stack
    uint64_t walk_rbp = rbp;
    for (int hop = 0; hop < 8 && frame_cnt < 9; ++hop) {
        if (walk_rbp < 0x05FA0000ULL || (walk_rbp + 16ULL) > 0x06000000ULL || (walk_rbp & 7ULL) != 0) {
            break;
        }
        uint64_t next_rbp = 0;
        uint64_t ret_rip  = 0;
        if (!cli_read_vmem_or_sandbox(walk_rbp, &next_rbp, 8) ||
            !cli_read_vmem_or_sandbox(walk_rbp + 8ULL, &ret_rip, 8)) {
            break;
        }
        if (cli_is_exec_code_addr(ret_rip)) {
            bool dup = false;
            for (int k = 0; k < frame_cnt; ++k) {
                if (seen_addrs[k] == ret_rip && seen_slots[k] == (walk_rbp + 8ULL)) {
                    dup = true;
                    break;
                }
            }
            if (!dup) {
                seen_addrs[frame_cnt] = ret_rip;
                seen_slots[frame_cnt] = walk_rbp + 8ULL;
                frame_cnt++;
            }
        }
        if (next_rbp <= walk_rbp) {
            break;
        }
        walk_rbp = next_rbp;
    }

    // 2) Scan stack QWORDs [RSP .. RSP + 39*8] for CALL return addresses (handles -O1 / MS-x64 frame-pointer-less frames!)
    for (int s = 0; s < 40 && frame_cnt < 9; ++s) {
        uint64_t saddr = rsp + (uint64_t)(s * 8);
        if (saddr + 8ULL > 0x06000000ULL) {
            break;
        }
        uint64_t cand = 0;
        if (!cli_read_vmem_or_sandbox(saddr, &cand, sizeof(cand))) {
            continue;
        }
        if (!cli_looks_like_return_addr(cand)) {
            continue;
        }
        bool dup = false;
        for (int k = 0; k < frame_cnt; ++k) {
            if (seen_slots[k] == saddr || seen_addrs[k] == cand) {
                dup = true;
                break;
            }
        }
        if (!dup) {
            seen_addrs[frame_cnt] = cand;
            seen_slots[frame_cnt] = saddr;
            frame_cnt++;
        }
    }

    for (int f = 1; f < frame_cnt; ++f) {
        char fsym[64];
        format_sym_offset(seen_addrs[f], fsym, sizeof(fsym));
        uint64_t sp_off = (seen_slots[f] >= rsp) ? (seen_slots[f] - rsp) : 0ULL;
        kprintf("  #%d  0x%016llx in %-26s (saved @ RSP+0x%02llx)\n",
                f,
                (unsigned long long)seen_addrs[f],
                fsym[0] ? fsym : "<code>",
                (unsigned long long)sp_off);
    }
    if (frame_cnt == 1) {
        kprintf_color(COLOR_FG_DIM, ANSI_DIM,
                      "  (top-level entry frame — no caller return addresses on stack)\n");
    }
    return 0;
}

int cmd_rstep(int argc, char **argv) {
    if (!require_loaded_target()) return 1;

    uint32_t back_steps = 1;
    if (argc >= 2) {
        uint64_t v = kstrtoull(argv[1], nullptr, 10);
        if (!is_pure_decimal(argv[1]) || v == 0) {
            kprintf_color(COLOR_NEON_RED, ANSI_RED,
                          "[!] Usage: rstep [count]  (positive step count, max %d)\n",
                          TTD_RING_CAPACITY);
            return 1;
        }
        back_steps = (v > TTD_RING_CAPACITY) ? (uint32_t)TTD_RING_CAPACITY : (uint32_t)v;
    }

    int avail = ttd_history_depth();
    if (avail <= 0 || !ttd_reverse_step(back_steps)) {
        kprintf_color(COLOR_NEON_RED, ANSI_RED,
                      "[TTD] Cannot reverse-step %u insn(s) (recorded depth: %d/%d, auto-record: %s).\n",
                      back_steps, avail, TTD_RING_CAPACITY,
                      ttd_get_auto_record() ? "ON" : "OFF");
        return 1;
    }

    g_ui.disasm_cursor = g_sandbox.regs.rip;
    g_ui.dirty         = true;

    char msg[64];
    ksnprintf(msg, sizeof(msg), "TTD Rewound -%u insn -> 0x%llx",
              back_steps, (unsigned long long)g_sandbox.regs.rip);
    ui_notify(msg);

    char shint[64];
    format_sym_offset(g_sandbox.regs.rip, shint, sizeof(shint));
    kprintf_color(COLOR_NEON_GREEN, ANSI_GREEN,
                  "[TTD] Reverse-Stepped -%u insn(s) -> RIP=0x%08llx %s | Remaining TTD depth: %d/%d\n",
                  back_steps,
                  (unsigned long long)g_sandbox.regs.rip,
                  shint,
                  ttd_history_depth(),
                  TTD_RING_CAPACITY);
    print_disasm_one_line(g_sandbox.regs.rip, nullptr);
    return 0;
}

int cmd_snap(int argc, char **argv) {
    if (argc < 2 || kstrcasecmp(argv[1], "list") == 0 || kstrcasecmp(argv[1], "ls") == 0) {
        kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                      "[TTD] Auto-Record: %s | Circular History Depth: %d / %d | Named Snapshots: %d / %d\n",
                      ttd_get_auto_record() ? "ON" : "OFF",
                      ttd_history_depth(), TTD_RING_CAPACITY,
                      snap_named_count(), SNAP_MAX_NAMED);
        snap_list_all();
        return 0;
    }

    if (kstrcasecmp(argv[1], "ttd") == 0) {
        if (argc < 3) {
            kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                          "[TTD] Auto-Record: %s | Depth: %d / %d  (Usage: snap ttd <on|off|clear>)\n",
                          ttd_get_auto_record() ? "ON" : "OFF",
                          ttd_history_depth(), TTD_RING_CAPACITY);
            return 0;
        }
        if (kstrcasecmp(argv[2], "clear") == 0) {
            ttd_clear_history();
            ui_notify("TTD history cleared");
            g_ui.dirty = true;
            kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                          "[TTD] Cleared circular reverse-execution history ring.\n");
            return 0;
        }
        bool enable = true;
        if (!parse_bool_toggle(argv[2], &enable)) {
            kprintf_color(COLOR_NEON_RED, ANSI_RED,
                          "[!] Usage: snap ttd <on|off|clear>\n");
            return 1;
        }
        ttd_set_auto_record(enable);
        ui_notify(enable ? "TTD Auto-Record: ON" : "TTD Auto-Record: OFF");
        g_ui.dirty = true;
        kprintf_color(enable ? COLOR_NEON_GREEN : COLOR_NEON_AMBER,
                      enable ? ANSI_GREEN       : ANSI_AMBER,
                      "[TTD] Time-Travel Auto-Recording -> %s (capacity: %d checkpoints)\n",
                      enable ? "ON" : "OFF", TTD_RING_CAPACITY);
        return 0;
    }

    if (kstrcasecmp(argv[1], "save") == 0) {
        if (!require_loaded_target()) return 1;
        if (argc < 3) {
            kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER, "Usage: snap save <tag>\n");
            return 1;
        }
        if (!snap_save_named(argv[2])) {
            kprintf_color(COLOR_NEON_RED, ANSI_RED,
                          "[!] Failed to save VM snapshot '%s'\n", argv[2]);
            return 1;
        }
        char msg[64];
        ksnprintf(msg, sizeof(msg), "Saved snap '%s'", argv[2]);
        ui_notify(msg);
        g_ui.dirty = true;
        return 0;
    }

    if (kstrcasecmp(argv[1], "restore") == 0 || kstrcasecmp(argv[1], "load") == 0) {
        if (!require_loaded_target()) return 1;
        if (argc < 3) {
            kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER, "Usage: snap restore <tag>\n");
            return 1;
        }
        if (!snap_restore_named(argv[2])) {
            kprintf_color(COLOR_NEON_RED, ANSI_RED,
                          "[!] Snapshot '%s' not found or could not be restored.\n", argv[2]);
            return 1;
        }
        if (g_sandbox.regs.rip != 0) {
            ui_set_cursor(g_sandbox.regs.rip);
        }
        char msg[64];
        ksnprintf(msg, sizeof(msg), "Restored snap '%s'", argv[2]);
        ui_notify(msg);
        g_ui.dirty = true;
        print_disasm_one_line(g_sandbox.regs.rip, nullptr);
        return 0;
    }

    if (kstrcasecmp(argv[1], "diff") == 0) {
        if (!require_loaded_target()) return 1;
        if (argc < 3) {
            kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER, "Usage: snap diff <tag>\n");
            return 1;
        }
        snap_diff_against_current(argv[2]);
        return 0;
    }

    kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                  "Usage: snap <list | save <tag> | restore <tag> | diff <tag> | ttd <on|off>>\n");
    return 1;
}

const char *normalize_disk_filename(const char *raw) {
    if (!raw) return "";
    const char *p = raw;
    while (*p == '/') ++p;
    if (p[0] == '.' && p[1] == '/') {
        p += 2;
        while (*p == '/') ++p;
    }
    if (kstrncmp(p, "disk/", 5) == 0) {
        p += 5;
        while (*p == '/') ++p;
    }
    return p;
}

bool str_ends_with_ci(const char *s, const char *suffix) {
    if (!s || !suffix) return false;
    size_t slen = kstrlen(s);
    size_t xlen = kstrlen(suffix);
    if (slen < xlen) return false;
    return kstrcasecmp(s + (slen - xlen), suffix) == 0;
}

int cmd_disk(int argc, char **argv) {
    if (argc < 2 || kstrcasecmp(argv[1], "info") == 0) {
        const bool present = ata_disk_is_present();
        const uint32_t secs = present ? ata_disk_total_sectors() : 0U;
        const uint32_t mib_whole = secs / 2048U;
        const uint32_t mib_frac  = ((secs % 2048U) * 100U) / 2048U;

        kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                      "=== NEXUS-RE v3.0 PERSISTENT ATA PIO DISK & NXFS VOLUME ===\n");
        kprintf_color(present ? COLOR_NEON_GREEN : COLOR_NEON_RED,
                      present ? ANSI_GREEN       : ANSI_RED,
                      "  ATA Controller : %s\n",
                      present ? "ONLINE (28-bit LBA ATA PIO)" : "OFFLINE / NO DRIVE DETECTED");
        if (present) {
            kprintf("  Drive Model    : %s\n", ata_disk_model());
            kprintf("  Capacity       : %u sectors (%u.%02u MiB)\n",
                    secs, mib_whole, mib_frac);
            kprintf("  Volume Format  : NXFS v3.0 (Superblock Magic 0x%08X \"XFS3\")\n",
                    (unsigned)NXFS_MAGIC);
            kprintf("  Persisted Files: %d / %d active entries\n",
                    nxfs_file_count(), NXFS_MAX_FILES);
        }
        return 0;
    }

    if (!ata_disk_is_present()) {
        kprintf_color(COLOR_NEON_RED, ANSI_RED,
                      "[DISK] No persistent ATA PIO drive detected (attach -drive file=build/persist.img).\n");
        return 1;
    }

    if (kstrcasecmp(argv[1], "ls") == 0 || kstrcasecmp(argv[1], "list") == 0 ||
        kstrcasecmp(argv[1], "dir") == 0) {
        kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                      "IDX |   SIZE (B) | START_LBA | CRC32      | NAME\n");
        kprintf_color(COLOR_FG_DIM, ANSI_DIM,
                      "----+------------+-----------+------------+----------------------------------------\n");
        int shown = 0;
        for (int i = 0; i < NXFS_MAX_FILES; ++i) {
            const nxfs_dirent_t *de = nxfs_get_entry(i);
            if (!de || !de->used) continue;
            uint32_t col = str_ends_with_ci(de->name, ".c")   ? COLOR_NEON_PURPLE :
                           (str_ends_with_ci(de->name, ".rpl") ? COLOR_NEON_CYAN   : COLOR_NEON_GREEN);
            const char *ansi = str_ends_with_ci(de->name, ".c")   ? ANSI_MAGENTA :
                               (str_ends_with_ci(de->name, ".rpl") ? ANSI_CYAN    : ANSI_GREEN);
            kprintf_color(col, ansi,
                          " %2d | %10u | %9u | 0x%08X | %s\n",
                          i, de->size_bytes, de->start_lba, de->crc32, de->name);
            shown++;
        }
        if (shown == 0) {
            kprintf_color(COLOR_FG_DIM, ANSI_DIM, "  (NXFS volume is empty — 0 persisted files)\n");
        }
        kprintf_color(COLOR_FG_DIM, ANSI_DIM,
                      "Persisted NXFS files: %d / %d\n", nxfs_file_count(), NXFS_MAX_FILES);
        return 0;
    }

    if (kstrcasecmp(argv[1], "save") == 0) {
        if (argc < 3) {
            kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                          "Usage: disk save <disk_name>  OR  disk save <tarfs_path> <disk_name>\n");
            return 1;
        }

        const uint8_t *src_data = nullptr;
        size_t         src_size = 0;
        const char    *dname    = nullptr;
        bool           from_cur = false;

        if (argc == 3 || (argc >= 4 && kstrcasecmp(argv[2], "current") == 0)) {
            if (!require_loaded_target()) return 1;
            src_data = g_target.raw_data;
            src_size = g_target.raw_size;
            dname    = normalize_disk_filename((argc == 3) ? argv[2] : argv[3]);
            from_cur = true;
        } else {
            const char *tpath = argv[2];
            while (*tpath == '/') ++tpath;
            const tarfs_entry_t *te = tarfs_find(tpath);
            if (!te) {
                kprintf_color(COLOR_NEON_RED, ANSI_RED,
                              "[DISK] Source TarFS file not found: '%s'\n", argv[2]);
                return 1;
            }
            src_data = te->data;
            src_size = te->size;
            dname    = normalize_disk_filename(argv[3]);
        }

        if (!dname || dname[0] == '\0') {
            kprintf_color(COLOR_NEON_RED, ANSI_RED, "[DISK] Invalid destination filename.\n");
            return 1;
        }

        if (!nxfs_write_file(dname, src_data, src_size)) {
            kprintf_color(COLOR_NEON_RED, ANSI_RED,
                          "[DISK] Failed to persist '%s' (%llu bytes) to ATA NXFS volume.\n",
                          dname, (unsigned long long)src_size);
            return 1;
        }

        char sync_path[96];
        ksnprintf(sync_path, sizeof(sync_path), "disk/%s", dname);
        tarfs_write_file(sync_path, src_data, src_size);

        char msg[64];
        ksnprintf(msg, sizeof(msg), "Disk saved: %s", dname);
        ui_notify(msg);
        g_ui.dirty = true;

        uint32_t crc = kcrc32(src_data, src_size);
        if (from_cur) {
            kprintf_color(COLOR_NEON_GREEN, ANSI_GREEN,
                          "[DISK] Persisted '%s' (%llu bytes, %d live patches, CRC32=0x%08X) -> /disk/%s\n",
                          g_target.filepath,
                          (unsigned long long)src_size,
                          g_target.patch_count,
                          crc,
                          dname);
        } else {
            kprintf_color(COLOR_NEON_GREEN, ANSI_GREEN,
                          "[DISK] Persisted TarFS '%s' (%llu bytes, CRC32=0x%08X) -> /disk/%s\n",
                          argv[2],
                          (unsigned long long)src_size,
                          crc,
                          dname);
        }
        return 0;
    }

    if (kstrcasecmp(argv[1], "load") == 0 || kstrcasecmp(argv[1], "open") == 0) {
        if (argc < 3) {
            kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER, "Usage: disk load <disk_name>\n");
            return 1;
        }
        const char *dname = normalize_disk_filename(argv[2]);
        if (!dname || dname[0] == '\0') {
            kprintf_color(COLOR_NEON_RED, ANSI_RED, "[DISK] Invalid disk filename.\n");
            return 1;
        }

        uint8_t *kbuf = nullptr;
        size_t   ksz  = 0;
        if (!nxfs_read_file(dname, &kbuf, &ksz) || !kbuf) {
            kprintf_color(COLOR_NEON_RED, ANSI_RED,
                          "[DISK] Persisted file '%s' not found on ATA NXFS volume.\n", dname);
            return 1;
        }

        char tpath[96];
        ksnprintf(tpath, sizeof(tpath), "disk/%s", dname);
        tarfs_write_file(tpath, kbuf, ksz);
        kfree(kbuf);

        if (str_ends_with_ci(dname, ".rpl")) {
            if (!plugin_load_from_tarfs(tpath)) {
                kprintf_color(COLOR_NEON_RED, ANSI_RED,
                              "[DISK] Failed to load persisted plugin '%s'\n", tpath);
                return 1;
            }
            if (g_target.loaded) {
                plugin_run_analyzers();
            }
            char msg[64];
            ksnprintf(msg, sizeof(msg), "Loaded disk plugin %s", dname);
            ui_notify(msg);
            g_ui.dirty = true;
            return 0;
        }

        char *open_argv[2] = { (char *)"open", tpath };
        return cmd_open(2, open_argv);
    }

    if (kstrcasecmp(argv[1], "export-c") == 0 || kstrcasecmp(argv[1], "export") == 0) {
        if (!require_loaded_target()) return 1;
        if (argc < 3) {
            kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                          "Usage: disk export-c [func_or_sym] <name.c>\n");
            return 1;
        }

        uint64_t    func_addr = g_ui.disasm_cursor;
        const char *dname     = nullptr;

        if (argc == 3) {
            dname = normalize_disk_filename(argv[2]);
        } else {
            if (!parse_addr_or_sym(argv[2], &func_addr)) {
                kprintf_color(COLOR_NEON_RED, ANSI_RED,
                              "[DISK] Invalid function address or symbol: '%s'\n", argv[2]);
                return 1;
            }
            dname = normalize_disk_filename(argv[3]);
        }

        if (!dname || dname[0] == '\0') {
            kprintf_color(COLOR_NEON_RED, ANSI_RED, "[DISK] Invalid output .c filename.\n");
            return 1;
        }

        g_cli_decomp_sig[0] = '\0';
        int line_cnt = re_decompile_function(func_addr,
                                             g_cli_decomp_lines,
                                             DECOMP_MAX_LINES,
                                             g_cli_decomp_sig,
                                             sizeof(g_cli_decomp_sig));
        if (line_cnt <= 0) {
            kprintf_color(COLOR_NEON_RED, ANSI_RED,
                          "[DISK] Hex-Lift v3.0 could not decompile function @ 0x%08llx\n",
                          (unsigned long long)func_addr);
            return 1;
        }

        const size_t out_cap = 16384U;
        char *c_buf = (char *)kmalloc(out_cap);
        if (!c_buf) {
            kprintf_color(COLOR_NEON_RED, ANSI_RED, "[DISK] Out of kernel heap memory.\n");
            return 1;
        }

        int pos = 0;
        pos += ksnprintf(c_buf + pos, out_cap - (size_t)pos,
                         "/* Decompiled by NEXUS-RE OS v4.0 OMEGA Hex-Lift */\n"
                         "/* Target   : %s (%s) */\n"
                         "/* Function : %s @ 0x%08llx */\n\n",
                         g_target.filepath,
                         cross_arch_name(g_target.elf_machine, g_target.is_pe64),
                         g_cli_decomp_sig[0] ? g_cli_decomp_sig : "sub",
                         (unsigned long long)func_addr);

        for (int i = 0; i < line_cnt && (size_t)pos + 128U < out_cap; ++i) {
            pos += ksnprintf(c_buf + pos, out_cap - (size_t)pos,
                             "%s\n", g_cli_decomp_lines[i].text);
        }

        const size_t c_len = (size_t)pos;
        if (!nxfs_write_file(dname, c_buf, c_len)) {
            kfree(c_buf);
            kprintf_color(COLOR_NEON_RED, ANSI_RED,
                          "[DISK] Failed to write exported C source '%s' to ATA NXFS.\n", dname);
            return 1;
        }

        char sync_path[96];
        ksnprintf(sync_path, sizeof(sync_path), "disk/%s", dname);
        tarfs_write_file(sync_path, c_buf, c_len);
        uint32_t crc = kcrc32(c_buf, c_len);
        kfree(c_buf);

        char msg[64];
        ksnprintf(msg, sizeof(msg), "Exported C -> /disk/%s", dname);
        ui_notify(msg);
        g_ui.dirty = true;

        kprintf_color(COLOR_NEON_PURPLE, ANSI_MAGENTA,
                      "[DISK] Exported %d lines (%llu bytes, CRC32=0x%08X) of Hex-Lift C -> /disk/%s\n",
                      line_cnt, (unsigned long long)c_len, crc, dname);
        return 0;
    }

    if (kstrcasecmp(argv[1], "cat") == 0) {
        if (argc < 3) {
            kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER, "Usage: disk cat <disk_name>\n");
            return 1;
        }
        const char *dname = normalize_disk_filename(argv[2]);
        uint8_t *kbuf = nullptr;
        size_t   ksz  = 0;
        if (!nxfs_read_file(dname, &kbuf, &ksz) || !kbuf) {
            kprintf_color(COLOR_NEON_RED, ANSI_RED,
                          "[DISK] File not found on ATA NXFS volume: '%s'\n", dname);
            return 1;
        }

        if ((ksz >= 4 && kbuf[0] == 0x7FU && kbuf[1] == 'E' && kbuf[2] == 'L' && kbuf[3] == 'F') ||
            (ksz >= 2 && kbuf[0] == 'M' && kbuf[1] == 'Z')) {
            kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                          "[DISK] '/disk/%s' is a binary image (%llu bytes). Use 'disk load %s'.\n",
                          dname, (unsigned long long)ksz, dname);
            kfree(kbuf);
            return 0;
        }

        char line_out[160];
        size_t lpos = 0;
        for (size_t i = 0; i < ksz; ++i) {
            char c = (char)kbuf[i];
            if (c == '\r') continue;
            if (c == '\n' || lpos + 2 >= sizeof(line_out)) {
                line_out[lpos] = '\0';
                kprintf("%s\n", line_out);
                lpos = 0;
                if (c != '\n') {
                    line_out[lpos++] = c;
                }
            } else if (kisprint(c) || c == '\t') {
                line_out[lpos++] = c;
            } else {
                line_out[lpos++] = '.';
            }
        }
        if (lpos > 0) {
            line_out[lpos] = '\0';
            kprintf("%s\n", line_out);
        }
        kfree(kbuf);
        return 0;
    }

    if (kstrcasecmp(argv[1], "rm") == 0 || kstrcasecmp(argv[1], "del") == 0 ||
        kstrcasecmp(argv[1], "delete") == 0) {
        if (argc < 3) {
            kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER, "Usage: disk rm <disk_name>\n");
            return 1;
        }
        const char *dname = normalize_disk_filename(argv[2]);
        if (!nxfs_delete_file(dname)) {
            kprintf_color(COLOR_NEON_RED, ANSI_RED,
                          "[DISK] Could not delete '%s' (file not found on NXFS).\n", dname);
            return 1;
        }
        char msg[64];
        ksnprintf(msg, sizeof(msg), "Deleted /disk/%s", dname);
        ui_notify(msg);
        g_ui.dirty = true;
        kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                      "[DISK] Deleted '/disk/%s' from persistent ATA NXFS volume.\n", dname);
        return 0;
    }

    if (kstrcasecmp(argv[1], "format") == 0) {
        if (!nxfs_format()) {
            kprintf_color(COLOR_NEON_RED, ANSI_RED,
                          "[DISK] ATA NXFS format failed!\n");
            return 1;
        }
        ui_notify("Formatted ATA NXFS volume");
        g_ui.dirty = true;
        kprintf_color(COLOR_NEON_GREEN, ANSI_GREEN,
                      "[DISK] Formatted persistent ATA volume with clean NXFS v3.0 superblock.\n");
        return 0;
    }

    kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                  "Usage: disk <info | ls | save [src] <name> | load <name> | export-c [func] <name.c> | cat <name> | rm <name> | format>\n");
    return 1;
}

// ============================================================================
// v4.0 OMEGA Commands: Multi-Core SMP, Interactive Rename, C Structs & .nxproj
// ============================================================================

void print_smp_cpu_table(void) {
    uint32_t total  = smp_cpu_count();
    uint32_t online = smp_online_count();
    if (total == 0U) {
        total = 1U;
    }

    kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                  "CORE | APIC_ID | ROLE | STATE   |    JOBS_DONE | BYTES_PROCESSED |     LAST_CYCLES\n");
    kprintf_color(COLOR_FG_DIM, ANSI_DIM,
                  "-----+---------+------+---------+--------------+-----------------+----------------\n");

    for (uint32_t i = 0; i < total; ++i) {
        const smp_cpu_info_t *ci = smp_get_cpu_info(i);
        if (!ci) continue;
        const bool  is_on = ci->online;
        const char *role  = ci->is_bsp ? "BSP" : "AP";
        const char *state = is_on ? "ONLINE" : "OFFLINE";
        uint32_t    col   = is_on ? (ci->is_bsp ? COLOR_NEON_CYAN : COLOR_NEON_GREEN) : COLOR_FG_DIM;
        const char *ansi  = is_on ? (ci->is_bsp ? ANSI_CYAN       : ANSI_GREEN)       : ANSI_DIM;

        kprintf_color(col, ansi,
                      "  #%u |    0x%02X | %-4s | %-7s | %12llu | %13llu B | %15llu\n",
                      ci->logical_id,
                      ci->apic_id,
                      role,
                      state,
                      (unsigned long long)ci->jobs_completed,
                      (unsigned long long)ci->bytes_processed,
                      (unsigned long long)ci->last_cycles);
    }

    kprintf_color(COLOR_NEON_GREEN, ANSI_GREEN,
                  "[SMP] Online Cores: %u / %u (1 BSP + %u APs)\n",
                  online, total, (online > 0U) ? (online - 1U) : 0U);
}

int cmd_smp(int argc, char **argv) {
    if (argc < 2 || kstrcasecmp(argv[1], "status") == 0 || kstrcasecmp(argv[1], "info") == 0) {
        kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                      "=== NEXUS-RE v4.0 OMEGA // MULTI-CORE APIC SMP WORKER POOL ===\n");
        print_smp_cpu_table();
        return 0;
    }

    if (kstrcasecmp(argv[1], "sweep") == 0) {
        if (!require_loaded_target()) return 1;

        smp_sweep_report_t rep;
        kmemset(&rep, 0, sizeof(rep));
        if (!smp_run_parallel_sweep(&rep)) {
            kprintf_color(COLOR_NEON_RED, ANSI_RED,
                          "[SMP] Multi-core parallel binary analysis sweep failed.\n");
            return 1;
        }

        uint64_t wall         = (rep.wall_cycles > 0ULL) ? rep.wall_cycles : 1ULL;
        uint64_t speedup_x100 = (rep.aggregate_core_cycles * 100ULL) / wall;

        char msg[64];
        ksnprintf(msg, sizeof(msg), "SMP Sweep: %uC / 0x%08X",
                  rep.total_cpus_online, (unsigned)rep.image_fnv1a_xor);
        ui_notify(msg);
        g_ui.dirty = true;

        kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                      "=== NEXUS-RE v4.0 MULTI-CORE PARALLEL BINARY ANALYSIS SWEEP ===\n");
        kprintf("  Target Image          : %s (%llu bytes)\n",
                g_target.filepath, (unsigned long long)g_target.raw_size);
        kprintf_color(COLOR_NEON_GREEN, ANSI_GREEN,
                      "  Active Cores          : %u online vCPU(s)\n", rep.total_cpus_online);
        kprintf("  High-Entropy Pages    : %u\n", rep.high_entropy_pages);
        kprintf("  Branch/Call Ops       : %u\n", rep.exec_branch_ops);
        kprintf("  Signature Hits        : %u\n", rep.signature_hits);
        kprintf("  FNV-1a Image Digest   : 0x%08X\n", (unsigned)rep.image_fnv1a_xor);
        kprintf("  Wall Cycles           : %llu cycles\n", (unsigned long long)rep.wall_cycles);
        kprintf("  Aggregate Core Cycles : %llu cycles (%llu.%02llux parallel speedup)\n",
                (unsigned long long)rep.aggregate_core_cycles,
                (unsigned long long)(speedup_x100 / 100ULL),
                (unsigned long long)(speedup_x100 % 100ULL));
        print_smp_cpu_table();
        return 0;
    }

    if (kstrcasecmp(argv[1], "bench") == 0) {
        uint64_t pre_bytes[SMP_MAX_CPUS];
        uint64_t pre_jobs[SMP_MAX_CPUS];
        kmemset(pre_bytes, 0, sizeof(pre_bytes));
        kmemset(pre_jobs, 0, sizeof(pre_jobs));

        uint32_t total = smp_cpu_count();
        if (total > SMP_MAX_CPUS) total = SMP_MAX_CPUS;
        for (uint32_t i = 0; i < total; ++i) {
            const smp_cpu_info_t *ci = smp_get_cpu_info(i);
            if (ci) {
                pre_bytes[i] = ci->bytes_processed;
                pre_jobs[i]  = ci->jobs_completed;
            }
        }

        smp_sweep_report_t rep;
        kmemset(&rep, 0, sizeof(rep));
        if (!smp_run_parallel_bench(&rep)) {
            kprintf_color(COLOR_NEON_RED, ANSI_RED,
                          "[SMP] Multi-core 16-MiB parallel hash benchmark failed.\n");
            return 1;
        }

        uint64_t wall         = (rep.wall_cycles > 0ULL) ? rep.wall_cycles : 1ULL;
        uint64_t speedup_x100 = (rep.aggregate_core_cycles * 100ULL) / wall;
        uint64_t total_delta_bytes = 0ULL;
        for (uint32_t i = 0; i < total; ++i) {
            const smp_cpu_info_t *ci = smp_get_cpu_info(i);
            if (ci && ci->bytes_processed >= pre_bytes[i]) {
                total_delta_bytes += (ci->bytes_processed - pre_bytes[i]);
            }
        }
        if (total_delta_bytes == 0ULL) {
            total_delta_bytes = 16ULL * 1024ULL * 1024ULL;
        }
        uint64_t agg_b_per_kcyc = (total_delta_bytes * 1000ULL) / wall;

        char msg[64];
        ksnprintf(msg, sizeof(msg), "SMP 16MiB Bench: %llu.%02llux",
                  (unsigned long long)(speedup_x100 / 100ULL),
                  (unsigned long long)(speedup_x100 % 100ULL));
        ui_notify(msg);
        g_ui.dirty = true;

        kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                      "=== NEXUS-RE v4.0 // 16-MiB MULTI-CORE PARALLEL HASH BENCHMARK ===\n");
        kprintf_color(COLOR_NEON_GREEN, ANSI_GREEN,
                      "  Active Cores            : %u online vCPU(s)\n", rep.total_cpus_online);
        kprintf("  Benchmark Workload      : %llu bytes (%llu MiB RAM FNV-1a Stress)\n",
                (unsigned long long)total_delta_bytes,
                (unsigned long long)(total_delta_bytes / (1024ULL * 1024ULL)));
        kprintf("  FNV-1a Composite Digest : 0x%08X\n", (unsigned)rep.image_fnv1a_xor);
        kprintf("  Wall Cycles             : %llu cycles\n", (unsigned long long)rep.wall_cycles);
        kprintf("  Aggregate Core Cycles   : %llu cycles\n",
                (unsigned long long)rep.aggregate_core_cycles);
        kprintf_color(COLOR_NEON_GREEN, ANSI_GREEN,
                      "  Parallel Speedup Factor : %llu.%02llux | Effective Throughput: %llu B / 1K cycles\n",
                      (unsigned long long)(speedup_x100 / 100ULL),
                      (unsigned long long)(speedup_x100 % 100ULL),
                      (unsigned long long)agg_b_per_kcyc);

        kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                      "  Per-Core Benchmark Throughput:\n");
        for (uint32_t i = 0; i < total; ++i) {
            const smp_cpu_info_t *ci = smp_get_cpu_info(i);
            if (!ci || !ci->online) continue;
            uint64_t db  = (ci->bytes_processed >= pre_bytes[i]) ? (ci->bytes_processed - pre_bytes[i]) : 0ULL;
            uint64_t dj  = (ci->jobs_completed >= pre_jobs[i])   ? (ci->jobs_completed - pre_jobs[i])   : 0ULL;
            uint64_t cyc = (ci->last_cycles > 0ULL) ? ci->last_cycles : 1ULL;
            uint64_t tp  = (db * 1000ULL) / cyc;
            kprintf("    Core #%u (%-3s, APIC 0x%02X): %4llu job(s), %5llu KiB in %12llu cyc (%llu B/Kcyc)\n",
                    ci->logical_id,
                    ci->is_bsp ? "BSP" : "AP",
                    ci->apic_id,
                    (unsigned long long)dj,
                    (unsigned long long)(db / 1024ULL),
                    (unsigned long long)ci->last_cycles,
                    (unsigned long long)tp);
        }
        print_smp_cpu_table();
        return 0;
    }

    kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                  "Usage: smp [status | sweep | bench]\n");
    return 1;
}

bool resolve_func_addr_for_proj(const char *tok, uint64_t *out_addr) {
    uint64_t addr = 0;
    if (!parse_addr_or_sym(tok, &addr)) {
        return false;
    }
    if (g_target.loaded &&
        (kstrcmp(tok, ".") == 0 || kstrcmp(tok, "$") == 0 ||
         kstrcasecmp(tok, "rip") == 0 || kstrcasecmp(tok, "$rip") == 0)) {
        for (int i = 0; i < g_target.function_count; ++i) {
            const re_function_t &fn = g_target.functions[i];
            if (addr >= fn.start_addr && addr < fn.end_addr) {
                *out_addr = fn.start_addr;
                return true;
            }
        }
    }
    *out_addr = addr;
    return true;
}

int cmd_rename(int argc, char **argv) {
    if (!require_loaded_target()) return 1;

    if (argc >= 2 && kstrcasecmp(argv[1], "var") == 0) {
        if (argc < 5) {
            kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                          "Usage: rename var <func_sym_or_addr> <old_var_or_reg> <new_var_name>\n");
            return 1;
        }
        uint64_t func_addr = 0;
        if (!resolve_func_addr_for_proj(argv[2], &func_addr)) {
            kprintf_color(COLOR_NEON_RED, ANSI_RED,
                          "[RENAME] Invalid function symbol or address: '%s'\n", argv[2]);
            return 1;
        }
        if (!proj_rename_var(func_addr, argv[3], argv[4])) {
            kprintf_color(COLOR_NEON_RED, ANSI_RED,
                          "[RENAME] Failed to rename variable '%s' -> '%s' in function @ 0x%08llx\n",
                          argv[3], argv[4], (unsigned long long)func_addr);
            return 1;
        }
        char fhint[64];
        format_sym_offset(func_addr, fhint, sizeof(fhint));
        char msg[64];
        ksnprintf(msg, sizeof(msg), "Var %s -> %s", argv[3], argv[4]);
        ui_notify(msg);
        g_ui.dirty = true;

        kprintf_color(COLOR_NEON_GREEN, ANSI_GREEN,
                      "[RENAME] Renamed variable '%s' -> '%s' in function 0x%08llx %s\n",
                      argv[3], argv[4], (unsigned long long)func_addr, fhint);
        return 0;
    }

    const char *old_tok = nullptr;
    const char *new_tok = nullptr;
    if (argc >= 4 && (kstrcasecmp(argv[1], "sym") == 0 || kstrcasecmp(argv[1], "symbol") == 0)) {
        old_tok = argv[2];
        new_tok = argv[3];
    } else if (argc >= 3) {
        old_tok = argv[1];
        new_tok = argv[2];
    } else {
        kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                      "Usage: rename <old_sym_or_addr> <new_name>  OR  rename var <func> <old_var> <new_var>\n");
        return 1;
    }

    uint64_t sym_addr = 0;
    if (!parse_addr_or_sym(old_tok, &sym_addr)) {
        sym_addr = 0ULL;
    }

    if (!proj_rename_symbol(sym_addr, old_tok, new_tok)) {
        kprintf_color(COLOR_NEON_RED, ANSI_RED,
                      "[RENAME] Could not rename symbol '%s' -> '%s'\n", old_tok, new_tok);
        return 1;
    }

    uint64_t final_addr = sym_addr;
    re_find_symbol(new_tok, &final_addr);

    char msg[64];
    ksnprintf(msg, sizeof(msg), "Renamed -> %s", new_tok);
    ui_notify(msg);
    g_ui.dirty = true;

    kprintf_color(COLOR_NEON_GREEN, ANSI_GREEN,
                  "[RENAME] Symbol '%s' -> '%s' @ 0x%08llx\n",
                  old_tok, new_tok, (unsigned long long)final_addr);
    return 0;
}

int cmd_struct(int argc, char **argv) {
    if (argc < 2 || kstrcasecmp(argv[1], "list") == 0 || kstrcasecmp(argv[1], "ls") == 0) {
        int count = proj_struct_count();
        kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                      "=== NEXUS-RE v4.0 STRUCTURED C TYPE DEFINITIONS (%d / %d) ===\n",
                      count, PROJ_MAX_STRUCTS);
        int shown = 0;
        for (int i = 0; i < PROJ_MAX_STRUCTS; ++i) {
            const proj_struct_def_t *sd = proj_struct_get(i);
            if (!sd || !sd->used) continue;
            kprintf_color(COLOR_NEON_PURPLE, ANSI_MAGENTA,
                          "  struct %s { // total_size = %u bytes (%d field%s)\n",
                          sd->name,
                          sd->total_size,
                          sd->field_count,
                          (sd->field_count == 1) ? "" : "s");
            for (int f = 0; f < sd->field_count; ++f) {
                const proj_struct_field_t &fld = sd->fields[f];
                kprintf("    /* +0x%02X (%2u B) */ %-16s %s;\n",
                        (unsigned)fld.offset,
                        (unsigned)fld.size,
                        fld.type_name,
                        fld.field_name);
            }
            kprintf_color(COLOR_NEON_PURPLE, ANSI_MAGENTA, "  };\n");
            shown++;
        }
        if (shown == 0) {
            kprintf_color(COLOR_FG_DIM, ANSI_DIM,
                          "  (no custom C structs defined — use 'struct def <Name> <off:type:field...>')\n");
        }
        return 0;
    }

    if (kstrcasecmp(argv[1], "def") == 0 || kstrcasecmp(argv[1], "define") == 0) {
        if (argc < 4) {
            kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                          "Usage: struct def <Name> <off:type:field...>  (e.g. struct def AuthCtx 0:uint32_t:magic 8:char*:token)\n");
            return 1;
        }
        const char *sname = argv[2];
        if (!proj_struct_define(sname, argc - 3, (const char *const *)&argv[3])) {
            kprintf_color(COLOR_NEON_RED, ANSI_RED,
                          "[STRUCT] Failed to define struct '%s' (check off:type:field specs).\n", sname);
            return 1;
        }

        const proj_struct_def_t *sd = proj_struct_find(sname);
        char msg[64];
        ksnprintf(msg, sizeof(msg), "Defined struct %s", sname);
        ui_notify(msg);
        g_ui.dirty = true;

        kprintf_color(COLOR_NEON_GREEN, ANSI_GREEN,
                      "[STRUCT] Defined 'struct %s' (%d field(s), %u bytes)\n",
                      sname,
                      sd ? sd->field_count : (argc - 3),
                      sd ? sd->total_size  : 0U);
        return 0;
    }

    if (kstrcasecmp(argv[1], "show") == 0 || kstrcasecmp(argv[1], "dump") == 0) {
        if (!require_loaded_target()) return 1;
        if (argc < 4) {
            kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                          "Usage: struct show <Name> <addr|sym>\n");
            return 1;
        }
        if (!proj_struct_find(argv[2])) {
            kprintf_color(COLOR_NEON_RED, ANSI_RED,
                          "[STRUCT] Unknown struct '%s'. Use 'struct list' or 'struct def'.\n", argv[2]);
            return 1;
        }
        uint64_t vaddr = 0;
        if (!parse_addr_or_sym(argv[3], &vaddr)) {
            kprintf_color(COLOR_NEON_RED, ANSI_RED,
                          "[STRUCT] Invalid memory address or symbol: '%s'\n", argv[3]);
            return 1;
        }
        proj_struct_dump_at(argv[2], vaddr);
        return 0;
    }

    if (kstrcasecmp(argv[1], "bind") == 0) {
        if (!require_loaded_target()) return 1;
        if (argc < 4) {
            kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                          "Usage: struct bind <func_or_addr> <reg> <Name>\n");
            return 1;
        }
        uint64_t addr = 0;
        if (!resolve_func_addr_for_proj(argv[2], &addr)) {
            kprintf_color(COLOR_NEON_RED, ANSI_RED,
                          "[STRUCT] Invalid function or global address: '%s'\n", argv[2]);
            return 1;
        }

        const char *reg_str     = "";
        const char *struct_name = nullptr;
        if (argc >= 5) {
            reg_str = (kstrcmp(argv[3], "-") == 0 || kstrcasecmp(argv[3], "global") == 0)
                      ? ""
                      : argv[3];
            struct_name = argv[4];
        } else {
            reg_str     = "";
            struct_name = argv[3];
        }

        if (!proj_struct_bind(addr, reg_str, struct_name)) {
            kprintf_color(COLOR_NEON_RED, ANSI_RED,
                          "[STRUCT] Could not bind struct '%s' to %s @ 0x%08llx\n",
                          struct_name, reg_str[0] ? reg_str : "global", (unsigned long long)addr);
            return 1;
        }

        char msg[64];
        ksnprintf(msg, sizeof(msg), "Bound %s -> %s",
                  reg_str[0] ? reg_str : "global", struct_name);
        ui_notify(msg);
        g_ui.dirty = true;

        if (reg_str[0] != '\0') {
            kprintf_color(COLOR_NEON_GREEN, ANSI_GREEN,
                          "[STRUCT] Bound pointer register '%s' -> 'struct %s *' in function @ 0x%08llx\n",
                          reg_str, struct_name, (unsigned long long)addr);
        } else {
            kprintf_color(COLOR_NEON_GREEN, ANSI_GREEN,
                          "[STRUCT] Bound global address 0x%08llx -> 'struct %s'\n",
                          (unsigned long long)addr, struct_name);
        }
        return 0;
    }

    kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                  "Usage: struct <list | def <Name> <off:type:field...> | show <Name> <addr|sym> | bind <func_or_addr> <reg> <Name>>\n");
    return 1;
}

int cmd_proj(int argc, char **argv) {
    if (argc < 2 || kstrcasecmp(argv[1], "info") == 0 ||
        kstrcasecmp(argv[1], "status") == 0 || kstrcasecmp(argv[1], "summary") == 0) {
        proj_print_summary();
        return 0;
    }

    if (kstrcasecmp(argv[1], "save") == 0) {
        if (!require_loaded_target()) return 1;
        if (argc < 3) {
            kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                          "Usage: proj save <name.nxproj>\n");
            return 1;
        }
        const char *fname = normalize_disk_filename(argv[2]);
        if (!fname || fname[0] == '\0') {
            kprintf_color(COLOR_NEON_RED, ANSI_RED, "[PROJ] Invalid .nxproj filename.\n");
            return 1;
        }
        if (!proj_save_nxproj(fname)) {
            kprintf_color(COLOR_NEON_RED, ANSI_RED,
                          "[PROJ] Failed to save project database '/disk/%s'.\n", fname);
            return 1;
        }

        char msg[64];
        ksnprintf(msg, sizeof(msg), "Saved %s", fname);
        ui_notify(msg);
        g_ui.dirty = true;

        kprintf_color(COLOR_NEON_GREEN, ANSI_GREEN,
                      "[PROJ] Saved RE project database -> /disk/%s (target=%s, patches=%d)\n",
                      fname, g_target.filepath, g_target.patch_count);
        return 0;
    }

    if (kstrcasecmp(argv[1], "load") == 0 || kstrcasecmp(argv[1], "open") == 0) {
        if (argc < 3) {
            kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                          "Usage: proj load <name.nxproj>\n");
            return 1;
        }
        const char *fname = normalize_disk_filename(argv[2]);
        if (!fname || fname[0] == '\0') {
            kprintf_color(COLOR_NEON_RED, ANSI_RED, "[PROJ] Invalid .nxproj filename.\n");
            return 1;
        }
        if (!proj_load_nxproj(fname)) {
            kprintf_color(COLOR_NEON_RED, ANSI_RED,
                          "[PROJ] Failed to load project database '/disk/%s'.\n", fname);
            return 1;
        }

        if (g_target.loaded) {
            ui_set_cursor(g_target.entry_vaddr);
        }
        char msg[64];
        ksnprintf(msg, sizeof(msg), "Loaded %s", fname);
        ui_notify(msg);
        g_ui.dirty = true;

        if (g_target.loaded && g_target.patch_count > 0) {
            kprintf_color(COLOR_NEON_GREEN, ANSI_GREEN,
                          "[PROJ] Restored RE project <- /disk/%s (target=%s, %d LIVE PATCH byte(s) active)\n",
                          fname, g_target.filepath, g_target.patch_count);
        } else {
            kprintf_color(COLOR_NEON_GREEN, ANSI_GREEN,
                          "[PROJ] Restored RE project <- /disk/%s (target=%s)\n",
                          fname, g_target.loaded ? g_target.filepath : "<none>");
        }
        return 0;
    }

    kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                  "Usage: proj <info | save <name.nxproj> | load <name.nxproj>>\n");
    return 1;
}

// ============================================================================
// v5.0 TITAN Commands: BinDiff, Call-Graph, Audit Report, Lighthouse Cov,
//                      Automated .nx Playbook Engine & Bookmarks Manager
// ============================================================================

int g_script_depth = 0;

int cmd_bindiff(int argc, char **argv) {
    const char *path_a = (argc >= 2) ? argv[1] : nullptr;
    const char *path_b = (argc >= 3) ? argv[2] : nullptr;
    bool ok = re_bindiff_run(path_a, path_b, nullptr);
    g_ui.dirty = true;
    if (ok) {
        ui_notify("BinDiff structural analysis complete");
    }
    return ok ? 0 : 1;
}

int cmd_callgraph(int argc, char **argv) {
    if (!require_loaded_target()) return 1;
    const char *root = (argc >= 2) ? argv[1] : nullptr;
    int max_depth    = (argc >= 3) ? (int)kstrtoull(argv[2], nullptr, 10) : 5;
    if (max_depth <= 0) {
        max_depth = 5;
    }
    re_print_callgraph(root, max_depth);
    g_ui.dirty = true;
    return 0;
}

int cmd_report(int argc, char **argv) {
    if (!require_loaded_target()) return 1;
    const char *raw_dest = (argc >= 2 && argv[1][0] != '\0') ? argv[1] : "audit_report.md";
    const char *dest_filename = normalize_disk_filename(raw_dest);
    if (!dest_filename || dest_filename[0] == '\0') {
        dest_filename = "audit_report.md";
    }
    if (!re_export_audit_report(dest_filename)) {
        kprintf_color(COLOR_NEON_RED, ANSI_RED,
                      "[REPORT] Failed to export Markdown audit report '%s'.\n", dest_filename);
        return 1;
    }
    char msg[64];
    ksnprintf(msg, sizeof(msg), "Report -> /disk/%s", dest_filename);
    ui_notify(msg);
    g_ui.dirty = true;
    return 0;
}

int cmd_cov(int argc, char **argv) {
    if (argc < 2 || kstrcasecmp(argv[1], "summary") == 0 ||
        kstrcasecmp(argv[1], "status") == 0 || kstrcasecmp(argv[1], "list") == 0) {
        cov_print_summary();
        return 0;
    }

    if (kstrcasecmp(argv[1], "run") == 0) {
        if (!require_loaded_target()) return 1;
        char input_arg[128];
        collect_optional_input_arg(argc, argv, 2, input_arg, sizeof(input_arg));
        bool ok = cov_run_and_record(nullptr, input_arg, 100000U);
        cov_print_summary();
        g_ui.show_cov_gutter = true;
        g_ui.dirty           = true;
        ui_notify("Lighthouse coverage recorded");
        return ok ? 0 : 1;
    }

    if (kstrcasecmp(argv[1], "profile") == 0 || kstrcasecmp(argv[1], "prof") == 0) {
        if (!require_loaded_target()) return 1;
        if (argc < 3) {
            kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                          "Usage: cov profile <name> [input_arg]\n");
            return 1;
        }
        char input_arg[128];
        collect_optional_input_arg(argc, argv, 3, input_arg, sizeof(input_arg));
        bool ok = cov_run_and_record(argv[2], input_arg, 100000U);
        g_ui.show_cov_gutter = true;
        g_ui.dirty           = true;
        if (ok) {
            char msg[64];
            ksnprintf(msg, sizeof(msg), "Cov profile: %s", argv[2]);
            ui_notify(msg);
        }
        return ok ? 0 : 1;
    }

    if (kstrcasecmp(argv[1], "save") == 0) {
        if (argc < 3) {
            kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                          "Usage: cov save <name> [input_label]\n");
            return 1;
        }
        char label[128];
        collect_optional_input_arg(argc, argv, 3, label, sizeof(label));
        bool ok = cov_save_profile(argv[2], label);
        g_ui.dirty = true;
        return ok ? 0 : 1;
    }

    if (kstrcasecmp(argv[1], "diff") == 0) {
        if (argc < 4) {
            kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                          "Usage: cov diff <prof_a> <prof_b>\n");
            return 1;
        }
        bool ok = cov_diff_profiles(argv[2], argv[3]);
        g_ui.dirty = true;
        if (ok) {
            ui_notify("Differential coverage complete");
        }
        return ok ? 0 : 1;
    }

    if (kstrcasecmp(argv[1], "clear") == 0 || kstrcasecmp(argv[1], "reset") == 0) {
        cov_reset_live();
        ui_notify("Cleared live coverage map");
        g_ui.dirty = true;
        kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                      "[COV] Cleared live execution coverage hit counters.\n");
        return 0;
    }

    kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                  "Usage: cov <run [arg] | profile <name> [arg] | summary | diff <prof_a> <prof_b> | clear>\n");
    return 1;
}

int cmd_script(int argc, char **argv) {
    if (argc < 2) {
        kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                      "Usage: script <tarfs_or_disk_path.nx>\n");
        return 1;
    }
    if (g_script_depth >= 4) {
        kprintf_color(COLOR_NEON_RED, ANSI_RED,
                      "[SCRIPT] Maximum nested script recursion depth (4) exceeded.\n");
        return 1;
    }

    const char *raw_path = argv[1];
    while (*raw_path == '/') ++raw_path;
    if (raw_path[0] == '.' && raw_path[1] == '/') {
        raw_path += 2;
        while (*raw_path == '/') ++raw_path;
    }

    char  *script_buf = nullptr;
    size_t script_len = 0;

    const tarfs_entry_t *te = tarfs_find(raw_path);
    if (!te) {
        const char *dname = normalize_disk_filename(raw_path);
        if (dname && dname[0] != '\0') {
            char disk_mirror[96];
            ksnprintf(disk_mirror, sizeof(disk_mirror), "disk/%s", dname);
            te = tarfs_find(disk_mirror);
        }
    }

    if (te) {
        script_len = te->size;
        script_buf = (char *)kmalloc(script_len + 1U);
        if (!script_buf) {
            kprintf_color(COLOR_NEON_RED, ANSI_RED, "[SCRIPT] Out of kernel heap memory.\n");
            return 1;
        }
        if (script_len > 0U) {
            kmemcpy(script_buf, te->data, script_len);
        }
        script_buf[script_len] = '\0';
    } else if (ata_disk_is_present()) {
        const char *dname = normalize_disk_filename(raw_path);
        uint8_t *kbuf = nullptr;
        size_t   ksz  = 0;
        if (dname && dname[0] != '\0' && nxfs_read_file(dname, &kbuf, &ksz) && kbuf) {
            script_len = ksz;
            script_buf = (char *)kmalloc(script_len + 1U);
            if (!script_buf) {
                kfree(kbuf);
                kprintf_color(COLOR_NEON_RED, ANSI_RED, "[SCRIPT] Out of kernel heap memory.\n");
                return 1;
            }
            if (script_len > 0U) {
                kmemcpy(script_buf, kbuf, script_len);
            }
            script_buf[script_len] = '\0';
            kfree(kbuf);
        }
    }

    if (!script_buf) {
        kprintf_color(COLOR_NEON_RED, ANSI_RED,
                      "[SCRIPT] Playbook file not found in TarFS or /disk: '%s'\n", argv[1]);
        return 1;
    }

    kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                  "=== NEXUS-RE v5.0 BATCH PLAYBOOK ENGINE // '%s' (%llu bytes) ===\n",
                  argv[1], (unsigned long long)script_len);

    g_script_depth++;
    int   line_no  = 0;
    int   exec_cnt = 0;
    int   last_rc  = 0;
    char *cur      = script_buf;

    while (*cur != '\0') {
        char *eol = cur;
        while (*eol != '\0' && *eol != '\n') {
            ++eol;
        }
        const bool has_more = (*eol == '\n');
        *eol = '\0';
        line_no++;

        // Strip trailing CR / whitespace
        size_t slen = kstrlen(cur);
        while (slen > 0U && (cur[slen - 1U] == '\r' || kisspace(cur[slen - 1U]))) {
            cur[--slen] = '\0';
        }

        // Trim leading whitespace
        char *trimmed = cur;
        while (*trimmed != '\0' && kisspace(*trimmed)) {
            ++trimmed;
        }

        // Skip blank lines and '#' (or '//') comment lines
        if (*trimmed != '\0' && *trimmed != '#' &&
            !(trimmed[0] == '/' && trimmed[1] == '/')) {
            kprintf_color(COLOR_NEON_GREEN, ANSI_GREEN,
                          "[SCRIPT:%02d] >> %s\n", line_no, trimmed);
            last_rc = shell_execute_line(trimmed);
            exec_cnt++;
        }

        cur = has_more ? (eol + 1) : eol;
    }

    g_script_depth--;
    kfree(script_buf);

    char msg[64];
    ksnprintf(msg, sizeof(msg), "Ran script (%d cmds)", exec_cnt);
    ui_notify(msg);
    g_ui.dirty = true;

    kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                  "[SCRIPT] Completed playbook '%s' (%d command(s) executed).\n",
                  argv[1], exec_cnt);
    return last_rc;
}

int cmd_bm(int argc, char **argv) {
    if (!require_loaded_target()) return 1;

    if (argc < 2 || kstrcasecmp(argv[1], "list") == 0 || kstrcasecmp(argv[1], "ls") == 0) {
        kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                      "=== NEXUS-RE v5.0 ACTIVE BOOKMARKS (%d / %d) ===\n",
                      g_target.bookmark_count, RE_MAX_BOOKMARKS);
        if (g_target.bookmark_count <= 0) {
            kprintf_color(COLOR_FG_DIM, ANSI_DIM,
                          "  (no active bookmarks — use 'bm add <addr|sym> <label>', 'bindiff', or 'cov diff')\n");
            return 0;
        }
        kprintf_color(COLOR_FG_DIM, ANSI_DIM,
                      " IDX  | ADDRESS      | HITS  | LABEL                        | SYMBOL\n");
        kprintf_color(COLOR_FG_DIM, ANSI_DIM,
                      "------+--------------+-------+------------------------------+------------------------\n");
        for (int i = 0; i < g_target.bookmark_count; ++i) {
            const re_bookmark_t &bm   = g_target.bookmarks[i];
            const uint16_t       hits = (bm.vaddr != 0ULL) ? cov_get_hit_count(bm.vaddr) : 0U;
            char shint[64];
            format_sym_offset(bm.vaddr, shint, sizeof(shint));
            uint32_t col = (hits > 0U) ? COLOR_NEON_GREEN : COLOR_NEON_CYAN;
            const char *ansi = (hits > 0U) ? ANSI_GREEN : ANSI_CYAN;
            kprintf_color(col, ansi,
                          " [%02d] | 0x%08llx   | %4ux | %-28s | %s\n",
                          i + 1,
                          (unsigned long long)bm.vaddr,
                          (unsigned)hits,
                          bm.label,
                          shint);
        }
        return 0;
    }

    if (kstrcasecmp(argv[1], "add") == 0 || kstrcasecmp(argv[1], "set") == 0) {
        if (argc < 3) {
            kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                          "Usage: bm add <addr|sym> <label>\n");
            return 1;
        }
        uint64_t addr = 0;
        if (!parse_addr_or_sym(argv[2], &addr)) {
            kprintf_color(COLOR_NEON_RED, ANSI_RED,
                          "[BM] Invalid address or symbol: '%s'\n", argv[2]);
            return 1;
        }
        char label[48];
        if (argc >= 4) {
            collect_optional_input_arg(argc, argv, 3, label, sizeof(label));
        } else {
            kstrcpy(label, "USER_BOOKMARK");
        }
        re_add_bookmark(addr, label);
        char shint[64];
        format_sym_offset(addr, shint, sizeof(shint));
        char msg[64];
        ksnprintf(msg, sizeof(msg), "Bookmarked 0x%llx", (unsigned long long)addr);
        ui_notify(msg);
        g_ui.dirty = true;

        kprintf_color(COLOR_NEON_GREEN, ANSI_GREEN,
                      "[BM] Added bookmark [%02d] @ 0x%08llx: %s %s\n",
                      g_target.bookmark_count,
                      (unsigned long long)addr,
                      label,
                      shint);
        return 0;
    }

    if (kstrcasecmp(argv[1], "go") == 0 || kstrcasecmp(argv[1], "jump") == 0 ||
        is_pure_decimal(argv[1])) {
        const char *idx_tok = is_pure_decimal(argv[1])
                              ? argv[1]
                              : ((argc >= 3) ? argv[2] : nullptr);
        if (!idx_tok || !is_pure_decimal(idx_tok)) {
            kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                          "Usage: bm go <idx>  (1..%d)\n", g_target.bookmark_count);
            return 1;
        }
        int raw_idx = (int)kstrtoull(idx_tok, nullptr, 10);
        int slot    = (raw_idx == 0) ? 0 : (raw_idx - 1);
        if (slot < 0 || slot >= g_target.bookmark_count) {
            kprintf_color(COLOR_NEON_RED, ANSI_RED,
                          "[BM] Bookmark index #%d out of range (active: %d).\n",
                          raw_idx, g_target.bookmark_count);
            return 1;
        }
        const re_bookmark_t &bm = g_target.bookmarks[slot];
        ui_set_cursor(bm.vaddr);
        char msg[64];
        ksnprintf(msg, sizeof(msg), "BM [%02d] %s", slot + 1, bm.label);
        ui_notify(msg);
        g_ui.dirty = true;

        kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                      "[BM] Jumped cursor -> [%02d] 0x%08llx (%s)\n",
                      slot + 1, (unsigned long long)bm.vaddr, bm.label);
        print_disasm_one_line(bm.vaddr, nullptr);
        return 0;
    }

    if (kstrcasecmp(argv[1], "clear") == 0) {
        g_target.bookmark_count = 0;
        ui_notify("Cleared all bookmarks");
        g_ui.dirty = true;
        kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                      "[BM] Cleared all target bookmarks.\n");
        return 0;
    }

    kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                  "Usage: bm [list | add <addr|sym> <label> | go <idx> | clear]\n");
    return 1;
}

// ============================================================================
// v6.0 ZENITH Commands: NXIR Medium-Level SSA Microcode, CWE Vuln Auditor,
//                       OASIS SARIF v2.1.0 Exporter & Platform Type Libraries
// ============================================================================

int cmd_ir(int argc, char **argv) {
    if (!require_loaded_target()) return 1;

    const char *sym_or_null = nullptr;
    bool        is_raw      = false;

    if (argc >= 2) {
        if (kstrcasecmp(argv[1], "raw") == 0 || kstrcasecmp(argv[1], "o0") == 0) {
            is_raw = true;
        } else if (kstrcasecmp(argv[1], "opt") == 0 || kstrcasecmp(argv[1], "o2") == 0) {
            is_raw = false;
        } else {
            sym_or_null = argv[1];
            if (argc >= 3 && (kstrcasecmp(argv[2], "raw") == 0 ||
                              kstrcasecmp(argv[2], "o0") == 0 ||
                              kstrcmp(argv[2], "0") == 0)) {
                is_raw = true;
            }
        }
    }

    if (sym_or_null) {
        uint64_t faddr = 0;
        if (parse_addr_or_sym(sym_or_null, &faddr)) {
            g_ui.disasm_cursor = faddr;
        }
    }

    re_print_function_ssa(sym_or_null, is_raw ? 0 : 2);
    g_ui.dirty = true;
    return 0;
}

int cmd_audit(int argc, char **argv) {
    (void)argc; (void)argv;
    if (!require_loaded_target()) return 1;
    re_vuln_audit_print();
    ui_notify("CWE security audit complete");
    g_ui.dirty = true;
    return 0;
}

int cmd_sarif(int argc, char **argv) {
    if (!require_loaded_target()) return 1;
    const char *raw_dest = (argc >= 2 && argv[1][0] != '\0') ? argv[1] : "cwe_audit.sarif";
    const char *dest_filename = normalize_disk_filename(raw_dest);
    if (!dest_filename || dest_filename[0] == '\0') {
        dest_filename = "cwe_audit.sarif";
    }
    if (!re_vuln_export_sarif(dest_filename)) {
        kprintf_color(COLOR_NEON_RED, ANSI_RED,
                      "[SARIF] Failed to export OASIS SARIF v2.1.0 report '%s'.\n", dest_filename);
        return 1;
    }
    char msg[64];
    ksnprintf(msg, sizeof(msg), "SARIF -> /disk/%s", dest_filename);
    ui_notify(msg);
    g_ui.dirty = true;
    return 0;
}

int cmd_til(int argc, char **argv) {
    if (argc < 2 || kstrcasecmp(argv[1], "list") == 0 || kstrcasecmp(argv[1], "ls") == 0) {
        til_print_libraries();
        return 0;
    }

    if (kstrcasecmp(argv[1], "apply") == 0 || kstrcasecmp(argv[1], "auto") == 0) {
        if (!require_loaded_target()) return 1;
        til_apply_auto(true);
        ui_notify("Applied platform .til type library");
        g_ui.dirty = true;
        return 0;
    }

    if (kstrcasecmp(argv[1], "sigs") == 0 || kstrcasecmp(argv[1], "sig") == 0 ||
        kstrcasecmp(argv[1], "signatures") == 0) {
        if (!require_loaded_target()) return 1;
        const char *filter = (argc >= 3) ? argv[2] : nullptr;
        til_print_signatures(filter);
        return 0;
    }

    if (kstrcasecmp(argv[1], "proto") == 0 || kstrcasecmp(argv[1], "set") == 0) {
        if (!require_loaded_target()) return 1;
        if (argc < 5) {
            kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                          "Usage: til proto <func_or_addr> <ret_type> <nargs 0..6>\n");
            return 1;
        }
        const char *nargs_tok = argv[argc - 1];
        if (!is_pure_decimal(nargs_tok)) {
            kprintf_color(COLOR_NEON_RED, ANSI_RED,
                          "[TIL] Expected integer argument count (0..6), got '%s'\n", nargs_tok);
            return 1;
        }
        int nargs = (int)kstrtoull(nargs_tok, nullptr, 10);
        if (nargs < 0 || nargs > 6) {
            kprintf_color(COLOR_NEON_RED, ANSI_RED,
                          "[TIL] Argument count must be in 0..6 (got %d).\n", nargs);
            return 1;
        }
        char ret_type[24];
        ret_type[0] = '\0';
        for (int i = 3; i < argc - 1; ++i) {
            if (i > 3 && kstrlen(ret_type) + 2U < sizeof(ret_type)) {
                kstrcat(ret_type, " ");
            }
            if (kstrlen(ret_type) + kstrlen(argv[i]) + 1U < sizeof(ret_type)) {
                kstrcat(ret_type, argv[i]);
            }
        }
        if (!til_set_user_proto(argv[2], ret_type, nargs)) {
            kprintf_color(COLOR_NEON_RED, ANSI_RED,
                          "[TIL] Could not set prototype for '%s'.\n", argv[2]);
            return 1;
        }
        ui_notify("Updated TIL function prototype");
        g_ui.dirty = true;
        return 0;
    }

    kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                  "Usage: til [list | apply | sigs [filter] | proto <func> <ret_type> <nargs>]\n");
    return 1;
}

// ============================================================================
// v7.0 SINGULARITY Commands: Coverage-Guided Greybox Snapshot Fuzzer,
// C++ ABI Symbol Demangler, RTTI & VTable Polymorphic Class Hierarchy Recovery
// ============================================================================

int cmd_fuzz(int argc, char **argv) {
    if (argc >= 2 &&
        (kstrcasecmp(argv[1], "corpus") == 0 || kstrcasecmp(argv[1], "list") == 0 ||
         kstrcasecmp(argv[1], "stats") == 0)) {
        fuzz_print_corpus();
        return 0;
    }
    if (argc >= 2 &&
        (kstrcasecmp(argv[1], "reset") == 0 || kstrcasecmp(argv[1], "clear") == 0)) {
        fuzz_reset();
        kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                      "[FUZZ] Greybox fuzzer corpus & campaign telemetry reset.\n");
        g_ui.dirty = true;
        return 0;
    }
    if (argc >= 2 &&
        (kstrcasecmp(argv[1], "help") == 0 || kstrcmp(argv[1], "-h") == 0 ||
         kstrcmp(argv[1], "--help") == 0)) {
        kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                      "Usage: fuzz [corpus | reset | [max_iters] [initial_seed]]\n");
        return 0;
    }
    if (!require_loaded_target()) return 1;

    uint32_t    iters = 400U;
    const char *seed  = "AAAA";

    if (argc >= 2 && argv[1][0] != '\0') {
        if (is_pure_decimal(argv[1])) {
            uint64_t val = kstrtoull(argv[1], nullptr, 10);
            if (val == 0ULL) val = 1ULL;
            if (val > 50000ULL) val = 50000ULL;
            iters = (uint32_t)val;
            if (argc >= 3 && argv[2][0] != '\0') {
                seed = argv[2];
            }
        } else if (argv[1][0] == '0' && (argv[1][1] == 'x' || argv[1][1] == 'X') &&
                   is_pure_hex(argv[1] + 2)) {
            uint64_t val = kstrtoull(argv[1] + 2, nullptr, 16);
            if (val == 0ULL) val = 1ULL;
            if (val > 50000ULL) val = 50000ULL;
            iters = (uint32_t)val;
            if (argc >= 3 && argv[2][0] != '\0') {
                seed = argv[2];
            }
        } else {
            seed = argv[1];
        }
    }

    bool ok = fuzz_run_campaign(iters, seed, nullptr);
    g_ui.dirty = true;
    return ok ? 0 : 1;
}

int cmd_rtti(int argc, char **argv) {
    if (!require_loaded_target()) return 1;
    if (argc >= 2 &&
        (kstrcasecmp(argv[1], "scan") == 0 || kstrcasecmp(argv[1], "analyze") == 0)) {
        re_cpp_analyze_rtti_vtables(true);
    }
    re_cpp_print_classes();
    ui_notify("C++ RTTI & VTable hierarchy recovered");
    g_ui.dirty = true;
    return 0;
}

int cmd_demangle(int argc, char **argv) {
    if (argc < 2 || argv[1][0] == '\0') {
        kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                      "Usage: demangle <mangled_cpp_symbol>\n");
        return 1;
    }

    int rc = 0;
    for (int i = 1; i < argc; ++i) {
        char buf[160];
        buf[0] = '\0';
        if (re_cpp_demangle(argv[i], buf, sizeof(buf)) && buf[0] != '\0') {
            kprintf_color(COLOR_NEON_GREEN, ANSI_GREEN,
                          "[C++ ABI] %s -> %s\n", argv[i], buf);
        } else {
            kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                          "[C++ ABI] '%s' is not a recognized Itanium (_Z...) or MSVC (?...) C++ symbol.\n",
                          argv[i]);
            rc = 1;
        }
    }
    return rc;
}

int cmd_scale(int argc, char **argv) {
    if (!require_loaded_target()) return 1;

    if (argc < 2 || kstrcasecmp(argv[1], "status") == 0 || kstrcasecmp(argv[1], "info") == 0) {
        scale_print_status();
        return 0;
    }
    if (kstrcasecmp(argv[1], "index") == 0 || kstrcasecmp(argv[1], "rebuild") == 0) {
        scale_index_stats_t st;
        if (!scale_build_smp_index(&st)) {
            kprintf_color(COLOR_NEON_RED, ANSI_RED, "[SCALE] Parallel SMP index build failed.\n");
            return 1;
        }
        scale_print_status();
        ui_notify("4-Core SMP Scale Index rebuilt");
        g_ui.dirty = true;
        return 0;
    }
    if (kstrcasecmp(argv[1], "bench") == 0 || kstrcasecmp(argv[1], "benchmark") == 0) {
        scale_run_benchmark();
        ui_notify("O(1) Hash vs O(log N) vs O(N) bench done");
        return 0;
    }
    if (kstrcasecmp(argv[1], "find") == 0) {
        if (argc < 3 || argv[2][0] == '\0') {
            kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER, "Usage: scale find <symbol_name>\n");
            return 1;
        }
        uint64_t vaddr  = 0;
        uint32_t probes = 0;
        if (scale_find_symbol_o1(argv[2], &vaddr, &probes)) {
            kprintf_color(COLOR_NEON_GREEN, ANSI_GREEN,
                          "[SCALE O(1) HIT] '%s' -> 0x%08llx (%u FNV-1a probe%s)\n",
                          argv[2], (unsigned long long)vaddr, probes, (probes == 1U) ? "" : "s");
            return 0;
        }
        kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                      "[SCALE O(1) MISS] Symbol '%s' not found (%u probe%s).\n",
                      argv[2], probes, (probes == 1U) ? "" : "s");
        return 1;
    }
    if (kstrcasecmp(argv[1], "funcs") == 0 || kstrcasecmp(argv[1], "functions") == 0) {
        int page = 0;
        if (argc >= 3 && is_pure_decimal(argv[2])) {
            page = (int)kstrtoull(argv[2], nullptr, 10);
        }
        scale_list_functions_page(page, 20);
        return 0;
    }

    kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                  "Usage: scale [status | index | bench | find <sym> | funcs [page]]\n");
    return 1;
}

int cmd_unwind(int argc, char **argv) {
    if (!require_loaded_target()) return 1;
    if (argc >= 2 && (kstrcasecmp(argv[1], "scan") == 0 || kstrcasecmp(argv[1], "rebuild") == 0)) {
        unwind_recover_all(nullptr);
    }
    unwind_print_report();
    ui_notify("DWARF CFI / .pdata & @plt recovery report");
    g_ui.dirty = true;
    return 0;
}

int cmd_sofix(int argc, char **argv) {
    if (!require_loaded_target()) return 1;

    if (argc < 2 || kstrcasecmp(argv[1], "status") == 0 || kstrcasecmp(argv[1], "inspect") == 0) {
        sofix_print_status();
        return 0;
    }
    if (kstrcasecmp(argv[1], "dump") == 0 || kstrcasecmp(argv[1], "rebuild") == 0 ||
        kstrcasecmp(argv[1], "fix") == 0) {
        const char *out_path    = (argc >= 3 && argv[2][0] != '\0') ? argv[2] : "disk/repaired_sofix.so";
        bool        auto_reload = true;
        if (argc >= 4 && (kstrcasecmp(argv[3], "noreload") == 0 || kstrcmp(argv[3], "0") == 0)) {
            auto_reload = false;
        }
        sofix_report_t rep;
        if (!sofix_unpack_and_rebuild(out_path, auto_reload, &rep)) {
            kprintf_color(COLOR_NEON_RED, ANSI_RED,
                          "[SOFIX] Failed to unpack/rebuild target into '%s'.\n", out_path);
            return 1;
        }
        if (auto_reload) {
            til_apply_auto(false);
            re_cpp_analyze_rtti_vtables(true);
        }
        ui_notify("SoFixer rebuilt ELF64 Section Headers!");
        g_ui.dirty = true;
        return 0;
    }

    kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                  "Usage: sofix [status | dump [out_path.so] [noreload]]\n");
    return 1;
}

int cmd_angr(int argc, char **argv) {
    if (!require_loaded_target()) return 1;

    if (argc < 2) {
        angr_report_t rep;
        if (!angr_explore(nullptr, nullptr, nullptr, &rep)) {
            return 1;
        }
        ui_notify(rep.sat ? "angr SimManager: SAT witness found!" : "angr SimManager finished");
        g_ui.dirty = true;
        return rep.sat ? 0 : 1;
    }

    const char *sub = argv[1];
    if (kstrcasecmp(sub, "status") == 0 || kstrcasecmp(sub, "state") == 0 ||
        kstrcasecmp(sub, "info") == 0) {
        angr_print_status();
        return 0;
    }

    if (kstrcasecmp(sub, "save") == 0 || kstrcasecmp(sub, "export") == 0) {
        const char *out_p = (argc >= 3 && argv[2][0] != '\0') ? argv[2] : "disk/angr_model.json";
        if (!angr_save_model(out_p)) {
            kprintf_color(COLOR_NEON_RED, ANSI_RED,
                          "[angr] Failed to export solver model to '%s'.\n", out_p);
            return 1;
        }
        ui_notify("angr Claripy SMT model saved to NXFS!");
        return 0;
    }

    if (kstrcasecmp(sub, "explore") == 0) {
        const char *start_tok = nullptr;
        const char *find_tok  = nullptr;
        const char *avoid_tok = nullptr;
        for (int i = 2; i < argc; ++i) {
            if ((kstrcasecmp(argv[i], "--find") == 0 || kstrcasecmp(argv[i], "-f") == 0 ||
                 kstrcasecmp(argv[i], "find") == 0) && (i + 1) < argc) {
                find_tok = argv[++i];
            } else if ((kstrcasecmp(argv[i], "--avoid") == 0 || kstrcasecmp(argv[i], "-a") == 0 ||
                        kstrcasecmp(argv[i], "avoid") == 0) && (i + 1) < argc) {
                avoid_tok = argv[++i];
            } else if (!start_tok) {
                start_tok = argv[i];
            } else if (!find_tok) {
                find_tok = argv[i];
            } else if (!avoid_tok) {
                avoid_tok = argv[i];
            }
        }
        angr_report_t rep;
        if (!angr_explore(start_tok, find_tok, avoid_tok, &rep)) {
            return 1;
        }
        ui_notify(rep.sat ? "angr SimManager: SAT witness solved!" : "angr explore finished");
        g_ui.dirty = true;
        return rep.sat ? 0 : 1;
    }

    if (kstrcasecmp(sub, "solve") == 0 || kstrcasecmp(sub, "invert") == 0) {
        const char *fn_tok   = nullptr;
        bool        has_ret  = false;
        uint64_t    goal_ret = 0;
        for (int i = 2; i < argc; ++i) {
            if ((kstrcasecmp(argv[i], "--ret") == 0 || kstrcasecmp(argv[i], "--target") == 0 ||
                 kstrcasecmp(argv[i], "ret") == 0) && (i + 1) < argc) {
                const char *val_s = argv[++i];
                int base = (val_s[0] == '0' && (val_s[1] == 'x' || val_s[1] == 'X')) ? 16 : 0;
                goal_ret = kstrtoull(val_s, nullptr, base);
                has_ret  = true;
            } else if (!fn_tok) {
                fn_tok = argv[i];
            } else if (!has_ret) {
                const char *val_s = argv[i];
                int base = (val_s[0] == '0' && (val_s[1] == 'x' || val_s[1] == 'X')) ? 16 : 0;
                goal_ret = kstrtoull(val_s, nullptr, base);
                has_ret  = true;
            }
        }
        angr_report_t rep;
        if (!angr_solve_function(fn_tok, has_ret, goal_ret, &rep)) {
            return 1;
        }
        ui_notify(rep.sat ? "angr Claripy BV64 SMT: SAT [VERIFIED]!" : "angr solve finished");
        g_ui.dirty = true;
        return rep.sat ? 0 : 1;
    }

    // Shorthand: `angr <func_or_sym> [--ret <hex> | <hex>]`
    bool     has_ret  = false;
    uint64_t goal_ret = 0;
    if (argc >= 3) {
        const char *val_s = argv[2];
        if ((kstrcasecmp(val_s, "--ret") == 0 || kstrcasecmp(val_s, "--target") == 0) && argc >= 4) {
            val_s = argv[3];
        }
        int base = (val_s[0] == '0' && (val_s[1] == 'x' || val_s[1] == 'X')) ? 16 : 0;
        goal_ret = kstrtoull(val_s, nullptr, base);
        has_ret  = true;
    }
    angr_report_t rep;
    if (!angr_solve_function(sub, has_ret, goal_ret, &rep)) {
        return 1;
    }
    ui_notify(rep.sat ? "angr Claripy BV64 SMT: SAT [VERIFIED]!" : "angr solve finished");
    g_ui.dirty = true;
    return rep.sat ? 0 : 1;
}

int cmd_bundle(int argc, char **argv) {
    if (!require_loaded_target()) return 1;

    if (argc < 2) {
        bundler_report_t rep;
        if (!bundler_export_minibundle(nullptr, nullptr, &rep)) {
            return 1;
        }
        ui_notify("Deliverable .tar bundle exported to NXFS!");
        g_ui.dirty = true;
        return 0;
    }

    const char *sub = argv[1];
    if (kstrcasecmp(sub, "status") == 0 || kstrcasecmp(sub, "info") == 0) {
        bundler_print_status();
        return 0;
    }

    if (kstrcasecmp(sub, "script") == 0 || kstrcasecmp(sub, "py") == 0) {
        const char *out_p  = (argc >= 3) ? argv[2] : nullptr;
        const char *fn_tok = (argc >= 4) ? argv[3] : nullptr;
        if (!bundler_export_script(fn_tok, out_p)) {
            return 1;
        }
        ui_notify("Reconstructed Python3 script exported!");
        return 0;
    }

    if (kstrcasecmp(sub, "lib") == 0 || kstrcasecmp(sub, "so") == 0) {
        const char *out_p = (argc >= 3) ? argv[2] : nullptr;
        if (!bundler_export_library(out_p)) {
            return 1;
        }
        ui_notify("Reconstructed clean library exported!");
        return 0;
    }

    if (kstrcasecmp(sub, "c") == 0 || kstrcasecmp(sub, "sdk") == 0 ||
        kstrcasecmp(sub, "src") == 0) {
        const char *out_c  = (argc >= 3) ? argv[2] : nullptr;
        const char *out_h  = (argc >= 4) ? argv[3] : nullptr;
        const char *fn_tok = (argc >= 5) ? argv[4] : nullptr;
        if (!bundler_export_c_sdk(fn_tok, out_c, out_h)) {
            return 1;
        }
        ui_notify("Reconstructed C99 + SDK header exported!");
        return 0;
    }

    if (kstrcasecmp(sub, "pack") == 0 || kstrcasecmp(sub, "all") == 0 ||
        kstrcasecmp(sub, "tar") == 0) {
        const char *out_tar = (argc >= 3) ? argv[2] : nullptr;
        const char *fn_tok  = (argc >= 4) ? argv[3] : nullptr;
        bundler_report_t rep;
        if (!bundler_export_minibundle(out_tar, fn_tok, &rep)) {
            return 1;
        }
        ui_notify("Deliverable .tar bundle exported to NXFS!");
        g_ui.dirty = true;
        return 0;
    }

    // Shorthand: `bundle disk/my_bundle.tar [focus_func]`
    const char *fn_tok = (argc >= 3) ? argv[2] : nullptr;
    bundler_report_t rep;
    if (!bundler_export_minibundle(sub, fn_tok, &rep)) {
        return 1;
    }
    ui_notify("Deliverable .tar bundle exported to NXFS!");
    g_ui.dirty = true;
    return 0;
}

int cmd_minidump(int argc, char **argv) {
    const int rc = minidump_cli_dispatch(argc, argv);
    if (rc == 0 && g_target.loaded && g_sandbox.regs.rip != 0ULL) {
        ui_set_cursor(g_sandbox.regs.rip);
    }
    g_ui.dirty = true;
    return rc;
}

int cmd_frida(int argc, char **argv) {
    const int rc = frida_dsl_cli_dispatch(argc, argv);
    g_ui.dirty = true;
    return rc;
}

int cmd_vclock(int argc, char **argv) {
    const int rc = vclock_cli_dispatch(argc, argv);
    g_ui.dirty = true;
    return rc;
}

int cmd_smc(int argc, char **argv) {
    const int rc = smc_cli_dispatch(argc, argv);
    g_ui.dirty = true;
    return rc;
}

int cmd_slice_wrap(int argc, char **argv) {
    const int rc = cmd_slice(argc, argv);
    g_ui.dirty = true;
    return rc;
}

int cmd_hostio_wrap(int argc, char **argv) {
    const int rc = cmd_hostio(argc, argv);
    g_ui.dirty = true;
    return rc;
}

int cmd_pghook_wrap(int argc, char **argv) {
    const int rc = cmd_pghook(argc, argv);
    g_ui.dirty = true;
    return rc;
}

int cmd_cowsnap_wrap(int argc, char **argv) {
    const int rc = cmd_cowsnap(argc, argv);
    g_ui.dirty = true;
    return rc;
}

int cmd_smt2_wrap(int argc, char **argv) {
    const int rc = cmd_smt2(argc, argv);
    g_ui.dirty = true;
    return rc;
}

int execute_single_command(char *subline) {
    char *argv[SHELL_MAX_ARGS];
    int argc = ktokenize(subline, argv, SHELL_MAX_ARGS);
    if (argc <= 0) {
        return 0;
    }

    const char *c = argv[0];

    if (kstrcasecmp(c, "help") == 0 || kstrcmp(c, "?") == 0)     return cmd_help(argc, argv);
    if (kstrcasecmp(c, "ls") == 0 || kstrcasecmp(c, "dir") == 0) return cmd_ls(argc, argv);
    if (kstrcasecmp(c, "cat") == 0)                              return cmd_cat(argc, argv);
    if (kstrcasecmp(c, "open") == 0 || kstrcasecmp(c, "load") == 0) return cmd_open(argc, argv);
    if (kstrcasecmp(c, "slice") == 0 || kstrcasecmp(c, "slicer") == 0) return cmd_slice_wrap(argc, argv);
    if (kstrcasecmp(c, "hostio") == 0 || kstrcasecmp(c, "nxio") == 0)  return cmd_hostio_wrap(argc, argv);
    if (kstrcasecmp(c, "pghook") == 0)                           return cmd_pghook_wrap(argc, argv);
    if (kstrcasecmp(c, "cowsnap") == 0)                          return cmd_cowsnap_wrap(argc, argv);
    if (kstrcasecmp(c, "smt2") == 0)                             return cmd_smt2_wrap(argc, argv);
    if (kstrcasecmp(c, "minidump") == 0 || kstrcasecmp(c, "coredump") == 0 ||
        kstrcasecmp(c, "livedump") == 0 || kstrcasecmp(c, "nxmd") == 0) return cmd_minidump(argc, argv);
    if (kstrcasecmp(c, "frida") == 0 || kstrcasecmp(c, "hook") == 0 ||
        kstrcasecmp(c, "gum") == 0)                              return cmd_frida(argc, argv);
    if (kstrcasecmp(c, "vclock") == 0 || kstrcasecmp(c, "rdtsc") == 0)  return cmd_vclock(argc, argv);
    if (kstrcasecmp(c, "smc") == 0)                              return cmd_smc(argc, argv);
    if (kstrcasecmp(c, "info") == 0 || kstrcasecmp(c, "elf") == 0 ||
        kstrcasecmp(c, "pe") == 0)                               return cmd_info(argc, argv);
    if (kstrcasecmp(c, "imports") == 0 || kstrcasecmp(c, "iat") == 0 ||
        kstrcasecmp(c, "imp") == 0)                              return cmd_imports(argc, argv);
    if (kstrcasecmp(c, "sec") == 0 || kstrcasecmp(c, "sections") == 0) return cmd_sec(argc, argv);
    if (kstrcasecmp(c, "sym") == 0 || kstrcasecmp(c, "symbols") == 0)  return cmd_sym(argc, argv);
    if (kstrcasecmp(c, "func") == 0 || kstrcasecmp(c, "functions") == 0 ||
        kstrcasecmp(c, "afl") == 0)                              return cmd_func(argc, argv);
    if (kstrcasecmp(c, "str") == 0 || kstrcasecmp(c, "strings") == 0)  return cmd_str(argc, argv);
    if (kstrcasecmp(c, "ent") == 0 || kstrcasecmp(c, "entropy") == 0)  return cmd_ent(argc, argv);
    if (kstrcasecmp(c, "s") == 0 || kstrcasecmp(c, "seek") == 0)       return cmd_seek(argc, argv);
    if (kstrcasecmp(c, "pd") == 0 || kstrcasecmp(c, "dis") == 0)       return cmd_disasm(argc, argv);
    if (kstrcasecmp(c, "pdc") == 0 || kstrcasecmp(c, "decomp") == 0)   return cmd_decompile(argc, argv);
    if (kstrcasecmp(c, "ir") == 0 || kstrcasecmp(c, "ssa") == 0 ||
        kstrcasecmp(c, "nxir") == 0)                             return cmd_ir(argc, argv);
    if (kstrcasecmp(c, "audit") == 0 || kstrcasecmp(c, "vuln") == 0)   return cmd_audit(argc, argv);
    if (kstrcasecmp(c, "sarif") == 0)                            return cmd_sarif(argc, argv);
    if (kstrcasecmp(c, "til") == 0 || kstrcasecmp(c, "typelib") == 0)  return cmd_til(argc, argv);
    if (kstrcasecmp(c, "fuzz") == 0 || kstrcasecmp(c, "fuzzer") == 0)  return cmd_fuzz(argc, argv);
    if (kstrcasecmp(c, "rtti") == 0 || kstrcasecmp(c, "vtable") == 0 ||
        kstrcasecmp(c, "vtables") == 0)                          return cmd_rtti(argc, argv);
    if (kstrcasecmp(c, "demangle") == 0 || kstrcasecmp(c, "cxxfilt") == 0) return cmd_demangle(argc, argv);
    if (kstrcasecmp(c, "scale") == 0)                            return cmd_scale(argc, argv);
    if (kstrcasecmp(c, "unwind") == 0 || kstrcasecmp(c, "ehframe") == 0) return cmd_unwind(argc, argv);
    if (kstrcasecmp(c, "sofix") == 0 || kstrcasecmp(c, "sodump") == 0)   return cmd_sofix(argc, argv);
    if (kstrcasecmp(c, "angr") == 0 || kstrcasecmp(c, "claripy") == 0)   return cmd_angr(argc, argv);
    if (kstrcasecmp(c, "bundle") == 0 || kstrcasecmp(c, "artifact") == 0 ||
        kstrcasecmp(c, "deliver") == 0)                          return cmd_bundle(argc, argv);
    if (kstrcasecmp(c, "utrace") == 0 || kstrcasecmp(c, "mtrace") == 0)  return cmd_trace(argc, argv);
    if (kstrcasecmp(c, "view") == 0)                             return cmd_view(argc, argv);
    if (kstrcasecmp(c, "px") == 0 || kstrcasecmp(c, "hex") == 0)       return cmd_hex(argc, argv);
    if (kstrcasecmp(c, "xref") == 0 || kstrcasecmp(c, "xrefs") == 0)   return cmd_xref(argc, argv);
    if (kstrcasecmp(c, "find") == 0)                             return cmd_find(argc, argv);
    if (kstrcasecmp(c, "patch") == 0)                            return cmd_patch(argc, argv);
    if (kstrcasecmp(c, "asm") == 0)                              return cmd_asm(argc, argv);
    if (kstrcasecmp(c, "save") == 0)                             return cmd_save(argc, argv);
    if (kstrcasecmp(c, "sandbox") == 0)                          return cmd_sandbox(argc, argv);
    if (kstrcasecmp(c, "gdbstub") == 0 || kstrcasecmp(c, "gdb") == 0)  return cmd_gdbstub(argc, argv);
    if (kstrcasecmp(c, "bp") == 0)                               return cmd_bp(argc, argv);
    if (kstrcasecmp(c, "watch") == 0)                            return cmd_watch(argc, argv);
    if (kstrcasecmp(c, "reset") == 0)                            return cmd_reset(argc, argv);
    if (kstrcasecmp(c, "run") == 0)                              return cmd_run(argc, argv);
    if (kstrcasecmp(c, "cont") == 0 || kstrcasecmp(c, "c") == 0) return cmd_cont(argc, argv);
    if (kstrcasecmp(c, "step") == 0 || kstrcasecmp(c, "si") == 0)return cmd_step(argc, argv);
    if (kstrcasecmp(c, "rstep") == 0 || kstrcasecmp(c, "rsi") == 0)    return cmd_rstep(argc, argv);
    if (kstrcasecmp(c, "snap") == 0)                             return cmd_snap(argc, argv);
    if (kstrcasecmp(c, "bt") == 0 || kstrcasecmp(c, "stack") == 0 ||
        kstrcasecmp(c, "backtrace") == 0)                        return cmd_stack_bt(argc, argv);
    if (kstrcasecmp(c, "disk") == 0)                             return cmd_disk(argc, argv);
    if (kstrcasecmp(c, "smp") == 0)                              return cmd_smp(argc, argv);
    if (kstrcasecmp(c, "rename") == 0 || kstrcasecmp(c, "ren") == 0)   return cmd_rename(argc, argv);
    if (kstrcasecmp(c, "struct") == 0)                           return cmd_struct(argc, argv);
    if (kstrcasecmp(c, "proj") == 0 || kstrcasecmp(c, "project") == 0) return cmd_proj(argc, argv);
    if (kstrcasecmp(c, "bindiff") == 0 || kstrcasecmp(c, "bdiff") == 0)return cmd_bindiff(argc, argv);
    if (kstrcasecmp(c, "cg") == 0 || kstrcasecmp(c, "callgraph") == 0) return cmd_callgraph(argc, argv);
    if (kstrcasecmp(c, "report") == 0)                           return cmd_report(argc, argv);
    if (kstrcasecmp(c, "cov") == 0 || kstrcasecmp(c, "coverage") == 0) return cmd_cov(argc, argv);
    if (kstrcasecmp(c, "script") == 0 || kstrcasecmp(c, "playbook") == 0) return cmd_script(argc, argv);
    if (kstrcasecmp(c, "bm") == 0 || kstrcasecmp(c, "bookmark") == 0 ||
        kstrcasecmp(c, "bookmarks") == 0)                        return cmd_bm(argc, argv);
    if (kstrcasecmp(c, "trace") == 0)                            return cmd_trace(argc, argv);
    if (kstrcasecmp(c, "reg") == 0 || kstrcasecmp(c, "regs") == 0) return cmd_reg(argc, argv);
    if (kstrcasecmp(c, "out") == 0 || kstrcasecmp(c, "stdout") == 0) return cmd_out(argc, argv);
    if (kstrcasecmp(c, "plug") == 0 || kstrcasecmp(c, "plugin") == 0) return cmd_plug(argc, argv);
    if (kstrcasecmp(c, "cmt") == 0 || kstrcasecmp(c, "comment") == 0) return cmd_comment(argc, argv);

    if (kstrcasecmp(c, "clear") == 0 || kstrcasecmp(c, "cls") == 0) {
        serial_puts(SERIAL_COM1, "\x1b[2J\x1b[H");
        ui_console_clear();
        return 0;
    }

    if (kstrcasecmp(c, "poweroff") == 0 || kstrcasecmp(c, "quit") == 0 ||
        kstrcasecmp(c, "exit") == 0) {
        kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                      "[NEXUS-RE] Halting Ring-0 kernel & powering off QEMU...\n");
        arch_qemu_shutdown();
        return 0;
    }

    // Fallback: Dispatch to any dynamically loaded .rpl plugin command!
    int plugin_rc = 0;
    if (plugin_try_dispatch_cmd(argc, argv, &plugin_rc)) {
        g_ui.dirty = true;
        return plugin_rc;
    }

    kprintf_color(COLOR_NEON_RED, ANSI_RED,
                  "[!] Unknown command '%s'. Type 'help' for command reference.\n", c);
    return 1;
}

void serial_print_prompt(const char *current_line) {
    char pbuf[64];
    ksnprintf(pbuf, sizeof(pbuf),
              "\r\x1b[2K\x1b[96mnexus:\x1b[92m0x%08llx\x1b[96m> \x1b[0m",
              (unsigned long long)g_ui.disasm_cursor);
    serial_puts(SERIAL_COM1, pbuf);
    if (current_line && current_line[0] != '\0') {
        serial_puts(SERIAL_COM1, current_line);
    }
}

void scroll_active_cursor(int direction) {
    if (g_ui.active_pane == UI_PANE_HEX) {
        if (direction > 0) {
            g_ui.hex_cursor += 80ULL;
        } else if (g_ui.hex_cursor >= 80ULL) {
            g_ui.hex_cursor -= 80ULL;
        }
        g_ui.dirty = true;
        return;
    }

    // Scroll disassembly cursor cleanly along instruction boundaries
    if (direction > 0) {
        uint64_t cur = g_ui.disasm_cursor;
        for (int i = 0; i < 12; ++i) {
            nexus_insn_t insn;
            int len = g_target.loaded ? re_disasm_one(cur, &insn) : 1;
            cur += (len > 0) ? (uint64_t)len : 1ULL;
        }
        g_ui.disasm_cursor = cur;
    } else {
        uint64_t target_back = (g_ui.disasm_cursor > 36ULL) ? (g_ui.disasm_cursor - 36ULL) : 0ULL;
        if (g_target.loaded && target_back < g_target.base_vaddr &&
            g_ui.disasm_cursor >= g_target.base_vaddr) {
            target_back = g_target.base_vaddr;
        }
        g_ui.disasm_cursor = target_back;
    }
    g_ui.dirty = true;
}

} // namespace

// ============================================================================
// Public Shell Lifecycle & Interactive Event Loop
// ============================================================================

EXTERN_C_BEGIN

void shell_init(void) {
    kmemset(g_history, 0, sizeof(g_history));
    g_history_count = 0;
    g_history_head  = 0;

    kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                  "[SHELL] NEXUS-RE v11.0 online (Ring-3 SIMD/TLS + Multi-Block C99 Slicer + COM2 NXIO + Page-Guard Hooks + Anti-Frida/Unidbg). Type 'help' or F1..F9.\n");
    ui_notify("NEXUS-RE v11.0 Ready");
}

int shell_execute_line(const char *cmdline) {
    if (!cmdline) {
        return 0;
    }

    while (*cmdline != '\0' && kisspace(*cmdline)) {
        ++cmdline;
    }
    if (*cmdline == '\0' || *cmdline == '#') {
        return 0;
    }

    char work[512];
    kstrncpy(work, cmdline, sizeof(work) - 1);
    work[sizeof(work) - 1] = '\0';

    int   last_rc  = 0;
    char *seg      = work;
    char  in_quote = '\0';

    for (char *p = work; ; ++p) {
        char ch = *p;
        if ((ch == '"' || ch == '\'') && (p == work || p[-1] != '\\')) {
            if (in_quote == '\0') {
                in_quote = ch;
            } else if (in_quote == ch) {
                in_quote = '\0';
            }
        }

        if ((ch == ';' && in_quote == '\0') || ch == '\0') {
            *p = '\0';
            char *trimmed = seg;
            while (*trimmed != '\0' && kisspace(*trimmed)) {
                ++trimmed;
            }
            if (*trimmed != '\0' && *trimmed != '#') {
                last_rc = execute_single_command(trimmed);
            }
            if (ch == '\0') {
                break;
            }
            seg = p + 1;
        }
    }

    g_ui.dirty = true;
    return last_rc;
}

void shell_run_loop(void) {
    char line_buf[SHELL_LINE_MAX];
    char draft_buf[SHELL_LINE_MAX];
    int  line_len = 0;
    int  hist_pos = 0;

    line_buf[0]  = '\0';
    draft_buf[0] = '\0';

    ui_render_hud(line_buf);
    serial_print_prompt(line_buf);

    for (;;) {
        int key = input_poll_key();
        if (key == KEY_NONE) {
            if (g_ui.dirty) {
                ui_render_hud(line_buf);
            }
            __asm__ volatile("pause");
            continue;
        }

        bool need_hud_redraw = false;

        if (key == '\n' || key == '\r') {
            serial_puts(SERIAL_COM1, "\r\n");
            if (line_len > 0) {
                char prompt_echo[SHELL_LINE_MAX + 32];
                ksnprintf(prompt_echo, sizeof(prompt_echo),
                          "nexus:0x%08llx> %s",
                          (unsigned long long)g_ui.disasm_cursor, line_buf);
                ui_console_append_line(prompt_echo, COLOR_NEON_CYAN);

                history_push(line_buf);
                shell_execute_line(line_buf);
            }
            line_len     = 0;
            line_buf[0]  = '\0';
            draft_buf[0] = '\0';
            hist_pos     = g_history_count;

            ui_render_hud(line_buf);
            serial_print_prompt(line_buf);
            continue;
        }

        if (key == '\b' || key == 0x7F) {
            if (line_len > 0) {
                line_buf[--line_len] = '\0';
                serial_puts(SERIAL_COM1, "\b \b");
                need_hud_redraw = true;
            }
        } else if (key == '\t') {
            g_ui.active_pane = (ui_pane_t)(((int)g_ui.active_pane + 1) % 4);
            g_ui.dirty       = true;
            need_hud_redraw  = true;
        } else if (key == KEY_PGUP) {
            scroll_active_cursor(-1);
            serial_print_prompt(line_buf);
            need_hud_redraw = true;
        } else if (key == KEY_PGDN) {
            scroll_active_cursor(1);
            serial_print_prompt(line_buf);
            need_hud_redraw = true;
        } else if (key == KEY_UP) {
            if (g_history_count > 0 && hist_pos > 0) {
                if (hist_pos == g_history_count) {
                    kstrcpy(draft_buf, line_buf);
                }
                hist_pos--;
                kstrncpy(line_buf, history_get(hist_pos), SHELL_LINE_MAX - 1);
                line_buf[SHELL_LINE_MAX - 1] = '\0';
                line_len = (int)kstrlen(line_buf);
                serial_print_prompt(line_buf);
                need_hud_redraw = true;
            }
        } else if (key == KEY_DOWN) {
            if (hist_pos < g_history_count) {
                hist_pos++;
                const char *src = (hist_pos == g_history_count) ? draft_buf : history_get(hist_pos);
                kstrncpy(line_buf, src, SHELL_LINE_MAX - 1);
                line_buf[SHELL_LINE_MAX - 1] = '\0';
                line_len = (int)kstrlen(line_buf);
                serial_print_prompt(line_buf);
                need_hud_redraw = true;
            }
        } else if (key == KEY_F1) {
            serial_puts(SERIAL_COM1, "\r\n");
            shell_execute_line("help");
            serial_print_prompt(line_buf);
            need_hud_redraw = true;
        } else if (key == KEY_F2) {
            serial_puts(SERIAL_COM1, "\r\n");
            if (g_target.loaded) {
                uint64_t cur = g_ui.disasm_cursor;
                if (sandbox_find_sw_bp(cur) != nullptr) {
                    sandbox_clear_sw_bp(cur);
                    ui_notify("F2: Cleared SW BP");
                    kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                                  "[F2] Cleared software BP @ 0x%08llx\n", (unsigned long long)cur);
                } else if (sandbox_set_sw_bp(cur)) {
                    ui_notify("F2: Set SW BP");
                    kprintf_color(COLOR_NEON_RED, ANSI_RED,
                                  "[F2] Armed software BP @ 0x%08llx\n", (unsigned long long)cur);
                }
            }
            serial_print_prompt(line_buf);
            need_hud_redraw = true;
        } else if (key == KEY_F3) {
            g_ui.show_cov_gutter = !g_ui.show_cov_gutter;
            ui_notify("Toggled Lighthouse Coverage Gutter");
            g_ui.dirty      = true;
            need_hud_redraw = true;
        } else if (key == KEY_F4) {
            if (!g_ui.right_mid_stack_view && !g_ui.right_mid_bookmarks_view) {
                g_ui.right_mid_stack_view     = true;
                g_ui.right_mid_bookmarks_view = false;
                ui_notify("Switched Pane 3 -> Telescoping Stack (F4)");
            } else if (g_ui.right_mid_stack_view) {
                g_ui.right_mid_stack_view     = false;
                g_ui.right_mid_bookmarks_view = true;
                ui_notify("Switched Pane 3 -> Bookmarks & Coverage (F4)");
            } else {
                g_ui.right_mid_stack_view     = false;
                g_ui.right_mid_bookmarks_view = false;
                ui_notify("Switched Pane 3 -> Memory & Entropy (F4)");
            }
            g_ui.dirty      = true;
            need_hud_redraw = true;
        } else if (key == KEY_F5) {
            serial_puts(SERIAL_COM1, "\r\n");
            if (g_sandbox.state == SANDBOX_PAUSED_BP || g_sandbox.state == SANDBOX_PAUSED_STEP) {
                shell_execute_line("cont");
            } else {
                shell_execute_line("run");
            }
            serial_print_prompt(line_buf);
            need_hud_redraw = true;
        } else if (key == KEY_F6) {
            if (g_ui.left_pane_mode == 0U && g_ui.left_pane_decompiler) {
                g_ui.left_pane_mode = 2U;
            }
            g_ui.left_pane_mode       = (uint8_t)((g_ui.left_pane_mode + 1U) % 3U);
            g_ui.left_pane_decompiler = (g_ui.left_pane_mode == 2U);
            ui_notify((g_ui.left_pane_mode == 0U)
                      ? "Pane 1: Disassembly"
                      : ((g_ui.left_pane_mode == 1U)
                         ? "Pane 1: NXIR SSA Microcode (O2)"
                         : "Pane 1: Hex-Lift v7.0 Pseudo-C"));
            g_ui.dirty      = true;
            need_hud_redraw = true;
        } else if (key == KEY_F7) {
            serial_puts(SERIAL_COM1, "\r\n");
            shell_execute_line("step 1");
            serial_print_prompt(line_buf);
            need_hud_redraw = true;
        } else if (key == KEY_F8) {
            serial_puts(SERIAL_COM1, "\r\n");
            shell_execute_line("trace 10");
            serial_print_prompt(line_buf);
            need_hud_redraw = true;
        } else if (key == KEY_F9) {
            serial_puts(SERIAL_COM1, "\r\n");
            if (shell_execute_line("rstep 1") == 0) {
                ui_set_cursor(g_sandbox.regs.rip);
                ui_notify("TTD Reverse-Stepped -1 insn");
            }
            g_ui.dirty      = true;
            serial_print_prompt(line_buf);
            need_hud_redraw = true;
        } else if (key >= 0x20 && key <= 0x7E) {
            if (line_len + 1 < SHELL_LINE_MAX) {
                line_buf[line_len++] = (char)key;
                line_buf[line_len]   = '\0';
                serial_putc(SERIAL_COM1, (char)key);
                need_hud_redraw = true;
            }
        }

        if (need_hud_redraw || g_ui.dirty) {
            ui_render_hud(line_buf);
        }
    }
}

EXTERN_C_END
