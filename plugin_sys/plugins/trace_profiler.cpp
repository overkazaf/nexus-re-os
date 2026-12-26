/*
 * NEXUS-RE OS v6.0 ZENITH // Ring-0 Dynamic Plugin: trace_profiler.rpl
 * Differential Instruction Trace Recorder & Micro-Architectural Mix Profiler
 *
 * Commands:
 *   itrace [steps] [arg] - Hardware Ring-3 single-step differential trace
 *                          showing ONLY registers mutated on each instruction
 *   imix [func_or_addr]  - Static micro-architectural instruction mix profiler
 *                          with integer permille (XX.X%) colorized histograms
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

// nexus_section_info_t::flags bit 2 = executable section
constexpr uint32_t SEC_FLAG_EXEC     = 0x4U;

constexpr uint32_t DEFAULT_ITRACE_N  = 16U;
constexpr uint32_t MIN_ITRACE_N      = 1U;
constexpr uint32_t MAX_ITRACE_N      = 64U;

constexpr uint32_t MAX_FUNC_SCAN_INS = 512U;
constexpr uint32_t MAX_BIN_SCAN_INS  = 65536U;
constexpr uint32_t HIST_BAR_WIDTH    = 28U;

// Sandbox states from kernel sandbox_state_t
constexpr int SB_STATE_IDLE        = 0;
constexpr int SB_STATE_PAUSED_BP   = 2;
constexpr int SB_STATE_PAUSED_STEP = 3;
constexpr int SB_STATE_EXITED      = 4;
constexpr int SB_STATE_FAULTED     = 5;

const nexus_api_t *g_api = nullptr;
int g_plugin_id = 0;

// ============================================================================
// Freestanding Pure-Integer Memory & String Helpers (Zero implicit libc calls)
// ============================================================================

void tp_zero(void *dst, size_t n) {
    uint8_t *p = static_cast<uint8_t *>(dst);
    for (size_t i = 0; i < n; ++i) {
        p[i] = 0;
        __asm__ volatile("" ::: "memory");
    }
}

void tp_copy(void *dst, const void *src, size_t n) {
    uint8_t *d = static_cast<uint8_t *>(dst);
    const uint8_t *s = static_cast<const uint8_t *>(src);
    for (size_t i = 0; i < n; ++i) {
        d[i] = s[i];
        __asm__ volatile("" ::: "memory");
    }
}

size_t tp_strlen(const char *s) {
    if (!s) return 0;
    size_t n = 0;
    while (s[n] != '\0') ++n;
    return n;
}


char tp_tolower(char c) {
    if (c >= 'A' && c <= 'Z') return static_cast<char>(c + ('a' - 'A'));
    return c;
}

bool tp_streq(const char *a, const char *b) {
    if (!a || !b) return false;
    size_t i = 0;
    while (a[i] != '\0' && b[i] != '\0') {
        if (a[i] != b[i]) return false;
        ++i;
    }
    return a[i] == b[i];
}

bool tp_streq_ci(const char *a, const char *b) {
    if (!a || !b) return false;
    size_t i = 0;
    while (a[i] != '\0' && b[i] != '\0') {
        if (tp_tolower(a[i]) != tp_tolower(b[i])) return false;
        ++i;
    }
    return a[i] == b[i];
}

bool tp_starts_with_ci(const char *s, const char *prefix) {
    if (!s || !prefix) return false;
    size_t i = 0;
    while (prefix[i] != '\0') {
        if (tp_tolower(s[i]) != tp_tolower(prefix[i])) return false;
        ++i;
    }
    return true;
}

bool tp_has_char(const char *s, char ch) {
    if (!s) return false;
    for (size_t i = 0; s[i] != '\0'; ++i) {
        if (s[i] == ch) return true;
    }
    return false;
}

bool tp_parse_uint32_dec(const char *s, uint32_t *out) {
    if (!s || s[0] == '\0') return false;
    uint64_t v = 0ULL;
    for (size_t i = 0; s[i] != '\0'; ++i) {
        if (s[i] < '0' || s[i] > '9') return false;
        v = v * 10ULL + static_cast<uint64_t>(s[i] - '0');
        if (v > 0xFFFFFFFFULL) v = 0xFFFFFFFFULL;
    }
    *out = static_cast<uint32_t>(v);
    return true;
}

int tp_hex_digit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

bool tp_parse_u64(const char *s, uint64_t *out) {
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
        if (!is_hex && tp_strlen(s) >= 7 && s[0] == '0') {
            is_hex = true;
        }
    }
    if (s[i] == '\0') return false;
    uint64_t v = 0ULL;
    for (; s[i] != '\0'; ++i) {
        if (is_hex) {
            const int d = tp_hex_digit(s[i]);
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

bool resolve_target_addr(const char *expr, uint64_t *out_addr) {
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
        uint64_t base = 0ULL;
        uint64_t off  = 0ULL;
        if (g_api->find_symbol(sym_part, &base) &&
            tp_parse_u64(expr + plus_idx + 1, &off)) {
            *out_addr = base + off;
            return true;
        }
    }
    return tp_parse_u64(expr, out_addr);
}

struct LineBuilder {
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

    void put_hex_compact(uint64_t v) {
        static const char HX[] = "0123456789abcdef";
        puts("0x");
        if (v == 0ULL) {
            putc('0');
            return;
        }
        char rev[16];
        int n = 0;
        while (v != 0ULL && n < 16) {
            rev[n++] = HX[v & 0xFULL];
            v >>= 4U;
        }
        while (n > 0) putc(rev[--n]);
    }

    void pad_to(size_t col, char fill = ' ') {
        while (len < col && len + 1 < cap) {
            buf[len++] = fill;
        }
        buf[len] = '\0';
    }
};

// ============================================================================
// Command 1: `itrace [steps] [arg]` — Differential Instruction Trace Recorder
// ============================================================================

struct GprField {
    const char *name;
    uint64_t (*read)(const nexus_regs_t &r);
};

uint64_t rd_rax(const nexus_regs_t &r) { return r.rax; }
uint64_t rd_rbx(const nexus_regs_t &r) { return r.rbx; }
uint64_t rd_rcx(const nexus_regs_t &r) { return r.rcx; }
uint64_t rd_rdx(const nexus_regs_t &r) { return r.rdx; }
uint64_t rd_rsi(const nexus_regs_t &r) { return r.rsi; }
uint64_t rd_rdi(const nexus_regs_t &r) { return r.rdi; }
uint64_t rd_rbp(const nexus_regs_t &r) { return r.rbp; }
uint64_t rd_rsp(const nexus_regs_t &r) { return r.rsp; }
uint64_t rd_r8 (const nexus_regs_t &r) { return r.r8;  }
uint64_t rd_r9 (const nexus_regs_t &r) { return r.r9;  }
uint64_t rd_r10(const nexus_regs_t &r) { return r.r10; }
uint64_t rd_r11(const nexus_regs_t &r) { return r.r11; }
uint64_t rd_r12(const nexus_regs_t &r) { return r.r12; }
uint64_t rd_r13(const nexus_regs_t &r) { return r.r13; }
uint64_t rd_r14(const nexus_regs_t &r) { return r.r14; }
uint64_t rd_r15(const nexus_regs_t &r) { return r.r15; }

const GprField kGprTable[16] = {
    { "RAX", &rd_rax }, { "RBX", &rd_rbx }, { "RCX", &rd_rcx }, { "RDX", &rd_rdx },
    { "RSI", &rd_rsi }, { "RDI", &rd_rdi }, { "RBP", &rd_rbp }, { "RSP", &rd_rsp },
    { "R8",  &rd_r8  }, { "R9",  &rd_r9  }, { "R10", &rd_r10 }, { "R11", &rd_r11 },
    { "R12", &rd_r12 }, { "R13", &rd_r13 }, { "R14", &rd_r14 }, { "R15", &rd_r15 }
};

void format_reg_deltas(const nexus_regs_t &prev, const nexus_regs_t &cur,
                       char *out_buf, size_t out_cap, uint32_t *out_changed_gprs) {
    LineBuilder lb;
    lb.init(out_buf, out_cap);

    uint32_t gpr_changes = 0U;
    for (size_t i = 0; i < 16U; ++i) {
        const uint64_t pv = kGprTable[i].read(prev);
        const uint64_t cv = kGprTable[i].read(cur);
        if (pv != cv) {
            if (gpr_changes > 0U) lb.putc(' ');
            lb.puts(kGprTable[i].name);
            lb.putc('=');
            lb.put_hex_compact(cv);
            ++gpr_changes;
        }
    }

    // Mask out non-architectural trap/resume flags (TF=0x100, RF=0x10000) when comparing RFLAGS
    constexpr uint64_t STATUS_FLAGS_MASK = 0x0CD5ULL; // CF, PF, AF, ZF, SF, DF, OF
    const uint64_t p_fl = prev.rflags & STATUS_FLAGS_MASK;
    const uint64_t c_fl = cur.rflags  & STATUS_FLAGS_MASK;

    if (gpr_changes == 0U) {
        if (p_fl != c_fl) {
            lb.puts("RFLAGS=");
            lb.put_hex_compact(cur.rflags & ~0x10100ULL);
            lb.puts(" [");
            bool any_f = false;
            if (c_fl & (1ULL << 6))  { lb.puts("ZF"); any_f = true; }
            if (c_fl & (1ULL << 0))  { if (any_f) lb.putc(' '); lb.puts("CF"); any_f = true; }
            if (c_fl & (1ULL << 7))  { if (any_f) lb.putc(' '); lb.puts("SF"); any_f = true; }
            if (c_fl & (1ULL << 11)) { if (any_f) lb.putc(' '); lb.puts("OF"); any_f = true; }
            if (!any_f) lb.puts("CLR");
            lb.putc(']');
        } else {
            lb.puts("RIP=");
            lb.put_hex_compact(cur.rip);
        }
    }

    *out_changed_gprs = gpr_changes;
}

bool target_is_native_x86_64() {
    if (!g_api || !g_api->has_target()) return false;
    size_t sz = 0;
    const uint8_t *raw = g_api->raw_image(&sz);
    if (!raw || sz < 20U) return true;
    if (raw[0] == 'M' && raw[1] == 'Z') return true;
    if (raw[0] == 0x7FU && raw[1] == 'E' && raw[2] == 'L' && raw[3] == 'F') {
        const uint16_t mach = static_cast<uint16_t>(raw[18]) |
                              (static_cast<uint16_t>(raw[19]) << 8U);
        return mach == 62U;
    }
    return true;
}

int cmd_itrace(int argc, char **argv) {
    if (!g_api || !g_api->has_target()) {
        if (g_api) {
            g_api->printf_color(COL_RED, ANSI_RED,
                "[itrace] No target binary loaded. Use 'open samples/<binary>' first.\n");
        }
        return -1;
    }

    if (!target_is_native_x86_64()) {
        g_api->printf_color(COL_AMBER, ANSI_AMBER,
            "[itrace] Target is non-x86_64; use 'xtrace' for cross-architecture ARM64/RISC-V tracing.\n");
        return -1;
    }

    uint32_t steps = DEFAULT_ITRACE_N;
    const char *arg_str = nullptr;

    if (argc >= 2) {
        uint32_t parsed = 0U;
        if (tp_parse_uint32_dec(argv[1], &parsed)) {
            steps = parsed;
            if (argc >= 3) {
                arg_str = argv[2];
            }
        } else {
            arg_str = argv[1];
        }
    }

    if (steps < MIN_ITRACE_N) steps = MIN_ITRACE_N;
    if (steps > MAX_ITRACE_N) steps = MAX_ITRACE_N;

    nexus_regs_t prev_regs;
    tp_zero(&prev_regs, sizeof(prev_regs));
    const int init_state = g_api->sandbox_state();
    const bool has_regs  = g_api->sandbox_get_regs(&prev_regs);

    const bool need_reset =
        (arg_str != nullptr) ||
        (init_state == SB_STATE_IDLE) ||
        (init_state == SB_STATE_EXITED) ||
        (init_state == SB_STATE_FAULTED) ||
        (!has_regs || prev_regs.rip == 0ULL);

    if (need_reset) {
        if (!g_api->sandbox_reset(arg_str ? arg_str : "")) {
            g_api->printf_color(COL_RED, ANSI_RED,
                "[itrace] Failed to initialize Ring-3 target sandbox.\n");
            return -1;
        }
        tp_zero(&prev_regs, sizeof(prev_regs));
        g_api->sandbox_get_regs(&prev_regs);
    }

    g_api->printf_color(COL_CYAN, ANSI_CYAN,
        "=== [ TRACE_PROFILER v6.0 // Differential Hardware Single-Step Execution Trace ] ===\n");
    g_api->printf_color(COL_PRIMARY, ANSI_WHITE,
        "  Target: %s | Step Budget: %u | Mode: %s | Start RIP: 0x%08llx\n",
        g_api->target_name(),
        steps,
        need_reset ? (arg_str ? "RESET+ARG" : "FRESH_RESET")
                   : ((init_state == SB_STATE_PAUSED_BP || init_state == SB_STATE_PAUSED_STEP) ? "RESUME" : "LIVE"),
        static_cast<unsigned long long>(prev_regs.rip));
    g_api->printf_color(COL_DIM, ANSI_DIM,
        "  STEP  RIP         SYMBOL+OFFSET         DISASSEMBLY                    REGISTER DELTAS\n"
        "  ----------------------------------------------------------------------------------------------------\n");

    uint32_t executed      = 0U;
    uint32_t total_mutated = 0U;

    for (uint32_t s = 1U; s <= steps; ++s) {
        const int pre_state = g_api->sandbox_state();
        if (pre_state == SB_STATE_EXITED || pre_state == SB_STATE_FAULTED) {
            break;
        }

        const uint64_t exec_rip = prev_regs.rip;
        nexus_insn_t insn;
        tp_zero(&insn, sizeof(insn));
        const int dlen = g_api->disasm_one(exec_rip, &insn);

        char sym_buf[32];
        tp_zero(sym_buf, sizeof(sym_buf));
        uint64_t sym_delta = 0ULL;
        const bool has_sym = g_api->symbol_at(exec_rip, sym_buf, sizeof(sym_buf), &sym_delta) &&
                             sym_buf[0] != '\0';

        char loc_col[28];
        LineBuilder loc_lb;
        loc_lb.init(loc_col, sizeof(loc_col));
        loc_lb.putc('<');
        if (has_sym) {
            for (size_t k = 0; sym_buf[k] != '\0' && k < 15U; ++k) {
                loc_lb.putc(sym_buf[k]);
            }
            loc_lb.putc('+');
            loc_lb.put_hex_compact(sym_delta);
        } else {
            loc_lb.puts("nosym");
        }
        loc_lb.putc('>');
        loc_lb.pad_to(21U);

        char dis_col[36];
        LineBuilder dis_lb;
        dis_lb.init(dis_col, sizeof(dis_col));
        if (dlen > 0 && insn.mnemonic[0] != '\0') {
            dis_lb.puts(insn.mnemonic);
            if (insn.operands[0] != '\0') {
                dis_lb.putc(' ');
                dis_lb.puts(insn.operands);
            }
        } else {
            dis_lb.puts("db ?");
        }
        dis_lb.pad_to(30U);

        if (!g_api->sandbox_step_n(1U)) {
            g_api->printf_color(COL_AMBER, ANSI_AMBER,
                "  [itrace] Hardware single-step halted at 0x%08llx.\n",
                static_cast<unsigned long long>(exec_rip));
            break;
        }

        nexus_regs_t cur_regs;
        tp_zero(&cur_regs, sizeof(cur_regs));
        g_api->sandbox_get_regs(&cur_regs);

        char delta_str[192];
        uint32_t changed_gprs = 0U;
        format_reg_deltas(prev_regs, cur_regs, delta_str, sizeof(delta_str), &changed_gprs);
        total_mutated += changed_gprs;
        ++executed;

        uint32_t row_col = COL_PRIMARY;
        const char *row_ansi = ANSI_WHITE;
        if (insn.is_call || insn.is_ret) {
            row_col  = COL_CYAN;
            row_ansi = ANSI_CYAN;
        } else if (insn.is_branch || insn.is_cond_branch) {
            row_col  = COL_AMBER;
            row_ansi = ANSI_AMBER;
        } else if (insn.is_trap_or_priv) {
            row_col  = COL_MAGENTA;
            row_ansi = ANSI_MAGENTA;
        } else if (changed_gprs > 0U) {
            row_col  = COL_GREEN;
            row_ansi = ANSI_GREEN;
        }

        g_api->printf_color(row_col, row_ansi,
            "  #%02u   0x%08llx  %s %s | DELTA: %s\n",
            s,
            static_cast<unsigned long long>(exec_rip),
            loc_col,
            dis_col,
            delta_str);

        tp_copy(&prev_regs, &cur_regs, sizeof(nexus_regs_t));

        const int post_state = g_api->sandbox_state();
        if (post_state == SB_STATE_EXITED) {
            g_api->printf_color(COL_GREEN, ANSI_GREEN,
                "  [itrace] Target exited cleanly (exit_code=%d) after %u step(s).\n",
                g_api->sandbox_exit_code(), executed);
            break;
        }
        if (post_state == SB_STATE_FAULTED) {
            g_api->printf_color(COL_RED, ANSI_RED,
                "  [itrace] Target faulted in Ring-3 sandbox after %u step(s).\n",
                executed);
            break;
        }
    }

    g_api->printf_color(COL_DIM, ANSI_DIM,
        "  Summary: %u instruction(s) single-stepped | %u GPR write delta(s) observed | Next RIP: 0x%08llx\n",
        executed, total_mutated, static_cast<unsigned long long>(prev_regs.rip));
    g_api->ui_notify("trace_profiler: differential itrace complete");
    return 0;
}

// ============================================================================
// Command 2: `imix [func_or_addr]` — Micro-Architectural Instruction Mix Profiler
// ============================================================================

enum ImixClass : uint8_t {
    IMIX_ALU_BITWISE = 0,
    IMIX_MEM_STACK   = 1,
    IMIX_BRANCH      = 2,
    IMIX_CALL_RET    = 3,
    IMIX_SYS_PRIV    = 4,
    IMIX_COUNT       = 5
};

const char *const kImixNames[IMIX_COUNT] = {
    "ALU / Bitwise",
    "Memory / Stack",
    "Control-Flow Branch",
    "Call / Return",
    "System / Privileged"
};

const uint32_t kImixColors[IMIX_COUNT] = {
    COL_GREEN,
    COL_CYAN,
    COL_AMBER,
    COL_MAGENTA,
    COL_RED
};

const char *const kImixAnsi[IMIX_COUNT] = {
    ANSI_GREEN,
    ANSI_CYAN,
    ANSI_AMBER,
    ANSI_MAGENTA,
    ANSI_RED
};

bool is_sys_or_priv_mnemonic(const char *m) {
    static const char *const kSysList[] = {
        "int", "int3", "into", "syscall", "sysret", "sysenter", "sysexit",
        "svc", "hvc", "smc", "ecall", "ebreak", "mret", "sret", "wfi",
        "hlt", "cli", "sti", "in", "out", "ins", "outs", "rdtsc", "rdtscp",
        "cpuid", "rdmsr", "wrmsr", "ud2", "endbr64", "endbr32", "mfence",
        "lfence", "sfence", "invlpg", "lgdt", "lidt", "ltr", "iret", "iretq"
    };
    for (size_t i = 0; i < sizeof(kSysList) / sizeof(kSysList[0]); ++i) {
        if (tp_streq_ci(m, kSysList[i])) return true;
    }
    if (tp_starts_with_ci(m, "csr")) return true; // RISC-V CSR ops
    if (tp_starts_with_ci(m, "mrs") || tp_starts_with_ci(m, "msr")) return true; // ARM64 sysreg
    return false;
}

bool is_mem_or_stack_mnemonic(const char *m) {
    static const char *const kStackMem[] = {
        "push", "pushf", "pushfq", "pop", "popf", "popfq", "leave", "enter",
        "stp", "ldp", "ldur", "stur", "ldr", "ldrb", "ldrh", "ldrsb", "ldrsh", "ldrsw",
        "str", "strb", "strh", "ld", "lw", "lh", "lb", "lbu", "lhu", "lwu",
        "sd", "sw", "sh", "sb", "c.ld", "c.lw", "c.ldsp", "c.lwsp", "c.sd", "c.sw",
        "c.sdsp", "c.swsp", "movs", "movsb", "movsw", "movsd", "movsq",
        "stos", "stosb", "stosw", "stosd", "stosq", "lods", "lodsb", "lodsq",
        "scas", "scasb", "cmps", "cmpsb", "xlat"
    };
    for (size_t i = 0; i < sizeof(kStackMem) / sizeof(kStackMem[0]); ++i) {
        if (tp_streq_ci(m, kStackMem[i])) return true;
    }
    return false;
}

ImixClass classify_instruction(const nexus_insn_t &ins) {
    const char *m = ins.mnemonic;

    // 1. System / Privileged / CET / Trap instructions
    if (ins.is_trap_or_priv || is_sys_or_priv_mnemonic(m)) {
        return IMIX_SYS_PRIV;
    }

    // 2. Call / Return
    if (ins.is_call || ins.is_ret ||
        tp_streq_ci(m, "call") || tp_streq_ci(m, "ret") || tp_streq_ci(m, "retq") ||
        tp_streq_ci(m, "bl")   || tp_streq_ci(m, "blr") || tp_streq_ci(m, "c.jr") ||
        tp_streq_ci(m, "c.jalr")) {
        return IMIX_CALL_RET;
    }

    // 3. Control-Flow Branch (conditional & unconditional jumps)
    if (ins.is_branch || ins.is_cond_branch ||
        tp_starts_with_ci(m, "j") || tp_starts_with_ci(m, "b.") ||
        tp_streq_ci(m, "cbz") || tp_streq_ci(m, "cbnz") ||
        tp_streq_ci(m, "tbz") || tp_streq_ci(m, "tbnz") ||
        tp_starts_with_ci(m, "loop")) {
        return IMIX_BRANCH;
    }

    // 4. Memory / Stack (explicit stack/load/store mnemonics, or `[mem]` operands excluding LEA/NOP)
    if (is_mem_or_stack_mnemonic(m)) {
        return IMIX_MEM_STACK;
    }
    if (!tp_starts_with_ci(m, "lea") && !tp_starts_with_ci(m, "nop")) {
        if (tp_has_char(ins.operands, '[')) {
            return IMIX_MEM_STACK;
        }
    }

    // 5. ALU / Bitwise / Register Data-Processing
    return IMIX_ALU_BITWISE;
}

void profile_range(uint64_t start_pc, uint64_t end_pc, uint32_t max_insns,
                   bool stop_at_func_end, const char *base_sym,
                   uint32_t counts[IMIX_COUNT], uint32_t *io_total_insns,
                   uint64_t *io_total_bytes, uint64_t *out_last_end_pc) {
    uint64_t pc = start_pc;
    uint64_t max_fwd_branch = start_pc;

    while ((end_pc == 0ULL || pc < end_pc) && *io_total_insns < max_insns) {
        if (stop_at_func_end && pc > start_pc && base_sym && base_sym[0] != '\0') {
            char cur_sym[48];
            uint64_t delta = 0ULL;
            if (g_api->symbol_at(pc, cur_sym, sizeof(cur_sym), &delta) &&
                delta == 0ULL && cur_sym[0] != '\0' && !tp_streq(cur_sym, base_sym)) {
                break;
            }
        }

        nexus_insn_t ins;
        tp_zero(&ins, sizeof(ins));
        const int len = g_api->disasm_one(pc, &ins);
        if (len <= 0) {
            if (stop_at_func_end) break;
            pc += 1ULL;
            continue;
        }

        const ImixClass cls = classify_instruction(ins);
        counts[cls]++;
        (*io_total_insns)++;
        (*io_total_bytes) += static_cast<uint64_t>(len);
        *out_last_end_pc = pc + static_cast<uint64_t>(len);

        if (stop_at_func_end) {
            if ((ins.is_branch || ins.is_cond_branch) && !ins.is_call &&
                ins.has_target && ins.target_addr > max_fwd_branch &&
                ins.target_addr < start_pc + 4096ULL) {
                max_fwd_branch = ins.target_addr;
            }
            if (ins.is_ret && pc >= max_fwd_branch) {
                // If stripped (no symbol table), stop after terminal return past all local forward branches
                if (!base_sym || base_sym[0] == '\0') {
                    break;
                }
            }
            // Stop on infinite self-loop (`1: jmp 1b` after `sys_exit`)
            if (ins.is_branch && !ins.is_cond_branch && ins.has_target &&
                ins.target_addr == pc && pc >= max_fwd_branch) {
                break;
            }
        }

        pc += static_cast<uint64_t>(len);
    }
}

int cmd_imix(int argc, char **argv) {
    if (!g_api || !g_api->has_target()) {
        if (g_api) {
            g_api->printf_color(COL_RED, ANSI_RED,
                "[imix] No target binary loaded. Use 'open samples/<binary>' first.\n");
        }
        return -1;
    }

    uint32_t counts[IMIX_COUNT] = { 0U, 0U, 0U, 0U, 0U };
    uint32_t total_insns = 0U;
    uint64_t total_bytes = 0ULL;
    uint32_t exec_secs   = 0U;

    char scope_desc[96];
    tp_zero(scope_desc, sizeof(scope_desc));

    if (argc >= 2) {
        uint64_t func_addr = 0ULL;
        if (!resolve_target_addr(argv[1], &func_addr)) {
            g_api->printf_color(COL_RED, ANSI_RED,
                "[imix] Could not resolve function or address '%s'.\n", argv[1]);
            return -1;
        }

        char base_sym[48];
        tp_zero(base_sym, sizeof(base_sym));
        uint64_t delta = 0ULL;
        if (!g_api->symbol_at(func_addr, base_sym, sizeof(base_sym), &delta) || delta != 0ULL) {
            base_sym[0] = '\0';
        }

        // Bound scan to containing section if found
        uint64_t sec_limit = 0ULL;
        const int nsec = g_api->section_count();
        for (int i = 0; i < nsec; ++i) {
            nexus_section_info_t sec;
            if (g_api->section_get(i, &sec) &&
                func_addr >= sec.vaddr && func_addr < sec.vaddr + sec.size) {
                sec_limit = sec.vaddr + sec.size;
                break;
            }
        }

        uint64_t end_pc = func_addr;
        profile_range(func_addr, sec_limit, MAX_FUNC_SCAN_INS, true,
                      base_sym[0] ? base_sym : nullptr,
                      counts, &total_insns, &total_bytes, &end_pc);
        exec_secs = 1U;

        LineBuilder slb;
        slb.init(scope_desc, sizeof(scope_desc));
        slb.puts("Function ");
        slb.puts(base_sym[0] ? base_sym : argv[1]);
        slb.puts(" [");
        slb.put_hex_compact(func_addr);
        slb.puts("..");
        slb.put_hex_compact(end_pc);
        slb.putc(')');
    } else {
        const int nsec = g_api->section_count();
        uint64_t last_end = 0ULL;
        for (int i = 0; i < nsec; ++i) {
            nexus_section_info_t sec;
            if (!g_api->section_get(i, &sec)) continue;
            if ((sec.flags & SEC_FLAG_EXEC) == 0U || sec.size == 0ULL) continue;
            ++exec_secs;
            profile_range(sec.vaddr, sec.vaddr + sec.size, MAX_BIN_SCAN_INS, false,
                          nullptr, counts, &total_insns, &total_bytes, &last_end);
        }

        // Fallback if binary has no section headers (raw/unusual image)
        if (exec_secs == 0U && g_api->target_entry() != 0ULL) {
            const uint64_t entry = g_api->target_entry();
            const size_t tsz = g_api->target_size();
            const uint64_t span = (tsz > 0U && tsz < 4096U) ? static_cast<uint64_t>(tsz) : 1024ULL;
            profile_range(entry, entry + span, MAX_FUNC_SCAN_INS, false,
                          nullptr, counts, &total_insns, &total_bytes, &last_end);
            exec_secs = 1U;
        }

        LineBuilder slb;
        slb.init(scope_desc, sizeof(scope_desc));
        slb.puts("All Executable Sections (");
        char num_b[12];
        LineBuilder nlb;
        nlb.init(num_b, sizeof(num_b));
        uint32_t tmp = exec_secs;
        if (tmp == 0U) {
            slb.putc('0');
        } else {
            char rev[12];
            int rn = 0;
            while (tmp > 0U) { rev[rn++] = static_cast<char>('0' + (tmp % 10U)); tmp /= 10U; }
            while (rn > 0) slb.putc(rev[--rn]);
        }
        slb.puts(" R-X section(s))");
    }

    if (total_insns == 0U) {
        g_api->printf_color(COL_AMBER, ANSI_AMBER,
            "[imix] Zero executable instructions decoded in requested scope.\n");
        return 1;
    }

    // Pure integer tenths-of-byte average instruction density: (bytes * 10 + insns / 2) / insns
    const uint32_t avg_len_tenths = static_cast<uint32_t>(
        (total_bytes * 10ULL + static_cast<uint64_t>(total_insns / 2U)) /
        static_cast<uint64_t>(total_insns));

    g_api->printf_color(COL_CYAN, ANSI_CYAN,
        "=== [ TRACE_PROFILER v6.0 // Micro-Architectural Instruction Mix Histogram ] ===\n");
    g_api->printf_color(COL_PRIMARY, ANSI_WHITE,
        "  Target: %s | Scope: %s\n", g_api->target_name(), scope_desc);
    g_api->printf_color(COL_PRIMARY, ANSI_WHITE,
        "  Decoded Instructions: %u | Code Footprint: %llu B | Avg Density: %u.%u B/insn\n",
        total_insns,
        static_cast<unsigned long long>(total_bytes),
        avg_len_tenths / 10U,
        avg_len_tenths % 10U);
    g_api->printf_color(COL_DIM, ANSI_DIM,
        "  MICRO-ARCH CLASS        COUNT    SHARE     PERMILLE DISTRIBUTION BAR\n"
        "  ----------------------------------------------------------------------------\n");

    uint32_t dom_cls = 0U;
    for (uint32_t c = 0U; c < IMIX_COUNT; ++c) {
        if (counts[c] > counts[dom_cls]) {
            dom_cls = c;
        }
        const uint32_t cnt = counts[c];
        // Integer permille (0..1000 -> 0.0%..100.0%) with half-up rounding, zero FPU/SSE
        uint32_t permille = static_cast<uint32_t>(
            (static_cast<uint64_t>(cnt) * 1000ULL + static_cast<uint64_t>(total_insns / 2U)) /
            static_cast<uint64_t>(total_insns));
        if (permille > 1000U) permille = 1000U;

        uint32_t filled = (permille * HIST_BAR_WIDTH + 500U) / 1000U;
        if (cnt > 0U && filled == 0U) filled = 1U;
        if (filled > HIST_BAR_WIDTH) filled = HIST_BAR_WIDTH;

        char bar[HIST_BAR_WIDTH + 4U];
        size_t bp = 0U;
        bar[bp++] = '[';
        for (uint32_t b = 0U; b < HIST_BAR_WIDTH; ++b) {
            bar[bp++] = (b < filled) ? '#' : '.';
        }
        bar[bp++] = ']';
        bar[bp]   = '\0';

        g_api->printf_color(kImixColors[c], kImixAnsi[c],
            "  %-21s  %6u   %3u.%u%%    %s (%4u/1000)\n",
            kImixNames[c],
            cnt,
            permille / 10U,
            permille % 10U,
            bar,
            permille);
    }

    // Integer branch density permille = (branch + call_ret) * 1000 / total_insns
    const uint32_t cf_total = counts[IMIX_BRANCH] + counts[IMIX_CALL_RET];
    const uint32_t cf_perm  = static_cast<uint32_t>(
        (static_cast<uint64_t>(cf_total) * 1000ULL + static_cast<uint64_t>(total_insns / 2U)) /
        static_cast<uint64_t>(total_insns));

    g_api->printf_color(COL_DIM, ANSI_DIM,
        "  ----------------------------------------------------------------------------\n");
    g_api->printf_color(COL_PRIMARY, ANSI_WHITE,
        "  Dominant Pipeline Class: %s | Control-Flow Transfer Density: %u.%u%%\n",
        kImixNames[dom_cls],
        cf_perm / 10U,
        cf_perm % 10U);

    g_api->ui_notify("trace_profiler: micro-architectural imix complete");
    return 0;
}

int on_load(int plugin_id, const nexus_api_t *api) {
    if (!api || api->abi_version != NEXUS_PLUGIN_ABI_VERSION) {
        return -1;
    }
    g_plugin_id = plugin_id;
    g_api       = api;

    api->register_cmd(
        plugin_id,
        "itrace",
        "itrace [steps] [arg]",
        "Single-step differential execution trace showing mutated CPU registers",
        &cmd_itrace);

    api->register_cmd(
        plugin_id,
        "imix",
        "imix [func_or_addr]",
        "Micro-architectural instruction mix profiler with XX.X% permille bars",
        &cmd_imix);

    return 0;
}

void on_unload(int plugin_id) {
    (void)plugin_id;
    g_api = nullptr;
}

} // namespace

NEXUS_DECLARE_PLUGIN(
    "trace_profiler",
    "6.0.0",
    "NEXUS Dynamic Telemetry Lab",
    "Differential Instruction Trace Recorder & Micro-Architectural Mix Profiler",
    &on_load,
    &on_unload
);
