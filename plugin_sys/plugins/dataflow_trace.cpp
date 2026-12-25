#include <nexus_plugin.h>

namespace {

const nexus_api_t *g_api = nullptr;
int  g_plugin_id = 0;
bool g_tracing_active = false;

// Educational Dynamic Data-Flow Lineage Tracker:
// Tracks how up to 64 input bytes (bitmask 1ULL << i) propagate across CPU
// registers (RAX..R15) and memory locations during single-stepped execution.
struct MemTagCell {
    bool     used;
    uint64_t addr;
    uint64_t mask;
};

struct FlowEvent {
    uint64_t rip;
    uint64_t mask;
    char     reg_or_op[24];
    char     disasm[48];
};

constexpr int kMaxMemCells = 256;
constexpr int kMaxEvents   = 48;

uint64_t   g_reg_mask[16];
MemTagCell g_mem_cells[kMaxMemCells];
FlowEvent  g_events[kMaxEvents];
int        g_event_count    = 0;
uint32_t   g_insns_observed = 0;
uint32_t   g_tagged_ops     = 0;

const char *const kRegNames64[16] = {
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
    "r8",  "r9",  "r10", "r11", "r12", "r13", "r14", "r15"
};

bool starts_with(const char *s, const char *p) {
    while (*p) {
        if (*s != *p) return false;
        ++s;
        ++p;
    }
    return true;
}

void copy_str(char *dst, size_t cap, const char *src) {
    if (!dst || cap == 0) return;
    size_t i = 0;
    while (src && src[i] && i + 1 < cap) {
        dst[i] = src[i];
        ++i;
    }
    dst[i] = '\0';
}

size_t str_len(const char *s) {
    size_t n = 0;
    while (s && s[n]) ++n;
    return n;
}

void clear_lineage_state() {
    for (int i = 0; i < 16; ++i) g_reg_mask[i] = 0;
    for (int i = 0; i < kMaxMemCells; ++i) {
        g_mem_cells[i].used = false;
        g_mem_cells[i].addr = 0;
        g_mem_cells[i].mask = 0;
    }
    g_event_count    = 0;
    g_insns_observed = 0;
    g_tagged_ops     = 0;
}

void set_mem_tag(uint64_t addr, uint64_t mask) {
    for (int i = 0; i < kMaxMemCells; ++i) {
        if (g_mem_cells[i].used && g_mem_cells[i].addr == addr) {
            if (mask == 0) {
                g_mem_cells[i].used = false;
            } else {
                g_mem_cells[i].mask = mask;
            }
            return;
        }
    }
    if (mask == 0) return;
    for (int i = 0; i < kMaxMemCells; ++i) {
        if (!g_mem_cells[i].used) {
            g_mem_cells[i].used = true;
            g_mem_cells[i].addr = addr;
            g_mem_cells[i].mask = mask;
            return;
        }
    }
}

uint64_t get_mem_tag(uint64_t addr, size_t width) {
    uint64_t m = 0;
    for (size_t b = 0; b < width; ++b) {
        uint64_t a = addr + b;
        for (int i = 0; i < kMaxMemCells; ++i) {
            if (g_mem_cells[i].used && g_mem_cells[i].addr == a) {
                m |= g_mem_cells[i].mask;
                break;
            }
        }
    }
    return m;
}

uint64_t reg_val_by_idx(const nexus_regs_t *r, int idx) {
    switch (idx) {
        case 0:  return r->rax;
        case 1:  return r->rbx;
        case 2:  return r->rcx;
        case 3:  return r->rdx;
        case 4:  return r->rsi;
        case 5:  return r->rdi;
        case 6:  return r->rbp;
        case 7:  return r->rsp;
        case 8:  return r->r8;
        case 9:  return r->r9;
        case 10: return r->r10;
        case 11: return r->r11;
        case 12: return r->r12;
        case 13: return r->r13;
        case 14: return r->r14;
        case 15: return r->r15;
        default: return 0;
    }
}

int match_reg_token(const char *tok) {
    struct Alias { const char *name; int idx; };
    static const Alias kAliases[] = {
        {"rax",0},{"eax",0},{"ax",0},{"al",0},{"ah",0},
        {"rbx",1},{"ebx",1},{"bx",1},{"bl",1},{"bh",1},
        {"rcx",2},{"ecx",2},{"cx",2},{"cl",2},{"ch",2},
        {"rdx",3},{"edx",3},{"dx",3},{"dl",3},{"dh",3},
        {"rsi",4},{"esi",4},{"si",4},{"sil",4},
        {"rdi",5},{"edi",5},{"di",5},{"dil",5},
        {"rbp",6},{"ebp",6},{"bp",6},{"bpl",6},
        {"rsp",7},{"esp",7},{"sp",7},{"spl",7},
        {"r8",8},{"r8d",8},{"r8w",8},{"r8b",8},
        {"r9",9},{"r9d",9},{"r9w",9},{"r9b",9},
        {"r10",10},{"r10d",10},{"r10w",10},{"r10b",10},
        {"r11",11},{"r11d",11},{"r11w",11},{"r11b",11},
        {"r12",12},{"r12d",12},{"r12w",12},{"r12b",12},
        {"r13",13},{"r13d",13},{"r13w",13},{"r13b",13},
        {"r14",14},{"r14w",14},{"r14d",14},{"r14b",14},
        {"r15",15},{"r15d",15},{"r15w",15},{"r15b",15}
    };
    for (size_t i = 0; i < sizeof(kAliases) / sizeof(kAliases[0]); ++i) {
        if (starts_with(tok, kAliases[i].name)) {
            char next = tok[str_len(kAliases[i].name)];
            if (next == '\0' || next == ',' || next == ' ' || next == '+' || next == '-' || next == '*' || next == ']') {
                return kAliases[i].idx;
            }
        }
    }
    return -1;
}

// Evaluate simple [reg + reg + 0x...] effective address inside operand string
bool eval_bracket_addr(const char *op, const nexus_regs_t *regs, uint64_t *out_addr, size_t *out_width) {
    size_t w = 8;
    if (starts_with(op, "byte"))  w = 1;
    if (starts_with(op, "word"))  w = 2;
    if (starts_with(op, "dword")) w = 4;

    const char *lb = nullptr;
    for (const char *p = op; *p; ++p) {
        if (*p == '[') { lb = p + 1; break; }
    }
    if (!lb) return false;

    uint64_t acc = 0;
    int sign = 1;
    const char *p = lb;
    while (*p && *p != ']') {
        while (*p == ' ') ++p;
        if (*p == '+') { sign = 1; ++p; continue; }
        if (*p == '-') { sign = -1; ++p; continue; }
        if (*p == ']') break;

        int r = match_reg_token(p);
        if (r >= 0) {
            uint64_t rv = reg_val_by_idx(regs, r);
            while (*p && *p != ' ' && *p != '+' && *p != '-' && *p != '*' && *p != ']') ++p;
            uint64_t scale = 1;
            if (*p == '*') {
                ++p;
                if (*p >= '1' && *p <= '8') { scale = (uint64_t)(*p - '0'); ++p; }
            }
            acc = (sign > 0) ? (acc + rv * scale) : (acc - rv * scale);
        } else if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
            p += 2;
            uint64_t v = 0;
            while ((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f') || (*p >= 'A' && *p <= 'F')) {
                uint8_t d = (*p <= '9') ? (*p - '0') : ((*p >= 'a') ? (*p - 'a' + 10) : (*p - 'A' + 10));
                v = (v << 4) | d;
                ++p;
            }
            acc = (sign > 0) ? (acc + v) : (acc - v);
        } else if (*p >= '0' && *p <= '9') {
            uint64_t v = 0;
            while (*p >= '0' && *p <= '9') { v = v * 10 + (*p - '0'); ++p; }
            acc = (sign > 0) ? (acc + v) : (acc - v);
        } else {
            ++p;
        }
    }
    *out_addr  = acc;
    *out_width = w;
    return true;
}

void log_flow_event(uint64_t rip, uint64_t mask, const char *tag, const nexus_insn_t &insn) {
    ++g_tagged_ops;
    if (g_event_count >= kMaxEvents) return;
    FlowEvent &ev = g_events[g_event_count++];
    ev.rip  = rip;
    ev.mask = mask;
    copy_str(ev.reg_or_op, sizeof(ev.reg_or_op), tag);
    char full[48];
    size_t pos = 0;
    for (size_t i = 0; insn.mnemonic[i] && pos + 1 < sizeof(full); ++i) full[pos++] = insn.mnemonic[i];
    if (insn.operands[0] && pos + 1 < sizeof(full)) full[pos++] = ' ';
    for (size_t i = 0; insn.operands[i] && pos + 1 < sizeof(full); ++i) full[pos++] = insn.operands[i];
    full[pos] = '\0';
    copy_str(ev.disasm, sizeof(ev.disasm), full);
}

int lowest_bit_index(uint64_t mask) {
    for (int i = 0; i < 64; ++i) {
        if (mask & (1ULL << i)) return i;
    }
    return -1;
}

int on_trap_event(int event_type, nexus_regs_t *regs, uint64_t fault_or_dr6) {
    (void)fault_or_dr6;
    if (!g_tracing_active || !g_api || !regs) return NEXUS_TRAP_PASS;

    if (event_type == NEXUS_EVENT_SYSCALL && regs->rax == 0) {
        // SYS_read(0, buf=rsi, len=rdx): tag incoming stdin buffer bytes
        if (regs->rdi == 0 && regs->rdx > 0) {
            size_t cap = (regs->rdx > 64) ? 64 : (size_t)regs->rdx;
            for (size_t i = 0; i < cap; ++i) {
                set_mem_tag(regs->rsi + i, 1ULL << i);
            }
        }
        return NEXUS_TRAP_PASS;
    }

    if (event_type != NEXUS_EVENT_SINGLE_STEP) return NEXUS_TRAP_PASS;

    nexus_insn_t insn;
    if (g_api->disasm_one(regs->rip, &insn) <= 0) return NEXUS_TRAP_PASS;
    ++g_insns_observed;

    // Split operands into dst, src around ','
    const char *op1 = insn.operands;
    while (*op1 == ' ') ++op1;
    const char *comma = nullptr;
    for (const char *p = op1; *p; ++p) {
        if (*p == ',') { comma = p; break; }
    }
    const char *op2 = comma ? (comma + 1) : "";
    while (*op2 == ' ') ++op2;

    int dst_reg = match_reg_token(op1);
    int src_reg = match_reg_token(op2);
    uint64_t mem_addr = 0;
    size_t   mem_w    = 8;

    if (starts_with(insn.mnemonic, "mov")) {
        if (dst_reg >= 0) {
            uint64_t new_m = 0;
            if (eval_bracket_addr(op2, regs, &mem_addr, &mem_w)) {
                new_m = get_mem_tag(mem_addr, mem_w);
            } else if (src_reg >= 0) {
                new_m = g_reg_mask[src_reg];
            }
            g_reg_mask[dst_reg] = new_m;
            if (new_m != 0) log_flow_event(regs->rip, new_m, kRegNames64[dst_reg], insn);
        } else if (eval_bracket_addr(op1, regs, &mem_addr, &mem_w)) {
            uint64_t new_m = (src_reg >= 0) ? g_reg_mask[src_reg] : 0;
            set_mem_tag(mem_addr, new_m);
            if (new_m != 0) log_flow_event(regs->rip, new_m, "MEM_WRITE", insn);
        }
    } else if (starts_with(insn.mnemonic, "xor") || starts_with(insn.mnemonic, "sub")) {
        if (dst_reg >= 0 && dst_reg == src_reg) {
            g_reg_mask[dst_reg] = 0;
        } else if (dst_reg >= 0) {
            uint64_t sm = (src_reg >= 0) ? g_reg_mask[src_reg]
                        : (eval_bracket_addr(op2, regs, &mem_addr, &mem_w) ? get_mem_tag(mem_addr, mem_w) : 0);
            g_reg_mask[dst_reg] |= sm;
            if (g_reg_mask[dst_reg] != 0) log_flow_event(regs->rip, g_reg_mask[dst_reg], kRegNames64[dst_reg], insn);
        }
    } else if (starts_with(insn.mnemonic, "add") || starts_with(insn.mnemonic, "or") ||
               starts_with(insn.mnemonic, "and") || starts_with(insn.mnemonic, "shl") ||
               starts_with(insn.mnemonic, "shr")) {
        if (dst_reg >= 0) {
            uint64_t sm = (src_reg >= 0) ? g_reg_mask[src_reg]
                        : (eval_bracket_addr(op2, regs, &mem_addr, &mem_w) ? get_mem_tag(mem_addr, mem_w) : 0);
            g_reg_mask[dst_reg] |= sm;
            if (g_reg_mask[dst_reg] != 0) log_flow_event(regs->rip, g_reg_mask[dst_reg], kRegNames64[dst_reg], insn);
        }
    } else if (starts_with(insn.mnemonic, "cmp") || starts_with(insn.mnemonic, "test")) {
        uint64_t m1 = (dst_reg >= 0) ? g_reg_mask[dst_reg]
                    : (eval_bracket_addr(op1, regs, &mem_addr, &mem_w) ? get_mem_tag(mem_addr, mem_w) : 0);
        uint64_t m2 = (src_reg >= 0) ? g_reg_mask[src_reg]
                    : (eval_bracket_addr(op2, regs, &mem_addr, &mem_w) ? get_mem_tag(mem_addr, mem_w) : 0);
        if ((m1 | m2) != 0) {
            log_flow_event(regs->rip, m1 | m2, "BRANCH_PREDICATE", insn);
        }
    }

    return NEXUS_TRAP_PASS;
}

int cmd_dflow(int argc, char **argv) {
    if (!g_api || !g_api->has_target()) {
        g_api->printf_color(0xFFFF3B3BU, "\x1b[91m", "[dflow] No ELF64 target loaded.\n");
        return 1;
    }

    const char *sample_in = (argc >= 2) ? argv[1] : "PROBE_INPUT";
    uint32_t max_steps = 400;

    clear_lineage_state();
    g_api->sandbox_reset(sample_in);

    // Tag argv[1] input bytes on initial SysV stack frame
    nexus_regs_t init_regs;
    if (g_api->sandbox_get_regs(&init_regs)) {
        uint64_t argc_val = 0;
        if (g_api->read_mem(init_regs.rsp, &argc_val, 8) && argc_val >= 2) {
            uint64_t argv1_ptr = 0;
            if (g_api->read_mem(init_regs.rsp + 16, &argv1_ptr, 8) && argv1_ptr != 0) {
                size_t len = str_len(sample_in);
                if (len > 63) len = 63;
                for (size_t i = 0; i <= len; ++i) {
                    set_mem_tag(argv1_ptr + i, 1ULL << i);
                }
            }
        }
    }

    g_tracing_active = true;
    g_api->sandbox_step_n(max_steps);
    g_tracing_active = false;

    g_api->printf_color(0xFF00F0FFU, "\x1b[96m",
                        "=== [ DATAFLOW_TRACE v2.0 // Dynamic Input-Byte Provenance Lineage ] ===\n");
    g_api->printf("  Input Payload : \"%s\"  |  Instructions Stepped: %u  |  Tagged Data-Flow Ops: %u\n",
                  sample_in, (unsigned)g_insns_observed, (unsigned)g_tagged_ops);
    g_api->printf_color(0xFF637B96U, "\x1b[90m",
                        "  RIP            SINK / REG         INPUT BYTE TAG       INSTRUCTION\n"
                        "  ------------------------------------------------------------------------------\n");

    for (int i = 0; i < g_event_count; ++i) {
        int bidx = lowest_bit_index(g_events[i].mask);
        uint32_t col = starts_with(g_events[i].reg_or_op, "BRANCH") ? 0xFFFFB000U : 0xFF00FF9CU;
        const char *ansi = starts_with(g_events[i].reg_or_op, "BRANCH") ? "\x1b[93m" : "\x1b[92m";
        g_api->printf_color(col, ansi,
                            "  0x%010llx   %-17s  in[%2d] (0x%08llx)  %s\n",
                            (unsigned long long)g_events[i].rip,
                            g_events[i].reg_or_op,
                            bidx,
                            (unsigned long long)g_events[i].mask,
                            g_events[i].disasm);
    }

    g_api->ui_notify("dataflow_trace: lineage capture complete");
    return 0;
}

int dflow_on_load(int plugin_id, const nexus_api_t *api) {
    g_plugin_id = plugin_id;
    g_api       = api;
    api->register_cmd(plugin_id,
                      "dflow",
                      "dflow [input_str]",
                      "Trace dynamic register & memory lineage of input bytes across execution",
                      &cmd_dflow);
    api->register_trap_hook(plugin_id, "dflow_step_hook", &on_trap_event);
    return 0;
}

void dflow_on_unload(int plugin_id) {
    (void)plugin_id;
    g_tracing_active = false;
    g_api = nullptr;
}

} // namespace

NEXUS_DECLARE_PLUGIN(
    "dataflow_trace",
    "2.0.0",
    "NEXUS Program Analysis Lab",
    "Dynamic byte-level input provenance & register/predicate data-flow tracer",
    &dflow_on_load,
    &dflow_on_unload
);
