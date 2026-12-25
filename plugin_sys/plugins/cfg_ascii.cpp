#include <nexus_plugin.h>

namespace {

constexpr uint32_t COL_CYAN    = 0xFF00F0FFU;
constexpr uint32_t COL_GREEN   = 0xFF00FF9CU;
constexpr uint32_t COL_AMBER   = 0xFFFFB000U;
constexpr uint32_t COL_MAGENTA = 0xFFFF2A85U;
constexpr uint32_t COL_PURPLE  = 0xFFB86BFFU;
constexpr uint32_t COL_YELLOW  = 0xFFFFE64DU;
constexpr uint32_t COL_PRIMARY = 0xFFD8E4F0U;
constexpr uint32_t COL_DIM     = 0xFF637B96U;
constexpr uint32_t COL_RED     = 0xFFFF3B3BU;

const nexus_api_t *g_api = nullptr;

constexpr int MAX_CFG_INSNS  = 80;
constexpr int MAX_CFG_BLOCKS = 28;
constexpr int BOX_WIDTH      = 62; // Characters inside '| ... |'

enum edge_kind_t : uint8_t {
    EDGE_NONE        = 0,
    EDGE_RET         = 1,
    EDGE_FALLTHROUGH = 2,
    EDGE_UNCOND_JMP  = 3,
    EDGE_COND_BRANCH = 4
};

struct cfg_block_t {
    int         id;
    int         first_idx;
    int         last_idx;
    uint64_t    start_addr;
    uint64_t    end_addr;
    edge_kind_t kind;
    uint64_t    true_addr;
    int         true_bb;
    uint64_t    false_addr;
    int         false_bb;
    uint32_t    pred_mask; // bitmask of predecessor BB indices (up to 28)
};

nexus_insn_t g_insns[MAX_CFG_INSNS];
bool         g_leaders[MAX_CFG_INSNS];
cfg_block_t  g_blocks[MAX_CFG_BLOCKS];

size_t cstr_len(const char *s) {
    if (!s) return 0;
    size_t n = 0;
    while (s[n]) n++;
    return n;
}

bool cstr_eq(const char *a, const char *b) {
    size_t i = 0;
    while (a[i] && b[i]) {
        if (a[i] != b[i]) return false;
        i++;
    }
    return a[i] == b[i];
}

int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

bool parse_u64_hex_or_dec(const char *s, uint64_t *out) {
    if (!s || !s[0]) return false;

    bool is_hex = false;
    size_t i = 0;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        is_hex = true;
        i = 2;
    } else {
        for (size_t k = 0; s[k]; k++) {
            if ((s[k] >= 'a' && s[k] <= 'f') || (s[k] >= 'A' && s[k] <= 'F')) {
                is_hex = true;
                break;
            }
        }
        // Treat 7+ digit bare addresses like 04001050 as hex too
        if (!is_hex && cstr_len(s) >= 7 && s[0] == '0') {
            is_hex = true;
        }
    }

    if (!s[i]) return false;
    uint64_t val = 0;
    for (; s[i]; i++) {
        if (is_hex) {
            int hv = hex_val(s[i]);
            if (hv < 0) return false;
            val = (val << 4) | (uint64_t)hv;
        } else {
            if (s[i] < '0' || s[i] > '9') return false;
            val = val * 10ULL + (uint64_t)(s[i] - '0');
        }
    }
    *out = val;
    return true;
}

bool resolve_target_expr(const char *arg, uint64_t *out_addr) {
    if (!arg || !arg[0]) return false;
    if (g_api->find_symbol(arg, out_addr)) return true;

    // Support sym+0x10 expressions
    int plus_pos = -1;
    for (int i = 0; arg[i]; i++) {
        if (arg[i] == '+') {
            plus_pos = i;
            break;
        }
    }
    if (plus_pos > 0 && plus_pos < 46) {
        char sym_part[48];
        for (int i = 0; i < plus_pos; i++) sym_part[i] = arg[i];
        sym_part[plus_pos] = '\0';
        uint64_t base = 0;
        uint64_t off  = 0;
        if (g_api->find_symbol(sym_part, &base) && parse_u64_hex_or_dec(arg + plus_pos + 1, &off)) {
            *out_addr = base + off;
            return true;
        }
    }

    return parse_u64_hex_or_dec(arg, out_addr);
}

struct str_builder_t {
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
        for (size_t i = 0; s[i]; i++) putc(s[i]);
    }

    void put_u32(uint32_t v) {
        if (v == 0) {
            putc('0');
            return;
        }
        char rev[16];
        int n = 0;
        while (v > 0) {
            rev[n++] = (char)('0' + (v % 10U));
            v /= 10U;
        }
        while (n > 0) putc(rev[--n]);
    }

    void put_hex(uint64_t v, int min_digits) {
        static const char HX[] = "0123456789abcdef";
        char rev[16];
        int n = 0;
        if (v == 0) {
            rev[n++] = '0';
        } else {
            while (v > 0 && n < 16) {
                rev[n++] = HX[v & 0xFU];
                v >>= 4;
            }
        }
        while (n < min_digits && n < 16) {
            rev[n++] = '0';
        }
        while (n > 0) putc(rev[--n]);
    }

    void pad_to(size_t width, char fill = ' ') {
        while (len < width && len + 1 < cap) {
            buf[len++] = fill;
        }
        buf[len] = '\0';
    }
};

int find_bb_at(uint64_t addr, int bb_count) {
    for (int b = 0; b < bb_count; b++) {
        if (g_blocks[b].start_addr == addr) return b;
    }
    return -1;
}

void print_box_border(void) {
    char line[BOX_WIDTH + 8];
    str_builder_t sb;
    sb.init(line, sizeof(line));
    sb.puts("  +");
    for (int i = 0; i < BOX_WIDTH; i++) sb.putc('-');
    sb.puts("+");
    g_api->printf_color(COL_CYAN, "\x1b[96m", "%s\n", line);
}

void format_edge_target(str_builder_t &sb, uint64_t target_addr, int target_bb) {
    if (target_bb >= 0) {
        sb.puts("[BB");
        sb.put_u32((uint32_t)target_bb);
        sb.putc(']');
    } else {
        char sym[24];
        uint64_t delta = 0;
        if (g_api->symbol_at(target_addr, sym, sizeof(sym), &delta) && delta == 0 && sym[0]) {
            sb.putc('<');
            sb.puts(sym);
            sb.putc('>');
        } else {
            sb.puts("<ext>");
        }
    }
}

extern "C" int cmd_cfg(int argc, char **argv) {
    if (!g_api || !g_api->has_target()) {
        if (g_api) {
            g_api->printf_color(COL_RED, "\x1b[91m", "[cfg] No target ELF loaded.\n");
        }
        return -1;
    }

    uint64_t func_addr = 0;
    if (argc >= 2) {
        if (!resolve_target_expr(argv[1], &func_addr)) {
            g_api->printf_color(COL_RED, "\x1b[91m",
                "[cfg] Could not resolve symbol or address '%s'\n", argv[1]);
            return -1;
        }
    } else {
        if (!g_api->find_symbol("verify_license", &func_addr) &&
            !g_api->find_symbol("check_key", &func_addr) &&
            !g_api->find_symbol("check_flag", &func_addr) &&
            !g_api->find_symbol("main", &func_addr) &&
            !g_api->find_symbol("_start", &func_addr)) {
            func_addr = g_api->target_entry();
        }
    }

    if (func_addr == 0) {
        g_api->printf_color(COL_RED, "\x1b[91m", "[cfg] Target entry address is 0.\n");
        return -1;
    }

    // 1. Disassemble function instructions up to MAX_CFG_INSNS
    int insn_count = 0;
    uint64_t cur = func_addr;
    uint64_t max_forward_target = func_addr;

    while (insn_count < MAX_CFG_INSNS) {
        // Stop if we stepped into a brand-new named function beyond all known local forward branches
        if (insn_count > 0 && cur > max_forward_target) {
            char next_sym[32];
            uint64_t delta = 1;
            if (g_api->symbol_at(cur, next_sym, sizeof(next_sym), &delta) &&
                delta == 0 && next_sym[0] != '\0' && next_sym[0] != '.') {
                break;
            }
        }

        nexus_insn_t &ins = g_insns[insn_count];
        int len = g_api->disasm_one(cur, &ins);
        if (len <= 0 || ins.len == 0) break;

        // Stop on alignment int3 padding once past known forward targets
        if (ins.bytes[0] == 0xCCU && insn_count > 0 && cur > max_forward_target) {
            break;
        }
        // Reject invalid decoded opcodes
        if (cstr_eq(ins.mnemonic, "db") || cstr_eq(ins.mnemonic, "(bad)")) {
            break;
        }

        if (ins.is_branch && !ins.is_call && ins.has_target) {
            if (ins.target_addr > cur && ins.target_addr < func_addr + 0x380ULL) {
                if (ins.target_addr > max_forward_target) {
                    max_forward_target = ins.target_addr;
                }
            }
        }

        insn_count++;
        cur += ins.len;

        const bool is_uncond_jmp = (ins.is_branch && !ins.is_cond_branch && !ins.is_call);
        if ((ins.is_ret || is_uncond_jmp) && cur > max_forward_target) {
            break;
        }
    }

    if (insn_count == 0) {
        g_api->printf_color(COL_RED, "\x1b[91m",
            "[cfg] Unable to disassemble instructions at 0x%08llx\n",
            (unsigned long long)func_addr);
        return -1;
    }

    // 2. Mark Basic Block leaders
    for (int i = 0; i < insn_count; i++) g_leaders[i] = false;
    g_leaders[0] = true;

    for (int i = 0; i < insn_count; i++) {
        const nexus_insn_t &ins = g_insns[i];
        const bool is_flow_split = (ins.is_branch && !ins.is_call) || ins.is_ret;
        if (is_flow_split) {
            if (i + 1 < insn_count) {
                g_leaders[i + 1] = true;
            }
            if (ins.has_target) {
                for (int j = 0; j < insn_count; j++) {
                    if (g_insns[j].addr == ins.target_addr) {
                        g_leaders[j] = true;
                        break;
                    }
                }
            }
        }
    }

    // 3. Construct Basic Blocks
    int bb_count = 0;
    for (int i = 0; i < insn_count && bb_count < MAX_CFG_BLOCKS; ) {
        int last = i;
        while (last + 1 < insn_count && !g_leaders[last + 1]) {
            last++;
        }

        cfg_block_t &bb = g_blocks[bb_count];
        bb.id         = bb_count;
        bb.first_idx  = i;
        bb.last_idx   = last;
        bb.start_addr = g_insns[i].addr;
        bb.end_addr   = g_insns[last].addr + g_insns[last].len;
        bb.kind       = EDGE_NONE;
        bb.true_addr  = 0;
        bb.true_bb    = -1;
        bb.false_addr = 0;
        bb.false_bb   = -1;
        bb.pred_mask  = 0;

        bb_count++;
        i = last + 1;
    }

    // 4. Resolve control-flow edges and predecessor links
    int edge_count = 0;
    for (int b = 0; b < bb_count; b++) {
        cfg_block_t &bb = g_blocks[b];
        const nexus_insn_t &last_ins = g_insns[bb.last_idx];

        if (last_ins.is_ret) {
            bb.kind = EDGE_RET;
        } else if (last_ins.is_cond_branch) {
            bb.kind       = EDGE_COND_BRANCH;
            bb.true_addr  = last_ins.has_target ? last_ins.target_addr : 0;
            bb.true_bb    = find_bb_at(bb.true_addr, bb_count);
            bb.false_addr = last_ins.addr + last_ins.len;
            bb.false_bb   = find_bb_at(bb.false_addr, bb_count);
            edge_count += 2;
            if (bb.true_bb >= 0 && b < 28)  g_blocks[bb.true_bb].pred_mask  |= (1U << b);
            if (bb.false_bb >= 0 && b < 28) g_blocks[bb.false_bb].pred_mask |= (1U << b);
        } else if (last_ins.is_branch && !last_ins.is_call) {
            bb.kind      = EDGE_UNCOND_JMP;
            bb.true_addr = last_ins.has_target ? last_ins.target_addr : 0;
            bb.true_bb   = find_bb_at(bb.true_addr, bb_count);
            edge_count += 1;
            if (bb.true_bb >= 0 && b < 28) g_blocks[bb.true_bb].pred_mask |= (1U << b);
        } else if (b + 1 < bb_count) {
            bb.kind       = EDGE_FALLTHROUGH;
            bb.false_addr = last_ins.addr + last_ins.len;
            bb.false_bb   = find_bb_at(bb.false_addr, bb_count);
            edge_count += 1;
            if (bb.false_bb >= 0 && b < 28) g_blocks[bb.false_bb].pred_mask |= (1U << b);
        }
    }

    int cyclomatic = edge_count - bb_count + 2;
    if (cyclomatic < 1) cyclomatic = 1;

    // 5. Render ASCII Box Control-Flow Graph
    char fn_name[40];
    fn_name[0] = '\0';
    uint64_t fn_delta = 0;
    if (!g_api->symbol_at(func_addr, fn_name, sizeof(fn_name), &fn_delta) || !fn_name[0]) {
        const char *fb = "sub_target";
        for (int i = 0; i <= 10; i++) fn_name[i] = fb[i];
        fn_delta = 0;
    }

    g_api->printf_color(COL_CYAN, "\x1b[96m",
        "=== [ CFG_ASCII // Function Control-Flow Graph: <%s> @ 0x%08llx ] ===\n",
        fn_name, (unsigned long long)func_addr);
    g_api->printf_color(COL_DIM, "\x1b[90m",
        "    Blocks: %d  |  Instructions: %d  |  Edges: %d  |  Cyclomatic Complexity: %d\n\n",
        bb_count, insn_count, edge_count, cyclomatic);

    char row[BOX_WIDTH + 16];
    char inner[BOX_WIDTH + 4];

    for (int b = 0; b < bb_count; b++) {
        const cfg_block_t &bb = g_blocks[b];

        print_box_border();

        // Block Header Row: | [BB0 @ 0x04001050]  preds: ENTRY |
        {
            str_builder_t ib;
            ib.init(inner, sizeof(inner));
            ib.puts(" [BB");
            ib.put_u32((uint32_t)bb.id);
            ib.puts(" @ 0x");
            ib.put_hex(bb.start_addr, 8);
            ib.puts("] ");

            if (b == 0) {
                ib.puts("<");
                for (size_t c = 0; fn_name[c] && ib.len < BOX_WIDTH - 12; c++) {
                    ib.putc(fn_name[c]);
                }
                ib.puts("> [ENTRY]");
            } else if (bb.pred_mask != 0) {
                ib.puts("<= ");
                bool first = true;
                for (int p = 0; p < bb_count && p < 28; p++) {
                    if (bb.pred_mask & (1U << p)) {
                        if (!first && ib.len < BOX_WIDTH - 7) ib.putc(',');
                        if (ib.len < BOX_WIDTH - 6) {
                            ib.puts("BB");
                            ib.put_u32((uint32_t)p);
                        }
                        first = false;
                    }
                }
            }
            ib.pad_to(BOX_WIDTH);

            str_builder_t rb;
            rb.init(row, sizeof(row));
            rb.puts("  |");
            rb.puts(inner);
            rb.putc('|');

            const uint32_t hdr_col  = (b == 0) ? COL_MAGENTA : COL_AMBER;
            const char    *hdr_ansi = (b == 0) ? "\x1b[95m"  : "\x1b[93m";
            g_api->printf_color(hdr_col, hdr_ansi, "%s\n", row);
        }

        print_box_border();

        // Instruction Rows inside Box
        for (int idx = bb.first_idx; idx <= bb.last_idx; idx++) {
            const nexus_insn_t &ins = g_insns[idx];

            str_builder_t ib;
            ib.init(inner, sizeof(inner));
            ib.puts("  0x");
            ib.put_hex(ins.addr, 8);
            ib.puts(": ");
            ib.puts(ins.mnemonic);
            ib.pad_to(22);

            for (size_t c = 0; ins.operands[c] && ib.len < BOX_WIDTH - 1; c++) {
                ib.putc(ins.operands[c]);
            }

            // Append target symbol hint on direct calls if room remains
            if (ins.is_call && ins.has_target && ib.len + 8 < BOX_WIDTH) {
                char csym[24];
                uint64_t cdelta = 0;
                if (g_api->symbol_at(ins.target_addr, csym, sizeof(csym), &cdelta) &&
                    cdelta == 0 && csym[0]) {
                    ib.puts(" <");
                    for (size_t c = 0; csym[c] && ib.len + 2 < BOX_WIDTH; c++) {
                        ib.putc(csym[c]);
                    }
                    ib.putc('>');
                }
            }

            ib.pad_to(BOX_WIDTH);

            str_builder_t rb;
            rb.init(row, sizeof(row));
            rb.puts("  |");
            rb.puts(inner);
            rb.putc('|');

            uint32_t icol     = COL_PRIMARY;
            const char *iansi = "\x1b[97m";
            if (ins.is_cond_branch) {
                icol  = COL_YELLOW;
                iansi = "\x1b[93m";
            } else if (ins.is_call) {
                icol  = COL_PURPLE;
                iansi = "\x1b[35m";
            } else if (ins.is_ret) {
                icol  = COL_GREEN;
                iansi = "\x1b[92m";
            } else if (ins.is_branch) {
                icol  = COL_CYAN;
                iansi = "\x1b[96m";
            }

            g_api->printf_color(icol, iansi, "%s\n", row);
        }

        print_box_border();

        // Outgoing Branch Connectors
        if (bb.kind == EDGE_COND_BRANCH) {
            char conn[112];
            str_builder_t cb;
            cb.init(conn, sizeof(conn));
            cb.puts("       |--[T: 0x");
            cb.put_hex(bb.true_addr, 8);
            cb.puts("]--> ");
            format_edge_target(cb, bb.true_addr, bb.true_bb);
            cb.puts("    [F: 0x");
            cb.put_hex(bb.false_addr, 8);
            cb.puts("]--> ");
            format_edge_target(cb, bb.false_addr, bb.false_bb);

            g_api->printf_color(COL_GREEN, "\x1b[92m", "%s\n", conn);
            if (b + 1 < bb_count) {
                g_api->printf_color(COL_DIM, "\x1b[90m", "       v\n");
            }
        } else if (bb.kind == EDGE_UNCOND_JMP) {
            char conn[96];
            str_builder_t cb;
            cb.init(conn, sizeof(conn));
            cb.puts("       `--[JMP: 0x");
            cb.put_hex(bb.true_addr, 8);
            cb.puts("]--> ");
            format_edge_target(cb, bb.true_addr, bb.true_bb);

            g_api->printf_color(COL_AMBER, "\x1b[93m", "%s\n\n", conn);
        } else if (bb.kind == EDGE_FALLTHROUGH) {
            char conn[96];
            str_builder_t cb;
            cb.init(conn, sizeof(conn));
            cb.puts("       |--[FALL: 0x");
            cb.put_hex(bb.false_addr, 8);
            cb.puts("]--> ");
            format_edge_target(cb, bb.false_addr, bb.false_bb);

            g_api->printf_color(COL_DIM, "\x1b[90m", "%s\n", conn);
            g_api->printf_color(COL_DIM, "\x1b[90m", "       v\n");
        } else if (bb.kind == EDGE_RET) {
            g_api->printf_color(COL_MAGENTA, "\x1b[95m", "       *===[ RETURN ]===*\n\n");
        }
    }

    return 0;
}

extern "C" int plugin_on_load(int plugin_id, const nexus_api_t *api) {
    if (!api || api->abi_version != NEXUS_PLUGIN_ABI_VERSION) return -1;
    g_api = api;

    g_api->register_cmd(plugin_id,
                        "cfg",
                        "cfg [addr_or_symbol]",
                        "Render Radare2/IDA-style ASCII Control-Flow Graph for function",
                        &cmd_cfg);
    return 0;
}

extern "C" void plugin_on_unload(int plugin_id) {
    (void)plugin_id;
    g_api = nullptr;
}

} // namespace

NEXUS_DECLARE_PLUGIN(
    "cfg_ascii",
    "1.0.0",
    "NEXUS Ring-0 Labs",
    "Radare2/IDA-style ASCII box control-flow graph renderer",
    &plugin_on_load,
    &plugin_on_unload
);
