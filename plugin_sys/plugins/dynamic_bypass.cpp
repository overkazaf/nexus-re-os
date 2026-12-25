#include <nexus_plugin.h>

namespace {

constexpr uint32_t COL_CYAN    = 0xFF00F0FFU;
constexpr uint32_t COL_GREEN   = 0xFF00FF9CU;
constexpr uint32_t COL_AMBER   = 0xFFFFB000U;
constexpr uint32_t COL_MAGENTA = 0xFFFF2A85U;
constexpr uint32_t COL_PRIMARY = 0xFFD8E4F0U;
constexpr uint32_t COL_DIM     = 0xFF637B96U;
constexpr uint32_t COL_RED     = 0xFFFF3B3BU;

constexpr uint64_t FLAG_ZF     = (1ULL << 6);
constexpr uint64_t FLAG_TF     = (1ULL << 8);
constexpr uint64_t FLAG_RF     = (1ULL << 16);

constexpr int      FLIP_HW_SLOT = 3; // Uses DR3 hardware exec breakpoint for zero-patch branch flip

const nexus_api_t *g_api = nullptr;

bool     g_antidebug_on     = false;
bool     g_log_on           = true;
bool     g_flip_active      = false;
bool     g_flip_hw_armed    = false;
uint64_t g_flip_addr        = 0;

bool     g_post_cmp_pending = false;
uint64_t g_post_cmp_rip     = 0;
bool     g_injected_tf      = false;

uint64_t g_fake_tsc         = 0x0000000000100000ULL;
uint32_t g_rdtsc_spoofs     = 0;
uint32_t g_int3_defeats     = 0;
uint32_t g_zf_flips         = 0;

char to_lower_c(char c) {
    if (c >= 'A' && c <= 'Z') return (char)(c + ('a' - 'A'));
    return c;
}

bool cstr_eq_icase(const char *a, const char *b) {
    if (!a || !b) return false;
    size_t i = 0;
    while (a[i] && b[i]) {
        if (to_lower_c(a[i]) != to_lower_c(b[i])) return false;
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

bool parse_addr_or_sym(const char *s, uint64_t *out_addr) {
    if (!s || !s[0]) return false;
    if (g_api->has_target() && g_api->find_symbol(s, out_addr)) {
        return true;
    }

    // Support sym+offset expressions (e.g. verify_license+0x14)
    int plus_idx = -1;
    for (int i = 0; s[i]; i++) {
        if (s[i] == '+') {
            plus_idx = i;
            break;
        }
    }
    if (plus_idx > 0 && plus_idx < 46 && g_api->has_target()) {
        char sym_buf[48];
        for (int i = 0; i < plus_idx; i++) sym_buf[i] = s[i];
        sym_buf[plus_idx] = '\0';
        uint64_t base = 0;
        uint64_t off  = 0;
        if (g_api->find_symbol(sym_buf, &base) && parse_addr_or_sym(s + plus_idx + 1, &off)) {
            *out_addr = base + off;
            return true;
        }
    }

    bool is_hex = false;
    size_t idx = 0;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        is_hex = true;
        idx = 2;
    } else {
        size_t len = 0;
        for (; s[len]; len++) {
            if ((s[len] >= 'a' && s[len] <= 'f') || (s[len] >= 'A' && s[len] <= 'F')) {
                is_hex = true;
            }
        }
        if (!is_hex && len >= 7 && s[0] == '0') {
            is_hex = true;
        }
    }

    if (!s[idx]) return false;
    uint64_t val = 0;
    for (; s[idx]; idx++) {
        if (is_hex) {
            int hv = hex_val(s[idx]);
            if (hv < 0) return false;
            val = (val << 4) | (uint64_t)hv;
        } else {
            if (s[idx] < '0' || s[idx] > '9') return false;
            val = val * 10ULL + (uint64_t)(s[idx] - '0');
        }
    }
    *out_addr = val;
    return true;
}

bool is_cmp_or_test(const nexus_insn_t &ins) {
    return cstr_eq_icase(ins.mnemonic, "cmp") ||
           cstr_eq_icase(ins.mnemonic, "test");
}

bool is_cond_jump(const nexus_insn_t &ins) {
    if (ins.is_cond_branch) return true;
    // Fallback mnemonic check for jcc
    if ((ins.mnemonic[0] == 'j' || ins.mnemonic[0] == 'J') &&
        !cstr_eq_icase(ins.mnemonic, "jmp")) {
        return true;
    }
    return false;
}

extern "C" int on_trap_hook(int event_type, nexus_regs_t *regs, uint64_t fault_or_dr6) {
    if (!g_api || !regs) return NEXUS_TRAP_PASS;

    // ------------------------------------------------------------------------
    // 1. Complete pending post-CMP/TEST hardware RFLAGS.ZF inversion
    // ------------------------------------------------------------------------
    if (g_post_cmp_pending && regs->rip == g_post_cmp_rip) {
        g_post_cmp_pending = false;
        const bool resume_run = g_injected_tf;
        if (g_injected_tf) {
            regs->rflags &= ~FLAG_TF;
            g_injected_tf = false;
        }

        regs->rflags ^= FLAG_ZF;
        g_zf_flips++;

        if (g_log_on) {
            const unsigned zf_bit = (regs->rflags & FLAG_ZF) ? 1U : 0U;
            g_api->printf_color(COL_MAGENTA, "\x1b[95m",
                "[BYPASS] Flipped RFLAGS.ZF after CMP/TEST @ 0x%08llx -> ZF=%u\n",
                (unsigned long long)g_flip_addr, zf_bit);
        }

        if (resume_run) {
            return NEXUS_TRAP_HANDLED_CONTINUE;
        }
    }

    // ------------------------------------------------------------------------
    // 2. Anti-Debug Shield: Embedded INT3 Trap & Deterministic RDTSC Spoofing
    // ------------------------------------------------------------------------
    if (g_antidebug_on) {
        // 2a. Defeat embedded anti-debug INT3 (0xCC, fault_or_dr6 == 1)
        if (event_type == NEXUS_EVENT_SW_BREAKPOINT && fault_or_dr6 == 1ULL) {
            uint64_t trap_pc = regs->rip;
            uint8_t b_cur[2] = {0, 0};

            if (g_api->read_mem(regs->rip, b_cur, 2)) {
                if (b_cur[0] == 0xCCU) {
                    // Kernel rewound RIP onto 0xCC; skip past 1-byte INT3
                    trap_pc = regs->rip;
                    regs->rip += 1ULL;
                } else if (b_cur[0] == 0xCDU && b_cur[1] == 0x03U) {
                    // 2-byte CD 03 INT 3 encoding
                    trap_pc = regs->rip;
                    regs->rip += 2ULL;
                } else if (regs->rip > 0) {
                    uint8_t prev_b = 0;
                    if (g_api->read_mem(regs->rip - 1ULL, &prev_b, 1) && prev_b == 0xCCU) {
                        // RIP already points to byte immediately following 0xCC
                        trap_pc = regs->rip - 1ULL;
                    }
                }
            }

            g_int3_defeats++;
            if (g_log_on) {
                g_api->printf_color(COL_GREEN, "\x1b[92m",
                    "[BYPASS] Defeated INT3 trap @ 0x%08llx -> continuing @ 0x%08llx\n",
                    (unsigned long long)trap_pc,
                    (unsigned long long)regs->rip);
            }
            return NEXUS_TRAP_HANDLED_CONTINUE;
        }

        // 2b. Spoof RDTSC (0x0F 0x31) / RDTSCP (0x0F 0x01 0xF9) during step/trace/bp
        if (event_type == NEXUS_EVENT_SINGLE_STEP ||
            event_type == NEXUS_EVENT_SW_BREAKPOINT ||
            event_type == NEXUS_EVENT_HW_BREAKPOINT) {
            nexus_insn_t ins;
            const int dlen = g_api->disasm_one(regs->rip, &ins);
            if (dlen > 0 && ins.len >= 2) {
                const bool is_rdtsc =
                    (ins.bytes[0] == 0x0FU && ins.bytes[1] == 0x31U) ||
                    cstr_eq_icase(ins.mnemonic, "rdtsc");
                const bool is_rdtscp =
                    (ins.len >= 3 && ins.bytes[0] == 0x0FU && ins.bytes[1] == 0x01U && ins.bytes[2] == 0xF9U) ||
                    cstr_eq_icase(ins.mnemonic, "rdtscp");

                if (is_rdtsc || is_rdtscp) {
                    const uint64_t pc = regs->rip;
                    g_fake_tsc += 0x18ULL;
                    regs->rax   = g_fake_tsc & 0xFFFFFFFFULL;
                    regs->rdx   = 0ULL;
                    if (is_rdtscp) {
                        regs->rcx = 0ULL;
                    }
                    regs->rip  += ins.len;
                    g_rdtsc_spoofs++;

                    if (g_log_on) {
                        g_api->printf_color(COL_GREEN, "\x1b[92m",
                            "[BYPASS] Spoofed RDTSC @ 0x%08llx -> RAX=0x%08llx RDX=0 (+0x18 delta)\n",
                            (unsigned long long)pc,
                            (unsigned long long)regs->rax);
                    }
                    return NEXUS_TRAP_HANDLED_CONTINUE;
                }
            }
        }
    }

    // ------------------------------------------------------------------------
    // 3. Zero-Patch Hardware Branch Flipper (RFLAGS.ZF toggle @ flip_addr)
    // ------------------------------------------------------------------------
    if (g_flip_active && regs->rip == g_flip_addr &&
        (event_type == NEXUS_EVENT_SINGLE_STEP ||
         event_type == NEXUS_EVENT_HW_BREAKPOINT ||
         event_type == NEXUS_EVENT_SW_BREAKPOINT)) {
        nexus_insn_t ins;
        if (g_api->disasm_one(regs->rip, &ins) > 0 && ins.len > 0) {
            if (is_cond_jump(ins)) {
                regs->rflags ^= FLAG_ZF;
                regs->rflags |= FLAG_RF; // Prevent DR3 re-triggering on resume
                g_zf_flips++;

                if (g_log_on) {
                    const unsigned zf_bit = (regs->rflags & FLAG_ZF) ? 1U : 0U;
                    g_api->printf_color(COL_MAGENTA, "\x1b[95m",
                        "[BYPASS] Flipped RFLAGS.ZF @ 0x%08llx (%s %s) -> ZF=%u [zero-patch]\n",
                        (unsigned long long)regs->rip,
                        ins.mnemonic,
                        ins.operands,
                        zf_bit);
                }

                if (event_type == NEXUS_EVENT_HW_BREAKPOINT) {
                    return NEXUS_TRAP_HANDLED_CONTINUE;
                }
            } else if (is_cmp_or_test(ins)) {
                // Toggle ZF immediately and arm post-CMP/TEST inversion so the comparison output is flipped!
                regs->rflags ^= FLAG_ZF;
                regs->rflags |= FLAG_RF;
                g_post_cmp_pending = true;
                g_post_cmp_rip     = regs->rip + ins.len;

                if (event_type == NEXUS_EVENT_HW_BREAKPOINT) {
                    if (!(regs->rflags & FLAG_TF)) {
                        regs->rflags |= FLAG_TF;
                        g_injected_tf = true;
                    }
                    return NEXUS_TRAP_HANDLED_CONTINUE;
                }
            }
        }
    }

    return NEXUS_TRAP_PASS;
}

void print_bypass_status(void) {
    g_api->printf_color(COL_CYAN, "\x1b[96m",
        "=== [ DYNAMIC_BYPASS // Hardware Trap Hook & Anti-Debug Controller ] ===\n");
    g_api->printf_color(g_antidebug_on ? COL_GREEN : COL_DIM,
                        g_antidebug_on ? "\x1b[92m" : "\x1b[90m",
        "  Anti-Debug Shield (RDTSC + INT3) : %s  (RDTSC spoofs=%u, fake_tsc=0x%llx, INT3 defeated=%u)\n",
        g_antidebug_on ? "ENABLED" : "OFF",
        (unsigned)g_rdtsc_spoofs,
        (unsigned long long)g_fake_tsc,
        (unsigned)g_int3_defeats);

    if (g_flip_active) {
        nexus_insn_t ins;
        const bool ok_dis = (g_api->has_target() && g_api->disasm_one(g_flip_addr, &ins) > 0);
        g_api->printf_color(COL_MAGENTA, "\x1b[95m",
            "  Zero-Patch ZF Branch Flipper     : ACTIVE @ 0x%08llx (%s %s) [HW DR%d=%s, flips=%u]\n",
            (unsigned long long)g_flip_addr,
            ok_dis ? ins.mnemonic : "?",
            ok_dis ? ins.operands : "",
            FLIP_HW_SLOT,
            g_flip_hw_armed ? "ARMED" : "STEP-ONLY",
            (unsigned)g_zf_flips);
    } else {
        g_api->printf_color(COL_DIM, "\x1b[90m",
            "  Zero-Patch ZF Branch Flipper     : OFF  (total flips=%u)\n",
            (unsigned)g_zf_flips);
    }

    g_api->printf_color(COL_PRIMARY, "\x1b[97m",
        "  Live Trap Telemetry Logging      : %s\n",
        g_log_on ? "ON" : "OFF");
}

void clear_flip_state(void) {
    if (g_flip_hw_armed && g_api) {
        g_api->clear_hw_bp(FLIP_HW_SLOT);
    }
    g_flip_active      = false;
    g_flip_hw_armed    = false;
    g_flip_addr        = 0;
    g_post_cmp_pending = false;
    g_post_cmp_rip     = 0;
    g_injected_tf      = false;
}

extern "C" int cmd_bypass(int argc, char **argv) {
    if (!g_api) return -1;

    if (argc < 2 || cstr_eq_icase(argv[1], "status")) {
        print_bypass_status();
        return 0;
    }

    if (cstr_eq_icase(argv[1], "antidebug")) {
        if (argc < 3) {
            g_api->printf_color(COL_AMBER, "\x1b[93m", "Usage: bypass antidebug <on|off>\n");
            return -1;
        }
        if (cstr_eq_icase(argv[2], "on") || cstr_eq_icase(argv[2], "1")) {
            g_antidebug_on = true;
            g_api->printf_color(COL_GREEN, "\x1b[92m",
                "[BYPASS] Hardware Anti-Debug Shield ENABLED (RDTSC delta=0x18 + embedded INT3 skip).\n");
            g_api->ui_notify("dynamic_bypass: Anti-Debug Shield ON");
            return 0;
        }
        if (cstr_eq_icase(argv[2], "off") || cstr_eq_icase(argv[2], "0")) {
            g_antidebug_on = false;
            g_api->printf_color(COL_AMBER, "\x1b[93m",
                "[BYPASS] Hardware Anti-Debug Shield DISABLED.\n");
            g_api->ui_notify("dynamic_bypass: Anti-Debug Shield OFF");
            return 0;
        }
        g_api->printf_color(COL_RED, "\x1b[91m", "Usage: bypass antidebug <on|off>\n");
        return -1;
    }

    if (cstr_eq_icase(argv[1], "flip")) {
        if (argc < 3) {
            g_api->printf_color(COL_AMBER, "\x1b[93m", "Usage: bypass flip <addr_or_sym|off>\n");
            return -1;
        }
        if (cstr_eq_icase(argv[2], "off") || cstr_eq_icase(argv[2], "clear") || cstr_eq_icase(argv[2], "none")) {
            clear_flip_state();
            g_api->printf_color(COL_AMBER, "\x1b[93m",
                "[BYPASS] Zero-patch RFLAGS.ZF branch flipper cleared.\n");
            g_api->ui_notify("dynamic_bypass: ZF branch flip OFF");
            return 0;
        }

        uint64_t target_addr = 0;
        if (!parse_addr_or_sym(argv[2], &target_addr) || target_addr == 0) {
            g_api->printf_color(COL_RED, "\x1b[91m",
                "[BYPASS] Invalid address or symbol '%s'\n", argv[2]);
            return -1;
        }

        clear_flip_state();
        g_flip_addr     = target_addr;
        g_flip_active   = true;
        // Arm DR3 execution breakpoint (type=0 HW_BP_EXEC, len=0 HW_BP_LEN_1) so both 'cont' and 'step' trigger!
        g_flip_hw_armed = g_api->set_hw_bp(FLIP_HW_SLOT, target_addr, 0, 0);

        nexus_insn_t ins;
        if (g_api->has_target() && g_api->disasm_one(target_addr, &ins) > 0) {
            g_api->printf_color(COL_MAGENTA, "\x1b[95m",
                "[BYPASS] Armed zero-patch RFLAGS.ZF flip @ 0x%08llx (%s %s) [DR%d %s]\n",
                (unsigned long long)target_addr,
                ins.mnemonic,
                ins.operands,
                FLIP_HW_SLOT,
                g_flip_hw_armed ? "ARMED" : "STEP-HOOK");
            if (!is_cond_jump(ins) && !is_cmp_or_test(ins)) {
                g_api->printf_color(COL_AMBER, "\x1b[93m",
                    "         Note: target instruction is '%s' (ZF flip acts on je/jne/jcc or cmp/test).\n",
                    ins.mnemonic);
            }
        } else {
            g_api->printf_color(COL_MAGENTA, "\x1b[95m",
                "[BYPASS] Armed zero-patch RFLAGS.ZF flip @ 0x%08llx\n",
                (unsigned long long)target_addr);
        }

        g_api->ui_notify("dynamic_bypass: Hardware ZF branch flip ARMED");
        return 0;
    }

    if (cstr_eq_icase(argv[1], "log")) {
        if (argc < 3) {
            g_api->printf_color(COL_AMBER, "\x1b[93m", "Usage: bypass log <on|off>\n");
            return -1;
        }
        if (cstr_eq_icase(argv[2], "on") || cstr_eq_icase(argv[2], "1")) {
            g_log_on = true;
            g_api->printf_color(COL_GREEN, "\x1b[92m", "[BYPASS] Trap telemetry logging ENABLED.\n");
            return 0;
        }
        if (cstr_eq_icase(argv[2], "off") || cstr_eq_icase(argv[2], "0")) {
            g_log_on = false;
            g_api->printf_color(COL_AMBER, "\x1b[93m", "[BYPASS] Trap telemetry logging MUTED.\n");
            return 0;
        }
        g_api->printf_color(COL_RED, "\x1b[91m", "Usage: bypass log <on|off>\n");
        return -1;
    }

    g_api->printf_color(COL_AMBER, "\x1b[93m",
        "Usage:\n"
        "  bypass status              Show current shield & branch-flip telemetry\n"
        "  bypass antidebug <on|off>  Toggle RDTSC spoofing + embedded INT3 bypass\n"
        "  bypass flip <addr|off>     Flip RFLAGS.ZF in hardware at branch/cmp address\n"
        "  bypass log <on|off>        Toggle real-time trap interception messages\n");
    return 0;
}

extern "C" int plugin_on_load(int plugin_id, const nexus_api_t *api) {
    if (!api || api->abi_version != NEXUS_PLUGIN_ABI_VERSION) return -1;
    g_api = api;

    g_api->register_cmd(plugin_id,
                        "bypass",
                        "bypass <status|antidebug|flip|log> [arg]",
                        "Hardware trap hook for RDTSC/INT3 anti-debug & zero-patch ZF branch flip",
                        &cmd_bypass);
    g_api->register_trap_hook(plugin_id, "dynamic_bypass_trap", &on_trap_hook);
    return 0;
}

extern "C" void plugin_on_unload(int plugin_id) {
    (void)plugin_id;
    clear_flip_state();
    g_api = nullptr;
}

} // namespace

NEXUS_DECLARE_PLUGIN(
    "dynamic_bypass",
    "1.0.0",
    "NEXUS Ring-0 Labs",
    "Hardware trap hook for anti-debug spoofing & zero-patch ZF branch flipping",
    &plugin_on_load,
    &plugin_on_unload
);
