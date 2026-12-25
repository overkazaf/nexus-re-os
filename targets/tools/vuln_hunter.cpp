/*
 * NEXUS-RE OS // External Hot-Loadable C++20 Red-Team Plugin: vuln_hunter
 * Live injection over QEMU COM2:
 *   python3 targets/tools/hotload_plugin.py targets/tools/vuln_hunter.cpp
 *
 * Inside NEXUS-RE Shell:
 *   vulnhunt [min_stack_bytes]
 */

#include <nexus_plugin.h>

namespace {

constexpr uint32_t COL_CYAN    = 0xFF00F0FFU;
constexpr uint32_t COL_GREEN   = 0xFF00FF9CU;
constexpr uint32_t COL_AMBER   = 0xFFFFB000U;
constexpr uint32_t COL_MAGENTA = 0xFFFF2A85U;
constexpr uint32_t COL_PURPLE  = 0xFFB86BFFU;
constexpr uint32_t COL_PRIMARY = 0xFFD8E4F0U;
constexpr uint32_t COL_DIM     = 0xFF637B96U;
constexpr uint32_t COL_RED     = 0xFFFF3B3BU;

constexpr uint32_t SEC_FLAG_WRITE = 0x1U;
constexpr uint32_t SEC_FLAG_EXEC  = 0x4U;

const nexus_api_t *g_api = nullptr;

enum finding_sev_t : uint8_t {
    SEV_INFO = 0,
    SEV_MED  = 1,
    SEV_HIGH = 2,
    SEV_CRIT = 3
};

struct finding_t {
    uint64_t      vaddr;
    finding_sev_t sev;
    const char   *category;
    char          location[28];
    char          detail[48];
};

constexpr int MAX_FINDINGS  = 32;
constexpr int MAX_BOOKMARKS = 20;

finding_t g_findings[MAX_FINDINGS];

char to_lower_ascii(char c) {
    if (c >= 'A' && c <= 'Z') {
        return (char)(c + ('a' - 'A'));
    }
    return c;
}

bool str_eq_icase(const char *a, const char *b) {
    if (!a || !b) return false;
    size_t i = 0;
    while (a[i] != '\0' && b[i] != '\0') {
        if (to_lower_ascii(a[i]) != to_lower_ascii(b[i])) {
            return false;
        }
        ++i;
    }
    return a[i] == '\0' && b[i] == '\0';
}

bool str_starts_icase(const char *s, const char *prefix) {
    if (!s || !prefix) return false;
    size_t i = 0;
    while (prefix[i] != '\0') {
        if (to_lower_ascii(s[i]) != to_lower_ascii(prefix[i])) {
            return false;
        }
        ++i;
    }
    return true;
}

void copy_str(char *dst, size_t cap, const char *src) {
    if (!dst || cap == 0) return;
    size_t i = 0;
    if (src) {
        while (src[i] != '\0' && i + 1 < cap) {
            dst[i] = src[i];
            ++i;
        }
    }
    dst[i] = '\0';
}

size_t append_str(char *dst, size_t cap, size_t pos, const char *src) {
    if (!dst || cap == 0 || !src) return pos;
    size_t i = 0;
    while (src[i] != '\0' && pos + 1 < cap) {
        dst[pos++] = src[i++];
    }
    dst[pos] = '\0';
    return pos;
}

size_t append_hex_u64(char *dst, size_t cap, size_t pos, uint64_t val) {
    static const char HEX[] = "0123456789abcdef";
    pos = append_str(dst, cap, pos, "0x");
    if (val == 0) {
        if (pos + 1 < cap) {
            dst[pos++] = '0';
            dst[pos]   = '\0';
        }
        return pos;
    }
    char rev[16];
    int n = 0;
    while (val > 0 && n < 16) {
        rev[n++] = HEX[val & 0xFU];
        val >>= 4;
    }
    while (n > 0 && pos + 1 < cap) {
        dst[pos++] = rev[--n];
    }
    dst[pos] = '\0';
    return pos;
}

size_t append_dec_u32(char *dst, size_t cap, size_t pos, uint32_t val) {
    if (val == 0) {
        if (pos + 1 < cap) {
            dst[pos++] = '0';
            dst[pos]   = '\0';
        }
        return pos;
    }
    char rev[12];
    int n = 0;
    while (val > 0 && n < 12) {
        rev[n++] = (char)('0' + (val % 10U));
        val /= 10U;
    }
    while (n > 0 && pos + 1 < cap) {
        dst[pos++] = rev[--n];
    }
    dst[pos] = '\0';
    return pos;
}

uint32_t parse_u32_arg(const char *s, uint32_t fallback) {
    if (!s || s[0] == '\0') return fallback;
    uint32_t base = 10U;
    size_t idx = 0;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        base = 16U;
        idx  = 2;
    }
    if (s[idx] == '\0') return fallback;

    uint32_t val = 0;
    for (; s[idx] != '\0'; ++idx) {
        char c = s[idx];
        uint32_t d = 0;
        if (c >= '0' && c <= '9') {
            d = (uint32_t)(c - '0');
        } else if (base == 16U && c >= 'a' && c <= 'f') {
            d = 10U + (uint32_t)(c - 'a');
        } else if (base == 16U && c >= 'A' && c <= 'F') {
            d = 10U + (uint32_t)(c - 'A');
        } else {
            return fallback;
        }
        val = val * base + d;
    }
    return (val > 0) ? val : fallback;
}

void format_symbol_loc(uint64_t vaddr, const char *fallback_sec, char *out, size_t cap) {
    char sym[32];
    sym[0] = '\0';
    uint64_t delta = 0;
    if (g_api && g_api->symbol_at(vaddr, sym, sizeof(sym), &delta) && sym[0] != '\0') {
        size_t p = 0;
        out[0] = '\0';
        for (size_t i = 0; sym[i] != '\0' && p < 16 && p + 1 < cap; ++i) {
            out[p++] = sym[i];
        }
        out[p] = '\0';
        if (delta > 0) {
            p = append_str(out, cap, p, "+");
            append_hex_u64(out, cap, p, delta);
        }
        return;
    }
    copy_str(out, cap, (fallback_sec && fallback_sec[0]) ? fallback_sec : "<raw>");
}

bool decode_sub_rsp_imm(const nexus_insn_t &insn, uint32_t *out_bytes) {
    // 48 83 EC <imm8>: sub rsp, sign_ext(imm8)
    if (insn.len >= 4 &&
        insn.bytes[0] == 0x48U &&
        insn.bytes[1] == 0x83U &&
        insn.bytes[2] == 0xECU) {
        const uint8_t imm8 = insn.bytes[3];
        if (imm8 > 0 && imm8 < 0x80U) {
            *out_bytes = (uint32_t)imm8;
            return true;
        }
    }
    // 48 81 EC <imm32>: sub rsp, imm32
    if (insn.len >= 7 &&
        insn.bytes[0] == 0x48U &&
        insn.bytes[1] == 0x81U &&
        insn.bytes[2] == 0xECU) {
        const uint32_t imm32 =
            ((uint32_t)insn.bytes[3]) |
            ((uint32_t)insn.bytes[4] << 8) |
            ((uint32_t)insn.bytes[5] << 16) |
            ((uint32_t)insn.bytes[6] << 24);
        if (imm32 > 0 && imm32 < 0x80000000U) {
            *out_bytes = imm32;
            return true;
        }
    }
    // Disassembler text fallback: "sub" + "rsp,"
    if (str_eq_icase(insn.mnemonic, "sub") && str_starts_icase(insn.operands, "rsp,")) {
        const char *p = insn.operands + 4;
        while (*p == ' ') ++p;
        const uint32_t parsed = parse_u32_arg(p, 0);
        if (parsed > 0) {
            *out_bytes = parsed;
            return true;
        }
    }
    return false;
}

bool decode_mov_eax_imm(const nexus_insn_t &insn, uint32_t *out_imm) {
    // B8 <imm32>: mov eax, imm32
    if (insn.len == 5 && insn.bytes[0] == 0xB8U) {
        *out_imm =
            ((uint32_t)insn.bytes[1]) |
            ((uint32_t)insn.bytes[2] << 8) |
            ((uint32_t)insn.bytes[3] << 16) |
            ((uint32_t)insn.bytes[4] << 24);
        return true;
    }
    // 48 C7 C0 <imm32>: mov rax, sign_ext(imm32)
    if (insn.len == 7 &&
        insn.bytes[0] == 0x48U &&
        insn.bytes[1] == 0xC7U &&
        insn.bytes[2] == 0xC0U) {
        *out_imm =
            ((uint32_t)insn.bytes[3]) |
            ((uint32_t)insn.bytes[4] << 8) |
            ((uint32_t)insn.bytes[5] << 16) |
            ((uint32_t)insn.bytes[6] << 24);
        return true;
    }
    // 31 C0: xor eax, eax
    if (insn.len == 2 && insn.bytes[0] == 0x31U && insn.bytes[1] == 0xC0U) {
        *out_imm = 0;
        return true;
    }
    return false;
}

bool is_pop_gpr_insn(const nexus_insn_t &insn) {
    if (insn.len == 1 && insn.bytes[0] >= 0x58U && insn.bytes[0] <= 0x5FU) {
        return true;
    }
    if (insn.len == 2 && (insn.bytes[0] == 0x41U || insn.bytes[0] == 0x40U) &&
        insn.bytes[1] >= 0x58U && insn.bytes[1] <= 0x5FU) {
        return true;
    }
    return str_eq_icase(insn.mnemonic, "pop");
}

void push_finding(int *count, uint64_t vaddr, finding_sev_t sev,
                  const char *cat, const char *sec_name, const char *detail) {
    if (*count >= MAX_FINDINGS) return;
    finding_t &f = g_findings[*count];
    f.vaddr    = vaddr;
    f.sev      = sev;
    f.category = cat;
    format_symbol_loc(vaddr, sec_name, f.location, sizeof(f.location));
    copy_str(f.detail, sizeof(f.detail), detail);
    (*count)++;
}

void tag_target(int *bm_count, uint64_t vaddr, const char *bm_label, const char *comment) {
    if (!g_api) return;
    if (comment && comment[0] != '\0') {
        g_api->add_comment(vaddr, comment);
    }
    if (bm_label && bm_label[0] != '\0' && *bm_count < MAX_BOOKMARKS) {
        g_api->add_bookmark(vaddr, bm_label);
        (*bm_count)++;
    }
}

extern "C" int cmd_vulnhunt(int argc, char **argv) {
    if (!g_api || !g_api->has_target()) {
        if (g_api) {
            g_api->printf_color(COL_RED, "\x1b[91m",
                "[vulnhunt] No target binary loaded. Run 'load samples/<target>' first.\n");
        }
        return -1;
    }

    const uint32_t min_stack_frame = (argc >= 2) ? parse_u32_arg(argv[1], 0x40U) : 0x40U;

    int finding_count    = 0;
    int bookmark_count   = 0;
    int exec_sections    = 0;
    int wx_sections      = 0;
    int entropy_sections = 0;
    int stack_buffers    = 0;
    int large_frames     = 0;
    int indirect_calls   = 0;
    int indirect_jumps   = 0;
    int input_sinks      = 0;
    int syscall_gates    = 0;
    int antidebug_traps  = 0;
    int priv_traps       = 0;
    int pop_ret_gadgets  = 0;
    uint32_t total_insns = 0;
    uint32_t max_frame   = 0;

    const int sec_count = g_api->section_count();

    // Pass 1: Section Memory Posture & Entropy Audit
    for (int s = 0; s < sec_count; ++s) {
        nexus_section_info_t sec;
        if (!g_api->section_get(s, &sec)) continue;
        if (sec.size == 0 || sec.vaddr == 0) continue;

        const bool is_w = (sec.flags & SEC_FLAG_WRITE) != 0;
        const bool is_x = (sec.flags & SEC_FLAG_EXEC) != 0;

        if (is_w && is_x) {
            wx_sections++;
            char det[48];
            det[0] = '\0';
            size_t p = append_str(det, sizeof(det), 0, "W+X section ");
            p = append_str(det, sizeof(det), p, sec.name);
            p = append_str(det, sizeof(det), p, " (size ");
            p = append_hex_u64(det, sizeof(det), p, sec.size);
            append_str(det, sizeof(det), p, ")");
            push_finding(&finding_count, sec.vaddr, SEV_CRIT, "W^X-VIOLATION", sec.name, det);
            tag_target(&bookmark_count, sec.vaddr, "VULN:WX_SEC", "[VULN] CRITICAL: Writable+Executable section");
        }

        if (sec.entropy_hundredths >= 720U) {
            entropy_sections++;
            char det[48];
            det[0] = '\0';
            size_t p = append_str(det, sizeof(det), 0, sec.name);
            p = append_str(det, sizeof(det), p, " entropy=");
            p = append_dec_u32(det, sizeof(det), p, sec.entropy_hundredths / 100U);
            p = append_str(det, sizeof(det), p, ".");
            const uint32_t frac = sec.entropy_hundredths % 100U;
            if (frac < 10U) p = append_str(det, sizeof(det), p, "0");
            p = append_dec_u32(det, sizeof(det), p, frac);
            append_str(det, sizeof(det), p, " b/B (encrypted/packed)");
            push_finding(&finding_count, sec.vaddr, SEV_MED, "HIGH-ENTROPY", sec.name, det);
            tag_target(&bookmark_count, sec.vaddr, "VULN:ENTROPY", "[VULN] High-entropy payload section");
        }
    }

    // Pass 2: Executable Code Instruction Audit via api->disasm_one
    for (int s = 0; s < sec_count; ++s) {
        nexus_section_info_t sec;
        if (!g_api->section_get(s, &sec)) continue;
        if (sec.size == 0 || sec.vaddr == 0 || !(sec.flags & SEC_FLAG_EXEC)) continue;

        exec_sections++;
        uint64_t cur = sec.vaddr;
        const uint64_t end = sec.vaddr + sec.size;

        bool prev_was_pop = false;
        bool have_recent_eax = false;
        uint32_t recent_eax = 0;
        int recent_eax_ttl = 0;

        while (cur < end) {
            nexus_insn_t insn;
            const int step = g_api->disasm_one(cur, &insn);
            if (step <= 0) {
                cur += 1;
                prev_was_pop = false;
                have_recent_eax = false;
                continue;
            }

            total_insns++;

            // 1. ROP Pop-Ret density
            if (insn.is_ret && prev_was_pop) {
                pop_ret_gadgets++;
            }
            prev_was_pop = is_pop_gpr_insn(insn);

            // 2. Stack frame buffer allocations (`sub rsp, 0x...`)
            uint32_t frame_bytes = 0;
            if (decode_sub_rsp_imm(insn, &frame_bytes)) {
                if (frame_bytes > max_frame) {
                    max_frame = frame_bytes;
                }
                if (frame_bytes >= min_stack_frame) {
                    stack_buffers++;
                    const bool is_huge = (frame_bytes >= 0x100U);
                    if (is_huge) large_frames++;

                    char det[48];
                    det[0] = '\0';
                    size_t p = append_str(det, sizeof(det), 0, "sub rsp, ");
                    p = append_hex_u64(det, sizeof(det), p, frame_bytes);
                    p = append_str(det, sizeof(det), p, " (");
                    p = append_dec_u32(det, sizeof(det), p, frame_bytes);
                    append_str(det, sizeof(det), p, "B stack frame)");

                    push_finding(&finding_count, cur,
                                 is_huge ? SEV_HIGH : SEV_MED,
                                 "STACK-FRAME", sec.name, det);
                    tag_target(&bookmark_count, cur, "VULN:STACK_BUF",
                               "[VULN] Local stack buffer allocation");
                }
            }

            // 3. Indirect Calls & Indirect Jumps (`call rax`, `jmp rdx`, `call [rip+...]`)
            const uint8_t b0 = insn.bytes[0];
            const bool has_rex = (b0 >= 0x40U && b0 <= 0x4FU);
            const uint8_t op = (has_rex && insn.len >= 2) ? insn.bytes[1] : b0;
            const uint8_t modrm = (has_rex && insn.len >= 3) ? insn.bytes[2]
                                : (!has_rex && insn.len >= 2) ? insn.bytes[1] : 0U;
            const uint8_t subop = (uint8_t)((modrm >> 3) & 7U);

            const bool raw_ind_call = (op == 0xFFU && subop == 2U);
            const bool raw_ind_jmp  = (op == 0xFFU && subop == 4U);

            if ((insn.is_call && !insn.has_target) || raw_ind_call) {
                indirect_calls++;
                char det[48];
                det[0] = '\0';
                size_t p = append_str(det, sizeof(det), 0, "indirect call ");
                append_str(det, sizeof(det), p, insn.operands);
                push_finding(&finding_count, cur, SEV_HIGH, "INDIRECT-CALL", sec.name, det);
                tag_target(&bookmark_count, cur, "VULN:IND_CALL",
                           "[VULN] Indirect call dispatch sink");
            } else if ((insn.is_branch && !insn.is_cond_branch && !insn.has_target) || raw_ind_jmp) {
                indirect_jumps++;
                char det[48];
                det[0] = '\0';
                size_t p = append_str(det, sizeof(det), 0, "indirect jmp ");
                append_str(det, sizeof(det), p, insn.operands);
                push_finding(&finding_count, cur, SEV_HIGH, "INDIRECT-JMP", sec.name, det);
                tag_target(&bookmark_count, cur, "VULN:IND_JMP",
                           "[VULN] Indirect jump control-flow sink");
            }

            // 4. Syscalls, Timing Anti-Debug Traps & Privileged Gates
            const bool is_int80   = (insn.len == 2 && insn.bytes[0] == 0xCDU && insn.bytes[1] == 0x80U);
            const bool is_syscall = (insn.len == 2 && insn.bytes[0] == 0x0FU && insn.bytes[1] == 0x05U) ||
                                    str_eq_icase(insn.mnemonic, "syscall");
            const bool is_rdtsc   = (insn.len == 2 && insn.bytes[0] == 0x0FU && insn.bytes[1] == 0x31U) ||
                                    str_eq_icase(insn.mnemonic, "rdtsc");
            const bool is_cpuid   = (insn.len == 2 && insn.bytes[0] == 0x0FU && insn.bytes[1] == 0xA2U) ||
                                    str_eq_icase(insn.mnemonic, "cpuid");
            const bool is_int3    = (insn.len == 1 && insn.bytes[0] == 0xCCU) ||
                                    str_eq_icase(insn.mnemonic, "int3");

            if (is_int80 || is_syscall) {
                syscall_gates++;
                const char *gate_str = is_int80 ? "int 0x80" : "syscall";
                if (have_recent_eax && recent_eax == 0U) {
                    input_sinks++;
                    char det[48];
                    det[0] = '\0';
                    size_t p = append_str(det, sizeof(det), 0, gate_str);
                    append_str(det, sizeof(det), p, " -> SYS_read (untrusted input!)");
                    push_finding(&finding_count, cur, SEV_HIGH, "INPUT-SINK", sec.name, det);
                    tag_target(&bookmark_count, cur, "VULN:SYS_READ",
                               "[VULN] Untrusted external input sink (SYS_read)");
                } else {
                    char det[48];
                    det[0] = '\0';
                    size_t p = append_str(det, sizeof(det), 0, gate_str);
                    if (have_recent_eax && recent_eax == 1U) {
                        append_str(det, sizeof(det), p, " -> SYS_write gate");
                    } else if (have_recent_eax && recent_eax == 60U) {
                        append_str(det, sizeof(det), p, " -> SYS_exit gate");
                    } else {
                        append_str(det, sizeof(det), p, " -> Ring-0 syscall gate");
                    }
                    push_finding(&finding_count, cur, SEV_INFO, "SYSCALL-GATE", sec.name, det);
                    tag_target(&bookmark_count, cur, "VULN:SYSCALL",
                               "[VULN] Ring-0 syscall entry gate");
                }
            } else if (is_rdtsc) {
                antidebug_traps++;
                push_finding(&finding_count, cur, SEV_MED, "ANTI-DEBUG", sec.name,
                             "rdtsc hardware cycle-delta timing probe");
                tag_target(&bookmark_count, cur, "VULN:RDTSC",
                           "[VULN] Anti-debug RDTSC timing probe");
            } else if (is_cpuid || is_int3 || insn.is_trap_or_priv) {
                // Ignore endbr64 / ud2 compiler padding unless real trap/priv
                const bool is_ud2 = (insn.len == 2 && insn.bytes[0] == 0x0FU && insn.bytes[1] == 0x0BU);
                if (!is_ud2) {
                    priv_traps++;
                    char det[48];
                    det[0] = '\0';
                    size_t p = append_str(det, sizeof(det), 0, "trap/priv insn: ");
                    append_str(det, sizeof(det), p, insn.mnemonic);
                    push_finding(&finding_count, cur, SEV_MED, "PRIV-TRAP", sec.name, det);
                    tag_target(&bookmark_count, cur, "VULN:TRAP",
                               "[VULN] Trap / privileged instruction");
                }
            }

            // Track short-lived EAX immediate setup for next syscall classification
            uint32_t eax_imm = 0;
            if (decode_mov_eax_imm(insn, &eax_imm)) {
                have_recent_eax = true;
                recent_eax      = eax_imm;
                recent_eax_ttl  = 5;
            } else if (insn.is_call || insn.is_branch || insn.is_ret || is_int80 || is_syscall) {
                have_recent_eax = false;
                recent_eax_ttl  = 0;
            } else if (have_recent_eax) {
                if (--recent_eax_ttl <= 0) {
                    have_recent_eax = false;
                }
            }

            cur += (uint64_t)step;
        }
    }

    // Compute Heuristic Attack Surface Risk Score (0..100)
    int risk_score =
        (wx_sections * 35) +
        (input_sinks * 24) +
        (large_frames * 20) +
        (stack_buffers * 12) +
        (indirect_calls * 18) +
        (indirect_jumps * 18) +
        (antidebug_traps * 14) +
        (entropy_sections * 15) +
        (pop_ret_gadgets * 4) +
        (syscall_gates * 3) +
        (priv_traps * 8);
    if (risk_score > 100) risk_score = 100;

    const char *rating_label = "LOW // HARDENED";
    uint32_t    rating_col   = COL_GREEN;
    const char *rating_ansi  = "\x1b[92m";
    if (risk_score >= 70 || wx_sections > 0) {
        rating_label = "CRITICAL // HIGH-VALUE EXPLOIT SURFACE";
        rating_col   = COL_RED;
        rating_ansi  = "\x1b[91m";
    } else if (risk_score >= 40) {
        rating_label = "HIGH // ACTIVE SINK & BUFFER SURFACE";
        rating_col   = COL_MAGENTA;
        rating_ansi  = "\x1b[95m";
    } else if (risk_score >= 18) {
        rating_label = "ELEVATED // EVASION OR GADGET ARTIFACTS";
        rating_col   = COL_AMBER;
        rating_ansi  = "\x1b[93m";
    }

    const char *tname = g_api->target_name();
    g_api->printf_color(COL_CYAN, "\x1b[96m",
        "+======================================================================================+\n");
    g_api->printf_color(COL_CYAN, "\x1b[96m",
        "|  NEXUS REDTEAM // VULN_HUNTER v1.2.0 -- ATTACK SURFACE & STACK AUDITOR               |\n");
    g_api->printf_color(COL_CYAN, "\x1b[96m",
        "+======================================================================================+\n");
    g_api->printf_color(COL_PRIMARY, "\x1b[97m",
        "  Target: %-28s  Entry: 0x%08llx  Insns Audited: %u (%d exec sec)\n",
        (tname && tname[0]) ? tname : "<loaded_elf>",
        (unsigned long long)g_api->target_entry(),
        (unsigned)total_insns,
        exec_sections);

    if (finding_count > 0) {
        g_api->printf_color(COL_DIM, "\x1b[90m",
            "  SEV     CATEGORY        VADDR         SYMBOL+DELTA             TELEMETRY\n");
        g_api->printf_color(COL_DIM, "\x1b[90m",
            "  --------------------------------------------------------------------------------------\n");

        for (int i = 0; i < finding_count; ++i) {
            const finding_t &f = g_findings[i];
            const char *sev_str  = "[INFO]";
            uint32_t    sev_col  = COL_PRIMARY;
            const char *sev_ansi = "\x1b[37m";
            if (f.sev == SEV_CRIT) {
                sev_str  = "[CRIT]";
                sev_col  = COL_RED;
                sev_ansi = "\x1b[91m";
            } else if (f.sev == SEV_HIGH) {
                sev_str  = "[HIGH]";
                sev_col  = COL_MAGENTA;
                sev_ansi = "\x1b[95m";
            } else if (f.sev == SEV_MED) {
                sev_str  = "[MED ]";
                sev_col  = COL_AMBER;
                sev_ansi = "\x1b[93m";
            }

            g_api->printf_color(sev_col, sev_ansi,
                "  %-6s  %-14s  0x%010llx  %-23s  %s\n",
                sev_str,
                f.category,
                (unsigned long long)f.vaddr,
                f.location,
                f.detail);
        }
    }

    g_api->printf_color(COL_DIM, "\x1b[90m",
        "  --------------------------------------------------------------------------------------\n");
    g_api->printf_color(COL_PURPLE, "\x1b[95m",
        "  [SCORECARD] W^X:%d | EntropySec:%d | StackBufs(>=0x%x):%d (max:0x%x) | InputSinks:%d\n",
        wx_sections, entropy_sections, (unsigned)min_stack_frame,
        stack_buffers, (unsigned)max_frame, input_sinks);
    g_api->printf_color(COL_PURPLE, "\x1b[95m",
        "              IndCalls:%d | IndJmps:%d | Syscalls:%d | AntiDebug(RDTSC):%d | PopRetROP:%d\n",
        indirect_calls, indirect_jumps, syscall_gates, antidebug_traps, pop_ret_gadgets);
    g_api->printf_color(rating_col, rating_ansi,
        "  [VERDICT]   Attack Surface Score: %d/100 -> %s (%d bookmarks added)\n",
        risk_score, rating_label, bookmark_count);

    g_api->ui_notify("vuln_hunter: attack surface scorecard & bookmarks updated!");
    return 0;
}

extern "C" int plugin_on_load(int plugin_id, const nexus_api_t *api) {
    if (!api || api->abi_version != NEXUS_PLUGIN_ABI_VERSION) {
        return -1;
    }
    g_api = api;

    const bool ok = g_api->register_cmd(
        plugin_id,
        "vulnhunt",
        "vulnhunt [min_stack_bytes]",
        "Audit dangerous calls, stack buffers, indirect CF, traps & W^X posture",
        &cmd_vulnhunt
    );
    if (!ok) {
        return -2;
    }

    g_api->ui_notify("vuln_hunter v1.2.0 armed! Run 'vulnhunt' to audit target.");
    return 0;
}

extern "C" void plugin_on_unload(int plugin_id) {
    (void)plugin_id;
    g_api = nullptr;
}

} // namespace

NEXUS_DECLARE_PLUGIN(
    "vuln_hunter",
    "1.2.0",
    "NEXUS RedTeam",
    "Heuristic Dangerous Call & Stack Frame Auditor",
    &plugin_on_load,
    &plugin_on_unload
);
