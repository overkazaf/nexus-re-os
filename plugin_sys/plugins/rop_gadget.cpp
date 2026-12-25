#include <nexus_plugin.h>

namespace {

constexpr uint32_t COL_CYAN    = 0xFF00F0FFU;
constexpr uint32_t COL_GREEN   = 0xFF00FF9CU;
constexpr uint32_t COL_AMBER   = 0xFFFFB000U;
constexpr uint32_t COL_MAGENTA = 0xFFFF2A85U;
constexpr uint32_t COL_PRIMARY = 0xFFD8E4F0U;
constexpr uint32_t COL_DIM     = 0xFF637B96U;
constexpr uint32_t COL_RED     = 0xFFFF3B3BU;

const nexus_api_t *g_api = nullptr;

struct gadget_entry_t {
    uint64_t vaddr;
    uint8_t  byte_len;
    uint8_t  raw_bytes[10];
    uint16_t dup_count;
    bool     is_key_primitive;
    char     text[76];
};

constexpr int MAX_UNIQUE_GADGETS = 56;
gadget_entry_t g_gadgets[MAX_UNIQUE_GADGETS];

char to_lower_c(char c) {
    if (c >= 'A' && c <= 'Z') return (char)(c + ('a' - 'A'));
    return c;
}

bool cstr_eq(const char *a, const char *b) {
    size_t i = 0;
    while (a[i] && b[i]) {
        if (a[i] != b[i]) return false;
        i++;
    }
    return a[i] == b[i];
}

bool cstr_contains_icase(const char *hay, const char *needle) {
    if (!needle || !needle[0]) return true;
    size_t nlen = 0;
    while (needle[nlen]) nlen++;

    size_t hlen = 0;
    while (hay[hlen]) hlen++;
    if (hlen < nlen) return false;

    for (size_t i = 0; i + nlen <= hlen; i++) {
        bool match = true;
        for (size_t j = 0; j < nlen; j++) {
            if (to_lower_c(hay[i + j]) != to_lower_c(needle[j])) {
                match = false;
                break;
            }
        }
        if (match) return true;
    }
    return false;
}

bool is_invalid_mnemonic(const char *m) {
    if (!m || !m[0]) return true;
    if (m[0] == '?' || m[0] == '(') return true;
    if (cstr_eq(m, "db") || cstr_eq(m, "bad") || cstr_eq(m, "invalid") ||
        cstr_eq(m, "ud2") || cstr_eq(m, "hlt") || cstr_eq(m, "int3")) {
        return true;
    }
    return false;
}

bool is_highlighted_primitive(const char *gadget_text) {
    if (cstr_contains_icase(gadget_text, "pop rdi") ||
        cstr_contains_icase(gadget_text, "pop rsi") ||
        cstr_contains_icase(gadget_text, "pop rdx") ||
        cstr_contains_icase(gadget_text, "pop rax") ||
        cstr_contains_icase(gadget_text, "pop rcx") ||
        cstr_contains_icase(gadget_text, "syscall") ||
        cstr_contains_icase(gadget_text, "int 0x80") ||
        cstr_contains_icase(gadget_text, "int 80") ||
        cstr_contains_icase(gadget_text, "xor eax, eax") ||
        cstr_contains_icase(gadget_text, "xor rax, rax") ||
        cstr_contains_icase(gadget_text, "leave ; ret")) {
        return true;
    }
    return false;
}

bool validate_and_format_chain(uint64_t start_vaddr, uint64_t term_start, uint64_t term_end,
                               char *out_text, size_t out_cap) {
    if (start_vaddr >= term_end || (term_end - start_vaddr) > 10ULL) {
        return false;
    }

    uint64_t cur = start_vaddr;
    int steps = 0;
    size_t pos = 0;
    out_text[0] = '\0';

    auto append_str = [&](const char *s) {
        for (size_t i = 0; s[i] && pos + 1 < out_cap; i++) {
            out_text[pos++] = s[i];
        }
        out_text[pos] = '\0';
    };

    while (cur < term_end && steps < 6) {
        nexus_insn_t ins;
        const int len = g_api->disasm_one(cur, &ins);
        if (len <= 0 || ins.len == 0) return false;
        if (cur + ins.len > term_end) return false;
        if (is_invalid_mnemonic(ins.mnemonic)) return false;

        // Filter 0x00 0x00 zero-padding ("add [rax], al")
        if (ins.len == 2 && ins.bytes[0] == 0x00U && ins.bytes[1] == 0x00U) {
            return false;
        }
        // Reject raw embedded 0xCC int3 or 0xF4 hlt
        if (ins.bytes[0] == 0xCCU || ins.bytes[0] == 0xF4U) {
            return false;
        }

        const uint64_t next_addr = cur + ins.len;

        if (next_addr < term_end) {
            // Intermediate instruction before final ret: must not branch, call, or return early!
            if (ins.is_branch || ins.is_cond_branch || ins.is_call || ins.is_ret) {
                return false;
            }
            // Only allow trap/syscall inside the terminal tail (syscall;ret or int 0x80;ret)
            if (ins.is_trap_or_priv && cur < term_start) {
                return false;
            }
        } else {
            // Final instruction landing on term_end MUST be the terminal ret (0xC3)
            if (!ins.is_ret && ins.bytes[0] != 0xC3U) {
                return false;
            }
        }

        if (steps > 0) {
            append_str(" ; ");
        }
        append_str(ins.mnemonic);
        if (ins.operands[0] != '\0') {
            append_str(" ");
            append_str(ins.operands);
        }

        cur = next_addr;
        steps++;
    }

    return (cur == term_end && steps >= 1);
}

void record_gadget(uint64_t vaddr, uint8_t byte_len, const char *text, const char *filter,
                   int *unique_count, int *total_valid) {
    if (!cstr_contains_icase(text, filter)) {
        return;
    }

    (*total_valid)++;

    // Deduplicate against already-discovered gadget sequences
    for (int i = 0; i < *unique_count; i++) {
        if (cstr_eq(g_gadgets[i].text, text)) {
            if (g_gadgets[i].dup_count < 0xFFFFU) {
                g_gadgets[i].dup_count++;
            }
            return;
        }
    }

    const bool is_prim = is_highlighted_primitive(text);

    int slot = -1;
    if (*unique_count < MAX_UNIQUE_GADGETS) {
        slot = (*unique_count)++;
    } else if (is_prim) {
        // Evict a non-primitive slot so classic primitives are never dropped!
        for (int i = MAX_UNIQUE_GADGETS - 1; i >= 0; i--) {
            if (!g_gadgets[i].is_key_primitive) {
                slot = i;
                break;
            }
        }
    }

    if (slot < 0) return;

    gadget_entry_t &g = g_gadgets[slot];
    g.vaddr            = vaddr;
    g.byte_len         = (byte_len <= 10) ? byte_len : 10;
    g.dup_count        = 1;
    g.is_key_primitive = is_prim;
    g_api->read_mem(vaddr, g.raw_bytes, g.byte_len);

    size_t k = 0;
    while (k + 1 < sizeof(g.text) && text[k]) {
        g.text[k] = text[k];
        k++;
    }
    g.text[k] = '\0';
}

void format_bytes_col(const uint8_t *b, uint8_t n, char *out, size_t cap) {
    static const char HX[] = "0123456789abcdef";
    size_t p = 0;
    const uint8_t show = (n > 7) ? 7 : n;
    for (uint8_t i = 0; i < show && p + 3 < cap; i++) {
        if (i > 0) out[p++] = ' ';
        out[p++] = HX[(b[i] >> 4) & 0xF];
        out[p++] = HX[b[i] & 0xF];
    }
    out[p] = '\0';
}

extern "C" int cmd_rop(int argc, char **argv) {
    if (!g_api || !g_api->has_target()) {
        if (g_api) {
            g_api->printf_color(COL_RED, "\x1b[91m", "[rop] No target ELF loaded.\n");
        }
        return -1;
    }

    char filter[64];
    filter[0] = '\0';
    if (argc >= 2) {
        size_t fp = 0;
        for (int a = 1; a < argc && fp + 2 < sizeof(filter); a++) {
            if (a > 1) filter[fp++] = ' ';
            for (size_t c = 0; argv[a][c] && fp + 1 < sizeof(filter); c++) {
                filter[fp++] = argv[a][c];
            }
        }
        filter[fp] = '\0';
    }

    constexpr size_t WIN_SIZE = 4096;
    constexpr size_t MARGIN   = 16;
    uint8_t *buf = static_cast<uint8_t *>(g_api->malloc(WIN_SIZE + MARGIN));
    if (!buf) {
        g_api->printf_color(COL_RED, "\x1b[91m", "[rop] Out of kernel heap memory.\n");
        return -1;
    }

    int unique_count = 0;
    int total_valid  = 0;
    const int sec_count = g_api->section_count();

    bool has_exec_sec = false;
    for (int s = 0; s < sec_count; s++) {
        nexus_section_info_t sec;
        if (g_api->section_get(s, &sec) && sec.size > 0 && (sec.flags & 0x4U)) {
            has_exec_sec = true;
            break;
        }
    }

    char chain_text[76];

    for (int s = 0; s < sec_count; s++) {
        nexus_section_info_t sec;
        if (!g_api->section_get(s, &sec)) continue;
        if (sec.size == 0 || sec.vaddr == 0) continue;
        if (has_exec_sec && !(sec.flags & 0x4U)) continue;

        uint64_t offset = 0;
        while (offset < sec.size) {
            const uint64_t rem = sec.size - offset;
            const size_t read_len = (rem > (WIN_SIZE + MARGIN))
                ? (WIN_SIZE + MARGIN)
                : (size_t)rem;

            if (!g_api->read_mem(sec.vaddr + offset, buf, read_len)) {
                break;
            }

            const size_t anchor_limit = (rem > WIN_SIZE) ? WIN_SIZE : read_len;

            for (size_t i = 0; i < anchor_limit; i++) {
                if (buf[i] != 0xC3U) continue;

                const uint64_t ret_vaddr = sec.vaddr + offset + (uint64_t)i;
                const uint64_t term_end  = ret_vaddr + 1ULL;

                // Check if preceded immediately by syscall (0F 05) or int 0x80 (CD 80)
                bool is_sys_ret = false;
                uint64_t term_start = ret_vaddr;

                if (ret_vaddr >= sec.vaddr + 2ULL) {
                    uint8_t prev2[2] = {0, 0};
                    if (g_api->read_mem(ret_vaddr - 2ULL, prev2, 2)) {
                        if ((prev2[0] == 0x0FU && prev2[1] == 0x05U) ||
                            (prev2[0] == 0xCDU && prev2[1] == 0x80U)) {
                            is_sys_ret = true;
                            term_start = ret_vaddr - 2ULL;
                        }
                    }
                }

                if (is_sys_ret) {
                    // Include standalone syscall;ret / int 0x80;ret (back=0) plus 1..6 bytes prior
                    for (uint64_t back = 0; back <= 6ULL; back++) {
                        if (term_start < sec.vaddr + back) break;
                        const uint64_t cand_start = term_start - back;
                        if (validate_and_format_chain(cand_start, term_start, term_end,
                                                      chain_text, sizeof(chain_text))) {
                            record_gadget(cand_start,
                                          (uint8_t)(term_end - cand_start),
                                          chain_text,
                                          filter,
                                          &unique_count,
                                          &total_valid);
                        }
                    }
                } else {
                    // Walk backward 1..6 bytes before 0xC3 ret
                    for (uint64_t back = 1; back <= 6ULL; back++) {
                        if (term_start < sec.vaddr + back) break;
                        const uint64_t cand_start = term_start - back;
                        if (validate_and_format_chain(cand_start, term_start, term_end,
                                                      chain_text, sizeof(chain_text))) {
                            record_gadget(cand_start,
                                          (uint8_t)(term_end - cand_start),
                                          chain_text,
                                          filter,
                                          &unique_count,
                                          &total_valid);
                        }
                    }
                }
            }

            offset += WIN_SIZE;
        }
    }

    g_api->free(buf);

    // Order highlighted primitives first (preserving address order within each group)
    for (int i = 1; i < unique_count; i++) {
        if (!g_gadgets[i].is_key_primitive) continue;
        int j = i;
        while (j > 0 && !g_gadgets[j - 1].is_key_primitive) {
            gadget_entry_t tmp = g_gadgets[j - 1];
            g_gadgets[j - 1]   = g_gadgets[j];
            g_gadgets[j]       = tmp;
            j--;
        }
    }

    if (filter[0]) {
        g_api->printf_color(COL_CYAN, "\x1b[96m",
            "=== [ ROP_GADGET // Executable Gadget Scanner (filter=\"%s\") ] ===\n", filter);
    } else {
        g_api->printf_color(COL_CYAN, "\x1b[96m",
            "=== [ ROP_GADGET // Executable Gadget Scanner (ret / syscall;ret / int 0x80;ret) ] ===\n");
    }
    g_api->printf_color(COL_DIM, "\x1b[90m",
        "VADDR          BYTES                  HITS  TAG          GADGET SEQUENCE\n");
    g_api->printf_color(COL_DIM, "\x1b[90m",
        "------------------------------------------------------------------------------------------\n");

    int prim_shown = 0;
    for (int i = 0; i < unique_count; i++) {
        const gadget_entry_t &g = g_gadgets[i];
        char bcol[24];
        format_bytes_col(g.raw_bytes, g.byte_len, bcol, sizeof(bcol));

        if (g.is_key_primitive) {
            prim_shown++;
            g_api->printf_color(COL_GREEN, "\x1b[92m",
                "0x%010llx   %-21s  %3ux  [PRIMITIVE]  %s\n",
                (unsigned long long)g.vaddr,
                bcol,
                (unsigned)g.dup_count,
                g.text);
        } else {
            g_api->printf_color(COL_PRIMARY, "\x1b[97m",
                "0x%010llx   %-21s  %3ux  [GADGET]     %s\n",
                (unsigned long long)g.vaddr,
                bcol,
                (unsigned)g.dup_count,
                g.text);
        }
    }

    if (unique_count == 0) {
        g_api->printf_color(COL_AMBER, "\x1b[93m",
            "[rop] No aligned gadget sequences matched%s%s.\n",
            filter[0] ? " filter: " : "",
            filter[0] ? filter : "");
    } else {
        g_api->printf_color(COL_MAGENTA, "\x1b[95m",
            "[rop] Displayed %d unique gadget(s) (%d key primitive(s), %d total aligned sites).\n",
            unique_count, prim_shown, total_valid);
    }

    return 0;
}

extern "C" int plugin_on_load(int plugin_id, const nexus_api_t *api) {
    if (!api || api->abi_version != NEXUS_PLUGIN_ABI_VERSION) return -1;
    g_api = api;

    g_api->register_cmd(plugin_id,
                        "rop",
                        "rop [filter_substr]",
                        "Scan executable sections for aligned ret / syscall;ret / int 0x80;ret gadgets",
                        &cmd_rop);
    return 0;
}

extern "C" void plugin_on_unload(int plugin_id) {
    (void)plugin_id;
    g_api = nullptr;
}

} // namespace

NEXUS_DECLARE_PLUGIN(
    "rop_gadget",
    "1.0.0",
    "NEXUS Ring-0 Labs",
    "Backward-chaining x86_64 instruction sequence & gadget scanner",
    &plugin_on_load,
    &plugin_on_unload
);
