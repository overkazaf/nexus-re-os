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

const nexus_api_t *g_api = nullptr;

enum cipher_mode_t : uint8_t {
    MODE_XOR  = 0,
    MODE_ROR1 = 1, // Decodes ROL1-obfuscated byte via 8-bit ROR 1
    MODE_ROL1 = 2  // Decodes ROR1-obfuscated byte via 8-bit ROL 1
};

struct deobf_hit_t {
    uint64_t      vaddr;
    char          sec_name[16];
    cipher_mode_t mode;
    uint8_t       key;
    uint16_t      len;
    int           score;
    char          decoded[56];
};

constexpr int MAX_HITS = 48;
deobf_hit_t g_hits[MAX_HITS];

uint8_t decode_byte(uint8_t b, cipher_mode_t mode, uint8_t key) {
    if (mode == MODE_XOR) {
        return (uint8_t)(b ^ key);
    } else if (mode == MODE_ROR1) {
        return (uint8_t)((b >> 1) | (b << 7));
    } else {
        return (uint8_t)((b << 1) | (b >> 7));
    }
}

bool is_printable_ascii(uint8_t c) {
    return c >= 0x20U && c <= 0x7EU;
}

bool is_alpha(uint8_t c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

bool is_digit(uint8_t c) {
    return (c >= '0' && c <= '9');
}

uint8_t to_upper(uint8_t c) {
    if (c >= 'a' && c <= 'z') return (uint8_t)(c - ('a' - 'A'));
    return c;
}

bool is_common_sym(uint8_t c) {
    switch (c) {
        case ' ': case '_': case '-': case '{': case '}':
        case '/': case '.': case ':': case '!': case '?':
        case '=': case '+': case ',': case '[': case ']':
        case '(': case ')': case '@': case '#':
            return true;
        default:
            return false;
    }
}

bool str_starts_with(const char *s, const char *prefix) {
    size_t i = 0;
    while (prefix[i] != '\0') {
        if (s[i] != prefix[i]) return false;
        i++;
    }
    return true;
}

bool contains_icase(const char *hay, size_t hay_len, const char *needle) {
    size_t nlen = 0;
    while (needle[nlen] != '\0') nlen++;
    if (nlen == 0 || hay_len < nlen) return false;

    for (size_t i = 0; i + nlen <= hay_len; i++) {
        bool ok = true;
        for (size_t j = 0; j < nlen; j++) {
            if (to_upper((uint8_t)hay[i + j]) != to_upper((uint8_t)needle[j])) {
                ok = false;
                break;
            }
        }
        if (ok) return true;
    }
    return false;
}

int parse_uint_arg(const char *s, int fallback) {
    if (!s || s[0] == '\0') return fallback;
    int val = 0;
    for (size_t i = 0; s[i] != '\0'; i++) {
        if (s[i] < '0' || s[i] > '9') return fallback;
        val = val * 10 + (s[i] - '0');
    }
    return (val > 0) ? val : fallback;
}

bool is_target_data_section(const nexus_section_info_t &sec) {
    if (sec.size < 4 || sec.vaddr == 0) return false;
    if (str_starts_with(sec.name, ".rodata") ||
        str_starts_with(sec.name, ".data")) {
        return true;
    }
    // Also inspect non-executable allocated data sections in stripped binaries
    if ((sec.flags & 0x2U) && !(sec.flags & 0x4U)) {
        if (!str_starts_with(sec.name, ".bss") &&
            !str_starts_with(sec.name, ".eh_frame") &&
            !str_starts_with(sec.name, ".note")) {
            return true;
        }
    }
    return false;
}

bool is_zero_pad_or_plain_null(const uint8_t *raw, size_t buf_len, size_t idx) {
    if (raw[idx] != 0x00U) return false;
    // Two or more consecutive 0x00 bytes (or section boundary 0x00) = alignment zero-padding
    if (idx == 0 || raw[idx - 1] == 0x00U) return true;
    if (idx + 1 < buf_len && raw[idx + 1] == 0x00U) return true;
    // Trailing '\0' of an immediately preceding plaintext ASCII string
    if (idx >= 3 &&
        is_printable_ascii(raw[idx - 1]) &&
        is_printable_ascii(raw[idx - 2]) &&
        is_printable_ascii(raw[idx - 3])) {
        return true;
    }
    return false;
}

bool decodes_as_valid_char(const uint8_t *raw, size_t buf_len, size_t idx,
                           cipher_mode_t mode, uint8_t key) {
    if (is_zero_pad_or_plain_null(raw, buf_len, idx)) {
        return false;
    }
    return is_printable_ascii(decode_byte(raw[idx], mode, key));
}

int score_candidate(const uint8_t *raw, size_t buf_len, size_t pos,
                    cipher_mode_t mode, uint8_t key, size_t min_len,
                    char *out_str, size_t out_cap, size_t *out_len) {
    if (raw[pos] == 0x00U) return -1;

    // Must be the start of a maximal printable run under this cipher
    if (pos > 0 && decodes_as_valid_char(raw, buf_len, pos - 1, mode, key)) {
        return -1;
    }

    size_t len = 0;
    size_t raw_printable = 0;
    size_t alphas = 0;
    size_t digits = 0;
    size_t common = 0;
    size_t weird  = 0;
    bool   has_lbrace = false;
    bool   has_rbrace = false;
    uint8_t prev_dc   = 0;
    int     run_same  = 0;

    uint32_t seen_mask_lo = 0;
    uint32_t seen_mask_hi = 0;
    int distinct_chars = 0;

    char temp[128];
    const size_t max_scan = (buf_len - pos < 120) ? (buf_len - pos) : 120;

    while (len < max_scan) {
        if (is_zero_pad_or_plain_null(raw, buf_len, pos + len)) {
            break;
        }
        const uint8_t rb = raw[pos + len];
        const uint8_t dc = decode_byte(rb, mode, key);
        if (!is_printable_ascii(dc)) {
            break;
        }
        if (dc == prev_dc) {
            run_same++;
            if (run_same >= 6) break; // Stop on padding sleds
        } else {
            prev_dc  = dc;
            run_same = 1;
        }
        if (is_printable_ascii(rb)) {
            raw_printable++;
        }

        temp[len] = (char)dc;
        if (is_alpha(dc)) {
            alphas++;
        } else if (is_digit(dc)) {
            digits++;
        } else if (is_common_sym(dc)) {
            common++;
            if (dc == '{') has_lbrace = true;
            if (dc == '}' && has_lbrace) has_rbrace = true;
        } else {
            weird++;
        }

        const uint32_t idx = (uint32_t)(dc - 0x20U) & 63U;
        if (idx < 32U) {
            if (!(seen_mask_lo & (1U << idx))) {
                seen_mask_lo |= (1U << idx);
                distinct_chars++;
            }
        } else {
            const uint32_t hi = idx - 32U;
            if (!(seen_mask_hi & (1U << hi))) {
                seen_mask_hi |= (1U << hi);
                distinct_chars++;
            }
        }
        len++;
    }

    if (len < min_len) return -1;
    if (distinct_chars < 4 || alphas < 3) return -1;

    // Reject if the raw bytes were already plain printable ASCII!
    if (raw_printable == len) return -1;
    if (mode != MODE_XOR && raw_printable * 2 > len) return -1;

    // Require strong clean-text ratio (>= 82% alphanumeric + standard punctuation)
    const size_t clean_count = alphas + digits + common;
    if (clean_count * 100 < len * 82) return -1;
    if (weird * 100 > len * 15) return -1;

    const bool null_terminated =
        (pos + len < buf_len) && (decode_byte(raw[pos + len], mode, key) == 0x00U);

    int score = (int)(len * 3) + distinct_chars * 2 + (int)(alphas * 2) - (int)(weird * 8);
    if (null_terminated) {
        score += 45;
    }

    int keyword_bonus = 0;
    if (has_lbrace && has_rbrace)                       keyword_bonus += 40;
    if (contains_icase(temp, len, "NEXUS"))             keyword_bonus += 45;
    if (contains_icase(temp, len, "FLAG"))              keyword_bonus += 40;
    if (contains_icase(temp, len, "KEY"))               keyword_bonus += 30;
    if (contains_icase(temp, len, "SECRET"))            keyword_bonus += 35;
    if (contains_icase(temp, len, "PASS"))              keyword_bonus += 28;
    if (contains_icase(temp, len, "LICENSE"))           keyword_bonus += 32;
    if (contains_icase(temp, len, "ACCESS"))            keyword_bonus += 25;
    if (contains_icase(temp, len, "GRANTED"))           keyword_bonus += 28;
    if (contains_icase(temp, len, "ADMIN"))             keyword_bonus += 25;
    if (contains_icase(temp, len, "TOKEN"))             keyword_bonus += 25;
    if (contains_icase(temp, len, "HTTP"))              keyword_bonus += 30;
    if (contains_icase(temp, len, "/BIN"))              keyword_bonus += 32;
    if (contains_icase(temp, len, "/ETC"))              keyword_bonus += 28;

    score += keyword_bonus;

    // Require either encrypted null-termination right after string OR high-value keyword match
    if (!null_terminated && keyword_bonus < 30) {
        return -1;
    }

    // Enforce high quality threshold so zero random binary noise slips through
    if (score < 72) {
        return -1;
    }

    const size_t copy_n = (len < out_cap - 1) ? len : (out_cap - 1);
    for (size_t i = 0; i < copy_n; i++) {
        out_str[i] = temp[i];
    }
    out_str[copy_n] = '\0';
    *out_len = len;
    return score;
}

void format_comment(const deobf_hit_t &h, char *out, size_t cap) {
    static const char HEX[] = "0123456789ABCDEF";
    size_t p = 0;
    auto push_str = [&](const char *s) {
        for (size_t i = 0; s[i] && p + 1 < cap; i++) out[p++] = s[i];
    };

    push_str("[DEOBF ");
    if (h.mode == MODE_XOR) {
        push_str("XOR 0x");
        if (p + 2 < cap) {
            out[p++] = HEX[(h.key >> 4) & 0xF];
            out[p++] = HEX[h.key & 0xF];
        }
    } else if (h.mode == MODE_ROR1) {
        push_str("ROL1/ROR1");
    } else {
        push_str("ROR1/ROL1");
    }
    push_str("] \"");
    for (size_t i = 0; h.decoded[i] && p + 3 < cap; i++) {
        out[p++] = h.decoded[i];
    }
    if (p + 2 < cap) out[p++] = '"';
    out[p] = '\0';
}

int run_deobf_scan(size_t min_len, bool verbose) {
    if (!g_api || !g_api->has_target()) {
        if (verbose && g_api) {
            g_api->printf_color(COL_RED, "\x1b[91m", "[deobf] No target ELF loaded.\n");
        }
        return -1;
    }

    if (min_len < 4) min_len = 4;
    if (min_len > 48) min_len = 48;

    constexpr size_t WIN_SIZE = 4096;
    constexpr size_t OVERLAP  = 128;
    uint8_t *buf = static_cast<uint8_t *>(g_api->malloc(WIN_SIZE + OVERLAP));
    if (!buf) {
        if (verbose) {
            g_api->printf_color(COL_RED, "\x1b[91m", "[deobf] Out of heap memory.\n");
        }
        return -1;
    }

    int hit_count = 0;
    const int sec_count = g_api->section_count();

    // Check if target has any dedicated data sections; if not, scan all allocated sections
    bool has_data_sec = false;
    for (int s = 0; s < sec_count; s++) {
        nexus_section_info_t sec;
        if (g_api->section_get(s, &sec) && is_target_data_section(sec)) {
            has_data_sec = true;
            break;
        }
    }

    for (int s = 0; s < sec_count && hit_count < MAX_HITS; s++) {
        nexus_section_info_t sec;
        if (!g_api->section_get(s, &sec)) continue;
        if (sec.size < min_len || sec.vaddr == 0) continue;
        if (has_data_sec && !is_target_data_section(sec)) continue;

        uint64_t offset = 0;
        while (offset < sec.size && hit_count < MAX_HITS) {
            const uint64_t rem = sec.size - offset;
            const size_t read_len = (rem > (WIN_SIZE + OVERLAP))
                ? (WIN_SIZE + OVERLAP)
                : (size_t)rem;

            if (!g_api->read_mem(sec.vaddr + offset, buf, read_len)) {
                break;
            }

            const size_t pos_limit = (rem > WIN_SIZE) ? WIN_SIZE : read_len;

            for (size_t pos = 0; pos + min_len <= read_len && pos < pos_limit; pos++) {
                int best_score = -1;
                cipher_mode_t best_mode = MODE_XOR;
                uint8_t best_key = 0;
                size_t best_len = 0;
                char best_str[56];
                best_str[0] = '\0';

                char cand_str[56];
                size_t cand_len = 0;

                // 1. Test single-byte XOR keys 0x01 .. 0xFF
                for (unsigned k = 1; k <= 0xFFU; k++) {
                    // Fast pre-reject before full scoring: first 3 bytes must decode to printable ASCII
                    const uint8_t kk = (uint8_t)k;
                    if (!is_printable_ascii((uint8_t)(buf[pos] ^ kk)) ||
                        !is_printable_ascii((uint8_t)(buf[pos + 1] ^ kk)) ||
                        !is_printable_ascii((uint8_t)(buf[pos + 2] ^ kk))) {
                        continue;
                    }
                    int sc = score_candidate(buf, read_len, pos, MODE_XOR, kk, min_len,
                                             cand_str, sizeof(cand_str), &cand_len);
                    if (sc > best_score) {
                        best_score = sc;
                        best_mode  = MODE_XOR;
                        best_key   = kk;
                        best_len   = cand_len;
                        for (size_t c = 0; c < sizeof(best_str); c++) {
                            best_str[c] = cand_str[c];
                            if (!cand_str[c]) break;
                        }
                    }
                }

                // 2. Test bitwise ROL1 / ROR1 obfuscation
                {
                    int sc_ror = score_candidate(buf, read_len, pos, MODE_ROR1, 1, min_len,
                                                 cand_str, sizeof(cand_str), &cand_len);
                    if (sc_ror > best_score) {
                        best_score = sc_ror;
                        best_mode  = MODE_ROR1;
                        best_key   = 1;
                        best_len   = cand_len;
                        for (size_t c = 0; c < sizeof(best_str); c++) {
                            best_str[c] = cand_str[c];
                            if (!cand_str[c]) break;
                        }
                    }

                    int sc_rol = score_candidate(buf, read_len, pos, MODE_ROL1, 1, min_len,
                                                 cand_str, sizeof(cand_str), &cand_len);
                    if (sc_rol > best_score) {
                        best_score = sc_rol;
                        best_mode  = MODE_ROL1;
                        best_key   = 1;
                        best_len   = cand_len;
                        for (size_t c = 0; c < sizeof(best_str); c++) {
                            best_str[c] = cand_str[c];
                            if (!cand_str[c]) break;
                        }
                    }
                }

                if (best_score > 0 && hit_count < MAX_HITS) {
                    const uint64_t hit_vaddr = sec.vaddr + offset + (uint64_t)pos;

                    // Deduplicate across overlapping chunk boundary
                    bool dup = false;
                    for (int h = 0; h < hit_count; h++) {
                        if (g_hits[h].vaddr == hit_vaddr) {
                            dup = true;
                            break;
                        }
                    }

                    if (!dup) {
                        deobf_hit_t &dst = g_hits[hit_count++];
                        dst.vaddr = hit_vaddr;
                        size_t sn = 0;
                        while (sn + 1 < sizeof(dst.sec_name) && sec.name[sn]) {
                            dst.sec_name[sn] = sec.name[sn];
                            sn++;
                        }
                        dst.sec_name[sn] = '\0';
                        dst.mode  = best_mode;
                        dst.key   = best_key;
                        dst.len   = (uint16_t)best_len;
                        dst.score = best_score;
                        for (size_t c = 0; c < sizeof(dst.decoded); c++) {
                            dst.decoded[c] = best_str[c];
                            if (!best_str[c]) break;
                        }

                        char cmt[80];
                        format_comment(dst, cmt, sizeof(cmt));
                        g_api->add_comment(dst.vaddr, cmt);
                        g_api->add_bookmark(dst.vaddr, "DEOBF_STR");
                    }

                    // Advance past this decoded blob so inner substrings aren't rescanned
                    pos += (best_len > 1) ? (best_len - 1) : 0;
                }
            }

            offset += WIN_SIZE;
        }
    }

    g_api->free(buf);

    if (verbose) {
        g_api->printf_color(COL_CYAN, "\x1b[96m",
            "=== [ DEOBF_XOR // Heuristic XOR & Bit-Rotate String Deobfuscator (min_len=%u) ] ===\n",
            (unsigned)min_len);
        g_api->printf_color(COL_DIM, "\x1b[90m",
            "VADDR          SECTION     CIPHER       LEN  SCORE  DECODED PLAINTEXT\n");
        g_api->printf_color(COL_DIM, "\x1b[90m",
            "----------------------------------------------------------------------------------------\n");

        for (int i = 0; i < hit_count; i++) {
            const deobf_hit_t &h = g_hits[i];
            char alg[16];
            static const char HEX[] = "0123456789ABCDEF";
            if (h.mode == MODE_XOR) {
                alg[0] = 'X'; alg[1] = 'O'; alg[2] = 'R'; alg[3] = ' ';
                alg[4] = '0'; alg[5] = 'x';
                alg[6] = HEX[(h.key >> 4) & 0xF];
                alg[7] = HEX[h.key & 0xF];
                alg[8] = '\0';
            } else if (h.mode == MODE_ROR1) {
                const char *s = "ROL1->ROR1";
                for (int k = 0; k <= 10; k++) alg[k] = s[k];
            } else {
                const char *s = "ROR1->ROL1";
                for (int k = 0; k <= 10; k++) alg[k] = s[k];
            }

            const uint32_t row_col  = (h.score >= 115) ? COL_GREEN : COL_PRIMARY;
            const char    *row_ansi = (h.score >= 115) ? "\x1b[92m" : "\x1b[97m";

            g_api->printf_color(row_col, row_ansi,
                "0x%010llx   %-10s  %-11s  %3u  %5d  \"%s\"\n",
                (unsigned long long)h.vaddr,
                h.sec_name[0] ? h.sec_name : "<data>",
                alg,
                (unsigned)h.len,
                h.score,
                h.decoded);
        }

        if (hit_count == 0) {
            g_api->printf_color(COL_AMBER, "\x1b[93m",
                "[deobf] No obfuscated XOR / ROL1 / ROR1 strings found (min_len=%u).\n",
                (unsigned)min_len);
        } else {
            g_api->printf_color(COL_MAGENTA, "\x1b[95m",
                "[deobf] Recovered & annotated %d obfuscated string(s).\n", hit_count);
            g_api->ui_notify("deobf_xor: obfuscated strings decoded & annotated!");
        }
    }

    return hit_count;
}

extern "C" int cmd_deobf(int argc, char **argv) {
    int min_len = 6;
    if (argc >= 2) {
        min_len = parse_uint_arg(argv[1], 6);
    }
    run_deobf_scan((size_t)min_len, true);
    return 0;
}

extern "C" void analyze_deobf(uint64_t base_vaddr, size_t image_size) {
    (void)base_vaddr;
    (void)image_size;
    // Silent comment-only annotation pass during auto-analysis
    run_deobf_scan(6, false);
}

extern "C" int plugin_on_load(int plugin_id, const nexus_api_t *api) {
    if (!api || api->abi_version != NEXUS_PLUGIN_ABI_VERSION) return -1;
    g_api = api;

    g_api->register_cmd(plugin_id,
                        "deobf",
                        "deobf [min_len]",
                        "Decode single-byte XOR & ROL1/ROR1 obfuscated strings in .rodata/.data",
                        &cmd_deobf);
    g_api->register_analyzer(plugin_id, "deobf_xor_strings", &analyze_deobf);
    return 0;
}

extern "C" void plugin_on_unload(int plugin_id) {
    (void)plugin_id;
    g_api = nullptr;
}

} // namespace

NEXUS_DECLARE_PLUGIN(
    "deobf_xor",
    "1.0.0",
    "NEXUS Ring-0 Labs",
    "Heuristic single-byte XOR & ROL1/ROR1 string deobfuscator",
    &plugin_on_load,
    &plugin_on_unload
);
