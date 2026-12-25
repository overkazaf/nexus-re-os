#include <nexus_plugin.h>

// ============================================================================
// NEXUS-RE OS v3.0 APEX // yara_flirt.cpp
// Defensive Binary Triage (YARA-Lite Rule Engine) &
// Compiler/Library Idiom Recognizer (FLIRT Function Signature Engine)
// ============================================================================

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

// ============================================================================
// Freestanding String, Memory & Integer Formatting Helpers (No FPU/SSE/libc)
// ============================================================================

void mem_zero(void *dst, size_t len) {
    uint8_t *p = static_cast<uint8_t *>(dst);
    for (size_t i = 0; i < len; ++i) {
        p[i] = 0;
    }
}

size_t str_len(const char *s) {
    if (!s) return 0;
    size_t n = 0;
    while (s[n] != '\0') ++n;
    return n;
}

void str_copy(char *dst, size_t cap, const char *src) {
    if (!dst || cap == 0) return;
    size_t i = 0;
    if (src) {
        while (i + 1 < cap && src[i] != '\0') {
            dst[i] = src[i];
            ++i;
        }
    }
    dst[i] = '\0';
}

void str_append(char *dst, size_t cap, const char *suffix) {
    if (!dst || cap == 0 || !suffix) return;
    size_t pos = str_len(dst);
    size_t i   = 0;
    while (pos + 1 < cap && suffix[i] != '\0') {
        dst[pos++] = suffix[i++];
    }
    dst[pos] = '\0';
}

void str_append_char(char *dst, size_t cap, char c) {
    if (!dst || cap == 0) return;
    size_t pos = str_len(dst);
    if (pos + 1 < cap) {
        dst[pos]     = c;
        dst[pos + 1] = '\0';
    }
}

void str_append_u32(char *dst, size_t cap, uint32_t val) {
    char rev[16];
    int  n = 0;
    if (val == 0) {
        str_append_char(dst, cap, '0');
        return;
    }
    while (val > 0 && n < 15) {
        rev[n++] = static_cast<char>('0' + (val % 10U));
        val /= 10U;
    }
    while (n > 0) {
        str_append_char(dst, cap, rev[--n]);
    }
}

void str_append_u32_pad2(char *dst, size_t cap, uint32_t val) {
    uint32_t d1 = (val / 10U) % 10U;
    uint32_t d0 = val % 10U;
    str_append_char(dst, cap, static_cast<char>('0' + d1));
    str_append_char(dst, cap, static_cast<char>('0' + d0));
}

void format_hex_u64(char *dst, size_t cap, const char *prefix, uint64_t val, int min_digits) {
    static const char HEX[] = "0123456789abcdef";
    dst[0] = '\0';
    str_append(dst, cap, prefix);

    char rev[20];
    int  n = 0;
    if (val == 0) {
        rev[n++] = '0';
    } else {
        while (val > 0 && n < 16) {
            rev[n++] = HEX[val & 0xFU];
            val >>= 4;
        }
    }
    while (n < min_digits && n < 16) {
        rev[n++] = '0';
    }
    while (n > 0) {
        str_append_char(dst, cap, rev[--n]);
    }
}

uint8_t ascii_lower(uint8_t c) {
    if (c >= 'A' && c <= 'Z') {
        return static_cast<uint8_t>(c + ('a' - 'A'));
    }
    return c;
}

bool is_space(char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

bool is_printable(uint8_t c) {
    return c >= 0x20U && c <= 0x7EU;
}

int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool str_eq(const char *a, const char *b) {
    if (!a || !b) return false;
    size_t i = 0;
    while (a[i] != '\0' && b[i] != '\0') {
        if (a[i] != b[i]) return false;
        ++i;
    }
    return a[i] == b[i];
}

bool str_eq_ci(const char *a, const char *b) {
    if (!a || !b) return false;
    size_t i = 0;
    while (a[i] != '\0' && b[i] != '\0') {
        if (ascii_lower(static_cast<uint8_t>(a[i])) !=
            ascii_lower(static_cast<uint8_t>(b[i]))) {
            return false;
        }
        ++i;
    }
    return a[i] == b[i];
}

bool str_starts_with_ci(const char *s, const char *prefix) {
    if (!s || !prefix) return false;
    size_t i = 0;
    while (prefix[i] != '\0') {
        if (ascii_lower(static_cast<uint8_t>(s[i])) !=
            ascii_lower(static_cast<uint8_t>(prefix[i]))) {
            return false;
        }
        ++i;
    }
    return true;
}

bool str_ends_with(const char *s, const char *suffix) {
    if (!s || !suffix) return false;
    size_t slen = str_len(s);
    size_t xlen = str_len(suffix);
    if (xlen > slen) return false;
    for (size_t i = 0; i < xlen; ++i) {
        if (s[slen - xlen + i] != suffix[i]) return false;
    }
    return true;
}

uint32_t read_le32(const uint8_t *p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t read_le64(const uint8_t *p) {
    return static_cast<uint64_t>(read_le32(p)) |
           (static_cast<uint64_t>(read_le32(p + 4)) << 32);
}

// ============================================================================
// PART 1: YARA-Lite Defensive Binary Triage Rule Engine (8 Built-In + 16 User)
// ============================================================================

constexpr int    MAX_YARA_RULES       = 24;
constexpr int    BUILTIN_RULE_COUNT   = 8;
constexpr int    MAX_CLAUSES_PER_RULE = 3;
constexpr size_t MAX_PAT_BYTES        = 40;
constexpr size_t YARA_CHUNK_SIZE      = 512;
constexpr int    MAX_YARA_HITS        = 48;

enum yara_cat_t : uint8_t {
    CAT_FORMAT        = 0,
    CAT_CRYPTO        = 1,
    CAT_ANTI_ANALYSIS = 2,
    CAT_PACKER        = 3,
    CAT_RUNTIME       = 4,
    CAT_CUSTOM        = 5
};

enum yara_sev_t : uint8_t {
    SEV_INFO = 0,
    SEV_WARN = 1,
    SEV_HIGH = 2
};

enum clause_kind_t : uint8_t {
    CLAUSE_NONE         = 0,
    CLAUSE_HEX_WILDCARD = 1,
    CLAUSE_ASCII_CS     = 2,
    CLAUSE_ASCII_CI     = 3
};

struct yara_clause_t {
    clause_kind_t kind;
    uint8_t       bytes[MAX_PAT_BYTES];
    uint8_t       masks[MAX_PAT_BYTES];
    uint8_t       len;
    bool          anchor_image_start;
    bool          exec_section_only;
    bool          filter_win64_thunk;
};

struct yara_rule_t {
    bool          active;
    bool          is_builtin;
    char          name[36];
    yara_cat_t    category;
    yara_sev_t    severity;
    uint8_t       clause_count;
    yara_clause_t clauses[MAX_CLAUSES_PER_RULE];
    bool          check_entropy;
    uint32_t      min_entropy_hundredths;
    char          summary[56];
};

struct yara_hit_t {
    int        rule_idx;
    bool       has_vaddr;
    uint64_t   vaddr;
    uint64_t   raw_offset;
    uint32_t   hit_count;
    char       evidence[56];
};

yara_rule_t          g_yara_rules[MAX_YARA_RULES];
int                  g_yara_rule_count = 0;
bool                 g_yara_initialized = false;
yara_hit_t           g_yara_hits[MAX_YARA_HITS];
uint8_t              g_yara_scan_buf[YARA_CHUNK_SIZE + MAX_PAT_BYTES];
nexus_section_info_t g_sec_cache[32];

const char *cat_to_str(yara_cat_t cat) {
    switch (cat) {
        case CAT_FORMAT:        return "FORMAT";
        case CAT_CRYPTO:        return "CRYPTO";
        case CAT_ANTI_ANALYSIS: return "ANTI-ANALYSIS";
        case CAT_PACKER:        return "PACKER";
        case CAT_RUNTIME:       return "RUNTIME";
        case CAT_CUSTOM:        return "CUSTOM";
        default:                return "CUSTOM";
    }
}

const char *sev_to_str(yara_sev_t sev) {
    switch (sev) {
        case SEV_INFO: return "INFO";
        case SEV_WARN: return "WARN";
        case SEV_HIGH: return "HIGH";
        default:       return "INFO";
    }
}

uint32_t sev_to_color(yara_sev_t sev) {
    switch (sev) {
        case SEV_HIGH: return COL_RED;
        case SEV_WARN: return COL_AMBER;
        case SEV_INFO:
        default:       return COL_GREEN;
    }
}

const char *sev_to_ansi(yara_sev_t sev) {
    switch (sev) {
        case SEV_HIGH: return "\x1b[91m";
        case SEV_WARN: return "\x1b[93m";
        case SEV_INFO:
        default:       return "\x1b[92m";
    }
}

bool parse_hex_wildcard_clause(const char *pattern_str, yara_clause_t *out_clause, char *out_norm, size_t norm_cap) {
    if (!pattern_str || !out_clause) return false;
    mem_zero(out_clause, sizeof(*out_clause));
    out_clause->kind = CLAUSE_HEX_WILDCARD;

    size_t i   = 0;
    size_t cnt = 0;

    while (pattern_str[i] != '\0') {
        while (pattern_str[i] != '\0' &&
               (is_space(pattern_str[i]) || pattern_str[i] == ',' || pattern_str[i] == '-')) {
            ++i;
        }
        if (pattern_str[i] == '\0') break;

        if (cnt >= MAX_PAT_BYTES) {
            return false;
        }

        // Optional 0x / 0X prefix before a byte token
        if (pattern_str[i] == '0' && (pattern_str[i + 1] == 'x' || pattern_str[i + 1] == 'X')) {
            i += 2;
        }

        char c0 = pattern_str[i];
        if (c0 == '\0') return false;
        char c1 = pattern_str[i + 1];

        // Single '?' separated by space or end-of-string -> full wildcard byte
        if (c0 == '?' && (c1 == '\0' || is_space(c1) || c1 == ',' || c1 == '-')) {
            out_clause->bytes[cnt] = 0x00U;
            out_clause->masks[cnt] = 0x00U;
            ++cnt;
            ++i;
            continue;
        }

        if (c1 == '\0' || is_space(c1) || c1 == ',' || c1 == '-') {
            // Single hex digit byte (e.g. "0" -> 0x00)
            int nib = hex_nibble(c0);
            if (nib < 0) return false;
            out_clause->bytes[cnt] = static_cast<uint8_t>(nib);
            out_clause->masks[cnt] = 0xFFU;
            ++cnt;
            ++i;
            continue;
        }

        uint8_t bval  = 0;
        uint8_t bmask = 0;

        if (c0 == '?') {
            // High nibble wildcard
        } else {
            int hi = hex_nibble(c0);
            if (hi < 0) return false;
            bval  |= static_cast<uint8_t>(hi << 4);
            bmask |= 0xF0U;
        }

        if (c1 == '?') {
            // Low nibble wildcard
        } else {
            int lo = hex_nibble(c1);
            if (lo < 0) return false;
            bval  |= static_cast<uint8_t>(lo);
            bmask |= 0x0FU;
        }

        out_clause->bytes[cnt] = bval;
        out_clause->masks[cnt] = bmask;
        ++cnt;
        i += 2;
    }

    if (cnt == 0) return false;
    out_clause->len = static_cast<uint8_t>(cnt);

    if (out_norm && norm_cap > 0) {
        static const char HX[] = "0123456789ABCDEF";
        out_norm[0] = '\0';
        str_append(out_norm, norm_cap, "hex: ");
        for (size_t k = 0; k < cnt; ++k) {
            if (k > 0) str_append_char(out_norm, norm_cap, ' ');
            uint8_t v = out_clause->bytes[k];
            uint8_t m = out_clause->masks[k];
            char hi_c = ((m & 0xF0U) == 0xF0U) ? HX[(v >> 4) & 0xFU] : '?';
            char lo_c = ((m & 0x0FU) == 0x0FU) ? HX[v & 0xFU]        : '?';
            str_append_char(out_norm, norm_cap, hi_c);
            str_append_char(out_norm, norm_cap, lo_c);
            if (str_len(out_norm) + 5 >= norm_cap && k + 1 < cnt) {
                str_append(out_norm, norm_cap, "..");
                break;
            }
        }
    }
    return true;
}

bool make_ascii_clause(const char *ascii_str, bool case_insensitive, yara_clause_t *out_clause) {
    if (!ascii_str || ascii_str[0] == '\0' || !out_clause) return false;
    mem_zero(out_clause, sizeof(*out_clause));
    out_clause->kind = case_insensitive ? CLAUSE_ASCII_CI : CLAUSE_ASCII_CS;

    size_t len = 0;
    while (ascii_str[len] != '\0' && len < MAX_PAT_BYTES) {
        out_clause->bytes[len] = static_cast<uint8_t>(ascii_str[len]);
        out_clause->masks[len] = 0xFFU;
        ++len;
    }
    if (len == 0) return false;
    out_clause->len = static_cast<uint8_t>(len);
    return true;
}

void init_builtin_yara_rules() {
    mem_zero(g_yara_rules, sizeof(g_yara_rules));
    g_yara_rule_count = 0;

    // 1. PE64_WINDOWS_EXECUTABLE (FORMAT)
    {
        yara_rule_t &r = g_yara_rules[g_yara_rule_count++];
        r.active       = true;
        r.is_builtin   = true;
        str_copy(r.name, sizeof(r.name), "PE64_WINDOWS_EXECUTABLE");
        r.category     = CAT_FORMAT;
        r.severity     = SEV_INFO;
        make_ascii_clause("MZ", false, &r.clauses[0]);
        r.clauses[0].anchor_image_start = true;
        make_ascii_clause("This program cannot be run", true, &r.clauses[1]);
        make_ascii_clause("KERNEL32.dll", true, &r.clauses[2]);
        r.clause_count = 3;
        str_copy(r.summary, sizeof(r.summary), "\"MZ\"@+0 | \"This program..\" | \"KERNEL32.dll\"");
    }

    // 2. WINAPI_DEBUGGER_PROBE (ANTI-ANALYSIS)
    {
        yara_rule_t &r = g_yara_rules[g_yara_rule_count++];
        r.active       = true;
        r.is_builtin   = true;
        str_copy(r.name, sizeof(r.name), "WINAPI_DEBUGGER_PROBE");
        r.category     = CAT_ANTI_ANALYSIS;
        r.severity     = SEV_HIGH;
        make_ascii_clause("CheckRemoteDebuggerPresent", true, &r.clauses[0]);
        make_ascii_clause("IsDebuggerPresent", true, &r.clauses[1]);
        r.clause_count = 2;
        str_copy(r.summary, sizeof(r.summary), "\"IsDebuggerPresent\" | \"CheckRemoteDebuggerPresent\"");
    }

    // 3. HW_RDTSC_TIMING_CHECK (ANTI-ANALYSIS)
    {
        yara_rule_t &r = g_yara_rules[g_yara_rule_count++];
        r.active       = true;
        r.is_builtin   = true;
        str_copy(r.name, sizeof(r.name), "HW_RDTSC_TIMING_CHECK");
        r.category     = CAT_ANTI_ANALYSIS;
        r.severity     = SEV_HIGH;
        parse_hex_wildcard_clause("0F 31", &r.clauses[0], nullptr, 0);
        r.clauses[0].exec_section_only = true;
        r.clause_count = 1;
        str_copy(r.summary, sizeof(r.summary), "hex: 0F 31 (rdtsc in +X exec section)");
    }

    // 4. AES_RIJNDAEL_SBOX (CRYPTO)
    {
        yara_rule_t &r = g_yara_rules[g_yara_rule_count++];
        r.active       = true;
        r.is_builtin   = true;
        str_copy(r.name, sizeof(r.name), "AES_RIJNDAEL_SBOX");
        r.category     = CAT_CRYPTO;
        r.severity     = SEV_WARN;
        parse_hex_wildcard_clause("63 7C 77 7B F2 6B 6F C5", &r.clauses[0], nullptr, 0);
        r.clause_count = 1;
        str_copy(r.summary, sizeof(r.summary), "hex: 63 7C 77 7B F2 6B 6F C5");
    }

    // 5. CHACHA20_STREAM_CONSTANT (CRYPTO)
    {
        yara_rule_t &r = g_yara_rules[g_yara_rule_count++];
        r.active       = true;
        r.is_builtin   = true;
        str_copy(r.name, sizeof(r.name), "CHACHA20_STREAM_CONSTANT");
        r.category     = CAT_CRYPTO;
        r.severity     = SEV_WARN;
        make_ascii_clause("expand 32-byte k", false, &r.clauses[0]);
        r.clause_count = 1;
        str_copy(r.summary, sizeof(r.summary), "str: \"expand 32-byte k\"");
    }

    // 6. TEA_XTEA_KEY_SCHEDULE (CRYPTO)
    {
        yara_rule_t &r = g_yara_rules[g_yara_rule_count++];
        r.active       = true;
        r.is_builtin   = true;
        str_copy(r.name, sizeof(r.name), "TEA_XTEA_KEY_SCHEDULE");
        r.category     = CAT_CRYPTO;
        r.severity     = SEV_WARN;
        parse_hex_wildcard_clause("B9 79 37 9E", &r.clauses[0], nullptr, 0);
        parse_hex_wildcard_clause("47 86 C8 61", &r.clauses[1], nullptr, 0);
        r.clause_count = 2;
        str_copy(r.summary, sizeof(r.summary), "hex: B9 79 37 9E (0x9E3779B9 golden delta)");
    }

    // 7. PACKED_HIGH_ENTROPY_SECTION (PACKER)
    {
        yara_rule_t &r            = g_yara_rules[g_yara_rule_count++];
        r.active                  = true;
        r.is_builtin              = true;
        str_copy(r.name, sizeof(r.name), "PACKED_HIGH_ENTROPY_SECTION");
        r.category                = CAT_PACKER;
        r.severity                = SEV_HIGH;
        r.clause_count            = 0;
        r.check_entropy           = true;
        r.min_entropy_hundredths  = 700U; // 7.00 bits/byte
        str_copy(r.summary, sizeof(r.summary), "section.entropy >= 7.00 bits/byte");
    }

    // 8. LINUX_RAW_INT80_SYSCALL (RUNTIME)
    {
        yara_rule_t &r = g_yara_rules[g_yara_rule_count++];
        r.active       = true;
        r.is_builtin   = true;
        str_copy(r.name, sizeof(r.name), "LINUX_RAW_INT80_SYSCALL");
        r.category     = CAT_RUNTIME;
        r.severity     = SEV_INFO;
        parse_hex_wildcard_clause("CD 80", &r.clauses[0], nullptr, 0);
        r.clauses[0].exec_section_only  = true;
        r.clauses[0].filter_win64_thunk = true;
        r.clause_count = 1;
        str_copy(r.summary, sizeof(r.summary), "hex: CD 80 (int 0x80 in +X exec section)");
    }

    g_yara_initialized = true;
}

bool clause_matches_at(const yara_clause_t &cl, const uint8_t *buf, size_t avail) {
    if (cl.kind == CLAUSE_NONE || cl.len == 0 || avail < cl.len) {
        return false;
    }
    if (cl.kind == CLAUSE_HEX_WILDCARD) {
        for (size_t i = 0; i < cl.len; ++i) {
            if ((buf[i] & cl.masks[i]) != (cl.bytes[i] & cl.masks[i])) {
                return false;
            }
        }
        return true;
    }
    if (cl.kind == CLAUSE_ASCII_CS) {
        for (size_t i = 0; i < cl.len; ++i) {
            if (buf[i] != cl.bytes[i]) {
                return false;
            }
        }
        return true;
    }
    if (cl.kind == CLAUSE_ASCII_CI) {
        for (size_t i = 0; i < cl.len; ++i) {
            if (ascii_lower(buf[i]) != ascii_lower(cl.bytes[i])) {
                return false;
            }
        }
        return true;
    }
    return false;
}

void format_match_evidence(const yara_rule_t &rule,
                           const yara_clause_t &cl,
                           const uint8_t *matched_bytes,
                           const char *sec_label,
                           char *out_ev,
                           size_t cap) {
    static const char HX[] = "0123456789abcdef";
    out_ev[0] = '\0';

    str_append_char(out_ev, cap, '[');
    str_append(out_ev, cap, sev_to_str(rule.severity));
    str_append(out_ev, cap, "] ");

    if (cl.kind == CLAUSE_ASCII_CS || cl.kind == CLAUSE_ASCII_CI) {
        str_append_char(out_ev, cap, '"');
        size_t show = (cl.len > 20U) ? 20U : cl.len;
        for (size_t i = 0; i < show; ++i) {
            uint8_t ch = matched_bytes[i];
            str_append_char(out_ev, cap, is_printable(ch) ? static_cast<char>(ch) : '.');
        }
        if (cl.len > show) {
            str_append(out_ev, cap, "..");
        }
        str_append_char(out_ev, cap, '"');
    } else {
        size_t show = (cl.len > 6U) ? 6U : cl.len;
        for (size_t i = 0; i < show; ++i) {
            if (i > 0) str_append_char(out_ev, cap, ' ');
            str_append_char(out_ev, cap, HX[(matched_bytes[i] >> 4) & 0xFU]);
            str_append_char(out_ev, cap, HX[matched_bytes[i] & 0xFU]);
        }
        if (cl.len > show) {
            str_append(out_ev, cap, "..");
        }
    }

    if (sec_label && sec_label[0] != '\0') {
        str_append(out_ev, cap, " (");
        str_append(out_ev, cap, sec_label);
        str_append_char(out_ev, cap, ')');
    }
}

int find_hit_for_rule(int hit_count, int rule_idx) {
    for (int i = 0; i < hit_count; ++i) {
        if (g_yara_hits[i].rule_idx == rule_idx) {
            return i;
        }
    }
    return -1;
}

bool raw_offset_in_mapped_section(uint64_t raw_off, int sec_count) {
    for (int s = 0; s < sec_count; ++s) {
        const nexus_section_info_t &sec = g_sec_cache[s];
        if (sec.vaddr != 0 && sec.size > 0) {
            if (raw_off >= sec.offset && raw_off < sec.offset + sec.size) {
                return true;
            }
        }
    }
    return false;
}

const char *unmapped_section_name_for_offset(uint64_t raw_off, int sec_count) {
    for (int s = 0; s < sec_count; ++s) {
        const nexus_section_info_t &sec = g_sec_cache[s];
        if (sec.vaddr == 0 && sec.size > 0) {
            if (raw_off >= sec.offset && raw_off < sec.offset + sec.size) {
                return sec.name[0] ? sec.name : "raw";
            }
        }
    }
    return "raw_hdr";
}

int run_yara_scan(bool verbose) {
    if (!g_yara_initialized) {
        init_builtin_yara_rules();
    }
    if (!g_api || !g_api->has_target()) {
        if (verbose && g_api) {
            g_api->printf_color(COL_RED, "\x1b[91m", "[yara] No target binary loaded.\n");
        }
        return -1;
    }

    int sec_count = g_api->section_count();
    if (sec_count < 0) sec_count = 0;
    if (sec_count > 32) sec_count = 32;

    for (int s = 0; s < sec_count; ++s) {
        if (!g_api->section_get(s, &g_sec_cache[s])) {
            mem_zero(&g_sec_cache[s], sizeof(g_sec_cache[s]));
        }
    }

    size_t         raw_size = 0;
    const uint8_t *raw_img  = g_api->raw_image(&raw_size);
    const uint64_t img_base = g_api->target_base();

    mem_zero(g_yara_hits, sizeof(g_yara_hits));
    int hit_rows = 0;

    // 1. Evaluate section entropy rules across target sections
    for (int r_idx = 0; r_idx < g_yara_rule_count; ++r_idx) {
        const yara_rule_t &rule = g_yara_rules[r_idx];
        if (!rule.active || !rule.check_entropy) continue;

        for (int s = 0; s < sec_count; ++s) {
            const nexus_section_info_t &sec = g_sec_cache[s];
            if (sec.size == 0) continue;
            if (sec.entropy_hundredths >= rule.min_entropy_hundredths) {
                if (hit_rows >= MAX_YARA_HITS) break;
                yara_hit_t &h = g_yara_hits[hit_rows++];
                h.rule_idx    = r_idx;
                h.has_vaddr   = (sec.vaddr != 0);
                h.vaddr       = sec.vaddr;
                h.raw_offset  = sec.offset;
                h.hit_count   = 1U;

                uint32_t ew = sec.entropy_hundredths / 100U;
                uint32_t ef = sec.entropy_hundredths % 100U;
                uint32_t tw = rule.min_entropy_hundredths / 100U;
                uint32_t tf = rule.min_entropy_hundredths % 100U;

                h.evidence[0] = '\0';
                str_append_char(h.evidence, sizeof(h.evidence), '[');
                str_append(h.evidence, sizeof(h.evidence), sev_to_str(rule.severity));
                str_append(h.evidence, sizeof(h.evidence), "] sec ");
                str_append(h.evidence, sizeof(h.evidence), sec.name[0] ? sec.name : "<sec>");
                str_append(h.evidence, sizeof(h.evidence), " H=");
                str_append_u32(h.evidence, sizeof(h.evidence), ew);
                str_append_char(h.evidence, sizeof(h.evidence), '.');
                str_append_u32_pad2(h.evidence, sizeof(h.evidence), ef);
                str_append(h.evidence, sizeof(h.evidence), " b/B (>=");
                str_append_u32(h.evidence, sizeof(h.evidence), tw);
                str_append_char(h.evidence, sizeof(h.evidence), '.');
                str_append_u32_pad2(h.evidence, sizeof(h.evidence), tf);
                str_append_char(h.evidence, sizeof(h.evidence), ')');
            }
        }
    }

    // 2. Evaluate byte/ASCII clauses against mapped virtual memory sections
    for (int s = 0; s < sec_count; ++s) {
        const nexus_section_info_t &sec = g_sec_cache[s];
        if (sec.vaddr == 0 || sec.size == 0) continue;
        const bool is_exec = (sec.flags & 0x4U) != 0;

        uint64_t offset = 0;
        while (offset < sec.size) {
            uint64_t rem      = sec.size - offset;
            size_t   read_len = (rem > (YARA_CHUNK_SIZE + MAX_PAT_BYTES - 1U))
                ? (YARA_CHUNK_SIZE + MAX_PAT_BYTES - 1U)
                : static_cast<size_t>(rem);

            if (!g_api->read_mem(sec.vaddr + offset, g_yara_scan_buf, read_len)) {
                break;
            }

            const size_t start_limit = (rem > YARA_CHUNK_SIZE) ? YARA_CHUNK_SIZE : read_len;

            for (size_t pos = 0; pos < start_limit; ++pos) {
                const uint64_t cur_vaddr = sec.vaddr + offset + static_cast<uint64_t>(pos);

                for (int r_idx = 0; r_idx < g_yara_rule_count; ++r_idx) {
                    const yara_rule_t &rule = g_yara_rules[r_idx];
                    if (!rule.active || rule.clause_count == 0) continue;

                    for (uint8_t c_idx = 0; c_idx < rule.clause_count; ++c_idx) {
                        const yara_clause_t &cl = rule.clauses[c_idx];
                        if (cl.exec_section_only && !is_exec) continue;
                        if (cl.anchor_image_start) {
                            bool at_start = (offset == 0 && pos == 0) &&
                                            (sec.offset == 0 || sec.vaddr == img_base);
                            if (!at_start) continue;
                        }
                        if (pos + cl.len > read_len) continue;
                        if (!clause_matches_at(cl, &g_yara_scan_buf[pos], read_len - pos)) {
                            continue;
                        }

                        // Exclude synthetic Win64 IAT syscall thunks (mov eax, 0x80xxxxxx; int 0x80)
                        if (cl.filter_win64_thunk) {
                            uint8_t prev5[5];
                            if (cur_vaddr >= 5ULL && g_api->read_mem(cur_vaddr - 5ULL, prev5, 5)) {
                                if (prev5[0] == 0xB8U && (prev5[4] & 0xFFU) == 0x80U) {
                                    continue;
                                }
                            }
                        }

                        int existing = find_hit_for_rule(hit_rows, r_idx);
                        if (existing >= 0) {
                            g_yara_hits[existing].hit_count++;
                        } else if (hit_rows < MAX_YARA_HITS) {
                            yara_hit_t &h = g_yara_hits[hit_rows++];
                            h.rule_idx    = r_idx;
                            h.has_vaddr   = true;
                            h.vaddr       = cur_vaddr;
                            h.raw_offset  = sec.offset + offset + static_cast<uint64_t>(pos);
                            h.hit_count   = 1U;
                            format_match_evidence(rule,
                                                  cl,
                                                  &g_yara_scan_buf[pos],
                                                  sec.name[0] ? sec.name : "mem",
                                                  h.evidence,
                                                  sizeof(h.evidence));
                        }
                        break; // Rule matched at this position; avoid double-counting sibling clauses here
                    }
                }
            }

            offset += YARA_CHUNK_SIZE;
        }
    }

    // 3. Evaluate byte/ASCII clauses against raw_image (headers, DOS stub, unmapped/overlay bytes)
    if (raw_img && raw_size > 0) {
        for (size_t pos = 0; pos < raw_size; ++pos) {
            const bool in_mapped = raw_offset_in_mapped_section(static_cast<uint64_t>(pos), sec_count);
            if (in_mapped) {
                continue; // Already evaluated against live mapped memory above
            }

            for (int r_idx = 0; r_idx < g_yara_rule_count; ++r_idx) {
                const yara_rule_t &rule = g_yara_rules[r_idx];
                if (!rule.active || rule.clause_count == 0) continue;

                for (uint8_t c_idx = 0; c_idx < rule.clause_count; ++c_idx) {
                    const yara_clause_t &cl = rule.clauses[c_idx];
                    if (cl.exec_section_only && sec_count > 0) {
                        continue; // Unmapped file bytes are not executable code
                    }
                    if (cl.anchor_image_start && pos != 0) {
                        continue;
                    }
                    if (pos + cl.len > raw_size) continue;
                    if (!clause_matches_at(cl, &raw_img[pos], raw_size - pos)) {
                        continue;
                    }

                    int existing = find_hit_for_rule(hit_rows, r_idx);
                    if (existing >= 0) {
                        g_yara_hits[existing].hit_count++;
                    } else if (hit_rows < MAX_YARA_HITS) {
                        yara_hit_t &h = g_yara_hits[hit_rows++];
                        h.rule_idx    = r_idx;

                        // Check if raw header bytes are also mapped at img_base + pos
                        uint64_t cand_vaddr = 0;
                        bool     mapped_hdr = false;
                        if (img_base != 0 && pos < 0x1000U) {
                            uint8_t verify_b[2];
                            size_t  vchk = (cl.len >= 2U) ? 2U : 1U;
                            if (g_api->read_mem(img_base + static_cast<uint64_t>(pos), verify_b, vchk)) {
                                if (verify_b[0] == raw_img[pos] &&
                                    (vchk == 1U || verify_b[1] == raw_img[pos + 1])) {
                                    cand_vaddr = img_base + static_cast<uint64_t>(pos);
                                    mapped_hdr = true;
                                }
                            }
                        }

                        h.has_vaddr  = mapped_hdr;
                        h.vaddr      = cand_vaddr;
                        h.raw_offset = static_cast<uint64_t>(pos);
                        h.hit_count  = 1U;

                        const char *loc_lbl = unmapped_section_name_for_offset(static_cast<uint64_t>(pos), sec_count);
                        format_match_evidence(rule,
                                              cl,
                                              &raw_img[pos],
                                              loc_lbl,
                                              h.evidence,
                                              sizeof(h.evidence));
                    }
                    break;
                }
            }
        }
    }

    // 4. Add Bookmarks (and Disassembly/Hex Comments where applicable) + Render Match Table
    int active_rules = 0;
    for (int i = 0; i < g_yara_rule_count; ++i) {
        if (g_yara_rules[i].active) ++active_rules;
    }

    if (verbose) {
        const char *tname = g_api->target_name();
        g_api->printf_color(COL_CYAN, "\x1b[96m",
            "=== [ YARA-LITE v3.0 // Threat-Intel Binary Triage & Signature Match Table ] ===\n");
        g_api->printf_color(COL_PRIMARY, "\x1b[97m",
            "Target: %s  |  Active Rules: %d/%d  |  Raw Size: %u B  |  Matches: %d\n",
            (tname && tname[0]) ? tname : "<target>",
            active_rules,
            MAX_YARA_RULES,
            static_cast<unsigned int>(raw_size),
            hit_rows);
        g_api->printf_color(COL_DIM, "\x1b[90m",
            "%-28s | %-13s | %-16s | %s\n",
            "RULE NAME", "CATEGORY", "HIT VADDR/OFFSET", "MATCH EVIDENCE");
        g_api->printf_color(COL_DIM, "\x1b[90m",
            "-----------------------------+---------------+------------------+---------------------------------------\n");
    }

    for (int i = 0; i < hit_rows; ++i) {
        yara_hit_t        &h    = g_yara_hits[i];
        const yara_rule_t &rule = g_yara_rules[h.rule_idx];

        if (h.hit_count > 1U) {
            char badge[20];
            badge[0] = '\0';
            str_append(badge, sizeof(badge), " [x");
            str_append_u32(badge, sizeof(badge), h.hit_count);
            str_append_char(badge, sizeof(badge), ']');
            str_append(h.evidence, sizeof(h.evidence), badge);
        }

        // Attach workbench bookmark
        uint64_t bm_addr = h.has_vaddr ? h.vaddr : img_base;
        if (bm_addr != 0) {
            char bm_label[48];
            bm_label[0] = '\0';
            str_append(bm_label, sizeof(bm_label), "YARA:");
            str_append(bm_label, sizeof(bm_label), rule.name);
            g_api->add_bookmark(bm_addr, bm_label);
        }

        if (verbose) {
            char loc_col[24];
            if (h.has_vaddr) {
                format_hex_u64(loc_col, sizeof(loc_col), "0x", h.vaddr, 8);
            } else {
                format_hex_u64(loc_col, sizeof(loc_col), "raw+0x", h.raw_offset, 6);
            }

            g_api->printf_color(sev_to_color(rule.severity), sev_to_ansi(rule.severity),
                "%-28s | %-13s | %-16s | %s\n",
                rule.name,
                cat_to_str(rule.category),
                loc_col,
                h.evidence);
        }
    }

    if (verbose) {
        if (hit_rows == 0) {
            g_api->printf_color(COL_AMBER, "\x1b[93m",
                "[yara] 0 rules matched across mapped sections and raw image.\n");
        } else {
            g_api->printf_color(COL_MAGENTA, "\x1b[95m",
                "[yara] Triage complete: %d rule match(es) bookmarked in workbench.\n",
                hit_rows);
            g_api->ui_notify("YARA-Lite: binary triage bookmarks added");
        }
    }

    return hit_rows;
}

void print_yara_rules_table() {
    if (!g_yara_initialized) {
        init_builtin_yara_rules();
    }

    int active_cnt = 0;
    for (int i = 0; i < g_yara_rule_count; ++i) {
        if (g_yara_rules[i].active) ++active_cnt;
    }

    g_api->printf_color(COL_CYAN, "\x1b[96m",
        "=== [ YARA-LITE v3.0 // Active Triage Rule Registry (%d/%d Rules) ] ===\n",
        active_cnt, MAX_YARA_RULES);
    g_api->printf_color(COL_DIM, "\x1b[90m",
        "ID  | %-28s | %-13s | %-4s | %-7s | %s\n",
        "RULE NAME", "CATEGORY", "SEV", "ORIGIN", "PATTERN / CONDITION");
    g_api->printf_color(COL_DIM, "\x1b[90m",
        "----+------------------------------+---------------+------+---------+------------------------------------\n");

    for (int i = 0; i < g_yara_rule_count; ++i) {
        const yara_rule_t &r = g_yara_rules[i];
        if (!r.active) continue;

        uint32_t    col  = r.is_builtin ? COL_PRIMARY : COL_GREEN;
        const char *ansi = r.is_builtin ? "\x1b[97m"   : "\x1b[92m";

        g_api->printf_color(col, ansi,
            "%02d  | %-28s | %-13s | %-4s | %-7s | %s\n",
            i + 1,
            r.name,
            cat_to_str(r.category),
            sev_to_str(r.severity),
            r.is_builtin ? "BUILTIN" : "CUSTOM",
            r.summary);
    }
}

int handle_yara_add(int argc, char **argv) {
    if (!g_yara_initialized) {
        init_builtin_yara_rules();
    }

    if (argc < 4) {
        g_api->printf_color(COL_AMBER, "\x1b[93m",
            "Usage: yara add <rule_name> <hex_bytes_with_?? | str:ASCII | icase:ASCII>\n");
        g_api->printf_color(COL_DIM, "\x1b[90m",
            "  Examples:\n"
            "    yara add vault_banner str:NEURAL\n"
            "    yara add prologue_64 \"48 83 EC 40\"\n"
            "    yara add mz_wildcard \"4D 5A ?? ??\"\n");
        return 1;
    }

    const char *rule_name = argv[2];
    if (!rule_name || rule_name[0] == '\0') {
        g_api->printf_color(COL_RED, "\x1b[91m", "[yara] Rule name cannot be empty.\n");
        return 1;
    }

    // Reconstruct pattern across argv[3..argc-1] so both quoted and unquoted patterns work
    char joined_pat[160];
    joined_pat[0] = '\0';
    for (int a = 3; a < argc; ++a) {
        if (a > 3) str_append_char(joined_pat, sizeof(joined_pat), ' ');
        str_append(joined_pat, sizeof(joined_pat), argv[a]);
    }

    // Check if rule name already exists
    int target_slot = -1;
    for (int i = 0; i < g_yara_rule_count; ++i) {
        if (g_yara_rules[i].active && str_eq_ci(g_yara_rules[i].name, rule_name)) {
            if (g_yara_rules[i].is_builtin) {
                g_api->printf_color(COL_RED, "\x1b[91m",
                    "[yara] Cannot overwrite built-in rule '%s'.\n", g_yara_rules[i].name);
                return 1;
            }
            target_slot = i;
            break;
        }
    }

    if (target_slot < 0) {
        if (g_yara_rule_count >= MAX_YARA_RULES) {
            g_api->printf_color(COL_RED, "\x1b[91m",
                "[yara] Rule table full (%d/%d rules: %d built-in + %d custom).\n",
                g_yara_rule_count, MAX_YARA_RULES,
                BUILTIN_RULE_COUNT, MAX_YARA_RULES - BUILTIN_RULE_COUNT);
            return 1;
        }
        target_slot = g_yara_rule_count;
    }

    yara_rule_t new_rule;
    mem_zero(&new_rule, sizeof(new_rule));
    new_rule.active     = true;
    new_rule.is_builtin = false;
    str_copy(new_rule.name, sizeof(new_rule.name), rule_name);
    new_rule.category   = CAT_CUSTOM;
    new_rule.severity   = SEV_WARN;

    if (str_starts_with_ci(joined_pat, "str:")) {
        const char *sub = joined_pat + 4;
        if (!make_ascii_clause(sub, false, &new_rule.clauses[0])) {
            g_api->printf_color(COL_RED, "\x1b[91m",
                "[yara] Empty ASCII string after 'str:'.\n");
            return 1;
        }
        new_rule.clause_count = 1;
        new_rule.summary[0]   = '\0';
        str_append(new_rule.summary, sizeof(new_rule.summary), "str: \"");
        str_append(new_rule.summary, sizeof(new_rule.summary), sub);
        str_append_char(new_rule.summary, sizeof(new_rule.summary), '"');
    } else if (str_starts_with_ci(joined_pat, "icase:") || str_starts_with_ci(joined_pat, "istr:")) {
        const char *sub = str_starts_with_ci(joined_pat, "icase:") ? (joined_pat + 6) : (joined_pat + 5);
        if (!make_ascii_clause(sub, true, &new_rule.clauses[0])) {
            g_api->printf_color(COL_RED, "\x1b[91m",
                "[yara] Empty ASCII string after case-insensitive prefix.\n");
            return 1;
        }
        new_rule.clause_count = 1;
        new_rule.summary[0]   = '\0';
        str_append(new_rule.summary, sizeof(new_rule.summary), "icase: \"");
        str_append(new_rule.summary, sizeof(new_rule.summary), sub);
        str_append_char(new_rule.summary, sizeof(new_rule.summary), '"');
    } else {
        if (!parse_hex_wildcard_clause(joined_pat,
                                       &new_rule.clauses[0],
                                       new_rule.summary,
                                       sizeof(new_rule.summary))) {
            g_api->printf_color(COL_RED, "\x1b[91m",
                "[yara] Invalid hex/wildcard pattern '%s' (expected e.g. \"48 83 EC 40\" or \"str:NEURAL\").\n",
                joined_pat);
            return 1;
        }
        new_rule.clause_count = 1;
    }

    g_yara_rules[target_slot] = new_rule;
    if (target_slot == g_yara_rule_count) {
        g_yara_rule_count++;
    }

    g_api->printf_color(COL_GREEN, "\x1b[92m",
        "[yara] Registered rule #%02d '%s' [CUSTOM/WARN] -> %s (%d/%d active)\n",
        target_slot + 1,
        new_rule.name,
        new_rule.summary,
        g_yara_rule_count,
        MAX_YARA_RULES);
    return 0;
}

extern "C" int cmd_yara(int argc, char **argv) {
    if (!g_yara_initialized) {
        init_builtin_yara_rules();
    }

    if (argc <= 1 || str_eq_ci(argv[1], "scan")) {
        run_yara_scan(true);
        return 0;
    }

    if (str_eq_ci(argv[1], "rules") || str_eq_ci(argv[1], "list")) {
        print_yara_rules_table();
        return 0;
    }

    if (str_eq_ci(argv[1], "add")) {
        return handle_yara_add(argc, argv);
    }

    if (str_eq_ci(argv[1], "clear") || str_eq_ci(argv[1], "reset")) {
        int removed = g_yara_rule_count - BUILTIN_RULE_COUNT;
        if (removed < 0) removed = 0;
        init_builtin_yara_rules();
        g_api->printf_color(COL_AMBER, "\x1b[93m",
            "[yara] Cleared %d user-defined rule(s); %d built-in rules active.\n",
            removed, BUILTIN_RULE_COUNT);
        return 0;
    }

    g_api->printf_color(COL_AMBER, "\x1b[93m",
        "Usage: yara [scan | rules | add <name> <hex_or_str:> | clear]\n");
    return 1;
}

// ============================================================================
// PART 2: FLIRT Function Entry Discovery & Instruction Fingerprint Recognizer
// ============================================================================

constexpr int    MAX_FLIRT_CANDS     = 192;
constexpr int    MAX_FLIRT_RESULTS   = 96;
constexpr int    MAX_FUNC_SCAN_INSNS = 96;
constexpr size_t FLIRT_CHUNK_SIZE    = 512;

struct flirt_match_t {
    uint64_t    vaddr;
    char        current_sym[36];
    bool        is_stripped;
    uint8_t     confidence;
    const char *signature;
};

uint64_t      g_flirt_cands[MAX_FLIRT_CANDS];
int           g_flirt_cand_count = 0;
flirt_match_t g_flirt_matches[MAX_FLIRT_RESULTS];
uint8_t       g_flirt_buf[FLIRT_CHUNK_SIZE + 16];

bool is_vaddr_in_exec_section(uint64_t vaddr, int sec_count) {
    for (int s = 0; s < sec_count; ++s) {
        const nexus_section_info_t &sec = g_sec_cache[s];
        if ((sec.flags & 0x4U) != 0 && sec.vaddr != 0 && sec.size > 0) {
            if (vaddr >= sec.vaddr && vaddr < sec.vaddr + sec.size) {
                return true;
            }
        }
    }
    return false;
}

bool probe_win64_iat_thunk_bytes(uint64_t vaddr) {
    if (vaddr == 0) return false;
    uint8_t b[14];
    if (!g_api->read_mem(vaddr, b, 8)) return false;

    size_t off = 0;
    // Optional endbr64 before thunk body
    if (b[0] == 0xF3U && b[1] == 0x0FU && b[2] == 0x1EU && b[3] == 0xFAU) {
        if (!g_api->read_mem(vaddr, b, 12)) return false;
        off = 4;
    }

    // Standard: mov eax, 0x80xxxxxx (B8 xx xx xx 80); int 0x80 (CD 80); ret (C3)
    if (b[off] == 0xB8U && b[off + 4] == 0x80U &&
        b[off + 5] == 0xCDU && b[off + 6] == 0x80U && b[off + 7] == 0xC3U) {
        return true;
    }

    // Variant: mov rax, sign_ext(0x80xxxxxx) (48 C7 C0 xx xx xx 80); int 0x80; ret
    if (g_api->read_mem(vaddr + off, b, 10)) {
        if (b[0] == 0x48U && b[1] == 0xC7U && b[2] == 0xC0U && b[6] == 0x80U &&
            b[7] == 0xCDU && b[8] == 0x80U && b[9] == 0xC3U) {
            return true;
        }
    }
    return false;
}

bool has_endbr64_at(uint64_t vaddr) {
    if (vaddr < 4ULL) return false;
    uint8_t b[4];
    if (!g_api->read_mem(vaddr, b, 4)) return false;
    return b[0] == 0xF3U && b[1] == 0x0FU && b[2] == 0x1EU && b[3] == 0xFAU;
}

void add_flirt_candidate(uint64_t vaddr) {
    if (vaddr == 0) return;

    // If immediately preceded by endbr64, canonicalize to the endbr64 entry address
    if (vaddr >= 4ULL && has_endbr64_at(vaddr - 4ULL)) {
        vaddr -= 4ULL;
    }

    for (int i = 0; i < g_flirt_cand_count; ++i) {
        if (g_flirt_cands[i] == vaddr) return;
    }
    if (g_flirt_cand_count < MAX_FLIRT_CANDS) {
        g_flirt_cands[g_flirt_cand_count++] = vaddr;
    }
}

void sort_flirt_candidates() {
    for (int i = 1; i < g_flirt_cand_count; ++i) {
        uint64_t key = g_flirt_cands[i];
        int      j   = i - 1;
        while (j >= 0 && g_flirt_cands[j] > key) {
            g_flirt_cands[j + 1] = g_flirt_cands[j];
            --j;
        }
        g_flirt_cands[j + 1] = key;
    }
}

bool is_push_gpr_insn(const nexus_insn_t &insn) {
    if (insn.len == 1 && insn.bytes[0] >= 0x50U && insn.bytes[0] <= 0x57U) {
        return true;
    }
    if (insn.len == 2 && (insn.bytes[0] == 0x41U || insn.bytes[0] == 0x40U) &&
        insn.bytes[1] >= 0x50U && insn.bytes[1] <= 0x57U) {
        return true;
    }
    return false;
}

bool is_sub_rsp_imm_insn(const nexus_insn_t &insn) {
    if (insn.len == 4 && insn.bytes[0] == 0x48U &&
        insn.bytes[1] == 0x83U && insn.bytes[2] == 0xECU) {
        return true; // sub rsp, imm8
    }
    if (insn.len == 7 && insn.bytes[0] == 0x48U &&
        insn.bytes[1] == 0x81U && insn.bytes[2] == 0xECU) {
        return true; // sub rsp, imm32
    }
    return false;
}

bool is_padding_or_terminator(const nexus_insn_t &insn) {
    if (insn.is_ret) return true;
    if (insn.is_branch && !insn.is_cond_branch) return true; // unconditional jmp tail
    if (insn.len == 1 && (insn.bytes[0] == 0x90U || insn.bytes[0] == 0xCCU)) return true; // nop / int3
    if (insn.len == 2 && insn.bytes[0] == 0x0FU && insn.bytes[1] == 0x0BU) return true;   // ud2
    if (str_eq(insn.mnemonic, "nop") || str_eq(insn.mnemonic, "int3") || str_eq(insn.mnemonic, "ud2")) {
        return true;
    }
    return false;
}

size_t skip_x86_prefixes(const nexus_insn_t &insn, uint8_t *out_rex) {
    uint8_t rex = 0;
    size_t  idx = 0;
    while (idx < insn.len) {
        uint8_t b = insn.bytes[idx];
        if (b == 0x66U || b == 0x67U || b == 0xF0U || b == 0xF2U || b == 0xF3U ||
            b == 0x2EU || b == 0x3EU || b == 0x26U || b == 0x36U || b == 0x64U || b == 0x65U) {
            ++idx;
            continue;
        }
        if (b >= 0x40U && b <= 0x4FU) {
            rex = b;
            ++idx;
            continue;
        }
        break;
    }
    if (out_rex) *out_rex = rex;
    return idx;
}

void discover_flirt_functions(int sec_count) {
    g_flirt_cand_count = 0;

    uint64_t entry = g_api->target_entry();
    if (entry != 0 && is_vaddr_in_exec_section(entry, sec_count)) {
        add_flirt_candidate(entry);
    }

    // Pass 1: Scan all executable sections for prologues, thunks, and call targets
    for (int s = 0; s < sec_count; ++s) {
        const nexus_section_info_t &sec = g_sec_cache[s];
        if ((sec.flags & 0x4U) == 0 || sec.vaddr == 0 || sec.size == 0) {
            continue;
        }

        // 1A: Byte-level scan for endbr64, push rbp; mov rbp, rsp, and Win64 IAT thunks
        uint64_t off = 0;
        while (off < sec.size) {
            uint64_t rem      = sec.size - off;
            size_t   read_len = (rem > (FLIRT_CHUNK_SIZE + 12U))
                ? (FLIRT_CHUNK_SIZE + 12U)
                : static_cast<size_t>(rem);
            if (!g_api->read_mem(sec.vaddr + off, g_flirt_buf, read_len)) {
                break;
            }
            const size_t limit = (rem > FLIRT_CHUNK_SIZE) ? FLIRT_CHUNK_SIZE : read_len;

            for (size_t i = 0; i < limit; ++i) {
                const uint64_t va = sec.vaddr + off + static_cast<uint64_t>(i);

                // endbr64: F3 0F 1E FA
                if (i + 4 <= read_len &&
                    g_flirt_buf[i]     == 0xF3U &&
                    g_flirt_buf[i + 1] == 0x0FU &&
                    g_flirt_buf[i + 2] == 0x1EU &&
                    g_flirt_buf[i + 3] == 0xFAU) {
                    add_flirt_candidate(va);
                }

                // Classic frame prologue: push rbp (55); mov rbp, rsp (48 89 E5)
                if (i + 4 <= read_len &&
                    g_flirt_buf[i]     == 0x55U &&
                    g_flirt_buf[i + 1] == 0x48U &&
                    g_flirt_buf[i + 2] == 0x89U &&
                    g_flirt_buf[i + 3] == 0xE5U) {
                    add_flirt_candidate(va);
                }

                // Win64 IAT syscall thunk: mov eax, 0x80xxxxxx; int 0x80; ret
                if (i + 8 <= read_len &&
                    g_flirt_buf[i]     == 0xB8U &&
                    g_flirt_buf[i + 4] == 0x80U &&
                    g_flirt_buf[i + 5] == 0xCDU &&
                    g_flirt_buf[i + 6] == 0x80U &&
                    g_flirt_buf[i + 7] == 0xC3U) {
                    add_flirt_candidate(va);
                }
            }
            off += FLIRT_CHUNK_SIZE;
        }

        // 1B: Linear instruction sweep via api->disasm_one for call targets, IAT thunks, and frameless sub rsp, imm prologues
        uint64_t pc              = sec.vaddr;
        uint64_t sec_end         = sec.vaddr + sec.size;
        bool     at_fn_boundary  = true;
        uint64_t push_chain_head = 0;
        int      push_chain_len  = 0;

        while (pc < sec_end) {
            nexus_insn_t insn;
            int len = g_api->disasm_one(pc, &insn);
            if (len <= 0) {
                pc += 1ULL;
                at_fn_boundary  = true;
                push_chain_head = 0;
                push_chain_len  = 0;
                continue;
            }

            // Detect frameless prologue at boundary: [0..4 push gpr] + sub rsp, imm
            if (at_fn_boundary) {
                if (is_push_gpr_insn(insn) && push_chain_len < 4) {
                    if (push_chain_len == 0) push_chain_head = pc;
                    push_chain_len++;
                } else if (is_sub_rsp_imm_insn(insn)) {
                    add_flirt_candidate((push_chain_len > 0) ? push_chain_head : pc);
                    at_fn_boundary  = false;
                    push_chain_head = 0;
                    push_chain_len  = 0;
                } else if (!(insn.len == 1 && (insn.bytes[0] == 0x90U || insn.bytes[0] == 0xCCU)) &&
                           !str_eq(insn.mnemonic, "nop")) {
                    at_fn_boundary  = false;
                    push_chain_head = 0;
                    push_chain_len  = 0;
                }
            }

            // Direct call targets
            if (insn.is_call && insn.has_target) {
                if (is_vaddr_in_exec_section(insn.target_addr, sec_count) ||
                    probe_win64_iat_thunk_bytes(insn.target_addr)) {
                    add_flirt_candidate(insn.target_addr);
                }
            }

            // RIP-relative indirect call/jmp/load (e.g. Win64 PE32+ IAT: FF 15 disp32, FF 25 disp32, 48 8B /r disp32)
            uint8_t rex    = 0;
            size_t  op_idx = skip_x86_prefixes(insn, &rex);
            if (op_idx + 6 <= insn.len) {
                uint8_t op    = insn.bytes[op_idx];
                uint8_t modrm = insn.bytes[op_idx + 1];
                bool is_ind_call_or_jmp = (op == 0xFFU && (modrm == 0x15U || modrm == 0x25U));
                bool is_rip_ptr_load    = ((rex & 0x08U) != 0 && op == 0x8BU && (modrm & 0xC7U) == 0x05U);
                if (is_ind_call_or_jmp || is_rip_ptr_load) {
                    int32_t  disp32    = static_cast<int32_t>(read_le32(&insn.bytes[op_idx + 2]));
                    uint64_t slot_addr = insn.addr + static_cast<uint64_t>(insn.len) +
                                         static_cast<uint64_t>(static_cast<int64_t>(disp32));
                    uint64_t target_fn = 0;
                    if (g_api->read_mem(slot_addr, &target_fn, sizeof(target_fn)) && target_fn != 0) {
                        if ((is_ind_call_or_jmp && is_vaddr_in_exec_section(target_fn, sec_count)) ||
                            probe_win64_iat_thunk_bytes(target_fn)) {
                            add_flirt_candidate(target_fn);
                        }
                    }
                }
            }

            if (is_padding_or_terminator(insn)) {
                at_fn_boundary  = true;
                push_chain_head = 0;
                push_chain_len  = 0;
            }

            pc += static_cast<uint64_t>(len);
        }
    }

    // Pass 2: Scan IAT / data sections (.idata, .rdata, .data, .got) for Win64 IAT syscall thunk pointers
    for (int s = 0; s < sec_count; ++s) {
        const nexus_section_info_t &sec = g_sec_cache[s];
        if ((sec.flags & 0x4U) != 0 || sec.vaddr == 0 || sec.size < 8) continue;
        if (!str_starts_with_ci(sec.name, ".idata") &&
            !str_starts_with_ci(sec.name, ".rdata") &&
            !str_starts_with_ci(sec.name, ".data")  &&
            !str_starts_with_ci(sec.name, ".got")) {
            continue;
        }
        uint64_t scan_bytes = (sec.size > 4096ULL) ? 4096ULL : sec.size;
        for (uint64_t off = 0; off + 8ULL <= scan_bytes; off += 8ULL) {
            uint64_t ptr = 0;
            if (g_api->read_mem(sec.vaddr + off, &ptr, sizeof(ptr)) && ptr != 0) {
                if (probe_win64_iat_thunk_bytes(ptr)) {
                    add_flirt_candidate(ptr);
                }
            }
        }
    }

    sort_flirt_candidates();
}

bool insn_is_xor_imm8(const nexus_insn_t &insn, size_t op_idx) {
    if (op_idx >= insn.len) return false;
    uint8_t op = insn.bytes[op_idx];

    // xor al, imm8 (34 ib)
    if (op == 0x34U && op_idx + 1 < insn.len) {
        return insn.bytes[op_idx + 1] != 0x00U;
    }

    // xor r/m8, imm8 (80 /6 ib) or xor r/m32/64, sign_ext_imm8 (83 /6 ib)
    if ((op == 0x80U || op == 0x83U) && op_idx + 2 < insn.len) {
        uint8_t subop = (insn.bytes[op_idx + 1] >> 3) & 7U;
        if (subop == 6U) {
            return insn.bytes[insn.len - 1] != 0x00U;
        }
    }

    // Also handle xor eax, 0x01..0xFF (35 id) or xor r/m32, 0x01..0xFF (81 /6 id) when byte key was widened
    if (op == 0x35U && op_idx + 5 <= insn.len) {
        uint32_t imm = read_le32(&insn.bytes[op_idx + 1]);
        return imm >= 1U && imm <= 0xFFU;
    }
    if (op == 0x81U && op_idx + 6 <= insn.len) {
        uint8_t subop = (insn.bytes[op_idx + 1] >> 3) & 7U;
        if (subop == 6U) {
            uint32_t imm = read_le32(&insn.bytes[insn.len - 4]);
            return imm >= 1U && imm <= 0xFFU;
        }
    }
    return false;
}

bool insn_has_tea_constant(const nexus_insn_t &insn, size_t op_idx) {
    // 1. Direct 32-bit immediate inside instruction encoding
    if (insn.len >= 5) {
        for (size_t i = 1; i + 4 <= insn.len; ++i) {
            uint32_t v = read_le32(&insn.bytes[i]);
            if (v == 0x9E3779B9U || v == 0x61C88647U) {
                return true;
            }
        }
    }

    // 2. RIP-relative memory load (e.g. mov reg32, dword ptr [rip + disp32] -> 0x9E3779B9)
    if (op_idx + 6 <= insn.len) {
        uint8_t op    = insn.bytes[op_idx];
        uint8_t modrm = insn.bytes[op_idx + 1];
        if ((op == 0x8BU || op == 0x03U || op == 0x2BU || op == 0x33U || op == 0x3BU) &&
            (modrm & 0xC7U) == 0x05U) {
            int32_t  disp32 = static_cast<int32_t>(read_le32(&insn.bytes[op_idx + 2]));
            uint64_t maddr  = insn.addr + static_cast<uint64_t>(insn.len) +
                              static_cast<uint64_t>(static_cast<int64_t>(disp32));
            uint32_t val32  = 0;
            if (g_api->read_mem(maddr, &val32, sizeof(val32))) {
                if (val32 == 0x9E3779B9U || val32 == 0x61C88647U) {
                    return true;
                }
            }
        }
    }

    // 3. Absolute 32-bit SIB displacement load ([0x0400xxxx] -> modrm rm=4, sib base=5)
    if (op_idx + 7 <= insn.len) {
        uint8_t op    = insn.bytes[op_idx];
        uint8_t modrm = insn.bytes[op_idx + 1];
        uint8_t sib   = insn.bytes[op_idx + 2];
        if ((op == 0x8BU || op == 0x03U || op == 0x2BU || op == 0x33U || op == 0x3BU) &&
            (modrm & 0xC7U) == 0x04U && (sib & 0x07U) == 0x05U) {
            uint64_t maddr = static_cast<uint64_t>(read_le32(&insn.bytes[op_idx + 3]));
            uint32_t val32 = 0;
            if (g_api->read_mem(maddr, &val32, sizeof(val32))) {
                if (val32 == 0x9E3779B9U || val32 == 0x61C88647U) {
                    return true;
                }
            }
        }
    }

    return false;
}

const char *fingerprint_function(uint64_t fn_start,
                                 uint64_t hard_limit_end,
                                 uint8_t *out_confidence) {
    uint64_t pc             = fn_start;
    uint64_t max_fwd_branch = fn_start;

    int      insn_count         = 0;
    int      call_count         = 0;
    int      rdtsc_count        = 0;
    bool     has_ret            = false;
    bool     has_int80          = false;
    bool     eax_known          = false;
    uint64_t cur_eax            = 0;
    bool     eax_known_at_int80 = false;
    uint64_t eax_at_int80       = 0;
    bool     has_push_imm       = false;
    uint64_t last_push_imm      = 0;

    bool     has_shl_4          = false;
    bool     has_shr_5          = false;
    bool     has_tea_const      = false;
    bool     has_xor_cmp_loop   = false;

    uint64_t xor_imm8_addrs[16];
    int      xor_imm8_cnt = 0;
    uint64_t cmp_addrs[24];
    int      cmp_cnt = 0;

    while (pc < hard_limit_end && insn_count < MAX_FUNC_SCAN_INSNS) {
        nexus_insn_t insn;
        int len = g_api->disasm_one(pc, &insn);
        if (len <= 0) break;

        // Skip endbr64 without disturbing register tracking
        if (insn.len == 4 &&
            insn.bytes[0] == 0xF3U && insn.bytes[1] == 0x0FU &&
            insn.bytes[2] == 0x1EU && insn.bytes[3] == 0xFAU) {
            insn_count++;
            pc += 4ULL;
            continue;
        }

        insn_count++;
        if (insn.is_call) call_count++;
        if (insn.is_ret)  has_ret = true;

        // Track intra-function forward branches so multi-return functions are scanned completely
        if (insn.is_branch && insn.has_target &&
            insn.target_addr > pc && insn.target_addr < hard_limit_end) {
            if (insn.target_addr > max_fwd_branch) {
                max_fwd_branch = insn.target_addr;
            }
        }

        // Check RDTSC (0F 31)
        if ((insn.len == 2 && insn.bytes[0] == 0x0FU && insn.bytes[1] == 0x31U) ||
            str_eq_ci(insn.mnemonic, "rdtsc")) {
            rdtsc_count++;
            eax_known = false;
        }

        uint8_t rex    = 0;
        size_t  op_idx = skip_x86_prefixes(insn, &rex);

        if (op_idx < insn.len) {
            uint8_t op = insn.bytes[op_idx];

            // Track immediate value loaded into EAX / RAX for syscall & Win64 IAT thunk detection
            if (op == 0xB8U && (rex & 0x01U) == 0) {
                if ((rex & 0x08U) != 0 && op_idx + 9 <= insn.len) {
                    cur_eax   = read_le64(&insn.bytes[op_idx + 1]);
                    eax_known = true;
                } else if (op_idx + 5 <= insn.len) {
                    cur_eax   = static_cast<uint64_t>(read_le32(&insn.bytes[op_idx + 1]));
                    eax_known = true;
                }
            } else if (op == 0xC7U && op_idx + 6 <= insn.len &&
                       insn.bytes[op_idx + 1] == 0xC0U && (rex & 0x01U) == 0) {
                cur_eax   = static_cast<uint64_t>(read_le32(&insn.bytes[op_idx + 2]));
                eax_known = true;
            } else if ((op == 0x31U || op == 0x33U || op == 0x29U || op == 0x2BU) &&
                       op_idx + 1 < insn.len && insn.bytes[op_idx + 1] == 0xC0U &&
                       (rex & 0x05U) == 0) {
                // xor eax, eax / sub eax, eax
                cur_eax   = 0ULL;
                eax_known = true;
            } else if (op == 0x6AU && op_idx + 1 < insn.len) {
                // push imm8
                last_push_imm = static_cast<uint64_t>(static_cast<int64_t>(static_cast<int8_t>(insn.bytes[op_idx + 1])));
                has_push_imm  = true;
            } else if (op == 0x58U && (rex & 0x01U) == 0 && has_push_imm) {
                // pop rax after push imm8
                cur_eax      = last_push_imm;
                eax_known    = true;
                has_push_imm = false;
            }

            // Detect int 0x80 (CD 80)
            if (op == 0xCDU && op_idx + 1 < insn.len && insn.bytes[op_idx + 1] == 0x80U) {
                if (!has_int80) {
                    has_int80          = true;
                    eax_known_at_int80 = eax_known;
                    eax_at_int80       = cur_eax;
                }
            }

            // Detect shl reg, 4 and shr reg, 5 (TEA / XTEA Feistel round structure)
            if (op == 0xC1U && op_idx + 2 < insn.len) {
                uint8_t subop = (insn.bytes[op_idx + 1] >> 3) & 7U;
                uint8_t shift = insn.bytes[insn.len - 1];
                if ((subop == 4U || subop == 6U) && shift == 4U) {
                    has_shl_4 = true;
                } else if (subop == 5U && shift == 5U) {
                    has_shr_5 = true;
                }
            } else {
                if ((str_eq_ci(insn.mnemonic, "shl") || str_eq_ci(insn.mnemonic, "sal")) &&
                    (str_ends_with(insn.operands, ", 0x4") || str_ends_with(insn.operands, ", 4"))) {
                    has_shl_4 = true;
                }
                if (str_eq_ci(insn.mnemonic, "shr") &&
                    (str_ends_with(insn.operands, ", 0x5") || str_ends_with(insn.operands, ", 5"))) {
                    has_shr_5 = true;
                }
            }

            // Detect TEA golden ratio constant (0x9E3779B9 / 0x61C88647) via immediate or [rip+disp32]
            if (!has_tea_const && insn_has_tea_constant(insn, op_idx)) {
                has_tea_const = true;
            }

            // Record xor reg, imm8 and cmp sites for loop correlation
            if (insn_is_xor_imm8(insn, op_idx)) {
                if (xor_imm8_cnt < 16) {
                    xor_imm8_addrs[xor_imm8_cnt++] = pc;
                }
            }
            if (str_eq_ci(insn.mnemonic, "cmp")) {
                if (cmp_cnt < 24) {
                    cmp_addrs[cmp_cnt++] = pc;
                }
            }
        }

        // Backward branch forms a loop [insn.target_addr .. pc]
        if (insn.is_branch && insn.has_target &&
            insn.target_addr >= fn_start && insn.target_addr <= pc) {
            if (insn.target_addr < pc) {
                bool loop_has_xor = false;
                bool loop_has_cmp = false;
                for (int k = 0; k < xor_imm8_cnt; ++k) {
                    if (xor_imm8_addrs[k] >= insn.target_addr && xor_imm8_addrs[k] <= pc) {
                        loop_has_xor = true;
                        break;
                    }
                }
                for (int k = 0; k < cmp_cnt; ++k) {
                    if (cmp_addrs[k] >= insn.target_addr && cmp_addrs[k] <= pc) {
                        loop_has_cmp = true;
                        break;
                    }
                }
                if (loop_has_xor && loop_has_cmp) {
                    has_xor_cmp_loop = true;
                }
            }
        }

        // Stop on terminal instruction once past any intra-function forward branch targets
        bool is_self_halt_jmp = (insn.is_branch && !insn.is_cond_branch &&
                                 insn.has_target && insn.target_addr == pc);
        bool is_uncond_exit   = insn.is_ret || is_self_halt_jmp ||
                                (insn.len == 2 && insn.bytes[0] == 0x0FU && insn.bytes[1] == 0x0BU) ||
                                (insn.is_branch && !insn.is_cond_branch &&
                                 (!insn.has_target || insn.target_addr < fn_start || insn.target_addr >= hard_limit_end));

        if (is_uncond_exit && pc >= max_fwd_branch) {
            break;
        }

        pc += static_cast<uint64_t>(len);
    }

    // Evaluate FLIRT signature hierarchy
    if (has_int80 && eax_known_at_int80 && call_count == 0 && insn_count <= 16) {
        uint32_t eax32 = static_cast<uint32_t>(eax_at_int80);
        if (has_ret && (eax32 & 0xFF000000U) == 0x80000000U) {
            *out_confidence = 99U;
            return "WIN64_IAT_SYSCALL_THUNK";
        }
        if (has_ret && eax_at_int80 == 1ULL) {
            *out_confidence = 99U;
            return "LINUX_SYS_WRITE_STUB";
        }
        if (has_ret && eax_at_int80 == 0ULL) {
            *out_confidence = 99U;
            return "LINUX_SYS_READ_STUB";
        }
        if (eax_at_int80 == 0x3CULL) {
            *out_confidence = 99U;
            return "LINUX_SYS_EXIT_STUB";
        }
    }

    if (rdtsc_count >= 2) {
        *out_confidence = 98U;
        return "RDTSC_CYCLE_DELTA_GUARD";
    }

    if (has_shl_4 && has_shr_5 && has_tea_const) {
        *out_confidence = 98U;
        return "TEA_FEISTEL_CIPHER_CORE";
    }

    if (has_xor_cmp_loop) {
        *out_confidence = 94U;
        return "XOR_STREAM_VERIFIER_LOOP";
    }

    *out_confidence = 0U;
    return nullptr;
}

bool is_stripped_or_placeholder_symbol(bool has_sym, uint64_t delta, const char *sym_name) {
    if (!has_sym || delta != 0 || !sym_name || sym_name[0] == '\0') {
        return true;
    }
    if (str_starts_with_ci(sym_name, "sub_") ||
        str_starts_with_ci(sym_name, "fcn_") ||
        str_starts_with_ci(sym_name, "unk_") ||
        str_starts_with_ci(sym_name, "loc_")) {
        return true;
    }
    return false;
}

int run_flirt_scan(bool verbose) {
    if (!g_api || !g_api->has_target()) {
        if (verbose && g_api) {
            g_api->printf_color(COL_RED, "\x1b[91m", "[flirt] No target binary loaded.\n");
        }
        return -1;
    }

    int sec_count = g_api->section_count();
    if (sec_count < 0) sec_count = 0;
    if (sec_count > 32) sec_count = 32;

    for (int s = 0; s < sec_count; ++s) {
        if (!g_api->section_get(s, &g_sec_cache[s])) {
            mem_zero(&g_sec_cache[s], sizeof(g_sec_cache[s]));
        }
    }

    discover_flirt_functions(sec_count);

    mem_zero(g_flirt_matches, sizeof(g_flirt_matches));
    int match_count     = 0;
    int annotated_count = 0;

    for (int i = 0; i < g_flirt_cand_count; ++i) {
        uint64_t fn_addr = g_flirt_cands[i];

        // Compute upper bound of this function from section bounds & next discovered function start
        uint64_t bound_end = fn_addr + 512ULL;
        for (int s = 0; s < sec_count; ++s) {
            const nexus_section_info_t &sec = g_sec_cache[s];
            if (sec.vaddr != 0 && sec.size > 0 &&
                fn_addr >= sec.vaddr && fn_addr < sec.vaddr + sec.size) {
                bound_end = sec.vaddr + sec.size;
                break;
            }
        }
        if (i + 1 < g_flirt_cand_count &&
            g_flirt_cands[i + 1] > fn_addr &&
            g_flirt_cands[i + 1] < bound_end) {
            bound_end = g_flirt_cands[i + 1];
        }

        uint8_t     conf = 0;
        const char *sig  = fingerprint_function(fn_addr, bound_end, &conf);
        if (!sig) continue;

        char     sym_buf[36];
        sym_buf[0]     = '\0';
        uint64_t delta = 0;
        bool     has_s = g_api->symbol_at(fn_addr, sym_buf, sizeof(sym_buf), &delta);
        bool     strip = is_stripped_or_placeholder_symbol(has_s, delta, sym_buf);

        // Attach [FLIRT] comments on unrecognized/stripped addresses
        if (strip) {
            char cmt[72];
            cmt[0] = '\0';
            str_append(cmt, sizeof(cmt), "[FLIRT] ");
            str_append(cmt, sizeof(cmt), sig);
            str_append(cmt, sizeof(cmt), " (");
            str_append_u32(cmt, sizeof(cmt), conf);
            str_append(cmt, sizeof(cmt), "%)");
            g_api->add_comment(fn_addr, cmt);
            annotated_count++;
        }

        if (match_count < MAX_FLIRT_RESULTS) {
            flirt_match_t &m = g_flirt_matches[match_count++];
            m.vaddr          = fn_addr;
            m.is_stripped    = strip;
            m.confidence     = conf;
            m.signature      = sig;

            if (has_s && delta == 0 && sym_buf[0] != '\0') {
                str_copy(m.current_sym, sizeof(m.current_sym), sym_buf);
            } else {
                str_copy(m.current_sym, sizeof(m.current_sym), "<stripped>");
            }
        }
    }

    if (verbose) {
        const char *tname = g_api->target_name();
        g_api->printf_color(COL_CYAN, "\x1b[96m",
            "=== [ FLIRT v3.0 // Function Entry & Instruction Fingerprint Recognizer ] ===\n");
        g_api->printf_color(COL_PRIMARY, "\x1b[97m",
            "Target: %s  |  Candidate Functions: %d  |  Recognized: %d  |  Stripped Annotated: %d\n",
            (tname && tname[0]) ? tname : "<target>",
            g_flirt_cand_count,
            match_count,
            annotated_count);
        g_api->printf_color(COL_DIM, "\x1b[90m",
            "%-14s | %-24s | %-11s | %s\n",
            "VADDR", "CURRENT SYMBOL", "CONFIDENCE", "RECOGNIZED SIGNATURE");
        g_api->printf_color(COL_DIM, "\x1b[90m",
            "---------------+--------------------------+-------------+---------------------------------\n");

        for (int i = 0; i < match_count; ++i) {
            const flirt_match_t &m = g_flirt_matches[i];
            char va_col[24];
            format_hex_u64(va_col, sizeof(va_col), "0x", m.vaddr, 8);

            char conf_col[16];
            conf_col[0] = '\0';
            str_append_u32(conf_col, sizeof(conf_col), m.confidence);
            str_append(conf_col, sizeof(conf_col), "% (HIGH)");

            uint32_t    col  = m.is_stripped ? COL_AMBER   : COL_GREEN;
            const char *ansi = m.is_stripped ? "\x1b[93m"  : "\x1b[92m";

            g_api->printf_color(col, ansi,
                "%-14s | %-24s | %-11s | %s\n",
                va_col,
                m.current_sym,
                conf_col,
                m.signature);
        }

        if (match_count == 0) {
            g_api->printf_color(COL_AMBER, "\x1b[93m",
                "[flirt] 0 known library/idiom fingerprints matched across %d function(s).\n",
                g_flirt_cand_count);
        } else {
            g_api->printf_color(COL_MAGENTA, "\x1b[95m",
                "[flirt] Fingerprinted %d function(s) (%d stripped/unrecognized annotated with [FLIRT] comments).\n",
                match_count, annotated_count);
            g_api->ui_notify("FLIRT: function signatures recognized");
        }
    }

    return match_count;
}

extern "C" int cmd_flirt(int argc, char **argv) {
    (void)argc;
    (void)argv;
    run_flirt_scan(true);
    return 0;
}

// ============================================================================
// Auto-Analyzer Hook & Plugin Lifecycle Entry Points
// ============================================================================

extern "C" void analyze_yara_flirt(uint64_t base_vaddr, size_t image_size) {
    (void)base_vaddr;
    (void)image_size;
    run_yara_scan(false);
    run_flirt_scan(false);
}

extern "C" int plugin_on_load(int plugin_id, const nexus_api_t *api) {
    if (!api || api->abi_version != NEXUS_PLUGIN_ABI_VERSION) {
        return -1;
    }
    g_api = api;
    init_builtin_yara_rules();

    g_api->register_cmd(plugin_id,
                        "yara",
                        "yara [scan | rules | add <name> <hex_or_str:>]",
                        "YARA-Lite binary triage engine (8 built-in + 16 custom hex/ASCII/entropy rules)",
                        &cmd_yara);

    g_api->register_cmd(plugin_id,
                        "flirt",
                        "flirt",
                        "FLIRT function signature & compiler/syscall idiom recognizer",
                        &cmd_flirt);

    g_api->register_analyzer(plugin_id,
                             "yara_flirt_triage",
                             &analyze_yara_flirt);
    return 0;
}

extern "C" void plugin_on_unload(int plugin_id) {
    (void)plugin_id;
    g_api = nullptr;
}

} // namespace

NEXUS_DECLARE_PLUGIN(
    "yara_flirt",
    "3.0.0",
    "NEXUS Threat Intel",
    "YARA-Lite Rule Engine & FLIRT Function Signature Recognizer",
    &plugin_on_load,
    &plugin_on_unload
);
