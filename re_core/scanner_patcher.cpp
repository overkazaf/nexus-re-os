#include "re_core.h"
#include "klibc.h"

#define SHF_ALLOC_FLAG     0x2ULL
#define SHF_EXECINSTR_FLAG 0x4ULL
#define SHT_NOBITS_TYPE    8U
#define PT_LOAD_SEG        1U

// ============================================================================
// 1. Pure-Integer Shannon Entropy Calculator (0..800 hundredths of bits/byte)
//    Zero FPU / MMX / SSE instructions (-mno-sse -mno-mmx compliant!)
// ============================================================================

// Precomputed round(log2(1 + i/32) * 65536) for i = 0..32
static const uint32_t kLog2LutQ16[33] = {
        0U,  2909U,  5732U,  8473U, 11136U, 13727U, 16248U, 18704U,
    21098U, 23433U, 25711U, 27936U, 30109U, 32234U, 34312U, 36346U,
    38336U, 40286U, 42196U, 44068U, 45904U, 47705U, 49472U, 51207U,
    52911U, 54584U, 56229U, 57845U, 59434U, 60997U, 62534U, 64047U,
    65536U
};

static inline uint32_t msb_index_u64(uint64_t x) {
    return 63U - (uint32_t)__builtin_clzll(x);
}

// Returns log2(x) in unsigned Q16 fixed-point (1.0 == 65536) for x >= 1
static uint64_t log2_u64_q16(uint64_t x) {
    if (x <= 1ULL) return 0ULL;

    uint32_t k = msb_index_u64(x);
    uint32_t frac16;
    if (k >= 16U) {
        frac16 = (uint32_t)((x >> (k - 16U)) & 0xFFFFULL);
    } else {
        frac16 = (uint32_t)((x << (16U - k)) & 0xFFFFULL);
    }

    uint32_t idx  = frac16 >> 11;       // 0..31
    uint32_t rem  = frac16 & 0x7FFU;    // 0..2047
    uint32_t y0   = kLog2LutQ16[idx];
    uint32_t y1   = kLog2LutQ16[idx + 1U];
    uint32_t l2_f = y0 + (((y1 - y0) * rem + 1024U) >> 11);

    return ((uint64_t)k << 16) + (uint64_t)l2_f;
}

// ============================================================================
// 2. Printable ASCII String Extractor Helpers
// ============================================================================

static bool is_ascii_printable_str_char(uint8_t b) {
    return (b >= 0x20U && b <= 0x7EU);
}

static void record_extracted_string(uint64_t vaddr, const char *buf, size_t run_len) {
    if (g_target.string_count >= RE_MAX_STRINGS) return;

    // Avoid duplicate vaddr if overlapping passes ever touch same address
    for (int i = 0; i < g_target.string_count; i++) {
        if (g_target.strings[i].vaddr == vaddr) return;
    }

    re_string_t *st = &g_target.strings[g_target.string_count++];
    st->vaddr = vaddr;
    size_t copy_len = (run_len < sizeof(st->value) - 1) ? run_len : (sizeof(st->value) - 1);
    kmemcpy(st->value, buf, copy_len);
    st->value[copy_len] = '\0';
    st->len = (run_len > 0xFFFFU) ? (uint16_t)0xFFFFU : (uint16_t)run_len;
}

static void extract_strings_from_range(uint64_t start_vaddr, uint64_t size, size_t min_len) {
    if (size == 0 || g_target.string_count >= RE_MAX_STRINGS) return;

    uint8_t  chunk[256];
    char     cur_str[64];
    uint64_t run_start = 0;
    size_t   run_len   = 0;

    uint64_t offset = 0;
    while (offset < size && g_target.string_count < RE_MAX_STRINGS) {
        size_t to_read = (size - offset > sizeof(chunk)) ? sizeof(chunk) : (size_t)(size - offset);
        if (!re_read_vmem(start_vaddr + offset, chunk, to_read)) {
            break;
        }

        for (size_t i = 0; i < to_read; i++) {
            uint8_t b = chunk[i];
            if (is_ascii_printable_str_char(b)) {
                if (run_len == 0) {
                    run_start = start_vaddr + offset + (uint64_t)i;
                }
                if (run_len < sizeof(cur_str) - 1) {
                    cur_str[run_len] = (char)b;
                }
                run_len++;
            } else {
                if (run_len >= min_len) {
                    record_extracted_string(run_start, cur_str, run_len);
                    if (g_target.string_count >= RE_MAX_STRINGS) return;
                }
                run_len = 0;
            }
        }

        offset += (uint64_t)to_read;
    }

    if (run_len >= min_len && g_target.string_count < RE_MAX_STRINGS) {
        record_extracted_string(run_start, cur_str, run_len);
    }
}

// ============================================================================
// 3. Wildcard Byte Pattern Scanner Helpers
// ============================================================================

typedef struct {
    uint8_t val;
    uint8_t mask;
} pat_byte_t;

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool parse_nibble_char(char c, uint8_t *out_val, uint8_t *out_mask) {
    if (c == '?') {
        *out_val  = 0;
        *out_mask = 0;
        return true;
    }
    int v = hex_nibble(c);
    if (v < 0) return false;
    *out_val  = (uint8_t)v;
    *out_mask = 0xFU;
    return true;
}

static int parse_hex_wildcard_pattern(const char *str, pat_byte_t *out_pat, int max_pat) {
    if (!str || !out_pat || max_pat <= 0) return 0;

    int count = 0;
    const char *p = str;
    while (*p != '\0') {
        while (*p != '\0' && (kisspace(*p) || *p == ',')) {
            p++;
        }
        if (*p == '\0') break;
        if (count >= max_pat) return 0;

        // Optional 0x / 0X prefix
        if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X') &&
            (kisxdigit(p[2]) || p[2] == '?')) {
            p += 2;
        }

        // Single '*' wildcard token treated as '??'
        if (*p == '*' && (p[1] == '\0' || kisspace(p[1]) || p[1] == ',')) {
            out_pat[count].val  = 0;
            out_pat[count].mask = 0;
            count++;
            p++;
            continue;
        }

        char c1 = *p++;
        uint8_t v1 = 0, m1 = 0;
        if (!parse_nibble_char(c1, &v1, &m1)) return 0;

        if (*p == '\0' || kisspace(*p) || *p == ',') {
            // Single-character token: '?' -> '??', single hex digit 'F' -> '0F'
            if (c1 == '?') {
                out_pat[count].val  = 0;
                out_pat[count].mask = 0;
            } else {
                out_pat[count].val  = v1;
                out_pat[count].mask = 0xFFU;
            }
            count++;
            continue;
        }

        char c2 = *p++;
        uint8_t v2 = 0, m2 = 0;
        if (!parse_nibble_char(c2, &v2, &m2)) return 0;

        out_pat[count].val  = (uint8_t)((v1 << 4) | v2);
        out_pat[count].mask = (uint8_t)((m1 << 4) | m2);
        count++;
    }

    return count;
}

static void scan_range_for_pattern(uint64_t start_vaddr,
                                   uint64_t size,
                                   const pat_byte_t *pat,
                                   int pat_len,
                                   uint64_t *out_matches,
                                   int max_matches,
                                   int *io_found) {
    if (pat_len <= 0 || size < (uint64_t)pat_len || *io_found >= max_matches) return;

    uint8_t  window[512];
    uint64_t offset = 0;

    while (offset + (uint64_t)pat_len <= size && *io_found < max_matches) {
        uint64_t rem     = size - offset;
        size_t   to_read = (rem > sizeof(window)) ? sizeof(window) : (size_t)rem;
        if (to_read < (size_t)pat_len) break;

        if (!re_read_vmem(start_vaddr + offset, window, to_read)) {
            break;
        }

        size_t limit = to_read - (size_t)pat_len;
        for (size_t i = 0; i <= limit; i++) {
            bool matched = true;
            for (int k = 0; k < pat_len; k++) {
                if ((window[i + (size_t)k] & pat[k].mask) != pat[k].val) {
                    matched = false;
                    break;
                }
            }
            if (matched) {
                out_matches[(*io_found)++] = start_vaddr + offset + (uint64_t)i;
                if (*io_found >= max_matches) return;
            }
        }

        if (to_read == rem) break;
        offset += (uint64_t)(to_read - (size_t)(pat_len - 1));
    }
}

// ============================================================================
// 4. Ring-0 Mini-Assembler Helpers
// ============================================================================

typedef struct {
    uint8_t idx;      // 0..15
    uint8_t size;     // 1, 2, 4, 8
    bool    high8;    // true for ah, ch, dh, bh
    bool    need_rex; // true for spl, bpl, sil, dil
} asm_reg_t;

static bool parse_asm_reg(const char *tok, asm_reg_t *out) {
    static const char *const r64[16] = {
        "rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi",
        "r8","r9","r10","r11","r12","r13","r14","r15"
    };
    static const char *const r32[16] = {
        "eax","ecx","edx","ebx","esp","ebp","esi","edi",
        "r8d","r9d","r10d","r11d","r12d","r13d","r14d","r15d"
    };
    static const char *const r16[16] = {
        "ax","cx","dx","bx","sp","bp","si","di",
        "r8w","r9w","r10w","r11w","r12w","r13w","r14w","r15w"
    };
    static const char *const r8_rex[16] = {
        "al","cl","dl","bl","spl","bpl","sil","dil",
        "r8b","r9b","r10b","r11b","r12b","r13b","r14b","r15b"
    };
    static const char *const r8_hi[4] = { "ah", "ch", "dh", "bh" };

    kmemset(out, 0, sizeof(*out));
    for (uint8_t i = 0; i < 16; i++) {
        if (kstrcasecmp(tok, r64[i]) == 0) {
            out->idx = i; out->size = 8; return true;
        }
        if (kstrcasecmp(tok, r32[i]) == 0) {
            out->idx = i; out->size = 4; return true;
        }
        if (kstrcasecmp(tok, r16[i]) == 0) {
            out->idx = i; out->size = 2; return true;
        }
        if (kstrcasecmp(tok, r8_rex[i]) == 0) {
            out->idx = i; out->size = 1;
            out->need_rex = (i >= 4);
            return true;
        }
    }
    for (uint8_t i = 0; i < 4; i++) {
        if (kstrcasecmp(tok, r8_hi[i]) == 0) {
            out->idx = (uint8_t)(i + 4U);
            out->size = 1;
            out->high8 = true;
            return true;
        }
    }
    return false;
}

static void trim_inplace(char *s) {
    if (!s) return;
    char *start = s;
    while (*start != '\0' && kisspace(*start)) start++;
    if (start != s) {
        size_t len = kstrlen(start);
        kmemmove(s, start, len + 1);
    }
    size_t len = kstrlen(s);
    while (len > 0 && kisspace(s[len - 1])) {
        s[--len] = '\0';
    }
}

static bool parse_asm_number_or_sym(const char *tok, uint64_t cur_vaddr, uint64_t *out_val) {
    if (!tok || !tok[0]) return false;

    // Support relative `$+0x10` / `$-4` / `.`
    if ((tok[0] == '$' || tok[0] == '.') &&
        (tok[1] == '\0' || tok[1] == '+' || tok[1] == '-')) {
        if (tok[1] == '\0') {
            *out_val = cur_vaddr;
            return true;
        }
        const char *endp = NULL;
        int64_t rel = kstrtoll(tok + 1, &endp, 0);
        if (endp && *endp == '\0') {
            *out_val = (uint64_t)((int64_t)cur_vaddr + rel);
            return true;
        }
    }

    const char *p = tok;
    bool neg = false;
    if (*p == '-') {
        neg = true;
        p++;
    } else if (*p == '+') {
        p++;
    }

    if (*p != '\0') {
        const char *endp = NULL;
        uint64_t v = kstrtoull(p, &endp, 0);
        if (endp && *endp == '\0') {
            *out_val = neg ? (uint64_t)(-(int64_t)v) : v;
            return true;
        }

        // Also accept trailing 'h'/'H' hex literal (e.g. `80h`)
        size_t plen = kstrlen(p);
        if (plen > 1 && (p[plen - 1] == 'h' || p[plen - 1] == 'H') && kisxdigit(p[0])) {
            char tmp[32];
            if (plen < sizeof(tmp)) {
                kmemcpy(tmp, p, plen - 1);
                tmp[plen - 1] = '\0';
                v = kstrtoull(tmp, &endp, 16);
                if (endp && *endp == '\0') {
                    *out_val = neg ? (uint64_t)(-(int64_t)v) : v;
                    return true;
                }
            }
        }
    }

    if (!neg && re_find_symbol(tok, out_val)) {
        return true;
    }
    return false;
}

static int match_jcc_code(const char *mnem) {
    struct jcc_alias_t { const char *name; int cc; };
    static const jcc_alias_t kTable[] = {
        { "jo",   0 }, { "jno",  1 },
        { "jb",   2 }, { "jnae", 2 }, { "jc",   2 },
        { "jae",  3 }, { "jnb",  3 }, { "jnc",  3 },
        { "je",   4 }, { "jz",   4 },
        { "jne",  5 }, { "jnz",  5 },
        { "jbe",  6 }, { "jna",  6 },
        { "ja",   7 }, { "jnbe", 7 },
        { "js",   8 }, { "jns",  9 },
        { "jp",  10 }, { "jpe", 10 },
        { "jnp", 11 }, { "jpo", 11 },
        { "jl",  12 }, { "jnge",12 },
        { "jge", 13 }, { "jnl", 13 },
        { "jle", 14 }, { "jng", 14 },
        { "jg",  15 }, { "jnle",15 }
    };
    for (size_t i = 0; i < sizeof(kTable) / sizeof(kTable[0]); i++) {
        if (kstrcasecmp(mnem, kTable[i].name) == 0) {
            return kTable[i].cc;
        }
    }
    return -1;
}

static int match_alu_opcode_idx(const char *mnem) {
    for (int i = 0; i < 8; i++) {
        static const char *const kAlu[8] = {
            "add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"
        };
        if (kstrcasecmp(mnem, kAlu[i]) == 0) return i;
    }
    return -1;
}

static void write_le32(uint8_t *dst, uint32_t v) {
    dst[0] = (uint8_t)(v & 0xFFU);
    dst[1] = (uint8_t)((v >> 8) & 0xFFU);
    dst[2] = (uint8_t)((v >> 16) & 0xFFU);
    dst[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void write_le64(uint8_t *dst, uint64_t v) {
    write_le32(dst, (uint32_t)(v & 0xFFFFFFFFULL));
    write_le32(dst + 4, (uint32_t)(v >> 32));
}

// ============================================================================
// Public Entropy, Strings, Wildcard Scanner & Mini-Assembler API
// ============================================================================

EXTERN_C_BEGIN

uint32_t re_calc_entropy_hundredths(const uint8_t *data, size_t len) {
    if (!data || len <= 1) return 0;

    uint32_t counts[256];
    kmemset(counts, 0, sizeof(counts));
    for (size_t i = 0; i < len; i++) {
        counts[data[i]]++;
    }

    uint64_t sum_c_log2c = 0;
    for (int b = 0; b < 256; b++) {
        uint32_t c = counts[b];
        if (c > 1U) {
            sum_c_log2c += (uint64_t)c * log2_u64_q16((uint64_t)c);
        }
    }

    uint64_t log2_n_q16 = log2_u64_q16((uint64_t)len);
    uint64_t avg_q16    = sum_c_log2c / (uint64_t)len;
    uint64_t h_q16      = (log2_n_q16 > avg_q16) ? (log2_n_q16 - avg_q16) : 0ULL;

    uint32_t hundredths = (uint32_t)((h_q16 * 100ULL + 32768ULL) >> 16);
    if (hundredths > 800U) hundredths = 800U;
    return hundredths;
}

void re_extract_strings(size_t min_len) {
    g_target.string_count = 0;
    if (!g_target.loaded) return;
    if (min_len < 1) min_len = 4;

    bool has_alloc_sections = false;

    // Pass 1: Non-executable allocated data sections (.rodata, .data, etc.)
    for (int i = 0; i < g_target.section_count; i++) {
        const re_section_t *sec = &g_target.sections[i];
        if ((sec->sh_flags & SHF_ALLOC_FLAG) && sec->sh_type != SHT_NOBITS_TYPE && sec->size > 0) {
            has_alloc_sections = true;
            if ((sec->sh_flags & SHF_EXECINSTR_FLAG) == 0) {
                extract_strings_from_range(sec->vaddr, sec->size, min_len);
            }
        }
    }

    // Pass 2: Executable sections (catches inline strings embedded in .text)
    for (int i = 0; i < g_target.section_count; i++) {
        const re_section_t *sec = &g_target.sections[i];
        if ((sec->sh_flags & SHF_ALLOC_FLAG) &&
            (sec->sh_flags & SHF_EXECINSTR_FLAG) &&
            sec->sh_type != SHT_NOBITS_TYPE && sec->size > 0) {
            extract_strings_from_range(sec->vaddr, sec->size, min_len);
        }
    }

    // Fallback for sectionless binaries: scan PT_LOAD segments
    if (!has_alloc_sections) {
        for (int i = 0; i < g_target.segment_count; i++) {
            const re_segment_t *seg = &g_target.segments[i];
            if (seg->p_type == PT_LOAD_SEG && seg->filesz > 0) {
                extract_strings_from_range(seg->vaddr, seg->filesz, min_len);
            }
        }
    }
}

int re_scan_pattern(const char *hex_pattern_str, uint64_t *out_matches, int max_matches) {
    if (!g_target.loaded || !hex_pattern_str || !out_matches || max_matches <= 0) {
        return 0;
    }

    pat_byte_t pat[64];
    int pat_len = parse_hex_wildcard_pattern(hex_pattern_str, pat, 64);
    if (pat_len <= 0) return 0;

    int found = 0;
    bool scanned_sections = false;

    for (int i = 0; i < g_target.section_count; i++) {
        const re_section_t *sec = &g_target.sections[i];
        if ((sec->sh_flags & SHF_ALLOC_FLAG) && sec->size >= (uint64_t)pat_len) {
            scanned_sections = true;
            scan_range_for_pattern(sec->vaddr, sec->size, pat, pat_len,
                                   out_matches, max_matches, &found);
            if (found >= max_matches) break;
        }
    }

    if (!scanned_sections) {
        for (int i = 0; i < g_target.segment_count; i++) {
            const re_segment_t *seg = &g_target.segments[i];
            if (seg->p_type == PT_LOAD_SEG && seg->memsz >= (uint64_t)pat_len) {
                scan_range_for_pattern(seg->vaddr, seg->memsz, pat, pat_len,
                                       out_matches, max_matches, &found);
                if (found >= max_matches) break;
            }
        }
    }

    return found;
}

int re_mini_assemble(uint64_t vaddr, const char *asm_text, uint8_t *out_bytes) {
    if (!asm_text || !out_bytes) return 0;

    char line[96];
    size_t in_len = kstrlen(asm_text);
    if (in_len >= sizeof(line)) in_len = sizeof(line) - 1;
    kmemcpy(line, asm_text, in_len);
    line[in_len] = '\0';

    // Strip optional trailing comment (`;` or `#`)
    for (size_t i = 0; line[i] != '\0'; i++) {
        if (line[i] == ';' || line[i] == '#') {
            line[i] = '\0';
            break;
        }
    }
    trim_inplace(line);
    if (line[0] == '\0') return 0;

    // Split mnemonic and operand list
    char *p = line;
    while (*p != '\0' && !kisspace(*p)) p++;
    char *ops_str = p;
    if (*ops_str != '\0') {
        *ops_str++ = '\0';
        trim_inplace(ops_str);
    }
    const char *mnem = line;

    // Split up to 2 comma-separated operands
    char *op1 = ops_str;
    char *op2 = NULL;
    if (op1[0] != '\0') {
        char *comma = (char *)kstrchr(op1, ',');
        if (comma) {
            *comma = '\0';
            op2 = comma + 1;
            trim_inplace(op1);
            trim_inplace(op2);
            if (op2[0] == '\0') return 0; // trailing comma with missing second operand
        }
    }
    int num_ops = (op1[0] == '\0') ? 0 : ((op2 == NULL) ? 1 : 2);

    // ---- 1) NOP & Multi-NOP (`nop`, `nop2`..`nop15`, `nop <N>`) ----
    if (kstrcasecmp(mnem, "nop") == 0) {
        if (num_ops == 0) {
            out_bytes[0] = 0x90U;
            return 1;
        }
        if (num_ops == 1) {
            uint64_t cnt = 0;
            if (!parse_asm_number_or_sym(op1, vaddr, &cnt) || cnt < 1 || cnt > 15) return 0;
            for (uint64_t i = 0; i < cnt; i++) out_bytes[i] = 0x90U;
            return (int)cnt;
        }
        return 0;
    }
    if (kstrncmp(mnem, "nop", 3) == 0 || kstrncmp(mnem, "NOP", 3) == 0) {
        if (num_ops == 0 && kisdigit(mnem[3])) {
            uint64_t cnt = 0;
            if (parse_asm_number_or_sym(mnem + 3, vaddr, &cnt) && cnt >= 1 && cnt <= 15) {
                for (uint64_t i = 0; i < cnt; i++) out_bytes[i] = 0x90U;
                return (int)cnt;
            }
        }
    }

    // ---- 2) Zero-operand system & control instructions ----
    if (num_ops == 0) {
        if (kstrcasecmp(mnem, "ret") == 0 || kstrcasecmp(mnem, "retn") == 0) {
            out_bytes[0] = 0xC3U; return 1;
        }
        if (kstrcasecmp(mnem, "int3") == 0) {
            out_bytes[0] = 0xCCU; return 1;
        }
        if (kstrcasecmp(mnem, "syscall") == 0) {
            out_bytes[0] = 0x0FU; out_bytes[1] = 0x05U; return 2;
        }
        if (kstrcasecmp(mnem, "ud2") == 0) {
            out_bytes[0] = 0x0FU; out_bytes[1] = 0x0BU; return 2;
        }
        if (kstrcasecmp(mnem, "leave") == 0) {
            out_bytes[0] = 0xC9U; return 1;
        }
        if (kstrcasecmp(mnem, "hlt") == 0) {
            out_bytes[0] = 0xF4U; return 1;
        }
        if (kstrcasecmp(mnem, "pause") == 0) {
            out_bytes[0] = 0xF3U; out_bytes[1] = 0x90U; return 2;
        }
        if (kstrcasecmp(mnem, "clc") == 0) { out_bytes[0] = 0xF8U; return 1; }
        if (kstrcasecmp(mnem, "stc") == 0) { out_bytes[0] = 0xF9U; return 1; }
        if (kstrcasecmp(mnem, "cli") == 0) { out_bytes[0] = 0xFAU; return 1; }
        if (kstrcasecmp(mnem, "sti") == 0) { out_bytes[0] = 0xFBU; return 1; }
        if (kstrcasecmp(mnem, "cld") == 0) { out_bytes[0] = 0xFCU; return 1; }
        if (kstrcasecmp(mnem, "std") == 0) { out_bytes[0] = 0xFDU; return 1; }
        if (kstrcasecmp(mnem, "pushfq") == 0) { out_bytes[0] = 0x9CU; return 1; }
        if (kstrcasecmp(mnem, "popfq") == 0)  { out_bytes[0] = 0x9DU; return 1; }
        if (kstrcasecmp(mnem, "rdtsc") == 0)  { out_bytes[0] = 0x0FU; out_bytes[1] = 0x31U; return 2; }
        if (kstrcasecmp(mnem, "cpuid") == 0)  { out_bytes[0] = 0x0FU; out_bytes[1] = 0xA2U; return 2; }
        return 0;
    }

    // ---- 3) Single-operand branches, calls, interrupts & stack ops ----
    if (num_ops == 1) {
        if (kstrcasecmp(mnem, "ret") == 0 || kstrcasecmp(mnem, "retn") == 0) {
            uint64_t imm = 0;
            if (!parse_asm_number_or_sym(op1, vaddr, &imm) || imm > 0xFFFFULL) return 0;
            out_bytes[0] = 0xC2U;
            out_bytes[1] = (uint8_t)(imm & 0xFFU);
            out_bytes[2] = (uint8_t)((imm >> 8) & 0xFFU);
            return 3;
        }

        if (kstrcasecmp(mnem, "int") == 0) {
            uint64_t vec = 0;
            if (!parse_asm_number_or_sym(op1, vaddr, &vec) || vec > 0xFFULL) return 0;
            if (vec == 3ULL) {
                out_bytes[0] = 0xCCU;
                return 1;
            }
            out_bytes[0] = 0xCDU;
            out_bytes[1] = (uint8_t)vec;
            return 2;
        }

        if (kstrcasecmp(mnem, "jmp") == 0) {
            asm_reg_t r;
            if (parse_asm_reg(op1, &r)) {
                if (r.size != 8) return 0;
                int n = 0;
                if (r.idx >= 8U) out_bytes[n++] = 0x41U;
                out_bytes[n++] = 0xFFU;
                out_bytes[n++] = (uint8_t)(0xE0U | (r.idx & 7U));
                return n;
            }
            uint64_t target = 0;
            if (!parse_asm_number_or_sym(op1, vaddr, &target)) return 0;
            int64_t rel8 = (int64_t)target - (int64_t)(vaddr + 2ULL);
            if (rel8 >= -128 && rel8 <= 127) {
                out_bytes[0] = 0xEBU;
                out_bytes[1] = (uint8_t)(int8_t)rel8;
                return 2;
            }
            int64_t rel32 = (int64_t)target - (int64_t)(vaddr + 5ULL);
            if (rel32 < -2147483648LL || rel32 > 2147483647LL) return 0;
            out_bytes[0] = 0xE9U;
            write_le32(&out_bytes[1], (uint32_t)(int32_t)rel32);
            return 5;
        }

        if (kstrcasecmp(mnem, "call") == 0) {
            asm_reg_t r;
            if (parse_asm_reg(op1, &r)) {
                if (r.size != 8) return 0;
                int n = 0;
                if (r.idx >= 8U) out_bytes[n++] = 0x41U;
                out_bytes[n++] = 0xFFU;
                out_bytes[n++] = (uint8_t)(0xD0U | (r.idx & 7U));
                return n;
            }
            uint64_t target = 0;
            if (!parse_asm_number_or_sym(op1, vaddr, &target)) return 0;
            int64_t rel32 = (int64_t)target - (int64_t)(vaddr + 5ULL);
            if (rel32 < -2147483648LL || rel32 > 2147483647LL) return 0;
            out_bytes[0] = 0xE8U;
            write_le32(&out_bytes[1], (uint32_t)(int32_t)rel32);
            return 5;
        }

        int cc = match_jcc_code(mnem);
        if (cc >= 0) {
            uint64_t target = 0;
            if (!parse_asm_number_or_sym(op1, vaddr, &target)) return 0;
            int64_t rel8 = (int64_t)target - (int64_t)(vaddr + 2ULL);
            if (rel8 >= -128 && rel8 <= 127) {
                out_bytes[0] = (uint8_t)(0x70U + (uint8_t)cc);
                out_bytes[1] = (uint8_t)(int8_t)rel8;
                return 2;
            }
            int64_t rel32 = (int64_t)target - (int64_t)(vaddr + 6ULL);
            if (rel32 < -2147483648LL || rel32 > 2147483647LL) return 0;
            out_bytes[0] = 0x0FU;
            out_bytes[1] = (uint8_t)(0x80U + (uint8_t)cc);
            write_le32(&out_bytes[2], (uint32_t)(int32_t)rel32);
            return 6;
        }

        if (kstrcasecmp(mnem, "push") == 0 || kstrcasecmp(mnem, "pop") == 0) {
            bool is_pop = (ktolower(mnem[1]) == 'o');
            asm_reg_t r;
            if (parse_asm_reg(op1, &r)) {
                if (r.size != 8 && r.size != 2) return 0;
                int n = 0;
                if (r.size == 2) out_bytes[n++] = 0x66U;
                if (r.idx >= 8U) out_bytes[n++] = 0x41U;
                out_bytes[n++] = (uint8_t)((is_pop ? 0x58U : 0x50U) + (r.idx & 7U));
                return n;
            }
            if (!is_pop) {
                uint64_t imm = 0;
                if (!parse_asm_number_or_sym(op1, vaddr, &imm)) return 0;
                int64_t simm = (int64_t)imm;
                if (simm >= -128 && simm <= 127) {
                    out_bytes[0] = 0x6AU;
                    out_bytes[1] = (uint8_t)(int8_t)simm;
                    return 2;
                }
                if (simm < -2147483648LL || simm > 2147483647LL) return 0;
                out_bytes[0] = 0x68U;
                write_le32(&out_bytes[1], (uint32_t)(int32_t)simm);
                return 5;
            }
            return 0;
        }

        if (kstrcasecmp(mnem, "inc") == 0 || kstrcasecmp(mnem, "dec") == 0 ||
            kstrcasecmp(mnem, "not") == 0 || kstrcasecmp(mnem, "neg") == 0) {
            asm_reg_t r;
            if (!parse_asm_reg(op1, &r)) return 0;
            int n = 0;
            if (r.size == 2) out_bytes[n++] = 0x66U;
            uint8_t rex = 0;
            if (r.size == 8) rex |= 0x48U;
            if (r.idx >= 8U) rex |= 0x41U;
            if (r.need_rex)  rex |= 0x40U;
            if (rex != 0) {
                if (r.high8) return 0;
                out_bytes[n++] = rex;
            }
            bool is_inc_dec = (ktolower(mnem[0]) == 'i' || ktolower(mnem[0]) == 'd');
            uint8_t subop = 0;
            if (kstrcasecmp(mnem, "dec") == 0) subop = 1U;
            else if (kstrcasecmp(mnem, "not") == 0) subop = 2U;
            else if (kstrcasecmp(mnem, "neg") == 0) subop = 3U;

            if (is_inc_dec) {
                out_bytes[n++] = (r.size == 1) ? 0xFEU : 0xFFU;
            } else {
                out_bytes[n++] = (r.size == 1) ? 0xF6U : 0xF7U;
            }
            out_bytes[n++] = (uint8_t)(0xC0U | (subop << 3) | (r.idx & 7U));
            return n;
        }

        return 0;
    }

    // ---- 4) Two-operand MOV, ALU & TEST instructions ----
    if (num_ops == 2) {
        asm_reg_t dst;
        if (!parse_asm_reg(op1, &dst)) return 0;

        asm_reg_t src;
        bool src_is_reg = parse_asm_reg(op2, &src);

        // MOV / MOVABS
        if (kstrcasecmp(mnem, "mov") == 0 || kstrcasecmp(mnem, "movabs") == 0) {
            bool force_abs = (kstrcasecmp(mnem, "movabs") == 0);
            if (src_is_reg) {
                if (force_abs || dst.size != src.size) return 0;
                int n = 0;
                if (dst.size == 2) out_bytes[n++] = 0x66U;
                uint8_t rex = 0;
                if (dst.size == 8) rex |= 0x48U;
                if (src.idx >= 8U) rex |= 0x44U;
                if (dst.idx >= 8U) rex |= 0x41U;
                if (dst.need_rex || src.need_rex) rex |= 0x40U;
                if (rex != 0) {
                    if (dst.high8 || src.high8) return 0;
                    out_bytes[n++] = rex;
                }
                out_bytes[n++] = (dst.size == 1) ? 0x88U : 0x89U;
                out_bytes[n++] = (uint8_t)(0xC0U | ((src.idx & 7U) << 3) | (dst.idx & 7U));
                return n;
            }

            uint64_t imm = 0;
            if (!parse_asm_number_or_sym(op2, vaddr, &imm)) return 0;
            int n = 0;
            if (dst.size == 1) {
                if (force_abs) return 0;
                uint8_t rex = 0;
                if (dst.idx >= 8U) rex |= 0x41U;
                if (dst.need_rex)  rex |= 0x40U;
                if (rex != 0) {
                    if (dst.high8) return 0;
                    out_bytes[n++] = rex;
                }
                out_bytes[n++] = (uint8_t)(0xB0U + (dst.idx & 7U));
                out_bytes[n++] = (uint8_t)(imm & 0xFFU);
                return n;
            }
            if (dst.size == 2) {
                if (force_abs) return 0;
                out_bytes[n++] = 0x66U;
                if (dst.idx >= 8U) out_bytes[n++] = 0x41U;
                out_bytes[n++] = (uint8_t)(0xB8U + (dst.idx & 7U));
                out_bytes[n++] = (uint8_t)(imm & 0xFFU);
                out_bytes[n++] = (uint8_t)((imm >> 8) & 0xFFU);
                return n;
            }
            if (dst.size == 4) {
                if (force_abs) return 0;
                if (dst.idx >= 8U) out_bytes[n++] = 0x41U;
                out_bytes[n++] = (uint8_t)(0xB8U + (dst.idx & 7U));
                write_le32(&out_bytes[n], (uint32_t)imm);
                return n + 4;
            }
            // dst.size == 8
            int64_t simm = (int64_t)imm;
            if (!force_abs && simm >= -2147483648LL && simm <= 2147483647LL) {
                out_bytes[n++] = (uint8_t)(0x48U | (dst.idx >= 8U ? 0x01U : 0U));
                out_bytes[n++] = 0xC7U;
                out_bytes[n++] = (uint8_t)(0xC0U | (dst.idx & 7U));
                write_le32(&out_bytes[n], (uint32_t)(int32_t)simm);
                return n + 4;
            }
            out_bytes[n++] = (uint8_t)(0x48U | (dst.idx >= 8U ? 0x01U : 0U));
            out_bytes[n++] = (uint8_t)(0xB8U + (dst.idx & 7U));
            write_le64(&out_bytes[n], imm);
            return n + 8;
        }

        // TEST reg, reg
        if (kstrcasecmp(mnem, "test") == 0 && src_is_reg) {
            if (dst.size != src.size) return 0;
            int n = 0;
            if (dst.size == 2) out_bytes[n++] = 0x66U;
            uint8_t rex = 0;
            if (dst.size == 8) rex |= 0x48U;
            if (src.idx >= 8U) rex |= 0x44U;
            if (dst.idx >= 8U) rex |= 0x41U;
            if (dst.need_rex || src.need_rex) rex |= 0x40U;
            if (rex != 0) {
                if (dst.high8 || src.high8) return 0;
                out_bytes[n++] = rex;
            }
            out_bytes[n++] = (dst.size == 1) ? 0x84U : 0x85U;
            out_bytes[n++] = (uint8_t)(0xC0U | ((src.idx & 7U) << 3) | (dst.idx & 7U));
            return n;
        }

        // Standard ALU (add, or, adc, sbb, and, sub, xor, cmp)
        int alu_idx = match_alu_opcode_idx(mnem);
        if (alu_idx >= 0) {
            if (src_is_reg) {
                if (dst.size != src.size) return 0;
                int n = 0;
                if (dst.size == 2) out_bytes[n++] = 0x66U;
                uint8_t rex = 0;
                if (dst.size == 8) rex |= 0x48U;
                if (src.idx >= 8U) rex |= 0x44U;
                if (dst.idx >= 8U) rex |= 0x41U;
                if (dst.need_rex || src.need_rex) rex |= 0x40U;
                if (rex != 0) {
                    if (dst.high8 || src.high8) return 0;
                    out_bytes[n++] = rex;
                }
                // `31 C0` for `xor eax, eax`, `48 31 C0` for `xor rax, rax`, etc.
                uint8_t base_op = (uint8_t)((alu_idx << 3) | (dst.size == 1 ? 0U : 1U));
                out_bytes[n++] = base_op;
                out_bytes[n++] = (uint8_t)(0xC0U | ((src.idx & 7U) << 3) | (dst.idx & 7U));
                return n;
            }

            uint64_t imm = 0;
            if (!parse_asm_number_or_sym(op2, vaddr, &imm)) return 0;
            int n = 0;
            if (dst.size == 2) out_bytes[n++] = 0x66U;
            uint8_t rex = 0;
            if (dst.size == 8) rex |= 0x48U;
            if (dst.idx >= 8U) rex |= 0x41U;
            if (dst.need_rex)  rex |= 0x40U;
            if (rex != 0) {
                if (dst.high8) return 0;
                out_bytes[n++] = rex;
            }

            if (dst.size == 1) {
                out_bytes[n++] = 0x80U;
                out_bytes[n++] = (uint8_t)(0xC0U | ((uint8_t)alu_idx << 3) | (dst.idx & 7U));
                out_bytes[n++] = (uint8_t)(imm & 0xFFU);
                return n;
            }

            int64_t simm = (int64_t)imm;
            if (simm >= -128 && simm <= 127) {
                out_bytes[n++] = 0x83U;
                out_bytes[n++] = (uint8_t)(0xC0U | ((uint8_t)alu_idx << 3) | (dst.idx & 7U));
                out_bytes[n++] = (uint8_t)(int8_t)simm;
                return n;
            }

            out_bytes[n++] = 0x81U;
            out_bytes[n++] = (uint8_t)(0xC0U | ((uint8_t)alu_idx << 3) | (dst.idx & 7U));
            if (dst.size == 2) {
                out_bytes[n++] = (uint8_t)(imm & 0xFFU);
                out_bytes[n++] = (uint8_t)((imm >> 8) & 0xFFU);
                return n;
            }
            if (dst.size == 8 && (simm < -2147483648LL || simm > 2147483647LL)) {
                return 0;
            }
            write_le32(&out_bytes[n], (uint32_t)imm);
            return n + 4;
        }
    }

    return 0;
}

EXTERN_C_END
