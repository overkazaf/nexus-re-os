#include <nexus_plugin.h>

// ============================================================================
// NEXUS-RE OS v5.0 TITAN // Ring-0 Memory Forensics, Unpacker & String-XREF
// Plugin: mem_forensics.rpl
// Strict Ring-0 Freestanding ABI: -mno-sse -mno-mmx -fno-exceptions -fno-rtti
// Zero floating-point instructions, zero unexported external symbol references.
// ============================================================================

namespace {

// ARGB Cyberpunk Palette & ANSI Console Codes
constexpr uint32_t COL_CYAN    = 0xFF00F0FFU;
constexpr uint32_t COL_GREEN   = 0xFF00FF9CU;
constexpr uint32_t COL_AMBER   = 0xFFFFB000U;
constexpr uint32_t COL_MAGENTA = 0xFFFF2A85U;
constexpr uint32_t COL_PRIMARY = 0xFFD8E4F0U;
constexpr uint32_t COL_DIM     = 0xFF637B96U;
constexpr uint32_t COL_RED     = 0xFFFF3B3BU;
constexpr uint32_t COL_WHITE   = 0xFFFFFFFFU;

constexpr const char *ANSI_CYAN    = "\x1b[96m";
constexpr const char *ANSI_GREEN   = "\x1b[92m";
constexpr const char *ANSI_AMBER   = "\x1b[93m";
constexpr const char *ANSI_MAGENTA = "\x1b[95m";
constexpr const char *ANSI_WHITE   = "\x1b[97m";
constexpr const char *ANSI_DIM     = "\x1b[90m";
constexpr const char *ANSI_RED     = "\x1b[91m";

// NEXUS-RE OS v5.0 Architectural Virtual Memory Constants
constexpr uint64_t VMEM_SANDBOX_BASE   = 0x04000000ULL;
constexpr uint64_t VMEM_SANDBOX_END    = 0x06000000ULL;
constexpr uint64_t VMEM_BRK_HEAP_BASE  = 0x04800000ULL;
constexpr uint64_t VMEM_WIN64_VALLOC   = 0x04A00000ULL;
constexpr uint64_t VMEM_WIN64_TEB_PEB  = 0x05F01000ULL;
constexpr uint64_t VMEM_STACK_LOW      = 0x05FB0000ULL;
constexpr uint64_t VMEM_STACK_DEF_SCAN = 0x05FE8000ULL;
constexpr uint64_t VMEM_STACK_TOP      = 0x05FF0000ULL;
constexpr uint64_t VMEM_STACK_GUARD_HI = 0x05FF1000ULL;

// Section Flag Bits from nexus_section_info_t::flags
constexpr uint32_t SEC_FLAG_WRITE = 0x1U;
constexpr uint32_t SEC_FLAG_ALLOC = 0x2U;
constexpr uint32_t SEC_FLAG_EXEC  = 0x4U;

const nexus_api_t *g_api = nullptr;

// ============================================================================
// Freestanding Pure-Integer Memory & String Helpers (Zero libc calls)
// ============================================================================

void mf_zero(void *dst, size_t n) {
    uint8_t *d = static_cast<uint8_t *>(dst);
    for (size_t i = 0; i < n; ++i) {
        d[i] = 0;
        __asm__ volatile("" ::: "memory");
    }
}

size_t mf_strlen(const char *s) {
    if (!s) return 0;
    size_t n = 0;
    while (s[n] != '\0') {
        ++n;
    }
    return n;
}

char mf_tolower(char c) {
    if (c >= 'A' && c <= 'Z') {
        return static_cast<char>(c + ('a' - 'A'));
    }
    return c;
}

bool mf_is_space(char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

bool mf_is_digit(char c) {
    return c >= '0' && c <= '9';
}

bool mf_is_xdigit(char c) {
    return (c >= '0' && c <= '9') ||
           (c >= 'a' && c <= 'f') ||
           (c >= 'A' && c <= 'F');
}

bool mf_is_print(uint8_t b) {
    return b >= 0x20U && b <= 0x7EU;
}

bool mf_is_ident_char(char c) {
    return (c >= 'a' && c <= 'z') ||
           (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') ||
           c == '_' || c == '.';
}

int mf_hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool mf_streq(const char *a, const char *b) {
    if (!a || !b) return false;
    size_t i = 0;
    while (a[i] != '\0' && b[i] != '\0') {
        if (a[i] != b[i]) return false;
        ++i;
    }
    return a[i] == b[i];
}

bool mf_streq_ci(const char *a, const char *b) {
    if (!a || !b) return false;
    size_t i = 0;
    while (a[i] != '\0' && b[i] != '\0') {
        if (mf_tolower(a[i]) != mf_tolower(b[i])) return false;
        ++i;
    }
    return a[i] == b[i];
}

bool mf_starts_with_ci(const char *s, const char *prefix) {
    if (!s || !prefix) return false;
    for (size_t i = 0; prefix[i] != '\0'; ++i) {
        if (s[i] == '\0' || mf_tolower(s[i]) != mf_tolower(prefix[i])) {
            return false;
        }
    }
    return true;
}

bool mf_mem_starts_ci(const uint8_t *buf, size_t avail, const char *prefix) {
    if (!buf || !prefix) return false;
    size_t i = 0;
    while (prefix[i] != '\0') {
        if (i >= avail) return false;
        if (mf_tolower(static_cast<char>(buf[i])) != mf_tolower(prefix[i])) {
            return false;
        }
        ++i;
    }
    return true;
}

bool mf_contains_ci(const char *haystack, const char *needle) {
    if (!needle || needle[0] == '\0') return true;
    if (!haystack) return false;
    const size_t nlen = mf_strlen(needle);
    for (size_t i = 0; haystack[i] != '\0'; ++i) {
        size_t j = 0;
        while (j < nlen && haystack[i + j] != '\0' &&
               mf_tolower(haystack[i + j]) == mf_tolower(needle[j])) {
            ++j;
        }
        if (j == nlen) return true;
    }
    return false;
}

void mf_copy_cstr(char *dst, size_t cap, const char *src) {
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

// Safe bounded string builder (eliminates external snprintf dependency)
struct buf_writer_t {
    char  *buf;
    size_t cap;
    size_t pos;
};

void bw_init(buf_writer_t *w, char *buf, size_t cap) {
    w->buf = buf;
    w->cap = cap;
    w->pos = 0;
    if (buf && cap > 0) {
        buf[0] = '\0';
    }
}

void bw_putc(buf_writer_t *w, char c) {
    if (!w || !w->buf || w->cap == 0) return;
    if (w->pos + 1 < w->cap) {
        w->buf[w->pos++] = c;
        w->buf[w->pos]   = '\0';
    }
}

void bw_puts(buf_writer_t *w, const char *s) {
    if (!s) return;
    while (*s != '\0') {
        bw_putc(w, *s++);
    }
}

void bw_puts_trunc(buf_writer_t *w, const char *s, size_t max_chars) {
    if (!s) return;
    size_t n = 0;
    while (s[n] != '\0' && n < max_chars) {
        bw_putc(w, s[n]);
        ++n;
    }
    if (s[n] != '\0') {
        bw_puts(w, "...");
    }
}

void bw_put_hex(buf_writer_t *w, uint64_t val, int min_digits, bool with_prefix) {
    static const char HEX[] = "0123456789abcdef";
    if (with_prefix) {
        bw_putc(w, '0');
        bw_putc(w, 'x');
    }
    char rev[20];
    int  n = 0;
    if (val == 0) {
        rev[n++] = '0';
    } else {
        while (val > 0 && n < 16) {
            rev[n++] = HEX[val & 0xFULL];
            val >>= 4;
        }
    }
    while (n < min_digits && n < 16) {
        rev[n++] = '0';
    }
    while (n > 0) {
        bw_putc(w, rev[--n]);
    }
}

void bw_put_dec(buf_writer_t *w, uint64_t val, int min_digits) {
    char rev[24];
    int  n = 0;
    if (val == 0) {
        rev[n++] = '0';
    } else {
        while (val > 0 && n < 20) {
            rev[n++] = static_cast<char>('0' + (val % 10ULL));
            val /= 10ULL;
        }
    }
    while (n < min_digits && n < 20) {
        rev[n++] = '0';
    }
    while (n > 0) {
        bw_putc(w, rev[--n]);
    }
}

void format_vaddr_col(uint64_t vaddr, char *out, size_t cap) {
    buf_writer_t w;
    bw_init(&w, out, cap);
    const int digits = (vaddr > 0xFFFFFFFFULL) ? 12 : 8;
    bw_put_hex(&w, vaddr, digits, true);
}

// ============================================================================
// Shared Static BSS Buffers (Keeps Ring-0 Stack Frames Minimal)
// ============================================================================

constexpr size_t SCAN_CHUNK_BYTES   = 512;
constexpr size_t SCAN_OVERLAP_BYTES = 64;
uint8_t g_scan_window[SCAN_CHUNK_BYTES + SCAN_OVERLAP_BYTES];

// ============================================================================
// PART 1: `strxref` — IDA Pro Shift+F12 Multi-Arch String-to-Code XREF Engine
// Supports x86_64 ELF64, Windows x64 PE32+, ARM64 (AArch64), RISC-V 64 (RV64)
// ============================================================================

constexpr int MAX_CATALOG_STRINGS = 128;
constexpr int MAX_STRING_XREFS    = 256;

struct catalog_string_t {
    uint64_t vaddr;
    uint32_t raw_len;
    uint16_t xref_count;
    char     sec_name[16];
    char     literal[68];
};

struct string_xref_row_t {
    uint64_t str_vaddr;
    uint64_t ref_pc;
    uint16_t str_index;
    char     ref_loc[44];
};

struct data_sec_span_t {
    uint64_t vaddr;
    uint64_t size;
};

struct hi_reg_tracker_t {
    bool     active;
    bool     is_arm_adrp;
    char     reg[8];
    uint64_t base_addr;
};

catalog_string_t  g_str_catalog[MAX_CATALOG_STRINGS];
int               g_str_count = 0;

string_xref_row_t g_str_xrefs[MAX_STRING_XREFS];
int               g_xref_count = 0;

data_sec_span_t   g_data_spans[32];
int               g_data_span_count = 0;

bool is_data_section_candidate(const nexus_section_info_t &sec) {
    if (sec.vaddr == 0 || sec.size < 4) return false;
    if ((sec.flags & SEC_FLAG_EXEC) != 0) return false;

    // Exclude PE/ELF loader, import, relocation & unwind metadata sections from string literal catalog
    if (mf_starts_with_ci(sec.name, ".idata")    ||
        mf_starts_with_ci(sec.name, ".pdata")    ||
        mf_starts_with_ci(sec.name, ".xdata")    ||
        mf_starts_with_ci(sec.name, ".reloc")    ||
        mf_starts_with_ci(sec.name, ".eh_frame") ||
        mf_starts_with_ci(sec.name, ".note")     ||
        mf_starts_with_ci(sec.name, ".got")      ||
        mf_starts_with_ci(sec.name, ".plt")      ||
        mf_starts_with_ci(sec.name, ".dyn")) {
        return false;
    }

    if ((sec.flags & SEC_FLAG_ALLOC) != 0) return true;

    return mf_starts_with_ci(sec.name, ".rodata") ||
           mf_starts_with_ci(sec.name, ".rdata")  ||
           mf_starts_with_ci(sec.name, ".data")   ||
           mf_starts_with_ci(sec.name, ".sdata")  ||
           mf_starts_with_ci(sec.name, "rodata")  ||
           mf_starts_with_ci(sec.name, "rdata")   ||
           mf_starts_with_ci(sec.name, "data");
}

bool is_vaddr_in_data_section(uint64_t vaddr) {
    for (int i = 0; i < g_data_span_count; ++i) {
        const uint64_t lo = g_data_spans[i].vaddr;
        const uint64_t hi = lo + g_data_spans[i].size;
        if (vaddr >= lo && vaddr < hi) {
            return true;
        }
    }
    return false;
}

bool is_allowed_str_byte(uint8_t b) {
    return (b >= 0x20U && b <= 0x7EU) || b == '\t' || b == '\n' || b == '\r';
}

void sanitize_string_literal(const uint8_t *raw, size_t raw_len, char *out, size_t out_cap) {
    if (!out || out_cap == 0) return;

    // Trim trailing CR/LF so single-line banners/messages render cleanly like IDA Shift+F12
    while (raw_len > 0 && (raw[raw_len - 1] == '\n' || raw[raw_len - 1] == '\r')) {
        --raw_len;
    }

    buf_writer_t w;
    bw_init(&w, out, out_cap);

    for (size_t i = 0; i < raw_len; ++i) {
        if (w.pos + 5 >= out_cap) {
            bw_puts(&w, "...");
            break;
        }
        const uint8_t c = raw[i];
        if (c == '\n') {
            bw_puts(&w, "\\n");
        } else if (c == '\r') {
            bw_puts(&w, "\\r");
        } else if (c == '\t') {
            bw_puts(&w, "\\t");
        } else if (c == '"') {
            bw_putc(&w, '\'');
        } else if (mf_is_print(c)) {
            bw_putc(&w, static_cast<char>(c));
        }
    }
}

void catalog_target_strings(uint64_t *out_min_vaddr, uint64_t *out_max_end) {
    g_str_count       = 0;
    g_data_span_count = 0;

    uint64_t min_v = ~0ULL;
    uint64_t max_v = 0ULL;

    const int sec_count = g_api->section_count();
    uint8_t   run_buf[128];

    for (int s = 0; s < sec_count && g_str_count < MAX_CATALOG_STRINGS; ++s) {
        nexus_section_info_t sec;
        if (!g_api->section_get(s, &sec)) continue;
        if (!is_data_section_candidate(sec)) continue;

        if (g_data_span_count < 32) {
            g_data_spans[g_data_span_count].vaddr = sec.vaddr;
            g_data_spans[g_data_span_count].size  = sec.size;
            g_data_span_count++;
        }

        bool     in_run          = false;
        uint64_t run_start_vaddr = 0;
        uint32_t run_total_len   = 0;
        uint32_t run_print_cnt   = 0;
        size_t   run_cap_len     = 0;

        uint64_t offset = 0;
        while (offset < sec.size && g_str_count < MAX_CATALOG_STRINGS) {
            const uint64_t rem      = sec.size - offset;
            const size_t   read_len = (rem > SCAN_CHUNK_BYTES) ? SCAN_CHUNK_BYTES : static_cast<size_t>(rem);
            if (!g_api->read_mem(sec.vaddr + offset, g_scan_window, read_len)) {
                in_run = false;
                break;
            }

            for (size_t i = 0; i < read_len && g_str_count < MAX_CATALOG_STRINGS; ++i) {
                const uint8_t  b   = g_scan_window[i];
                const uint64_t cur = sec.vaddr + offset + static_cast<uint64_t>(i);

                if (is_allowed_str_byte(b)) {
                    if (!in_run) {
                        in_run          = true;
                        run_start_vaddr = cur;
                        run_total_len   = 0;
                        run_print_cnt   = 0;
                        run_cap_len     = 0;
                    }
                    run_total_len++;
                    if (mf_is_print(b)) {
                        run_print_cnt++;
                    }
                    if (run_cap_len < sizeof(run_buf)) {
                        run_buf[run_cap_len++] = b;
                    }
                } else {
                    if (in_run) {
                        // Accept NUL-terminated C strings with >= 4 printable chars
                        if (b == 0x00U && run_print_cnt >= 4U) {
                            catalog_string_t &ent = g_str_catalog[g_str_count];
                            mf_zero(&ent, sizeof(ent));
                            sanitize_string_literal(run_buf, run_cap_len, ent.literal, sizeof(ent.literal));
                            if (mf_strlen(ent.literal) >= 4U) {
                                ent.vaddr      = run_start_vaddr;
                                ent.raw_len    = run_total_len;
                                ent.xref_count = 0;
                                mf_copy_cstr(ent.sec_name, sizeof(ent.sec_name),
                                             sec.name[0] ? sec.name : ".data");
                                if (ent.vaddr < min_v) min_v = ent.vaddr;
                                if (ent.vaddr + ent.raw_len > max_v) max_v = ent.vaddr + ent.raw_len;
                                g_str_count++;
                            }
                        }
                        in_run = false;
                    }
                }
            }

            offset += static_cast<uint64_t>(read_len);
        }

        // Handle unterminated ASCII run reaching end of section (require >= 8 printable chars)
        if (in_run && run_print_cnt >= 8U && g_str_count < MAX_CATALOG_STRINGS) {
            catalog_string_t &ent = g_str_catalog[g_str_count];
            mf_zero(&ent, sizeof(ent));
            sanitize_string_literal(run_buf, run_cap_len, ent.literal, sizeof(ent.literal));
            if (mf_strlen(ent.literal) >= 4U) {
                ent.vaddr      = run_start_vaddr;
                ent.raw_len    = run_total_len;
                ent.xref_count = 0;
                mf_copy_cstr(ent.sec_name, sizeof(ent.sec_name),
                             sec.name[0] ? sec.name : ".data");
                if (ent.vaddr < min_v) min_v = ent.vaddr;
                if (ent.vaddr + ent.raw_len > max_v) max_v = ent.vaddr + ent.raw_len;
                g_str_count++;
            }
        }
    }

    if (out_min_vaddr) *out_min_vaddr = (g_str_count > 0) ? min_v : 0ULL;
    if (out_max_end)   *out_max_end   = (g_str_count > 0) ? max_v : 0ULL;
}

// High-bits register pair tracker helpers (RISC-V `auipc`+`addi` & ARM64 `adrp`+`add`/`ldr`)
constexpr int MAX_HI_TRACK = 8;

void tracker_clear_all(hi_reg_tracker_t *slots) {
    for (int i = 0; i < MAX_HI_TRACK; ++i) {
        slots[i].active = false;
    }
}

void tracker_invalidate_reg(hi_reg_tracker_t *slots, const char *reg) {
    if (!reg || !reg[0]) return;
    for (int i = 0; i < MAX_HI_TRACK; ++i) {
        if (slots[i].active && mf_streq(slots[i].reg, reg)) {
            slots[i].active = false;
        }
    }
}

void tracker_set_reg(hi_reg_tracker_t *slots, const char *reg, uint64_t base_addr, bool is_arm_adrp) {
    if (!reg || !reg[0]) return;
    int free_idx = 0;
    for (int i = 0; i < MAX_HI_TRACK; ++i) {
        if (slots[i].active && mf_streq(slots[i].reg, reg)) {
            slots[i].base_addr   = base_addr;
            slots[i].is_arm_adrp = is_arm_adrp;
            return;
        }
        if (!slots[i].active) {
            free_idx = i;
        }
    }
    slots[free_idx].active      = true;
    slots[free_idx].is_arm_adrp = is_arm_adrp;
    slots[free_idx].base_addr   = base_addr;
    mf_copy_cstr(slots[free_idx].reg, sizeof(slots[free_idx].reg), reg);
}

const hi_reg_tracker_t *tracker_find_reg(const hi_reg_tracker_t *slots, const char *reg, bool want_arm_adrp) {
    if (!reg || !reg[0]) return nullptr;
    for (int i = 0; i < MAX_HI_TRACK; ++i) {
        if (slots[i].active && slots[i].is_arm_adrp == want_arm_adrp && mf_streq(slots[i].reg, reg)) {
            return &slots[i];
        }
    }
    return nullptr;
}

const char *skip_ws(const char *p) {
    while (p && mf_is_space(*p)) {
        ++p;
    }
    return p;
}

const char *parse_ident_tok(const char *p, char *out, size_t cap) {
    p = skip_ws(p);
    size_t n = 0;
    while (p && mf_is_ident_char(*p)) {
        if (n + 1 < cap) out[n++] = *p;
        ++p;
    }
    if (cap > 0) out[n] = '\0';
    return p;
}

bool parse_signed_int(const char *p, int64_t *out_val) {
    p = skip_ws(p);
    if (!p || *p == '\0') return false;
    if (*p == '#') ++p;

    bool neg = false;
    if (*p == '+') {
        ++p;
    } else if (*p == '-') {
        neg = true;
        ++p;
    }

    uint64_t mag = 0;
    bool     ok  = false;
    if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X') && mf_is_xdigit(p[2])) {
        p += 2;
        while (mf_is_xdigit(*p)) {
            mag = (mag << 4) | static_cast<uint64_t>(mf_hex_val(*p));
            ok  = true;
            ++p;
        }
    } else {
        while (mf_is_digit(*p)) {
            mag = mag * 10ULL + static_cast<uint64_t>(*p - '0');
            ok  = true;
            ++p;
        }
    }
    if (!ok) return false;
    *out_val = neg ? -static_cast<int64_t>(mag) : static_cast<int64_t>(mag);
    return true;
}

void push_unique_cand(uint64_t *cands, int *count, int max_cands, uint64_t addr) {
    if (addr == 0ULL || *count >= max_cands) return;
    for (int i = 0; i < *count; ++i) {
        if (cands[i] == addr) return;
    }
    cands[(*count)++] = addr;
}

int find_catalog_string_match(uint64_t addr, uint64_t *out_matched_vaddr) {
    // Pass 1: exact string start match
    for (int i = 0; i < g_str_count; ++i) {
        if (addr == g_str_catalog[i].vaddr) {
            if (out_matched_vaddr) *out_matched_vaddr = addr;
            return i;
        }
    }
    // Pass 2: interior offset within cataloged string
    for (int i = 0; i < g_str_count; ++i) {
        const uint64_t lo = g_str_catalog[i].vaddr;
        const uint64_t hi = lo + g_str_catalog[i].raw_len;
        if (addr > lo && addr < hi) {
            if (out_matched_vaddr) *out_matched_vaddr = addr;
            return i;
        }
    }
    return -1;
}

bool is_rv_load_mnem(const char *m) {
    return mf_streq(m, "lb")  || mf_streq(m, "lbu") ||
           mf_streq(m, "lh")  || mf_streq(m, "lhu") ||
           mf_streq(m, "lw")  || mf_streq(m, "lwu") ||
           mf_streq(m, "ld");
}

bool is_arm_load_mnem(const char *m) {
    return mf_streq(m, "ldr") || mf_streq(m, "ldrb") || mf_streq(m, "ldrh");
}

bool is_store_or_cmp_mnem(const char *m) {
    return mf_streq(m, "cmp")  || mf_streq(m, "test") ||
           mf_streq(m, "str")  || mf_streq(m, "strb") || mf_streq(m, "strh") ||
           mf_streq(m, "stp")  || mf_streq(m, "sb")   || mf_streq(m, "sh")   ||
           mf_streq(m, "sw")   || mf_streq(m, "sd");
}

void format_ref_by(uint64_t ref_pc, const char *sec_name, char *out, size_t cap) {
    char     sym_name[32];
    uint64_t delta = 0;
    sym_name[0]    = '\0';

    buf_writer_t w;
    bw_init(&w, out, cap);

    if (g_api->symbol_at(ref_pc, sym_name, sizeof(sym_name), &delta) && sym_name[0] != '\0') {
        bw_puts_trunc(&w, sym_name, 18);
        bw_puts(&w, "+0x");
        bw_put_hex(&w, delta, 1, false);
    } else {
        bw_puts(&w, (sec_name && sec_name[0]) ? sec_name : ".text");
    }

    bw_puts(&w, " @ ");
    const int pc_digits = (ref_pc > 0xFFFFFFFFULL) ? 12 : 8;
    bw_put_hex(&w, ref_pc, pc_digits, true);
}

void build_str_comment(const char *literal, char *out, size_t cap) {
    // Must fit cleanly in re_comment_t::text[80] with closing quote intact
    buf_writer_t w;
    bw_init(&w, out, cap);
    bw_puts(&w, "[STR] \"");
    bw_puts_trunc(&w, literal, 60);
    bw_putc(&w, '"');
}

int sweep_code_for_string_xrefs() {
    g_xref_count = 0;
    if (g_str_count == 0) return 0;

    int              annotated_insns = 0;
    const int        sec_count       = g_api->section_count();
    hi_reg_tracker_t trackers[MAX_HI_TRACK];

    for (int s = 0; s < sec_count; ++s) {
        nexus_section_info_t sec;
        if (!g_api->section_get(s, &sec)) continue;
        if ((sec.flags & SEC_FLAG_EXEC) == 0 || sec.size == 0 || sec.vaddr == 0) continue;

        tracker_clear_all(trackers);

        uint64_t       pc      = sec.vaddr;
        const uint64_t sec_end = sec.vaddr + sec.size;

        while (pc < sec_end) {
            nexus_insn_t insn;
            mf_zero(&insn, sizeof(insn));
            const int ilen = g_api->disasm_one(pc, &insn);
            if (ilen <= 0) {
                pc += 1ULL;
                continue;
            }

            // Extract leading operand register token if present
            char op0_reg[12];
            op0_reg[0]       = '\0';
            const char *rest = parse_ident_tok(insn.operands, op0_reg, sizeof(op0_reg));
            rest             = skip_ws(rest);
            const bool has_op0_comma = (op0_reg[0] != '\0' && rest && *rest == ',');

            // 1) Track RISC-V `auipc rd, imm20` & ARM64 `adrp xd, page_addr`
            if (mf_streq(insn.mnemonic, "auipc") && insn.has_target && has_op0_comma) {
                tracker_set_reg(trackers, op0_reg, insn.target_addr, false);
                pc += static_cast<uint64_t>(ilen);
                continue;
            }
            if (mf_streq(insn.mnemonic, "adrp") && insn.has_target && has_op0_comma) {
                tracker_set_reg(trackers, op0_reg, insn.target_addr, true);
                pc += static_cast<uint64_t>(ilen);
                continue;
            }

            uint64_t cands[4];
            int      n_cands        = 0;
            bool     pair_handled_r = false;

            // 2) Resolve RISC-V `auipc` + `addi rd, rs1, simm` / `mv rd, rs1` / `lbu rd, simm(rs1)`
            if (mf_streq(insn.mnemonic, "addi") && has_op0_comma) {
                char rs1[12];
                const char *p2 = parse_ident_tok(rest + 1, rs1, sizeof(rs1));
                p2             = skip_ws(p2);
                int64_t simm   = 0;
                if (rs1[0] != '\0' && p2 && *p2 == ',' && parse_signed_int(p2 + 1, &simm)) {
                    const hi_reg_tracker_t *tr = tracker_find_reg(trackers, rs1, false);
                    if (tr) {
                        const uint64_t target = static_cast<uint64_t>(static_cast<int64_t>(tr->base_addr) + simm);
                        push_unique_cand(cands, &n_cands, 4, target);
                    }
                    tracker_invalidate_reg(trackers, op0_reg);
                    pair_handled_r = true;
                }
            } else if (mf_streq(insn.mnemonic, "mv") && has_op0_comma) {
                char rs1[12];
                parse_ident_tok(rest + 1, rs1, sizeof(rs1));
                const hi_reg_tracker_t *tr = tracker_find_reg(trackers, rs1, false);
                if (tr) {
                    push_unique_cand(cands, &n_cands, 4, tr->base_addr);
                    if (!mf_streq(op0_reg, rs1)) {
                        tracker_set_reg(trackers, op0_reg, tr->base_addr, false);
                    } else {
                        tracker_invalidate_reg(trackers, op0_reg);
                    }
                    pair_handled_r = true;
                }
            } else if (is_rv_load_mnem(insn.mnemonic) && has_op0_comma) {
                const char *p2   = skip_ws(rest + 1);
                int64_t     simm = 0;
                if (parse_signed_int(p2, &simm)) {
                    const char *lparen = p2;
                    while (*lparen != '\0' && *lparen != '(') ++lparen;
                    if (*lparen == '(') {
                        char rs1[12];
                        parse_ident_tok(lparen + 1, rs1, sizeof(rs1));
                        const hi_reg_tracker_t *tr = tracker_find_reg(trackers, rs1, false);
                        if (tr) {
                            const uint64_t target = static_cast<uint64_t>(static_cast<int64_t>(tr->base_addr) + simm);
                            push_unique_cand(cands, &n_cands, 4, target);
                        }
                    }
                }
                tracker_invalidate_reg(trackers, op0_reg);
                pair_handled_r = true;
            }

            // 3) Resolve ARM64 `adrp` + `add xd, xn, #imm` / `ldr xt, [xn, #imm]`
            if (!pair_handled_r && mf_streq(insn.mnemonic, "add") && has_op0_comma) {
                char rn[12];
                const char *p2 = parse_ident_tok(rest + 1, rn, sizeof(rn));
                p2             = skip_ws(p2);
                int64_t simm   = 0;
                if (rn[0] != '\0' && p2 && *p2 == ',' && parse_signed_int(p2 + 1, &simm) && simm >= 0) {
                    const hi_reg_tracker_t *tr = tracker_find_reg(trackers, rn, true);
                    if (tr) {
                        push_unique_cand(cands, &n_cands, 4, tr->base_addr + static_cast<uint64_t>(simm));
                    }
                    tracker_invalidate_reg(trackers, op0_reg);
                    pair_handled_r = true;
                }
            } else if (!pair_handled_r && is_arm_load_mnem(insn.mnemonic) && has_op0_comma) {
                const char *p2 = skip_ws(rest + 1);
                if (p2 && *p2 == '[') {
                    char rn[12];
                    const char *p3 = parse_ident_tok(p2 + 1, rn, sizeof(rn));
                    p3             = skip_ws(p3);
                    int64_t simm   = 0;
                    bool    ok_off = false;
                    if (p3 && *p3 == ']') {
                        simm   = 0;
                        ok_off = true;
                    } else if (p3 && *p3 == ',' && parse_signed_int(p3 + 1, &simm) && simm >= 0) {
                        ok_off = true;
                    }
                    if (ok_off) {
                        const hi_reg_tracker_t *tr = tracker_find_reg(trackers, rn, true);
                        if (tr) {
                            push_unique_cand(cands, &n_cands, 4, tr->base_addr + static_cast<uint64_t>(simm));
                        }
                    }
                }
                tracker_invalidate_reg(trackers, op0_reg);
                pair_handled_r = true;
            }

            // Clobber tracked register if overwritten by another instruction
            if (!pair_handled_r && !insn.is_branch && !insn.is_call &&
                has_op0_comma && !is_store_or_cmp_mnem(insn.mnemonic)) {
                tracker_invalidate_reg(trackers, op0_reg);
            }

            // 4) Direct target_addr & immediate 32/64-bit hex addresses in operands
            if (!insn.is_branch && !insn.is_call) {
                if (insn.has_target) {
                    push_unique_cand(cands, &n_cands, 4, insn.target_addr);
                }

                // Extract 0x... immediate addresses from insn.operands
                const char *p = insn.operands;
                while (*p != '\0') {
                    if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X') && mf_is_xdigit(p[2])) {
                        const bool prev_ident = (p > insn.operands) && mf_is_ident_char(*(p - 1));
                        p += 2;
                        uint64_t val = 0;
                        while (mf_is_xdigit(*p)) {
                            val = (val << 4) | static_cast<uint64_t>(mf_hex_val(*p));
                            ++p;
                        }
                        if (!prev_ident && val >= 0x1000ULL) {
                            push_unique_cand(cands, &n_cands, 4, val);
                        }
                    } else {
                        ++p;
                    }
                }
            }

            // 5) Match candidates against string catalog (direct or indirect pointer load)
            bool insn_annotated = false;
            for (int c = 0; c < n_cands; ++c) {
                uint64_t matched_vaddr = 0;
                int      si            = find_catalog_string_match(cands[c], &matched_vaddr);

                // Check 64-bit indirect string pointer in .data/.rdata (global `const char *` or literal pool)
                if (si < 0 && !insn.is_branch && !insn.is_call &&
                    (mf_streq(insn.mnemonic, "mov") || mf_streq(insn.mnemonic, "ldr") || mf_streq(insn.mnemonic, "ld")) &&
                    (cands[c] & 7ULL) == 0ULL && is_vaddr_in_data_section(cands[c])) {
                    uint64_t deref_ptr = 0;
                    if (g_api->read_mem(cands[c], &deref_ptr, sizeof(deref_ptr))) {
                        si = find_catalog_string_match(deref_ptr, &matched_vaddr);
                    }
                }

                if (si >= 0) {
                    g_str_catalog[si].xref_count++;

                    if (!insn_annotated) {
                        char cmt[80];
                        build_str_comment(g_str_catalog[si].literal, cmt, sizeof(cmt));
                        g_api->add_comment(pc, cmt);
                        annotated_insns++;
                        insn_annotated = true;
                    }

                    if (g_xref_count < MAX_STRING_XREFS) {
                        string_xref_row_t &row = g_str_xrefs[g_xref_count++];
                        row.str_vaddr          = matched_vaddr;
                        row.ref_pc             = pc;
                        row.str_index          = static_cast<uint16_t>(si);
                        format_ref_by(pc, sec.name, row.ref_loc, sizeof(row.ref_loc));
                    }
                }
            }

            if (insn.is_ret) {
                tracker_clear_all(trackers);
            }

            pc += static_cast<uint64_t>(ilen);
        }
    }

    return annotated_insns;
}

extern "C" int cmd_strxref(int argc, char **argv) {
    if (!g_api) return -1;
    if (!g_api->has_target()) {
        g_api->printf_color(COL_RED, ANSI_RED,
            "[strxref] No target binary loaded. Use 'load <sample>' first.\n");
        return -1;
    }

    const char *filter = (argc >= 2 && argv[1] && argv[1][0] != '\0') ? argv[1] : nullptr;

    uint64_t min_v = 0;
    uint64_t max_v = 0;
    catalog_target_strings(&min_v, &max_v);
    const int annotated = sweep_code_for_string_xrefs();

    g_api->printf_color(COL_CYAN, ANSI_CYAN,
        "=== [ MEM_FORENSICS // IDA-Style String Cross-Reference Table (Shift+F12) ] ===\n");
    if (filter) {
        g_api->printf_color(COL_AMBER, ANSI_AMBER,
            "Target: %s  |  Filter: \"%s\"  |  Cataloged: %d string(s)\n",
            g_api->target_name(), filter, g_str_count);
    } else {
        g_api->printf_color(COL_DIM, ANSI_DIM,
            "Target: %s  |  Cataloged: %d ASCII string(s)  |  Total Code XREFs: %d\n",
            g_api->target_name(), g_str_count, g_xref_count);
    }

    g_api->printf_color(COL_WHITE, ANSI_WHITE,
        "%-12s | %-35s | %s\n",
        "STR VADDR", "REFERENCED BY (FUNC+DELTA @ PC)", "STRING LITERAL");
    g_api->printf_color(COL_DIM, ANSI_DIM,
        "-------------+-------------------------------------+----------------------------------------------\n");

    int shown_rows = 0;

    for (int i = 0; i < g_xref_count; ++i) {
        const string_xref_row_t &row = g_str_xrefs[i];
        const catalog_string_t  &st  = g_str_catalog[row.str_index];

        if (filter && !mf_contains_ci(st.literal, filter) && !mf_contains_ci(row.ref_loc, filter)) {
            continue;
        }

        char vaddr_str[20];
        format_vaddr_col(row.str_vaddr, vaddr_str, sizeof(vaddr_str));

        g_api->printf_color(COL_GREEN, ANSI_GREEN,
            "%-12s | %-35s | \"%s\"\n",
            vaddr_str, row.ref_loc, st.literal);
        shown_rows++;
    }

    // If user filtered for a static data string with 0 code xrefs (or binary has only unreferenced strings),
    // surface matching unreferenced cataloged strings clearly as static data entries.
    if (shown_rows == 0 && g_str_count > 0) {
        for (int s = 0; s < g_str_count; ++s) {
            const catalog_string_t &st = g_str_catalog[s];
            if (st.xref_count != 0) continue;
            if (filter && !mf_contains_ci(st.literal, filter)) continue;

            char vaddr_str[20];
            format_vaddr_col(st.vaddr, vaddr_str, sizeof(vaddr_str));

            char static_loc[40];
            buf_writer_t w;
            bw_init(&w, static_loc, sizeof(static_loc));
            bw_puts(&w, "(static data in ");
            bw_puts(&w, st.sec_name);
            bw_putc(&w, ')');

            g_api->printf_color(COL_AMBER, ANSI_AMBER,
                "%-12s | %-35s | \"%s\"\n",
                vaddr_str, static_loc, st.literal);
            shown_rows++;
        }
    }

    g_api->printf_color(COL_DIM, ANSI_DIM,
        "-------------+-------------------------------------+----------------------------------------------\n");

    if (shown_rows == 0) {
        g_api->printf_color(COL_AMBER, ANSI_AMBER,
            "[strxref] 0 matching string cross-references found.\n");
    } else {
        g_api->printf_color(COL_MAGENTA, ANSI_MAGENTA,
            "[strxref] Displayed %d entry(s) | Annotated %d code instruction(s) with [STR] comments.\n",
            shown_rows, annotated);
        if (annotated > 0) {
            g_api->ui_notify("mem_forensics: [STR] XREFs attached to Disasm & Pseudo-C!");
        }
    }

    return 0;
}

// ============================================================================
// PART 2: `memmap` — Ring-0 / Ring-3 Virtual Memory & Section Permission Audit
// ============================================================================

void format_human_size(uint64_t bytes, char *out, size_t cap) {
    buf_writer_t w;
    bw_init(&w, out, cap);
    if (bytes >= (1024ULL * 1024ULL) && (bytes % (1024ULL * 1024ULL)) == 0ULL) {
        bw_put_dec(&w, bytes >> 20, 1);
        bw_puts(&w, " MiB");
    } else if (bytes >= 1024ULL && (bytes % 1024ULL) == 0ULL) {
        bw_put_dec(&w, bytes >> 10, 1);
        bw_puts(&w, " KiB");
    } else if (bytes >= 1024ULL) {
        const uint64_t kib     = bytes >> 10;
        const uint64_t rem_ten = ((bytes & 0x3FFULL) * 10ULL) >> 10;
        bw_put_dec(&w, kib, 1);
        bw_putc(&w, '.');
        bw_put_dec(&w, rem_ten, 1);
        bw_puts(&w, " KiB");
    } else {
        bw_put_dec(&w, bytes, 1);
        bw_puts(&w, " B");
    }
}

const char *sandbox_state_label(int st) {
    switch (st) {
        case 0:  return "IDLE";
        case 1:  return "RUNNING";
        case 2:  return "PAUSED_BP";
        case 3:  return "PAUSED_STEP";
        case 4:  return "EXITED";
        case 5:  return "FAULTED";
        default: return "UNKNOWN";
    }
}

extern "C" int cmd_memmap(int argc, char **argv) {
    (void)argc;
    (void)argv;
    if (!g_api) return -1;

    g_api->printf_color(COL_CYAN, ANSI_CYAN,
        "=== [ MEM_FORENSICS // NEXUS-RE OS v5.0 TITAN Virtual Memory & W^X Audit ] ===\n");
    g_api->printf_color(COL_WHITE, ANSI_WHITE,
        "VADDR_START .. VADDR_END   |     SIZE | PERMS | RING   | ARCHITECTURAL REGION\n");
    g_api->printf_color(COL_DIM, ANSI_DIM,
        "---------------------------+----------+-------+--------+-------------------------------------------\n");

    struct arch_region_t {
        const char *range;
        const char *size;
        const char *perms;
        const char *ring;
        const char *desc;
        uint32_t    color;
        const char *ansi;
    };

    static const arch_region_t kArchMap[] = {
        { "0x00000000 .. 0x00000fff", "   4 KiB", "---", "Ring-0",
          "NULL-Pointer Guard Page (#PF Unmapped Trap)", COL_RED, ANSI_RED },
        { "0x00001000 .. 0x000fffff", "1020 KiB", "RW-", "Ring-0",
          "Low BIOS / SMP AP Boot Trampoline (0x8000)", COL_DIM, ANSI_DIM },
        { "0x00100000 .. 0x00ffffff", "  15 MiB", "RWX", "Ring-0",
          "Ring-0 SMP Kernel (.text / .rodata / .bss)", COL_CYAN, ANSI_CYAN },
        { "0x01000000 .. 0x02ffffff", "  32 MiB", "RW-", "Ring-0",
          "Kernel Heap Arena (kmalloc / kzalloc)", COL_PRIMARY, ANSI_WHITE },
        { "0x03000000 .. 0x03ffffff", "  16 MiB", "RWX", "Ring-0",
          "Ring-0 Dynamic .rpl Plugin Arena", COL_MAGENTA, ANSI_MAGENTA },
        { "0x04000000 .. 0x05ffffff", "  32 MiB", "W^X", "Ring-3",
          "Ring-3 Target Sandbox (8192 x 4-KiB PTEs)", COL_GREEN, ANSI_GREEN },
        { "  0x04000000 .. 0x047fffff", "   8 MiB", "W^X", "CPL=3 ",
          "  |- Target ELF64 / Win64 PE32+ Image Zone", COL_GREEN, ANSI_GREEN },
        { "  0x04800000 .. 0x057fffff", "  16 MiB", "RW-", "CPL=3 ",
          "  |- Dynamic Heap (SYS_brk / VirtualAlloc)", COL_PRIMARY, ANSI_WHITE },
        { "  0x05f00000 .. 0x05f01fff", "   8 KiB", "R-X", "CPL=3 ",
          "  |- Win64 IAT R-X Thunks & TEB/PEB Block", COL_AMBER, ANSI_AMBER },
        { "  0x05fb0000 .. 0x05ff0fff", " 260 KiB", "RW-", "CPL=3 ",
          "  +- Hardware NX User Stack (TOP=0x05ff0000)", COL_CYAN, ANSI_CYAN }
    };

    constexpr size_t kArchCount = sizeof(kArchMap) / sizeof(kArchMap[0]);
    for (size_t i = 0; i < kArchCount; ++i) {
        g_api->printf_color(kArchMap[i].color, kArchMap[i].ansi,
            "%-26s | %8s |  %s  | %-6s | %s\n",
            kArchMap[i].range, kArchMap[i].size, kArchMap[i].perms,
            kArchMap[i].ring, kArchMap[i].desc);
    }

    if (!g_api->has_target()) {
        g_api->printf_color(COL_AMBER, ANSI_AMBER,
            "\n[memmap] No target image loaded in Ring-3 Sandbox [0x04000000..0x06000000).\n");
        return 0;
    }

    nexus_regs_t regs;
    mf_zero(&regs, sizeof(regs));
    const bool has_regs = g_api->sandbox_get_regs(&regs);
    const int  sb_state = g_api->sandbox_state();

    g_api->printf_color(COL_CYAN, ANSI_CYAN,
        "\n--- [ Loaded Target Section Permission, Entropy & W^X Security Audit ] ---\n");
    g_api->printf_color(COL_PRIMARY, ANSI_WHITE,
        "Target: %s | Base: 0x%08llx | Entry: 0x%08llx | Span: %llu B | State: %s",
        g_api->target_name(),
        static_cast<unsigned long long>(g_api->target_base()),
        static_cast<unsigned long long>(g_api->target_entry()),
        static_cast<unsigned long long>(g_api->target_size()),
        sandbox_state_label(sb_state));
    if (has_regs && regs.rsp != 0) {
        g_api->printf_color(COL_DIM, ANSI_DIM,
            " | RIP: 0x%08llx RSP: 0x%08llx\n",
            static_cast<unsigned long long>(regs.rip),
            static_cast<unsigned long long>(regs.rsp));
    } else {
        g_api->printf("\n");
    }

    g_api->printf_color(COL_WHITE, ANSI_WHITE,
        "%-14s | %-25s | %9s | PERMS | ENTROPY  | SECURITY POSTURE\n",
        "SECTION", "VADDR_START .. VADDR_END", "SIZE");
    g_api->printf_color(COL_DIM, ANSI_DIM,
        "---------------+---------------------------+-----------+-------+----------+-----------------------------\n");

    const int sec_count    = g_api->section_count();
    int       rwx_alerts   = 0;
    int       packed_count = 0;
    int       wx_ok_count  = 0;
    int       page_hazards = 0;

    // Track write vs exec 4-KiB page ranges to detect subtle shared-page W+X overlaps
    struct page_span_t { uint64_t first_pg; uint64_t last_pg; bool is_w; bool is_x; };
    page_span_t spans[32];
    int         span_cnt = 0;

    for (int i = 0; i < sec_count; ++i) {
        nexus_section_info_t sec;
        if (!g_api->section_get(i, &sec)) continue;

        const bool is_alloc = (sec.flags & SEC_FLAG_ALLOC) != 0 || sec.vaddr != 0;
        const bool is_w     = (sec.flags & SEC_FLAG_WRITE) != 0;
        const bool is_x     = (sec.flags & SEC_FLAG_EXEC)  != 0;
        const bool is_r     = is_alloc || is_w || is_x;

        char perms[4];
        perms[0] = is_r ? 'R' : '-';
        perms[1] = is_w ? 'W' : '-';
        perms[2] = is_x ? 'X' : '-';
        perms[3] = '\0';

        const uint64_t v_start = sec.vaddr;
        const uint64_t v_end   = (sec.vaddr != 0 && sec.size > 0) ? (sec.vaddr + sec.size - 1ULL) : sec.vaddr;

        char range_col[32];
        if (sec.vaddr == 0 && !is_alloc) {
            mf_copy_cstr(range_col, sizeof(range_col), "(non-alloc file meta)");
        } else {
            buf_writer_t rw;
            bw_init(&rw, range_col, sizeof(range_col));
            const int dg = (v_end > 0xFFFFFFFFULL) ? 10 : 8;
            bw_put_hex(&rw, v_start, dg, true);
            bw_puts(&rw, " .. ");
            bw_put_hex(&rw, v_end, dg, true);
        }

        char size_col[16];
        format_human_size(sec.size, size_col, sizeof(size_col));

        // Pure integer Shannon entropy formatting: e.g. 785 -> "7.85 b/B"
        const uint32_t ent_whole = sec.entropy_hundredths / 100U;
        const uint32_t ent_frac  = sec.entropy_hundredths % 100U;
        char           ent_col[16];
        {
            buf_writer_t ew;
            bw_init(&ew, ent_col, sizeof(ent_col));
            bw_put_dec(&ew, ent_whole, 1);
            bw_putc(&ew, '.');
            bw_put_dec(&ew, ent_frac, 2);
            bw_puts(&ew, " b/B");
        }

        const char *posture  = "W^X OK";
        uint32_t    row_col  = COL_GREEN;
        const char *row_ansi = ANSI_GREEN;

        if (!is_alloc && sec.vaddr == 0) {
            posture  = "NON-ALLOC (DISK META)";
            row_col  = COL_DIM;
            row_ansi = ANSI_DIM;
        } else if (is_w && is_x) {
            rwx_alerts++;
            if (sec.entropy_hundredths >= 700U) {
                packed_count++;
                posture = "RWX ALERT / PACKED";
            } else {
                posture = "RWX ALERT (W^X VIOLATION)";
            }
            row_col  = COL_RED;
            row_ansi = ANSI_RED;
        } else if (sec.entropy_hundredths >= 720U) {
            packed_count++;
            posture  = "PACKED (HIGH ENTROPY)";
            row_col  = COL_AMBER;
            row_ansi = ANSI_AMBER;
        } else if (is_x) {
            wx_ok_count++;
            posture  = "W^X OK (CODE R-X)";
            row_col  = COL_GREEN;
            row_ansi = ANSI_GREEN;
        } else if (is_w) {
            wx_ok_count++;
            posture  = "W^X OK (NX DATA RW-)";
            row_col  = COL_GREEN;
            row_ansi = ANSI_GREEN;
        } else {
            wx_ok_count++;
            posture  = "W^X OK (RODATA R--)";
            row_col  = COL_CYAN;
            row_ansi = ANSI_CYAN;
        }

        if (is_alloc && sec.vaddr >= VMEM_SANDBOX_BASE && sec.size > 0 && span_cnt < 32) {
            spans[span_cnt].first_pg = v_start >> 12;
            spans[span_cnt].last_pg  = v_end >> 12;
            spans[span_cnt].is_w     = is_w;
            spans[span_cnt].is_x     = is_x;
            span_cnt++;
        }

        g_api->printf_color(row_col, row_ansi,
            "%-14.14s | %-25s | %9s |  %s  | %-8s | %s\n",
            sec.name[0] ? sec.name : "<unnamed>",
            range_col,
            size_col,
            perms,
            ent_col,
            posture);
    }

    // Check for 4-KiB page-sharing between W and X sections
    for (int a = 0; a < span_cnt; ++a) {
        for (int b = a + 1; b < span_cnt; ++b) {
            if (spans[a].first_pg <= spans[b].last_pg && spans[b].first_pg <= spans[a].last_pg) {
                if ((spans[a].is_w && spans[b].is_x) || (spans[a].is_x && spans[b].is_w)) {
                    page_hazards++;
                }
            }
        }
    }

    g_api->printf_color(COL_DIM, ANSI_DIM,
        "---------------+---------------------------+-----------+-------+----------+-----------------------------\n");

    if (rwx_alerts > 0 || packed_count > 0) {
        g_api->printf_color(COL_AMBER, ANSI_AMBER,
            "[memmap] Audit Summary: %d W^X OK | %d RWX ALERT(s) | %d PACKED/High-Entropy | %d Shared-4K W+X Page(s)\n",
            wx_ok_count, rwx_alerts, packed_count, page_hazards);
    } else {
        g_api->printf_color(COL_GREEN, ANSI_GREEN,
            "[memmap] Audit Summary: %d W^X OK section(s), 0 RWX alerts, 0 packed sections (Shared-4K overlaps: %d).\n",
            wx_ok_count, page_hazards);
    }

    g_api->ui_notify("mem_forensics: Ring-0/Ring-3 virtual memory audit complete.");
    return 0;
}

// ============================================================================
// PART 3: `memscan` — Live Unpacked Sandbox Memory & Stack Carving Scanner
// ============================================================================

constexpr size_t MAX_SCAN_PATTERN = 64;
constexpr int    MAX_SCAN_HITS    = 64;

struct scan_pattern_t {
    bool    auto_carve;
    bool    is_hex;
    uint8_t bytes[MAX_SCAN_PATTERN];
    bool    wildcard[MAX_SCAN_PATTERN];
    size_t  len;
    char    label[72];
};

struct scan_region_t {
    char     name[16];
    uint64_t base;
    uint64_t size;
    bool     is_dynamic_mem; // true for live heap / valloc / PEB / stack regions
};

bool is_single_hex_byte_tok(const char *tok, uint8_t *out_byte, bool *out_wild) {
    if (!tok || tok[0] == '\0') return false;
    if ((tok[0] == '?' && tok[1] == '?' && tok[2] == '\0') ||
        (tok[0] == '?' && tok[1] == '\0')) {
        *out_byte = 0;
        *out_wild = true;
        return true;
    }
    if (tok[0] == '0' && (tok[1] == 'x' || tok[1] == 'X')) {
        tok += 2;
    }
    if (tok[0] != '\0' && tok[1] == '\0' && mf_is_xdigit(tok[0])) {
        *out_byte = static_cast<uint8_t>(mf_hex_val(tok[0]));
        *out_wild = false;
        return true;
    }
    if (tok[0] != '\0' && tok[1] != '\0' && tok[2] == '\0' &&
        mf_is_xdigit(tok[0]) && mf_is_xdigit(tok[1])) {
        *out_byte = static_cast<uint8_t>((mf_hex_val(tok[0]) << 4) | mf_hex_val(tok[1]));
        *out_wild = false;
        return true;
    }
    return false;
}

bool parse_contiguous_hex(const char *s, scan_pattern_t *pat) {
    if (!s || s[0] == '\0') return false;

    bool explicit_hex = false;
    if (mf_starts_with_ci(s, "hex:")) {
        s += 4;
        explicit_hex = true;
    } else if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        s += 2;
        explicit_hex = true;
    } else if (s[0] == '\\' && (s[1] == 'x' || s[1] == 'X')) {
        explicit_hex = true;
    }

    // Handle \xNN\xNN sequence
    if (s[0] == '\\' && (s[1] == 'x' || s[1] == 'X')) {
        size_t      n = 0;
        const char *p = s;
        while (*p != '\0' && n < MAX_SCAN_PATTERN) {
            if (p[0] == '\\' && (p[1] == 'x' || p[1] == 'X') &&
                mf_is_xdigit(p[2]) && mf_is_xdigit(p[3])) {
                pat->bytes[n]    = static_cast<uint8_t>((mf_hex_val(p[2]) << 4) | mf_hex_val(p[3]));
                pat->wildcard[n] = false;
                n++;
                p += 4;
            } else {
                return false;
            }
        }
        if (n == 0) return false;
        pat->is_hex = true;
        pat->len    = n;
        return true;
    }

    // Handle space/colon-less hex pairs (with optional ?? wildcards)
    const size_t slen = mf_strlen(s);
    if (slen < 2 || (slen & 1U) != 0U) return false;

    bool   has_digit_or_upper_or_wild = explicit_hex;
    size_t n                          = 0;
    for (size_t i = 0; i < slen && n < MAX_SCAN_PATTERN; i += 2) {
        const char c0 = s[i];
        const char c1 = s[i + 1];
        if (c0 == '?' && c1 == '?') {
            pat->bytes[n]              = 0;
            pat->wildcard[n]           = true;
            has_digit_or_upper_or_wild = true;
            n++;
        } else if (mf_is_xdigit(c0) && mf_is_xdigit(c1)) {
            if (mf_is_digit(c0) || mf_is_digit(c1) ||
                (c0 >= 'A' && c0 <= 'F') || (c1 >= 'A' && c1 <= 'F')) {
                has_digit_or_upper_or_wild = true;
            }
            pat->bytes[n]    = static_cast<uint8_t>((mf_hex_val(c0) << 4) | mf_hex_val(c1));
            pat->wildcard[n] = false;
            n++;
        } else {
            return false;
        }
    }

    if (!has_digit_or_upper_or_wild || n == 0) return false;
    pat->is_hex = true;
    pat->len    = n;
    return true;
}

bool build_scan_pattern(int argc, char **argv, scan_pattern_t *pat) {
    mf_zero(pat, sizeof(*pat));

    if (argc < 2 || !argv[1] || argv[1][0] == '\0' ||
        mf_streq_ci(argv[1], "auto") || mf_streq_ci(argv[1], "--auto") ||
        mf_streq_ci(argv[1], "carve") || mf_streq_ci(argv[1], "--carve")) {
        pat->auto_carve = true;
        mf_copy_cstr(pat->label, sizeof(pat->label),
                     "AUTO-CARVE (ELF/PE Magic, URLs, Flags & Unpacked Strings)");
        return true;
    }

    // Explicit `ascii:<pattern>` escape
    if (mf_starts_with_ci(argv[1], "ascii:")) {
        const char  *asc = argv[1] + 6;
        const size_t n   = mf_strlen(asc);
        if (n == 0) return false;
        pat->is_hex = false;
        pat->len    = (n > MAX_SCAN_PATTERN) ? MAX_SCAN_PATTERN : n;
        for (size_t i = 0; i < pat->len; ++i) {
            pat->bytes[i]    = static_cast<uint8_t>(asc[i]);
            pat->wildcard[i] = false;
        }
        mf_copy_cstr(pat->label, sizeof(pat->label), asc);
        return true;
    }

    // Multi-token hex byte list: e.g. `memscan 7F 45 4C 46` or `memscan 4D 5A`
    bool   all_hex_bytes = true;
    size_t hex_cnt       = 0;
    for (int a = 1; a < argc; ++a) {
        uint8_t b = 0;
        bool    w = false;
        if (!is_single_hex_byte_tok(argv[a], &b, &w) || hex_cnt >= MAX_SCAN_PATTERN) {
            all_hex_bytes = false;
            break;
        }
        pat->bytes[hex_cnt]    = b;
        pat->wildcard[hex_cnt] = w;
        hex_cnt++;
    }
    if (all_hex_bytes && hex_cnt >= 2) {
        pat->is_hex = true;
        pat->len    = hex_cnt;
        buf_writer_t lw;
        bw_init(&lw, pat->label, sizeof(pat->label));
        bw_puts(&lw, "HEX [");
        for (size_t i = 0; i < hex_cnt; ++i) {
            if (i > 0) bw_putc(&lw, ' ');
            if (pat->wildcard[i]) {
                bw_puts(&lw, "??");
            } else {
                bw_put_hex(&lw, pat->bytes[i], 2, false);
            }
        }
        bw_putc(&lw, ']');
        return true;
    }

    // Single-token contiguous hex: e.g. `memscan 7f454c46` or `memscan 0x4d5a`
    if (argc == 2 && parse_contiguous_hex(argv[1], pat)) {
        buf_writer_t lw;
        bw_init(&lw, pat->label, sizeof(pat->label));
        bw_puts(&lw, "HEX [");
        for (size_t i = 0; i < pat->len; ++i) {
            if (i > 0) bw_putc(&lw, ' ');
            if (pat->wildcard[i]) {
                bw_puts(&lw, "??");
            } else {
                bw_put_hex(&lw, pat->bytes[i], 2, false);
            }
        }
        bw_putc(&lw, ']');
        return true;
    }

    // Otherwise join tokens as ASCII search string
    buf_writer_t aw;
    bw_init(&aw, pat->label, sizeof(pat->label));
    size_t n = 0;
    for (int a = 1; a < argc; ++a) {
        if (a > 1 && n < MAX_SCAN_PATTERN) {
            pat->bytes[n]    = static_cast<uint8_t>(' ');
            pat->wildcard[n] = false;
            n++;
            bw_putc(&aw, ' ');
        }
        const char *s = argv[a];
        while (s && *s != '\0' && n < MAX_SCAN_PATTERN) {
            pat->bytes[n]    = static_cast<uint8_t>(*s);
            pat->wildcard[n] = false;
            bw_putc(&aw, *s);
            n++;
            ++s;
        }
    }

    pat->is_hex = false;
    pat->len    = n;
    return n > 0;
}

bool match_user_pattern(const uint8_t *buf, size_t avail, const scan_pattern_t &pat) {
    if (avail < pat.len || pat.len == 0) return false;
    if (pat.is_hex) {
        for (size_t i = 0; i < pat.len; ++i) {
            if (!pat.wildcard[i] && buf[i] != pat.bytes[i]) {
                return false;
            }
        }
        return true;
    }
    // Case-insensitive ASCII matching
    for (size_t i = 0; i < pat.len; ++i) {
        const char a = mf_tolower(static_cast<char>(buf[i]));
        const char b = mf_tolower(static_cast<char>(pat.bytes[i]));
        if (a != b) return false;
    }
    return true;
}

void format_hex_ascii_preview(const uint8_t *data, size_t avail,
                              char *hex_out, size_t hex_cap,
                              char *asc_out, size_t asc_cap) {
    buf_writer_t hw;
    bw_init(&hw, hex_out, hex_cap);
    const size_t n_hex = (avail > 6U) ? 6U : avail;
    for (size_t i = 0; i < n_hex; ++i) {
        if (i > 0) bw_putc(&hw, ' ');
        bw_put_hex(&hw, data[i], 2, false);
    }

    buf_writer_t aw;
    bw_init(&aw, asc_out, asc_cap);
    const size_t n_asc = (avail > 34U) ? 34U : avail;
    for (size_t i = 0; i < n_asc; ++i) {
        const uint8_t b = data[i];
        if (b == 0x00U && i >= 6U) {
            break;
        }
        if (mf_is_print(b)) {
            bw_putc(&aw, static_cast<char>(b));
        } else if (b == '\n') {
            bw_puts(&aw, "\\n");
        } else if (b == '\t') {
            bw_puts(&aw, "\\t");
        } else {
            bw_putc(&aw, '.');
        }
    }
}

const char *classify_hit_bytes(const uint8_t *p, size_t avail, bool is_dynamic_mem, const char *reg_name) {
    if (avail >= 4 && p[0] == 0x7FU && p[1] == 0x45U && p[2] == 0x4CU && p[3] == 0x46U) {
        return "ELF_MAGIC";
    }
    if (avail >= 2 && p[0] == 0x4DU && p[1] == 0x5AU) {
        return "PE_MZ_HDR";
    }
    if (mf_mem_starts_ci(p, avail, "http://")  ||
        mf_mem_starts_ci(p, avail, "https://") ||
        mf_mem_starts_ci(p, avail, "c2://")    ||
        mf_mem_starts_ci(p, avail, "tcp://")) {
        return "URL_C2_IOC";
    }
    for (size_t i = 0; i + 4 < avail && i < 16; ++i) {
        if (!mf_is_print(p[i])) break;
        if (p[i] == '{') {
            for (size_t j = i + 2; j < avail && j < i + 44; ++j) {
                if (!mf_is_print(p[j])) break;
                if (p[j] == '}') return "FLAG_TOKEN";
            }
            break;
        }
    }
    if (is_dynamic_mem) {
        if (mf_starts_with_ci(reg_name, "STACK")) return "STACK_CARVE";
        return "HEAP_UNPACK";
    }
    return "FORENSIC_HIT";
}

// Autonomous artifact detector at position `p` (returns length of carved artifact to advance past, or 0)
size_t detect_auto_artifact(const uint8_t *p, size_t avail, bool is_dynamic_mem,
                            const char **out_tag, size_t *out_preview_len) {
    // 1) Embedded / Mapped ELF Header: 7F 45 4C 46 + valid EI_CLASS (1|2) + EI_DATA (1|2)
    if (avail >= 6 &&
        p[0] == 0x7FU && p[1] == 0x45U && p[2] == 0x4CU && p[3] == 0x46U &&
        (p[4] == 1U || p[4] == 2U) && (p[5] == 1U || p[5] == 2U)) {
        *out_tag         = "ELF_MAGIC";
        *out_preview_len = (avail >= 16U) ? 16U : avail;
        return 16U;
    }

    // 2) Embedded / Mapped PE/MZ Header: "MZ" + plausible DOS header (e_lfanew or 0x90/0x00)
    if (avail >= 4 && p[0] == 0x4DU && p[1] == 0x5AU &&
        (p[2] == 0x90U || p[2] == 0x00U || p[2] == 0x50U) && p[3] <= 0x03U) {
        bool valid_mz = (p[2] == 0x90U && p[3] == 0x00U);
        if (!valid_mz && avail >= 64U) {
            const uint32_t lfanew = static_cast<uint32_t>(p[0x3C]) |
                                    (static_cast<uint32_t>(p[0x3D]) << 8) |
                                    (static_cast<uint32_t>(p[0x3E]) << 16) |
                                    (static_cast<uint32_t>(p[0x3F]) << 24);
            if (lfanew >= 0x40U && lfanew <= 0x1000U) {
                valid_mz = true;
            }
        }
        if (valid_mz) {
            *out_tag         = "PE_MZ_HDR";
            *out_preview_len = (avail >= 16U) ? 16U : avail;
            return 16U;
        }
    }

    // 3) URL / C2 Endpoint Carve (`http://`, `https://`, `c2://`, `tcp://`, `ws://`)
    const size_t url_pfx =
        mf_mem_starts_ci(p, avail, "https://") ? 8 :
        mf_mem_starts_ci(p, avail, "http://")  ? 7 :
        mf_mem_starts_ci(p, avail, "tcp://")   ? 6 :
        mf_mem_starts_ci(p, avail, "c2://")    ? 5 :
        mf_mem_starts_ci(p, avail, "ws://")    ? 5 : 0;

    if (url_pfx > 0) {
        size_t ulen = url_pfx;
        while (ulen < avail && ulen < 56U && mf_is_print(p[ulen]) && p[ulen] != ' ') {
            ulen++;
        }
        if (ulen >= url_pfx + 3U) {
            *out_tag         = "URL_C2_IOC";
            *out_preview_len = ulen;
            return ulen;
        }
    }

    // 4) Flag / Token Pattern: `PREFIX{body}` where PREFIX is 3..11 alphanumeric/underscore chars
    if (avail >= 7 && ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z'))) {
        size_t k = 0;
        while (k < 12U && k < avail &&
               ((p[k] >= 'A' && p[k] <= 'Z') ||
                (p[k] >= 'a' && p[k] <= 'z') ||
                (p[k] >= '0' && p[k] <= '9') ||
                p[k] == '_')) {
            k++;
        }
        if (k >= 3U && k < avail && p[k] == '{') {
            size_t end_b = k + 1;
            while (end_b < avail && end_b < k + 48U && mf_is_print(p[end_b]) && p[end_b] != '}') {
                end_b++;
            }
            if (end_b > k + 2U && end_b < avail && p[end_b] == '}') {
                *out_tag         = "FLAG_TOKEN";
                *out_preview_len = end_b + 1U;
                return end_b + 1U;
            }
        }
    }

    // 5) Runtime-Decrypted / Unpacked Strings in Dynamic Heap, VirtualAlloc, PEB, or Stack
    if (is_dynamic_mem && avail >= 6U && mf_is_print(p[0])) {
        size_t slen      = 0;
        size_t alnum_cnt = 0;
        while (slen < avail && slen < 56U && mf_is_print(p[slen])) {
            const uint8_t c = p[slen];
            if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
                alnum_cnt++;
            }
            slen++;
        }
        const bool nul_term = (slen < avail && p[slen] == 0x00U);
        if (slen >= 6U && alnum_cnt >= 3U && (nul_term || slen >= 12U)) {
            *out_tag         = "UNPACK_STR";
            *out_preview_len = slen;
            return slen + (nul_term ? 1U : 0U);
        }
    }

    return 0;
}

bool ranges_overlap(uint64_t a_start, uint64_t a_size, uint64_t b_start, uint64_t b_size) {
    if (a_size == 0 || b_size == 0) return false;
    const uint64_t a_end = a_start + a_size;
    const uint64_t b_end = b_start + b_size;
    return (a_start < b_end) && (b_start < a_end);
}

bool vaddr_already_covered(const scan_region_t *regs, int reg_count, uint64_t vaddr) {
    for (int i = 0; i < reg_count; ++i) {
        if (vaddr >= regs[i].base && vaddr < regs[i].base + regs[i].size) {
            return true;
        }
    }
    return false;
}

extern "C" int cmd_memscan(int argc, char **argv) {
    if (!g_api) return -1;
    if (!g_api->has_target()) {
        g_api->printf_color(COL_RED, ANSI_RED,
            "[memscan] No target binary loaded. Use 'load <sample>' first.\n");
        return -1;
    }

    scan_pattern_t pat;
    if (!build_scan_pattern(argc, argv, &pat)) {
        g_api->printf_color(COL_AMBER, ANSI_AMBER,
            "Usage: memscan [ascii_or_hex]  (e.g. 'memscan 7F 45 4C 46', 'memscan c2://', 'memscan NEXUS{', or 'memscan' for full carve)\n");
        return -1;
    }

    scan_region_t regions[40];
    int           region_count = 0;

    const uint64_t img_base = g_api->target_base();
    const int      sec_cnt  = g_api->section_count();

    // 1) Mapped target sections
    for (int s = 0; s < sec_cnt && region_count < 30; ++s) {
        nexus_section_info_t sec;
        if (!g_api->section_get(s, &sec)) continue;
        if (sec.vaddr == 0 || sec.size == 0) continue;
        if ((sec.flags & SEC_FLAG_ALLOC) == 0 && sec.vaddr < VMEM_SANDBOX_BASE) continue;

        mf_copy_cstr(regions[region_count].name, sizeof(regions[region_count].name),
                     sec.name[0] ? sec.name : ".sec");
        regions[region_count].base           = sec.vaddr;
        regions[region_count].size           = sec.size;
        regions[region_count].is_dynamic_mem = false;
        region_count++;
    }

    // 2) Image header page (captures 0x04000000 ELF/MZ magic if outside named sections)
    const int named_sec_reg_count = region_count;
    if (img_base >= VMEM_SANDBOX_BASE && img_base + 0x1000ULL <= VMEM_SANDBOX_END &&
        !vaddr_already_covered(regions, named_sec_reg_count, img_base) && region_count < 34) {
        mf_copy_cstr(regions[region_count].name, sizeof(regions[region_count].name), "IMG_HDR");
        regions[region_count].base           = img_base;
        regions[region_count].size           = 0x1000ULL;
        regions[region_count].is_dynamic_mem = false;
        region_count++;
    }

    // 3) Dynamic Ring-3 Sandbox carving windows (Heap, Win64 VirtualAlloc, Win64 PEB/CmdLine, Live Stack)
    const int static_reg_count = region_count;

    uint64_t     stack_lo = VMEM_STACK_DEF_SCAN;
    nexus_regs_t live_regs;
    mf_zero(&live_regs, sizeof(live_regs));
    if (g_api->sandbox_get_regs(&live_regs) &&
        live_regs.rsp >= VMEM_STACK_LOW && live_regs.rsp < VMEM_STACK_TOP) {
        const uint64_t rsp_page = (live_regs.rsp & ~0xFFFULL);
        const uint64_t cand_lo  = (rsp_page > 0x2000ULL) ? (rsp_page - 0x2000ULL) : VMEM_STACK_LOW;
        if (cand_lo >= VMEM_STACK_LOW && cand_lo < stack_lo) {
            stack_lo = cand_lo;
        }
        if (VMEM_STACK_GUARD_HI - stack_lo > 0x10000ULL) {
            stack_lo = VMEM_STACK_GUARD_HI - 0x10000ULL;
        }
    }

    struct dyn_zone_t { const char *name; uint64_t base; uint64_t size; };
    const dyn_zone_t dyn_zones[4] = {
        { "RING3_HEAP",   VMEM_BRK_HEAP_BASE, 0x10000ULL },
        { "WIN64_VALLOC", VMEM_WIN64_VALLOC,  0x10000ULL },
        { "WIN64_PEB",    VMEM_WIN64_TEB_PEB, 0x1000ULL  },
        { "STACK",        stack_lo,           VMEM_STACK_GUARD_HI - stack_lo }
    };

    for (size_t z = 0; z < 4 && region_count < 40; ++z) {
        bool overlaps_sec = false;
        for (int sr = 0; sr < static_reg_count; ++sr) {
            if (ranges_overlap(dyn_zones[z].base, dyn_zones[z].size, regions[sr].base, regions[sr].size)) {
                overlaps_sec = true;
                break;
            }
        }
        if (!overlaps_sec) {
            mf_copy_cstr(regions[region_count].name, sizeof(regions[region_count].name), dyn_zones[z].name);
            regions[region_count].base           = dyn_zones[z].base;
            regions[region_count].size           = dyn_zones[z].size;
            regions[region_count].is_dynamic_mem = true;
            region_count++;
        }
    }

    g_api->printf_color(COL_CYAN, ANSI_CYAN,
        "=== [ MEM_FORENSICS // Live Sandbox Memory & Stack Carving Scanner ] ===\n");
    g_api->printf_color(COL_DIM, ANSI_DIM,
        "Target: %s  |  Regions: %d (Sections + Heap + VAlloc + Stack)  |  Mode: %s\n",
        g_api->target_name(), region_count, pat.label);
    g_api->printf_color(COL_WHITE, ANSI_WHITE,
        "%-12s | %-20s | %-12s | %-18s | %s\n",
        "VADDR", "REGION+OFFSET", "ARTIFACT", "HEX PREVIEW", "ASCII / CARVED PAYLOAD");
    g_api->printf_color(COL_DIM, ANSI_DIM,
        "-------------+----------------------+--------------+--------------------+------------------------------------\n");

    int          total_hits    = 0;
    uint64_t     bytes_scanned = 0;
    const size_t overlap       = pat.auto_carve ? 56U : ((pat.len > 1U) ? (pat.len - 1U) : 0U);

    for (int r = 0; r < region_count && total_hits < MAX_SCAN_HITS; ++r) {
        const scan_region_t &reg = regions[r];
        uint64_t offset = 0;

        while (offset < reg.size && total_hits < MAX_SCAN_HITS) {
            const uint64_t rem      = reg.size - offset;
            const size_t   max_read = SCAN_CHUNK_BYTES + overlap;
            const size_t   read_len = (rem > max_read) ? max_read : static_cast<size_t>(rem);

            if (!g_api->read_mem(reg.base + offset, g_scan_window, read_len)) {
                break;
            }

            const size_t primary_limit = (rem > SCAN_CHUNK_BYTES) ? SCAN_CHUNK_BYTES : read_len;
            bytes_scanned += static_cast<uint64_t>(primary_limit);

            // Fast all-zero chunk skip (unless user explicitly searches for 0x00 bytes)
            bool chunk_all_zero = true;
            for (size_t z = 0; z < read_len; ++z) {
                if (g_scan_window[z] != 0U) {
                    chunk_all_zero = false;
                    break;
                }
            }
            const bool pat_wants_zero = (!pat.auto_carve && pat.is_hex &&
                                         (pat.wildcard[0] || pat.bytes[0] == 0x00U));
            if (chunk_all_zero && !pat_wants_zero) {
                offset += SCAN_CHUNK_BYTES;
                continue;
            }

            size_t pos = 0;
            while (pos < primary_limit && total_hits < MAX_SCAN_HITS) {
                const uint64_t cur_vaddr = reg.base + offset + static_cast<uint64_t>(pos);

                // Skip bytes in IMG_HDR that overlap an already-scanned named section
                if (mf_streq(reg.name, "IMG_HDR") &&
                    vaddr_already_covered(regions, named_sec_reg_count, cur_vaddr)) {
                    pos++;
                    continue;
                }

                const size_t avail      = read_len - pos;
                bool         matched    = false;
                const char  *hit_tag    = nullptr;
                size_t       step_bytes = 1U;
                size_t       prev_len   = avail;

                if (pat.auto_carve) {
                    const size_t carved_len = detect_auto_artifact(&g_scan_window[pos], avail,
                                                                   reg.is_dynamic_mem,
                                                                   &hit_tag, &prev_len);
                    if (carved_len > 0) {
                        matched    = true;
                        step_bytes = carved_len;
                    }
                } else {
                    if (match_user_pattern(&g_scan_window[pos], avail, pat)) {
                        matched    = true;
                        hit_tag    = classify_hit_bytes(&g_scan_window[pos], avail,
                                                        reg.is_dynamic_mem, reg.name);
                        step_bytes = (pat.len > 0) ? pat.len : 1U;
                        prev_len   = avail;
                    }
                }

                if (matched) {
                    total_hits++;
                    g_api->add_bookmark(cur_vaddr, "FORENSICS_HIT");

                    char vaddr_col[20];
                    format_vaddr_col(cur_vaddr, vaddr_col, sizeof(vaddr_col));

                    char reg_off_col[28];
                    {
                        buf_writer_t rw;
                        bw_init(&rw, reg_off_col, sizeof(reg_off_col));
                        bw_puts_trunc(&rw, reg.name, 11);
                        bw_puts(&rw, "+0x");
                        bw_put_hex(&rw, cur_vaddr - reg.base, 1, false);
                    }

                    char hex_prev[24];
                    char asc_prev[44];
                    format_hex_ascii_preview(&g_scan_window[pos], prev_len,
                                             hex_prev, sizeof(hex_prev),
                                             asc_prev, sizeof(asc_prev));

                    char cmt_buf[80];
                    {
                        buf_writer_t cw;
                        bw_init(&cw, cmt_buf, sizeof(cmt_buf));
                        bw_puts(&cw, "[FORENSICS:");
                        bw_puts(&cw, hit_tag ? hit_tag : "HIT");
                        bw_puts(&cw, "] ");
                        bw_puts_trunc(&cw, asc_prev, 48);
                    }
                    g_api->add_comment(cur_vaddr, cmt_buf);

                    const uint32_t row_col  = reg.is_dynamic_mem ? COL_MAGENTA : COL_GREEN;
                    const char    *row_ansi = reg.is_dynamic_mem ? ANSI_MAGENTA : ANSI_GREEN;

                    g_api->printf_color(row_col, row_ansi,
                        "%-12s | %-20s | %-12s | %-18s | %s\n",
                        vaddr_col,
                        reg_off_col,
                        hit_tag ? hit_tag : "FORENSIC_HIT",
                        hex_prev,
                        asc_prev);

                    pos += step_bytes;
                } else {
                    pos++;
                }
            }

            offset += SCAN_CHUNK_BYTES;
        }
    }

    g_api->printf_color(COL_DIM, ANSI_DIM,
        "-------------+----------------------+--------------+--------------------+------------------------------------\n");

    char scanned_str[20];
    format_human_size(bytes_scanned, scanned_str, sizeof(scanned_str));

    if (total_hits == 0) {
        g_api->printf_color(COL_AMBER, ANSI_AMBER,
            "[memscan] 0 artifacts matched across %s of live target & sandbox memory.\n",
            scanned_str);
    } else {
        g_api->printf_color(COL_MAGENTA, ANSI_MAGENTA,
            "[memscan] Carved %d artifact(s) across %s | Added FORENSICS_HIT bookmarks & comments.\n",
            total_hits, scanned_str);
        g_api->ui_notify("mem_forensics: FORENSICS_HIT artifacts carved & bookmarked!");
    }

    return 0;
}

// ============================================================================
// Plugin Lifecycle Entrypoints
// ============================================================================

extern "C" int plugin_on_load(int plugin_id, const nexus_api_t *api) {
    if (!api || api->abi_version != NEXUS_PLUGIN_ABI_VERSION) {
        return -1;
    }
    g_api = api;

    g_api->register_cmd(
        plugin_id,
        "strxref",
        "strxref [filter_substr]",
        "IDA-style string-to-code XREF mapper & disasm/Pseudo-C annotator",
        &cmd_strxref
    );

    g_api->register_cmd(
        plugin_id,
        "memmap",
        "memmap",
        "Audit Ring-0/Ring-3 virtual memory map, section perms, entropy & W^X",
        &cmd_memmap
    );

    g_api->register_cmd(
        plugin_id,
        "memscan",
        "memscan [ascii_or_hex]",
        "Scan live sections, heap & stack for patterns, ELF/PE headers, URLs & flags",
        &cmd_memscan
    );

    return 0;
}

extern "C" void plugin_on_unload(int plugin_id) {
    (void)plugin_id;
    g_api        = nullptr;
    g_str_count  = 0;
    g_xref_count = 0;
}

} // namespace

NEXUS_DECLARE_PLUGIN(
    "mem_forensics",
    "5.0.0",
    "NEXUS Forensics Lab",
    "Virtual Memory Map Auditor, Hex Pattern Extractor & IDA-Style String XREF Engine",
    &plugin_on_load,
    &plugin_on_unload
);
