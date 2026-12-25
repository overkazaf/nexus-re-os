#include <nexus_plugin.h>

namespace {

const nexus_api_t *g_api = nullptr;
int g_plugin_id = 0;

struct Elf64Ehdr {
    uint8_t  e_ident[16];
    uint16_t e_type;
    uint16_t e_machine;
    uint32_t e_version;
    uint64_t e_entry;
    uint64_t e_phoff;
    uint64_t e_shoff;
    uint32_t e_flags;
    uint16_t e_ehsize;
    uint16_t e_phentsize;
    uint16_t e_phnum;
    uint16_t e_shentsize;
    uint16_t e_shnum;
    uint16_t e_shstrndx;
};

struct Elf64Shdr {
    uint32_t sh_name;
    uint32_t sh_type;
    uint64_t sh_flags;
    uint64_t sh_addr;
    uint64_t sh_offset;
    uint64_t sh_size;
    uint32_t sh_link;
    uint32_t sh_info;
    uint64_t sh_addralign;
    uint64_t sh_entsize;
};

struct DwarfLineRow {
    uint64_t addr;
    uint32_t line;
    uint16_t col;
    char     file[40];
};

constexpr int kMaxRows = 256;
DwarfLineRow g_rows[kMaxRows];
int          g_row_count = 0;

bool str_eq(const char *a, const char *b) {
    if (!a || !b) return false;
    while (*a && *b) {
        if (*a != *b) return false;
        ++a;
        ++b;
    }
    return *a == *b;
}

void copy_basename(char *dst, size_t cap, const char *src) {
    if (!dst || cap == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    const char *base = src;
    for (const char *p = src; *p; ++p) {
        if (*p == '/') base = p + 1;
    }
    size_t i = 0;
    while (i + 1 < cap && base[i]) {
        dst[i] = base[i];
        ++i;
    }
    dst[i] = '\0';
}

uint64_t read_uleb128(const uint8_t *&p, const uint8_t *end) {
    uint64_t val = 0;
    unsigned shift = 0;
    while (p < end) {
        uint8_t b = *p++;
        val |= (uint64_t)(b & 0x7FU) << shift;
        if ((b & 0x80U) == 0) break;
        if (shift < 56) shift += 7;
    }
    return val;
}

int64_t read_sleb128(const uint8_t *&p, const uint8_t *end) {
    uint64_t val = 0;
    unsigned shift = 0;
    uint8_t b = 0;
    while (p < end) {
        b = *p++;
        val |= (uint64_t)(b & 0x7FU) << shift;
        shift += 7;
        if ((b & 0x80U) == 0) break;
    }
    if (shift < 64 && (b & 0x40U)) {
        val |= (~0ULL << shift);
    }
    return (int64_t)val;
}

uint16_t rd_u16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}
uint32_t rd_u32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
uint64_t rd_u64(const uint8_t *p) {
    return (uint64_t)rd_u32(p) | ((uint64_t)rd_u32(p + 4) << 32);
}

// Skip or extract string/u64 value according to DWARF v5 form code
const char *consume_dwarf_form(uint64_t form,
                               const uint8_t *&p,
                               const uint8_t *end,
                               const char *debug_str,
                               size_t debug_str_sz,
                               const char *debug_line_str,
                               size_t debug_line_str_sz) {
    switch (form) {
        case 0x08: { // DW_FORM_string
            const char *s = reinterpret_cast<const char *>(p);
            while (p < end && *p != 0) ++p;
            if (p < end) ++p;
            return s;
        }
        case 0x0e: { // DW_FORM_strp
            if (p + 4 > end) { p = end; return nullptr; }
            uint32_t off = rd_u32(p);
            p += 4;
            return (debug_str && off < debug_str_sz) ? (debug_str + off) : nullptr;
        }
        case 0x1f: { // DW_FORM_line_strp
            if (p + 4 > end) { p = end; return nullptr; }
            uint32_t off = rd_u32(p);
            p += 4;
            return (debug_line_str && off < debug_line_str_sz) ? (debug_line_str + off) : nullptr;
        }
        case 0x0b: if (p < end) p += 1; return nullptr;          // DW_FORM_data1
        case 0x05: if (p + 2 <= end) p += 2; return nullptr;     // DW_FORM_data2
        case 0x06: if (p + 4 <= end) p += 4; return nullptr;     // DW_FORM_data4
        case 0x07: if (p + 8 <= end) p += 8; return nullptr;     // DW_FORM_data8
        case 0x1e: if (p + 16 <= end) p += 16; return nullptr;   // DW_FORM_data16 (MD5)
        case 0x0f: read_uleb128(p, end); return nullptr;         // DW_FORM_udata
        case 0x0d: read_sleb128(p, end); return nullptr;         // DW_FORM_sdata
        default:   p = end; return nullptr;
    }
}

void record_line_row(uint64_t addr, uint32_t line, uint16_t col, const char *filename, bool annotate) {
    if (addr == 0 || line == 0 || g_row_count >= kMaxRows) return;

    // Deduplicate identical consecutive (addr) or redundant same-line sub-steps
    if (g_row_count > 0) {
        DwarfLineRow &prev = g_rows[g_row_count - 1];
        if (prev.addr == addr) {
            prev.line = line;
            prev.col  = col;
            copy_basename(prev.file, sizeof(prev.file), filename);
            return;
        }
        if (prev.line == line && str_eq(prev.file, filename)) {
            return;
        }
    }

    DwarfLineRow &row = g_rows[g_row_count++];
    row.addr = addr;
    row.line = line;
    row.col  = col;
    copy_basename(row.file, sizeof(row.file), filename);

    if (annotate && g_api) {
        // Annotate function entry points and distinct source lines gently
        char sym_name[48];
        uint64_t delta = 0;
        if (g_api->symbol_at(addr, sym_name, sizeof(sym_name), &delta) && delta == 0) {
            char note[72];
            // Format "[DWARF] file.c:line" without libc
            const char *prefix = "[DWARF] ";
            size_t pos = 0;
            for (size_t i = 0; prefix[i] && pos + 1 < sizeof(note); ++i) note[pos++] = prefix[i];
            for (size_t i = 0; row.file[i] && pos + 1 < sizeof(note); ++i) note[pos++] = row.file[i];
            if (pos + 1 < sizeof(note)) note[pos++] = ':';
            char digits[16];
            int dlen = 0;
            uint32_t tmp = line;
            while (tmp > 0 && dlen < 15) {
                digits[dlen++] = (char)('0' + (tmp % 10));
                tmp /= 10;
            }
            for (int i = dlen - 1; i >= 0 && pos + 1 < sizeof(note); --i) {
                note[pos++] = digits[i];
            }
            note[pos] = '\0';
            g_api->add_comment(addr, note);
        }
    }
}

int parse_dwarf_debug_line(bool annotate) {
    g_row_count = 0;
    if (!g_api || !g_api->has_target() || !g_api->raw_image) return 0;

    size_t raw_sz = 0;
    const uint8_t *raw = g_api->raw_image(&raw_sz);
    if (!raw || raw_sz < sizeof(Elf64Ehdr)) return 0;

    const Elf64Ehdr *eh = reinterpret_cast<const Elf64Ehdr *>(raw);
    if (eh->e_shoff == 0 || eh->e_shnum == 0 || eh->e_shentsize != sizeof(Elf64Shdr)) return 0;
    if (eh->e_shoff + (uint64_t)eh->e_shnum * sizeof(Elf64Shdr) > raw_sz) return 0;
    if (eh->e_shstrndx >= eh->e_shnum) return 0;

    const Elf64Shdr *shdrs = reinterpret_cast<const Elf64Shdr *>(raw + eh->e_shoff);
    const Elf64Shdr &shstr = shdrs[eh->e_shstrndx];
    if (shstr.sh_offset + shstr.sh_size > raw_sz) return 0;
    const char *shstrtab = reinterpret_cast<const char *>(raw + shstr.sh_offset);

    const uint8_t *line_sec = nullptr; size_t line_sz = 0;
    const char    *str_sec  = nullptr; size_t str_sz  = 0;
    const char    *lstr_sec = nullptr; size_t lstr_sz = 0;

    for (uint16_t i = 0; i < eh->e_shnum; ++i) {
        if (shdrs[i].sh_name >= shstr.sh_size) continue;
        if (shdrs[i].sh_offset + shdrs[i].sh_size > raw_sz) continue;
        const char *sname = shstrtab + shdrs[i].sh_name;
        if (str_eq(sname, ".debug_line")) {
            line_sec = raw + shdrs[i].sh_offset;
            line_sz  = (size_t)shdrs[i].sh_size;
        } else if (str_eq(sname, ".debug_str")) {
            str_sec = reinterpret_cast<const char *>(raw + shdrs[i].sh_offset);
            str_sz  = (size_t)shdrs[i].sh_size;
        } else if (str_eq(sname, ".debug_line_str")) {
            lstr_sec = reinterpret_cast<const char *>(raw + shdrs[i].sh_offset);
            lstr_sz  = (size_t)shdrs[i].sh_size;
        }
    }

    if (!line_sec || line_sz < 16) return 0;

    const uint8_t *cu = line_sec;
    const uint8_t *sec_end = line_sec + line_sz;

    while (cu + 12 <= sec_end && g_row_count < kMaxRows) {
        uint32_t unit_len = rd_u32(cu);
        if (unit_len == 0 || unit_len >= 0xFFFFFFF0U) break;
        const uint8_t *unit_end = cu + 4 + unit_len;
        if (unit_end > sec_end) break;

        const uint8_t *p = cu + 4;
        uint16_t version = rd_u16(p);
        p += 2;
        if (version < 2 || version > 5) {
            cu = unit_end;
            continue;
        }

        if (version == 5) {
            if (p + 2 > unit_end) break;
            p += 2; // address_size + segment_selector_size
        }

        if (p + 4 > unit_end) break;
        uint32_t header_len = rd_u32(p);
        p += 4;
        const uint8_t *stmt_start = p + header_len;
        if (stmt_start > unit_end || p + 5 > stmt_start) {
            cu = unit_end;
            continue;
        }

        uint8_t min_insn_len = *p++;
        uint8_t max_ops_per_insn = (version >= 4) ? *p++ : 1;
        if (max_ops_per_insn == 0) max_ops_per_insn = 1;
        uint8_t default_is_stmt = *p++;
        int8_t  line_base  = (int8_t)(*p++);
        uint8_t line_range = *p++;
        uint8_t opcode_base = *p++;
        if (line_range == 0 || min_insn_len == 0) {
            cu = unit_end;
            continue;
        }

        // Standard opcode lengths table (1 .. opcode_base-1)
        const uint8_t *std_op_lens = p;
        if (opcode_base > 1) {
            if (p + (opcode_base - 1) > stmt_start) {
                cu = unit_end;
                continue;
            }
            p += (opcode_base - 1);
        }

        char files[16][40];
        for (int i = 0; i < 16; ++i) copy_basename(files[i], 40, "<unknown>");

        if (version <= 4) {
            // Skip include_directories (NUL-terminated list ending with empty string)
            while (p < stmt_start && *p != 0) {
                while (p < stmt_start && *p != 0) ++p;
                if (p < stmt_start) ++p;
            }
            if (p < stmt_start) ++p;

            // File names (1-indexed in DWARF v2..v4!)
            int fidx = 1;
            while (p < stmt_start && *p != 0) {
                const char *fname = reinterpret_cast<const char *>(p);
                while (p < stmt_start && *p != 0) ++p;
                if (p < stmt_start) ++p;
                read_uleb128(p, stmt_start); // dir_idx
                read_uleb128(p, stmt_start); // mtime
                read_uleb128(p, stmt_start); // size
                if (fidx < 16) copy_basename(files[fidx], 40, fname);
                ++fidx;
            }
        } else {
            // DWARF v5 directory_entry_format + directories
            uint8_t dir_fmt_cnt = (p < stmt_start) ? *p++ : 0;
            uint64_t dir_types[8], dir_forms[8];
            (void)dir_types;
            for (uint8_t i = 0; i < dir_fmt_cnt; ++i) {
                uint64_t ct = read_uleb128(p, stmt_start);
                uint64_t fm = read_uleb128(p, stmt_start);
                if (i < 8) { dir_types[i] = ct; dir_forms[i] = fm; }
            }
            uint64_t dir_cnt = read_uleb128(p, stmt_start);
            for (uint64_t d = 0; d < dir_cnt && p < stmt_start; ++d) {
                for (uint8_t i = 0; i < dir_fmt_cnt && i < 8; ++i) {
                    consume_dwarf_form(dir_forms[i], p, stmt_start, str_sec, str_sz, lstr_sec, lstr_sz);
                }
            }

            // DWARF v5 file_name_entry_format + file_names (0-indexed!)
            uint8_t file_fmt_cnt = (p < stmt_start) ? *p++ : 0;
            uint64_t file_types[8], file_forms[8];
            for (uint8_t i = 0; i < file_fmt_cnt; ++i) {
                uint64_t ct = read_uleb128(p, stmt_start);
                uint64_t fm = read_uleb128(p, stmt_start);
                if (i < 8) { file_types[i] = ct; file_forms[i] = fm; }
            }
            uint64_t file_cnt = read_uleb128(p, stmt_start);
            for (uint64_t f = 0; f < file_cnt && p < stmt_start; ++f) {
                const char *chosen = nullptr;
                for (uint8_t i = 0; i < file_fmt_cnt && i < 8; ++i) {
                    const char *s = consume_dwarf_form(file_forms[i], p, stmt_start, str_sec, str_sz, lstr_sec, lstr_sz);
                    if (file_types[i] == 1 && s) chosen = s; // DW_LNCT_path == 1
                }
                if (f < 16 && chosen) copy_basename(files[f], 40, chosen);
            }
        }

        // Execute DWARF Line Number Program State Machine!
        p = stmt_start;
        uint64_t sm_addr = 0;
        int64_t  sm_line = 1;
        uint64_t sm_file = 1;
        uint64_t sm_col  = 0;
        bool     sm_stmt = (default_is_stmt != 0);
        (void)sm_stmt;

        while (p < unit_end && g_row_count < kMaxRows) {
            uint8_t op = *p++;
            if (op == 0) {
                // Extended opcode
                uint64_t ext_len = read_uleb128(p, unit_end);
                const uint8_t *ext_end = p + ext_len;
                if (ext_end > unit_end || ext_len == 0) break;
                uint8_t ext_op = *p++;
                if (ext_op == 1) { // DW_LNE_end_sequence
                    sm_addr = 0;
                    sm_line = 1;
                    sm_file = 1;
                    sm_col  = 0;
                    sm_stmt = (default_is_stmt != 0);
                } else if (ext_op == 2) { // DW_LNE_set_address
                    if (p + 8 <= ext_end) {
                        sm_addr = rd_u64(p);
                    } else if (p + 4 <= ext_end) {
                        sm_addr = rd_u32(p);
                    }
                }
                p = ext_end;
            } else if (op < opcode_base) {
                switch (op) {
                    case 1: { // DW_LNS_copy
                        const char *fn = (sm_file < 16) ? files[sm_file] : files[0];
                        record_line_row(sm_addr, (uint32_t)sm_line, (uint16_t)sm_col, fn, annotate);
                        break;
                    }
                    case 2: // DW_LNS_advance_pc
                        sm_addr += read_uleb128(p, unit_end) * min_insn_len;
                        break;
                    case 3: // DW_LNS_advance_line
                        sm_line += read_sleb128(p, unit_end);
                        break;
                    case 4: // DW_LNS_set_file
                        sm_file = read_uleb128(p, unit_end);
                        break;
                    case 5: // DW_LNS_set_column
                        sm_col = read_uleb128(p, unit_end);
                        break;
                    case 6: // DW_LNS_negate_stmt
                        sm_stmt = !sm_stmt;
                        break;
                    case 7: // DW_LNS_set_basic_block
                        break;
                    case 8: { // DW_LNS_const_add_pc
                        uint8_t adj = (uint8_t)(255U - opcode_base);
                        sm_addr += (uint64_t)(adj / line_range) * min_insn_len;
                        break;
                    }
                    case 9: // DW_LNS_fixed_advance_pc
                        if (p + 2 <= unit_end) { sm_addr += rd_u16(p); p += 2; }
                        break;
                    default: {
                        uint8_t nargs = std_op_lens[op - 1];
                        for (uint8_t a = 0; a < nargs; ++a) read_uleb128(p, unit_end);
                        break;
                    }
                }
            } else {
                // Special opcode!
                uint8_t adj = (uint8_t)(op - opcode_base);
                sm_addr += (uint64_t)(adj / line_range) * min_insn_len;
                sm_line += (int64_t)line_base + (int64_t)(adj % line_range);
                const char *fn = (sm_file < 16) ? files[sm_file] : files[0];
                record_line_row(sm_addr, (uint32_t)sm_line, (uint16_t)sm_col, fn, annotate);
            }
        }

        cu = unit_end;
    }

    return g_row_count;
}

void on_target_analyze(uint64_t base_vaddr, size_t image_size) {
    (void)base_vaddr;
    (void)image_size;
    int rows = parse_dwarf_debug_line(true);
    if (rows > 0 && g_api) {
        g_api->ui_notify("dwarf_sym: mapped DWARF source lines");
    }
}

int cmd_dwarf(int argc, char **argv) {
    (void)argc;
    (void)argv;
    if (!g_api || !g_api->has_target()) {
        g_api->printf_color(0xFFFF3B3BU, "\x1b[91m", "[dwarf] No ELF64 target loaded.\n");
        return 1;
    }

    int count = parse_dwarf_debug_line(true);
    g_api->printf_color(0xFF00F0FFU, "\x1b[96m",
                        "=== [ DWARF_SYM v2.0 // DWARF v4/v5 .debug_line Source-Level Address Map ] ===\n");
    if (count == 0) {
        g_api->printf_color(0xFFFFB000U, "\x1b[93m",
                            "[dwarf] Target '%s' has no .debug_line DWARF line table (stripped).\n",
                            g_api->target_name());
        return 0;
    }

    g_api->printf_color(0xFF637B96U, "\x1b[90m",
                        "VADDR          SYMBOL+DELTA             SOURCE FILE : LINE : COL\n"
                        "------------------------------------------------------------------------\n");

    int shown = (count > 36) ? 36 : count;
    for (int i = 0; i < shown; ++i) {
        char sym[40];
        sym[0] = '\0';
        uint64_t delta = 0;
        bool has_sym = g_api->symbol_at(g_rows[i].addr, sym, sizeof(sym), &delta);

        if (has_sym && delta == 0) {
            g_api->printf_color(0xFF00FF9CU, "\x1b[92m",
                                "0x%010llx   %-23s  %s:%u:%u\n",
                                (unsigned long long)g_rows[i].addr,
                                sym,
                                g_rows[i].file,
                                (unsigned)g_rows[i].line,
                                (unsigned)g_rows[i].col);
        } else if (has_sym) {
            char splus[48];
            g_api->printf("0x%010llx   %s+0x%-6llx          %s:%u:%u\n",
                          (unsigned long long)g_rows[i].addr,
                          sym,
                          (unsigned long long)delta,
                          g_rows[i].file,
                          (unsigned)g_rows[i].line,
                          (unsigned)g_rows[i].col);
            (void)splus;
        } else {
            g_api->printf("0x%010llx   %-23s  %s:%u:%u\n",
                          (unsigned long long)g_rows[i].addr,
                          "<unknown>",
                          g_rows[i].file,
                          (unsigned)g_rows[i].line,
                          (unsigned)g_rows[i].col);
        }
    }

    g_api->printf_color(0xFFB86BFFU, "\x1b[95m",
                        "[dwarf] Mapped %d DWARF source-line row(s) across '%s' (showing first %d).\n",
                        count, g_api->target_name(), shown);
    return 0;
}

int dwarf_on_load(int plugin_id, const nexus_api_t *api) {
    g_plugin_id = plugin_id;
    g_api       = api;
    api->register_cmd(plugin_id,
                      "dwarf",
                      "dwarf",
                      "Decode DWARF v4/v5 .debug_line source files & line numbers",
                      &cmd_dwarf);
    api->register_analyzer(plugin_id, "dwarf_line_mapper", &on_target_analyze);
    if (api->has_target()) {
        parse_dwarf_debug_line(true);
    }
    return 0;
}

void dwarf_on_unload(int plugin_id) {
    (void)plugin_id;
    g_api = nullptr;
}

} // namespace

NEXUS_DECLARE_PLUGIN(
    "dwarf_sym",
    "2.0.0",
    "NEXUS Debug Research",
    "DWARF v4/v5 .debug_line source-level filename & line-number mapper",
    &dwarf_on_load,
    &dwarf_on_unload
);
