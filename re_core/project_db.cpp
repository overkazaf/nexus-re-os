#include "project_db.h"
#include "re_core.h"
#include "cross_arch.h"
#include "ata_disk.h"
#include "tarfs.h"
#include "memory.h"
#include "ui_shell.h"
#include "klibc.h"

// ============================================================================
// NEXUS-RE OS v4.0 OMEGA // Interactive Type System, Renaming & .nxproj DB
// Bare-Metal Ring-0 Implementation (-mno-sse, zero FPU, kmalloc serialization)
// ============================================================================

#define NXPROJ_MAGIC             0x504A584EU // "NXJP"
#define NXPROJ_VERSION           4U
#define PROJ_MAX_SYM_OVERRIDES   128

#define ELF_STT_NOTYPE           0U
#define ELF_STT_OBJECT           1U
#define ELF_STT_FUNC             2U
#define ELF_STB_GLOBAL           1U
#define ELF_SHF_EXECINSTR        0x4ULL

namespace {

struct nxproj_sym_override_t {
    uint64_t vaddr;
    uint8_t  type;
    uint8_t  reserved[7];
    char     name[48];
};

struct nxproj_image_t {
    uint32_t              magic;
    uint32_t              version;
    char                  target_filepath[96];
    uint64_t              disasm_cursor;
    uint64_t              hex_cursor;
    uint8_t               left_pane_decompiler;
    uint8_t               right_mid_stack_view;
    uint8_t               reserved_hdr[6];

    uint32_t              symbols_override_count;
    nxproj_sym_override_t sym_overrides[PROJ_MAX_SYM_OVERRIDES];

    proj_var_rename_t     var_renames[PROJ_MAX_VAR_RENAMES];
    proj_struct_def_t     structs[PROJ_MAX_STRUCTS];
    proj_struct_bind_t    struct_binds[PROJ_MAX_STRUCT_BINDS];

    uint32_t              comment_count;
    re_comment_t          comments[RE_MAX_COMMENTS];

    uint32_t              bookmark_count;
    re_bookmark_t         bookmarks[RE_MAX_BOOKMARKS];

    uint32_t              patch_count;
    re_patch_t            patches[RE_MAX_PATCHES];
};

// Persistent in-memory Project DB tables (.bss)
proj_var_rename_t     g_var_renames[PROJ_MAX_VAR_RENAMES];
proj_struct_def_t     g_structs[PROJ_MAX_STRUCTS];
proj_struct_bind_t    g_struct_binds[PROJ_MAX_STRUCT_BINDS];
nxproj_sym_override_t g_sym_overrides[PROJ_MAX_SYM_OVERRIDES];
uint32_t              g_sym_override_count = 0;

// ============================================================================
// String & Parsing Helpers
// ============================================================================

void copy_str_safe(char *dst, size_t cap, const char *src) {
    if (!dst || cap == 0) return;
    size_t i = 0;
    if (src) {
        while (i + 1 < cap && src[i] != '\0') {
            dst[i] = src[i];
            i++;
        }
    }
    dst[i] = '\0';
}

void trim_str_inplace(char *s) {
    if (!s) return;
    char *p = s;
    while (*p && kisspace(*p)) p++;
    if (p != s) {
        size_t len = kstrlen(p);
        kmemmove(s, p, len + 1);
    }
    size_t len = kstrlen(s);
    while (len > 0 && kisspace(s[len - 1])) {
        s[--len] = '\0';
    }
}

bool is_exec_vaddr(uint64_t vaddr) {
    if (!g_target.loaded) return false;
    for (int i = 0; i < g_target.section_count; i++) {
        const re_section_t *sec = &g_target.sections[i];
        if ((sec->sh_flags & ELF_SHF_EXECINSTR) && sec->size > 0) {
            if (vaddr >= sec->vaddr && vaddr < sec->vaddr + sec->size) {
                return true;
            }
        }
    }
    for (int i = 0; i < g_target.segment_count; i++) {
        const re_segment_t *seg = &g_target.segments[i];
        if (seg->p_type == 1U && (seg->p_flags & 0x1U) && seg->memsz > 0) {
            if (vaddr >= seg->vaddr && vaddr < seg->vaddr + seg->memsz) {
                return true;
            }
        }
    }
    return false;
}

uint64_t resolve_containing_func_start(uint64_t addr) {
    if (!g_target.loaded) return addr;
    uint64_t query = addr;
    if (query == 0) {
        query = (g_ui.disasm_cursor != 0) ? g_ui.disasm_cursor : g_target.entry_vaddr;
    }

    for (int i = 0; i < g_target.function_count; i++) {
        const re_function_t *fn = &g_target.functions[i];
        if (query == fn->start_addr ||
            (query > fn->start_addr && query < fn->end_addr)) {
            return fn->start_addr;
        }
    }

    const re_section_t *qsec = re_section_for_vaddr(query);
    int best_sym = -1;
    for (int i = 0; i < g_target.symbol_count; i++) {
        const re_symbol_t *s = &g_target.symbols[i];
        if (s->vaddr <= query && s->name[0] != '\0' &&
            s->name[0] != '.' && s->name[0] != '$') {
            if (qsec == NULL || re_section_for_vaddr(s->vaddr) == qsec) {
                best_sym = i;
            }
        } else if (s->vaddr > query) {
            break;
        }
    }
    if (best_sym >= 0) {
        const re_symbol_t *s = &g_target.symbols[best_sym];
        uint64_t delta = query - s->vaddr;
        bool ok = (s->size > 0 && delta < s->size) ||
                  (s->size == 0 && delta < 0x180ULL && s->type == ELF_STT_FUNC);
        if (ok) {
            return s->vaddr;
        }
    }

    return query;
}

bool parse_vaddr_token(const char *tok, uint64_t *out_vaddr) {
    if (!tok || !tok[0] || !out_vaddr) return false;

    if ((kstrncmp(tok, "sub_", 4) == 0 ||
         kstrncmp(tok, "loc_", 4) == 0 ||
         kstrncmp(tok, "fun_", 4) == 0) && tok[4] != '\0') {
        const char *endp = NULL;
        uint64_t v = kstrtoull(tok + 4, &endp, 16);
        if (endp && *endp == '\0' && v != 0) {
            *out_vaddr = v;
            return true;
        }
    }

    const char *endp = NULL;
    uint64_t v = kstrtoull(tok, &endp, 0);
    if (endp && *endp == '\0' && endp != tok) {
        *out_vaddr = v;
        return true;
    }

    // Bare hexadecimal address string without 0x prefix (e.g. "4001120")
    bool all_hex = true;
    for (size_t i = 0; tok[i] != '\0'; i++) {
        if (!kisxdigit(tok[i])) {
            all_hex = false;
            break;
        }
    }
    if (all_hex) {
        endp = NULL;
        v = kstrtoull(tok, &endp, 16);
        if (endp && *endp == '\0' && endp != tok) {
            *out_vaddr = v;
            return true;
        }
    }

    return false;
}

// ============================================================================
// Multi-Arch Canonical Register & Parameter Family Matching
// ============================================================================
// Maps register aliases & ABI parameter names into a unified per-ISA group ID:
//   - x86_64 : rdi <-> edi <-> di <-> dil <-> arg1_rdi <-> arg1_edi (group 7), etc.
//   - ARM64  : x0 <-> w0 <-> arg1_x0 <-> arg1_w0 (group 100), etc.
//   - RISC-V : a0 <-> x10 <-> arg1_a0 (group 210), etc.
// Non-register variable names (e.g. "stack_buf", "argc", "argv") return -1.

int canonical_var_group(const char *name) {
    if (!name || !name[0]) return -1;

    // 1. ARM64 (AArch64)
    if (g_target.loaded && !g_target.is_pe64 && g_target.elf_machine == NEXUS_EM_AARCH64) {
        if (kstrcmp(name, "fp") == 0) return 129;
        if (kstrcmp(name, "lr") == 0) return 130;
        if (kstrcmp(name, "sp") == 0 || kstrcmp(name, "wsp") == 0) return 131;

        if ((name[0] == 'x' || name[0] == 'w') && kisdigit(name[1])) {
            const char *endp = NULL;
            uint64_t reg_no = kstrtoull(name + 1, &endp, 10);
            if (endp && *endp == '\0' && reg_no <= 30ULL) {
                return 100 + (int)reg_no;
            }
        }
        if (kstrncmp(name, "arg", 3) == 0 && name[3] >= '1' && name[3] <= '8' &&
            name[4] == '_' && (name[5] == 'x' || name[5] == 'w') &&
            name[6] == (char)('0' + (name[3] - '1')) && name[7] == '\0') {
            return 100 + (int)(name[3] - '1');
        }
        return -1;
    }

    // 2. RISC-V 64 (RV64IMAC)
    if (g_target.loaded && !g_target.is_pe64 && g_target.elf_machine == NEXUS_EM_RISCV) {
        static const char *const kRvAbi[32] = {
            "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2",
            "s0",   "s1", "a0", "a1", "a2", "a3", "a4", "a5",
            "a6",   "a7", "s2", "s3", "s4", "s5", "s6", "s7",
            "s8",   "s9", "s10","s11","t3", "t4", "t5", "t6"
        };
        if (kstrcmp(name, "fp") == 0) return 208;
        for (int i = 1; i < 32; i++) {
            if (kstrcmp(name, kRvAbi[i]) == 0) return 200 + i;
        }
        if (name[0] == 'x' && kisdigit(name[1])) {
            const char *endp = NULL;
            uint64_t reg_no = kstrtoull(name + 1, &endp, 10);
            if (endp && *endp == '\0' && reg_no >= 1ULL && reg_no <= 31ULL) {
                return 200 + (int)reg_no;
            }
        }
        if (kstrncmp(name, "arg", 3) == 0 && name[3] >= '1' && name[3] <= '8' &&
            kstrncmp(name + 4, "_a", 2) == 0 &&
            name[6] == (char)('0' + (name[3] - '1')) && name[7] == '\0') {
            return 210 + (int)(name[3] - '1');
        }
        return -1;
    }

    // 3. x86_64 (ELF64 & Win64 PE32+)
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
    static const char *const r8[16] = {
        "al","cl","dl","bl","spl","bpl","sil","dil",
        "r8b","r9b","r10b","r11b","r12b","r13b","r14b","r15b"
    };
    static const char *const r8h[4] = { "ah", "ch", "dh", "bh" };

    for (int i = 0; i < 16; i++) {
        if (kstrcmp(name, r64[i]) == 0 || kstrcmp(name, r32[i]) == 0 ||
            kstrcmp(name, r16[i]) == 0 || kstrcmp(name, r8[i])  == 0) {
            return i;
        }
    }
    for (int i = 0; i < 4; i++) {
        if (kstrcmp(name, r8h[i]) == 0) return i;
    }

    static const struct {
        const char *param_name;
        int         grp;
    } kSysVParamAliases[12] = {
        { "arg1_rdi", 7 }, { "arg1_edi", 7 },
        { "arg2_rsi", 6 }, { "arg2_esi", 6 },
        { "arg3_rdx", 2 }, { "arg3_edx", 2 },
        { "arg4_rcx", 1 }, { "arg4_ecx", 1 },
        { "arg5_r8",  8 }, { "arg5_r8d", 8 },
        { "arg6_r9",  9 }, { "arg6_r9d", 9 }
    };
    for (int i = 0; i < 12; i++) {
        if (kstrcmp(name, kSysVParamAliases[i].param_name) == 0) {
            return kSysVParamAliases[i].grp;
        }
    }

    return -1;
}

bool var_names_equivalent(const char *a, const char *b) {
    if (!a || !b || !a[0] || !b[0]) return false;
    if (kstrcmp(a, b) == 0) return true;
    int ga = canonical_var_group(a);
    int gb = canonical_var_group(b);
    return (ga >= 0 && ga == gb);
}

bool sym_better_order(const re_symbol_t *a, const re_symbol_t *b) {
    if (a->vaddr != b->vaddr) return a->vaddr < b->vaddr;
    int pa = (a->type == ELF_STT_FUNC) ? 0 : ((a->type == ELF_STT_OBJECT) ? 1 : 2);
    int pb = (b->type == ELF_STT_FUNC) ? 0 : ((b->type == ELF_STT_OBJECT) ? 1 : 2);
    return pa < pb;
}

void record_sym_override(uint64_t vaddr, uint8_t type, const char *new_name) {
    for (uint32_t i = 0; i < g_sym_override_count; i++) {
        if (g_sym_overrides[i].vaddr == vaddr) {
            g_sym_overrides[i].type = type;
            copy_str_safe(g_sym_overrides[i].name, sizeof(g_sym_overrides[i].name), new_name);
            return;
        }
    }
    if (g_sym_override_count < PROJ_MAX_SYM_OVERRIDES) {
        nxproj_sym_override_t *ov = &g_sym_overrides[g_sym_override_count++];
        kmemset(ov, 0, sizeof(*ov));
        ov->vaddr = vaddr;
        ov->type  = type;
        copy_str_safe(ov->name, sizeof(ov->name), new_name);
    }
}

// ============================================================================
// C Struct Type Size Inference & Target String Dereference Helpers
// ============================================================================

uint16_t infer_base_type_size(const char *type_str) {
    if (!type_str || !type_str[0]) return 8;
    if (kstrchr(type_str, '*') != NULL) return 8;

    if (kstrcasecmp(type_str, "uint8_t") == 0 ||
        kstrcasecmp(type_str, "int8_t") == 0 ||
        kstrcasecmp(type_str, "char") == 0 ||
        kstrcasecmp(type_str, "uchar") == 0 ||
        kstrcasecmp(type_str, "bool") == 0 ||
        kstrcasecmp(type_str, "u8") == 0 ||
        kstrcasecmp(type_str, "i8") == 0 ||
        kstrcasecmp(type_str, "byte") == 0) {
        return 1;
    }

    if (kstrcasecmp(type_str, "uint16_t") == 0 ||
        kstrcasecmp(type_str, "int16_t") == 0 ||
        kstrcasecmp(type_str, "short") == 0 ||
        kstrcasecmp(type_str, "ushort") == 0 ||
        kstrcasecmp(type_str, "u16") == 0 ||
        kstrcasecmp(type_str, "i16") == 0 ||
        kstrcasecmp(type_str, "word") == 0) {
        return 2;
    }

    if (kstrcasecmp(type_str, "uint32_t") == 0 ||
        kstrcasecmp(type_str, "int32_t") == 0 ||
        kstrcasecmp(type_str, "int") == 0 ||
        kstrcasecmp(type_str, "uint") == 0 ||
        kstrcasecmp(type_str, "u32") == 0 ||
        kstrcasecmp(type_str, "i32") == 0 ||
        kstrcasecmp(type_str, "dword") == 0) {
        return 4;
    }

    if (kstrcasecmp(type_str, "uint64_t") == 0 ||
        kstrcasecmp(type_str, "int64_t") == 0 ||
        kstrcasecmp(type_str, "long") == 0 ||
        kstrcasecmp(type_str, "ulong") == 0 ||
        kstrcasecmp(type_str, "size_t") == 0 ||
        kstrcasecmp(type_str, "uintptr_t") == 0 ||
        kstrcasecmp(type_str, "u64") == 0 ||
        kstrcasecmp(type_str, "i64") == 0 ||
        kstrcasecmp(type_str, "qword") == 0 ||
        kstrcasecmp(type_str, "void*") == 0 ||
        kstrcasecmp(type_str, "char*") == 0) {
        return 8;
    }

    const proj_struct_def_t *nested = proj_struct_find(type_str);
    if (nested && nested->total_size > 0 && nested->total_size <= 0xFFFFU) {
        return (uint16_t)nested->total_size;
    }

    return 8;
}

uint16_t infer_full_type_size(const char *type_str) {
    if (!type_str || !type_str[0]) return 8;

    // Support fixed arrays such as "uint8_t[16]" or "char[32]"
    const char *lbr = kstrchr(type_str, '[');
    const char *rbr = lbr ? kstrchr(lbr, ']') : NULL;
    if (lbr && rbr && rbr > lbr + 1) {
        char base_buf[24];
        size_t blen = (size_t)(lbr - type_str);
        if (blen >= sizeof(base_buf)) blen = sizeof(base_buf) - 1;
        kmemcpy(base_buf, type_str, blen);
        base_buf[blen] = '\0';
        trim_str_inplace(base_buf);

        char cnt_buf[16];
        size_t clen = (size_t)(rbr - (lbr + 1));
        if (clen >= sizeof(cnt_buf)) clen = sizeof(cnt_buf) - 1;
        kmemcpy(cnt_buf, lbr + 1, clen);
        cnt_buf[clen] = '\0';
        trim_str_inplace(cnt_buf);

        const char *endp = NULL;
        uint64_t count = kstrtoull(cnt_buf, &endp, 0);
        if (endp && *endp == '\0' && count > 0) {
            uint64_t elem_sz = (uint64_t)infer_base_type_size(base_buf);
            uint64_t total = elem_sz * count;
            if (total > 0xFFFFULL) total = 0xFFFFULL;
            return (uint16_t)total;
        }
    }

    return infer_base_type_size(type_str);
}

bool try_deref_ascii_string(uint64_t ptr_vaddr, bool is_char_ptr, char *out_str, size_t out_cap) {
    if (!g_target.loaded || ptr_vaddr < 0x10000ULL || !out_str || out_cap < 8) {
        return false;
    }

    uint8_t raw[48];
    size_t  len   = 0;
    bool    has_0 = false;
    while (len < sizeof(raw)) {
        if (!re_read_vmem(ptr_vaddr + len, &raw[len], 1)) break;
        if (raw[len] == 0) {
            has_0 = true;
            break;
        }
        len++;
    }

    size_t min_req = is_char_ptr ? 1U : 3U;
    if (len < min_req) return false;
    if (!has_0 && len < 16U) return false;

    size_t printable = 0;
    for (size_t i = 0; i < len; i++) {
        uint8_t c = raw[i];
        if (c >= 0x20U && c <= 0x7EU) {
            printable++;
        } else if (c == '\t' || c == '\n' || c == '\r') {
            // Allowed standard escape whitespace
        } else {
            return false;
        }
    }
    if (printable < min_req) return false;

    size_t pos = 0;
    for (size_t i = 0; i < len && pos + 5 < out_cap; i++) {
        char c = (char)raw[i];
        if (c == '\n') {
            if (i + 1 == len) break;
            out_str[pos++] = '\\';
            out_str[pos++] = 'n';
        } else if (c == '\r') {
            out_str[pos++] = '\\';
            out_str[pos++] = 'r';
        } else if (c == '\t') {
            out_str[pos++] = '\\';
            out_str[pos++] = 't';
        } else if (c == '"' || c == '\\') {
            out_str[pos++] = '\\';
            out_str[pos++] = c;
        } else {
            out_str[pos++] = c;
        }
    }
    if (!has_0 && pos + 4 < out_cap) {
        out_str[pos++] = '.';
        out_str[pos++] = '.';
        out_str[pos++] = '.';
    }
    out_str[pos] = '\0';
    return true;
}

bool normalize_nxproj_name(const char *raw, char *out_clean, size_t cap) {
    if (!raw || !out_clean || cap < 12) return false;

    const char *p = raw;
    for (;;) {
        if (p[0] == '/') {
            p++;
        } else if (p[0] == '.' && p[1] == '/') {
            p += 2;
        } else if (kstrncmp(p, "disk/", 5) == 0) {
            p += 5;
        } else {
            break;
        }
    }

    if (!p[0] || kstrcmp(p, "disk") == 0) return false;

    copy_str_safe(out_clean, cap, p);
    trim_str_inplace(out_clean);
    if (!out_clean[0]) return false;

    // Auto-append ".nxproj" if user omitted file extension
    if (kstrchr(out_clean, '.') == NULL) {
        if (kstrlen(out_clean) + 7 < cap) {
            kstrcat(out_clean, ".nxproj");
        }
    }
    return true;
}

} // namespace

// ============================================================================
// Public Project DB C API
// ============================================================================

EXTERN_C_BEGIN

void proj_db_init(void) {
    kmemset(g_var_renames, 0, sizeof(g_var_renames));
    kmemset(g_structs, 0, sizeof(g_structs));
    kmemset(g_struct_binds, 0, sizeof(g_struct_binds));
    kmemset(g_sym_overrides, 0, sizeof(g_sym_overrides));
    g_sym_override_count = 0;
}

void proj_db_clear_for_new_target(void) {
    kmemset(g_var_renames, 0, sizeof(g_var_renames));
    kmemset(g_struct_binds, 0, sizeof(g_struct_binds));
    kmemset(g_sym_overrides, 0, sizeof(g_sym_overrides));
    g_sym_override_count = 0;
}

bool proj_rename_symbol(uint64_t vaddr_or_0, const char *old_or_addr, const char *new_name) {
    if (!g_target.loaded || !new_name) return false;

    char clean_new[48];
    copy_str_safe(clean_new, sizeof(clean_new), new_name);
    trim_str_inplace(clean_new);
    if (!clean_new[0]) return false;

    uint64_t target_vaddr = vaddr_or_0;
    if (target_vaddr == 0) {
        if (!old_or_addr || !old_or_addr[0]) return false;
        char query_tok[48];
        copy_str_safe(query_tok, sizeof(query_tok), old_or_addr);
        trim_str_inplace(query_tok);
        if (!query_tok[0]) return false;

        if (!re_find_symbol(query_tok, &target_vaddr)) {
            if (!parse_vaddr_token(query_tok, &target_vaddr) || target_vaddr == 0) {
                return false;
            }
        }
    }

    // Determine whether target_vaddr belongs to executable code or a discovered function
    bool     is_fn   = is_exec_vaddr(target_vaddr);
    uint64_t fn_size = 0;
    for (int i = 0; i < g_target.function_count; i++) {
        if (g_target.functions[i].start_addr == target_vaddr) {
            is_fn = true;
            if (g_target.functions[i].end_addr > target_vaddr) {
                fn_size = g_target.functions[i].end_addr - target_vaddr;
            }
            copy_str_safe(g_target.functions[i].name, sizeof(g_target.functions[i].name), clean_new);
        }
    }

    // Update matching symbol(s) in g_target.symbols[] (ignoring ARM64/RISC-V $x/$d mapping symbols)
    bool updated_sym = false;
    uint8_t sym_type = is_fn ? ELF_STT_FUNC : ELF_STT_OBJECT;

    for (int i = 0; i < g_target.symbol_count; i++) {
        re_symbol_t *sym = &g_target.symbols[i];
        if (sym->vaddr == target_vaddr) {
            if (sym->name[0] == '$' && (sym->name[1] == 'x' || sym->name[1] == 'd')) {
                continue;
            }
            copy_str_safe(sym->name, sizeof(sym->name), clean_new);
            if (sym->type == ELF_STT_NOTYPE) {
                sym->type = sym_type;
            } else {
                sym_type = sym->type;
            }
            updated_sym = true;
            break;
        }
        if (sym->vaddr > target_vaddr) {
            break;
        }
    }

    // Insert a new sorted STT_FUNC (or STT_OBJECT for data sections) symbol if stripped/unnamed
    if (!updated_sym) {
        if (g_target.symbol_count >= RE_MAX_SYMBOLS) {
            return false;
        }
        re_symbol_t ins;
        kmemset(&ins, 0, sizeof(ins));
        copy_str_safe(ins.name, sizeof(ins.name), clean_new);
        ins.vaddr = target_vaddr;
        ins.size  = fn_size;
        ins.type  = is_fn ? ELF_STT_FUNC : ELF_STT_OBJECT;
        ins.bind  = ELF_STB_GLOBAL;
        sym_type  = ins.type;

        int pos = g_target.symbol_count;
        while (pos > 0 && sym_better_order(&ins, &g_target.symbols[pos - 1])) {
            g_target.symbols[pos] = g_target.symbols[pos - 1];
            pos--;
        }
        g_target.symbols[pos] = ins;
        g_target.symbol_count++;
    }

    record_sym_override(target_vaddr, sym_type, clean_new);
    g_ui.dirty = true;
    return true;
}

bool proj_rename_var(uint64_t func_addr, const char *old_var, const char *new_var) {
    if (!g_target.loaded || !old_var || !new_var) return false;

    char clean_old[24];
    char clean_new[32];
    copy_str_safe(clean_old, sizeof(clean_old), old_var);
    copy_str_safe(clean_new, sizeof(clean_new), new_var);
    trim_str_inplace(clean_old);
    trim_str_inplace(clean_new);
    if (!clean_old[0] || !clean_new[0]) return false;

    uint64_t fn_start = resolve_containing_func_start(func_addr);
    if (fn_start == 0) return false;

    // Update existing rename entry if matching either canonical register group or previous alias
    for (int i = 0; i < PROJ_MAX_VAR_RENAMES; i++) {
        proj_var_rename_t *vr = &g_var_renames[i];
        if (!vr->used || vr->func_addr != fn_start) continue;
        if (var_names_equivalent(vr->old_name, clean_old) ||
            kstrcmp(vr->new_name, clean_old) == 0) {
            copy_str_safe(vr->new_name, sizeof(vr->new_name), clean_new);
            g_ui.dirty = true;
            return true;
        }
    }

    for (int i = 0; i < PROJ_MAX_VAR_RENAMES; i++) {
        if (!g_var_renames[i].used) {
            proj_var_rename_t *vr = &g_var_renames[i];
            vr->used      = true;
            vr->func_addr = fn_start;
            copy_str_safe(vr->old_name, sizeof(vr->old_name), clean_old);
            copy_str_safe(vr->new_name, sizeof(vr->new_name), clean_new);
            g_ui.dirty = true;
            return true;
        }
    }

    return false;
}

const char *proj_lookup_var_alias(uint64_t func_addr, const char *var_or_reg) {
    if (!var_or_reg || !var_or_reg[0]) return NULL;

    uint64_t fn_start = resolve_containing_func_start(func_addr);

    // 1) Exact string match first
    for (int i = 0; i < PROJ_MAX_VAR_RENAMES; i++) {
        const proj_var_rename_t *vr = &g_var_renames[i];
        if (vr->used && vr->func_addr == fn_start &&
            kstrcmp(vr->old_name, var_or_reg) == 0) {
            return vr->new_name;
        }
    }

    // 2) Canonical register / parameter alias family match (e.g. rdi <-> arg1_rdi <-> edi)
    int q_grp = canonical_var_group(var_or_reg);
    if (q_grp >= 0) {
        for (int i = 0; i < PROJ_MAX_VAR_RENAMES; i++) {
            const proj_var_rename_t *vr = &g_var_renames[i];
            if (vr->used && vr->func_addr == fn_start &&
                canonical_var_group(vr->old_name) == q_grp) {
                return vr->new_name;
            }
        }
    }

    return NULL;
}

bool proj_struct_define(const char *name, int field_specs_count, const char *const *specs) {
    if (!name || !specs || field_specs_count <= 0 || field_specs_count > PROJ_MAX_STRUCT_FIELDS) {
        return false;
    }

    char clean_name[32];
    copy_str_safe(clean_name, sizeof(clean_name), name);
    trim_str_inplace(clean_name);
    if (!clean_name[0]) return false;

    proj_struct_def_t parsed;
    kmemset(&parsed, 0, sizeof(parsed));
    parsed.used = true;
    copy_str_safe(parsed.name, sizeof(parsed.name), clean_name);

    uint32_t max_end = 0;

    for (int i = 0; i < field_specs_count; i++) {
        const char *sp = specs[i];
        if (!sp || !sp[0]) return false;

        const char *c1 = kstrchr(sp, ':');
        if (!c1) return false;
        const char *c2 = kstrchr(c1 + 1, ':');
        if (!c2) return false;

        char off_buf[20];
        char typ_buf[20];
        char fld_buf[28];

        size_t olen = (size_t)(c1 - sp);
        if (olen >= sizeof(off_buf)) olen = sizeof(off_buf) - 1;
        kmemcpy(off_buf, sp, olen);
        off_buf[olen] = '\0';
        trim_str_inplace(off_buf);

        size_t tlen = (size_t)(c2 - (c1 + 1));
        if (tlen >= sizeof(typ_buf)) tlen = sizeof(typ_buf) - 1;
        kmemcpy(typ_buf, c1 + 1, tlen);
        typ_buf[tlen] = '\0';
        trim_str_inplace(typ_buf);

        copy_str_safe(fld_buf, sizeof(fld_buf), c2 + 1);
        trim_str_inplace(fld_buf);

        if (!off_buf[0] || !typ_buf[0] || !fld_buf[0]) return false;

        const char *endp = NULL;
        uint64_t off_val = kstrtoull(off_buf, &endp, 0);
        if (!endp || *endp != '\0' || off_val > 0xFFFFULL) {
            return false;
        }

        uint16_t fsz = infer_full_type_size(typ_buf);
        if (fsz == 0) fsz = 8;

        proj_struct_field_t *dst_f = &parsed.fields[parsed.field_count++];
        dst_f->offset = (uint16_t)off_val;
        dst_f->size   = fsz;
        copy_str_safe(dst_f->type_name, sizeof(dst_f->type_name), typ_buf);
        copy_str_safe(dst_f->field_name, sizeof(dst_f->field_name), fld_buf);

        uint32_t fend = (uint32_t)dst_f->offset + (uint32_t)dst_f->size;
        if (fend > max_end) max_end = fend;
    }

    // Keep fields sorted in ascending offset order
    for (int i = 1; i < parsed.field_count; i++) {
        proj_struct_field_t key = parsed.fields[i];
        int j = i - 1;
        while (j >= 0 && parsed.fields[j].offset > key.offset) {
            parsed.fields[j + 1] = parsed.fields[j];
            j--;
        }
        parsed.fields[j + 1] = key;
    }
    parsed.total_size = max_end;

    // Update existing definition if name already exists
    for (int i = 0; i < PROJ_MAX_STRUCTS; i++) {
        if (g_structs[i].used && kstrcmp(g_structs[i].name, clean_name) == 0) {
            g_structs[i] = parsed;
            g_ui.dirty   = true;
            return true;
        }
    }

    for (int i = 0; i < PROJ_MAX_STRUCTS; i++) {
        if (!g_structs[i].used) {
            g_structs[i] = parsed;
            g_ui.dirty   = true;
            return true;
        }
    }

    return false;
}

const proj_struct_def_t *proj_struct_find(const char *name) {
    if (!name || !name[0]) return NULL;
    for (int i = 0; i < PROJ_MAX_STRUCTS; i++) {
        if (g_structs[i].used && kstrcmp(g_structs[i].name, name) == 0) {
            return &g_structs[i];
        }
    }
    return NULL;
}

int proj_struct_count(void) {
    int cnt = 0;
    for (int i = 0; i < PROJ_MAX_STRUCTS; i++) {
        if (g_structs[i].used) cnt++;
    }
    return cnt;
}

const proj_struct_def_t *proj_struct_get(int idx) {
    if (idx < 0) return NULL;
    int seen = 0;
    for (int i = 0; i < PROJ_MAX_STRUCTS; i++) {
        if (g_structs[i].used) {
            if (seen == idx) return &g_structs[i];
            seen++;
        }
    }
    return NULL;
}

void proj_struct_dump_at(const char *struct_name, uint64_t vaddr) {
    const proj_struct_def_t *st = proj_struct_find(struct_name);
    if (!st) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[STRUCT] Unknown C struct definition: '%s'\n",
                      struct_name ? struct_name : "(null)");
        return;
    }
    if (!g_target.loaded) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[STRUCT] No target binary loaded for memory overlay\n");
        return;
    }

    char sym_lbl[48];
    sym_lbl[0] = '\0';
    if (re_symbol_at(vaddr, sym_lbl, sizeof(sym_lbl), NULL) && sym_lbl[0]) {
        kprintf_color(COLOR_NEON_CYAN, "\x1b[96m",
                      "struct %s /* %s */ @ 0x%08llx (%u bytes) {\n",
                      st->name, sym_lbl, (unsigned long long)vaddr, (unsigned)st->total_size);
    } else {
        kprintf_color(COLOR_NEON_CYAN, "\x1b[96m",
                      "struct %s @ 0x%08llx (%u bytes) {\n",
                      st->name, (unsigned long long)vaddr, (unsigned)st->total_size);
    }

    for (int i = 0; i < st->field_count; i++) {
        const proj_struct_field_t *f = &st->fields[i];
        uint64_t faddr = vaddr + (uint64_t)f->offset;

        size_t tlen   = kstrlen(f->type_name);
        bool   is_ptr = (tlen > 0 && f->type_name[tlen - 1] == '*') ||
                        (kstrchr(f->type_name, '*') != NULL);
        bool   is_arr = (!is_ptr && kstrchr(f->type_name, '[') != NULL);

        if (is_ptr) {
            uint64_t ptr_val = 0;
            if (!re_read_vmem(faddr, &ptr_val, 8)) {
                kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                              "  +0x%02x %-12s %-18s = <unmapped @ 0x%08llx>\n",
                              (unsigned)f->offset, f->type_name, f->field_name,
                              (unsigned long long)faddr);
                continue;
            }

            bool is_char_p = (kstrstr(f->type_name, "char") != NULL);
            char deref_str[64];
            char target_sym[48];
            if (ptr_val != 0 &&
                try_deref_ascii_string(ptr_val, is_char_p, deref_str, sizeof(deref_str))) {
                kprintf_color(COLOR_NEON_GREEN, "\x1b[92m",
                              "  +0x%02x %-12s %-18s = 0x%016llx -> \"%s\"\n",
                              (unsigned)f->offset, f->type_name, f->field_name,
                              (unsigned long long)ptr_val, deref_str);
            } else if (ptr_val != 0 &&
                       re_symbol_at(ptr_val, target_sym, sizeof(target_sym), NULL) &&
                       target_sym[0] != '\0') {
                kprintf_color(COLOR_NEON_AMBER, "\x1b[93m",
                              "  +0x%02x %-12s %-18s = 0x%016llx -> <%s>\n",
                              (unsigned)f->offset, f->type_name, f->field_name,
                              (unsigned long long)ptr_val, target_sym);
            } else {
                kprintf_color(COLOR_FG_PRIMARY, "\x1b[37m",
                              "  +0x%02x %-12s %-18s = 0x%016llx\n",
                              (unsigned)f->offset, f->type_name, f->field_name,
                              (unsigned long long)ptr_val);
            }
            continue;
        }

        if (is_arr) {
            uint8_t abuf[16];
            size_t  rd = (f->size <= sizeof(abuf)) ? f->size : sizeof(abuf);
            if (!re_read_vmem(faddr, abuf, rd)) {
                kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                              "  +0x%02x %-12s %-18s = <unmapped @ 0x%08llx>\n",
                              (unsigned)f->offset, f->type_name, f->field_name,
                              (unsigned long long)faddr);
                continue;
            }

            if (kstrncmp(f->type_name, "char[", 5) == 0) {
                char cstr[20];
                size_t ci = 0;
                while (ci < rd && abuf[ci] != 0 && kisprint((char)abuf[ci])) {
                    cstr[ci] = (char)abuf[ci];
                    ci++;
                }
                cstr[ci] = '\0';
                if (ci > 0) {
                    kprintf_color(COLOR_NEON_GREEN, "\x1b[92m",
                                  "  +0x%02x %-12s %-18s = \"%s\"\n",
                                  (unsigned)f->offset, f->type_name, f->field_name, cstr);
                    continue;
                }
            }

            char hex_preview[56];
            hex_preview[0] = '\0';
            for (size_t b = 0; b < rd && b < 12; b++) {
                char byte_s[5];
                ksnprintf(byte_s, sizeof(byte_s), "%s%02x", (b > 0) ? " " : "", (unsigned)abuf[b]);
                if (kstrlen(hex_preview) + kstrlen(byte_s) + 1 < sizeof(hex_preview)) {
                    kstrcat(hex_preview, byte_s);
                }
            }
            kprintf_color(COLOR_FG_PRIMARY, "\x1b[37m",
                          "  +0x%02x %-12s %-18s = [ %s%s ]\n",
                          (unsigned)f->offset, f->type_name, f->field_name,
                          hex_preview, (f->size > 12) ? " ..." : "");
            continue;
        }

        if (f->size == 1) {
            uint8_t v8 = 0;
            if (!re_read_vmem(faddr, &v8, 1)) {
                kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                              "  +0x%02x %-12s %-18s = <unmapped>\n",
                              (unsigned)f->offset, f->type_name, f->field_name);
            } else if (v8 >= 0x20U && v8 <= 0x7EU) {
                kprintf_color(COLOR_FG_PRIMARY, "\x1b[37m",
                              "  +0x%02x %-12s %-18s = 0x%02x (%u, '%c')\n",
                              (unsigned)f->offset, f->type_name, f->field_name,
                              (unsigned)v8, (unsigned)v8, (char)v8);
            } else {
                kprintf_color(COLOR_FG_PRIMARY, "\x1b[37m",
                              "  +0x%02x %-12s %-18s = 0x%02x (%u)\n",
                              (unsigned)f->offset, f->type_name, f->field_name,
                              (unsigned)v8, (unsigned)v8);
            }
        } else if (f->size == 2) {
            uint16_t v16 = 0;
            if (!re_read_vmem(faddr, &v16, 2)) {
                kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                              "  +0x%02x %-12s %-18s = <unmapped>\n",
                              (unsigned)f->offset, f->type_name, f->field_name);
            } else {
                kprintf_color(COLOR_FG_PRIMARY, "\x1b[37m",
                              "  +0x%02x %-12s %-18s = 0x%04x (%u)\n",
                              (unsigned)f->offset, f->type_name, f->field_name,
                              (unsigned)v16, (unsigned)v16);
            }
        } else if (f->size == 4) {
            uint32_t v32 = 0;
            if (!re_read_vmem(faddr, &v32, 4)) {
                kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                              "  +0x%02x %-12s %-18s = <unmapped>\n",
                              (unsigned)f->offset, f->type_name, f->field_name);
            } else {
                kprintf_color(COLOR_FG_PRIMARY, "\x1b[37m",
                              "  +0x%02x %-12s %-18s = 0x%08x (%u)\n",
                              (unsigned)f->offset, f->type_name, f->field_name,
                              (unsigned)v32, (unsigned)v32);
            }
        } else {
            uint64_t v64 = 0;
            if (!re_read_vmem(faddr, &v64, 8)) {
                kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                              "  +0x%02x %-12s %-18s = <unmapped>\n",
                              (unsigned)f->offset, f->type_name, f->field_name);
            } else {
                kprintf_color(COLOR_FG_PRIMARY, "\x1b[37m",
                              "  +0x%02x %-12s %-18s = 0x%016llx\n",
                              (unsigned)f->offset, f->type_name, f->field_name,
                              (unsigned long long)v64);
            }
        }
    }

    kprintf_color(COLOR_NEON_CYAN, "\x1b[96m", "};\n");
}

bool proj_struct_bind(uint64_t func_or_global_addr, const char *reg_or_empty, const char *struct_name) {
    if (!g_target.loaded || !struct_name || !struct_name[0]) return false;

    char clean_st[32];
    copy_str_safe(clean_st, sizeof(clean_st), struct_name);
    trim_str_inplace(clean_st);
    const proj_struct_def_t *st = proj_struct_find(clean_st);
    if (!st) return false;

    char clean_reg[16];
    clean_reg[0] = '\0';
    if (reg_or_empty && reg_or_empty[0]) {
        copy_str_safe(clean_reg, sizeof(clean_reg), reg_or_empty);
        trim_str_inplace(clean_reg);
    }

    if (clean_reg[0] != '\0') {
        uint64_t fn_start = resolve_containing_func_start(func_or_global_addr);
        if (fn_start == 0) return false;

        // If user passed an already-renamed alias (e.g. "vault_ctx"), resolve underlying register if known
        for (int i = 0; i < PROJ_MAX_VAR_RENAMES; i++) {
            const proj_var_rename_t *vr = &g_var_renames[i];
            if (vr->used && vr->func_addr == fn_start &&
                kstrcmp(vr->new_name, clean_reg) == 0 &&
                canonical_var_group(vr->old_name) >= 0) {
                copy_str_safe(clean_reg, sizeof(clean_reg), vr->old_name);
                break;
            }
        }

        for (int i = 0; i < PROJ_MAX_STRUCT_BINDS; i++) {
            proj_struct_bind_t *b = &g_struct_binds[i];
            if (b->used && b->func_addr == fn_start &&
                var_names_equivalent(b->reg_name, clean_reg)) {
                copy_str_safe(b->struct_name, sizeof(b->struct_name), st->name);
                g_ui.dirty = true;
                return true;
            }
        }

        for (int i = 0; i < PROJ_MAX_STRUCT_BINDS; i++) {
            if (!g_struct_binds[i].used) {
                proj_struct_bind_t *b = &g_struct_binds[i];
                b->used         = true;
                b->func_addr    = fn_start;
                b->global_vaddr = 0;
                copy_str_safe(b->reg_name, sizeof(b->reg_name), clean_reg);
                copy_str_safe(b->struct_name, sizeof(b->struct_name), st->name);
                g_ui.dirty = true;
                return true;
            }
        }
        return false;
    }

    // Global address struct binding
    if (func_or_global_addr == 0) return false;

    for (int i = 0; i < PROJ_MAX_STRUCT_BINDS; i++) {
        proj_struct_bind_t *b = &g_struct_binds[i];
        if (b->used && b->func_addr == 0 && b->global_vaddr == func_or_global_addr) {
            copy_str_safe(b->struct_name, sizeof(b->struct_name), st->name);
            g_ui.dirty = true;
            return true;
        }
    }

    for (int i = 0; i < PROJ_MAX_STRUCT_BINDS; i++) {
        if (!g_struct_binds[i].used) {
            proj_struct_bind_t *b = &g_struct_binds[i];
            b->used         = true;
            b->func_addr    = 0;
            b->reg_name[0]  = '\0';
            b->global_vaddr = func_or_global_addr;
            copy_str_safe(b->struct_name, sizeof(b->struct_name), st->name);
            g_ui.dirty = true;
            return true;
        }
    }

    return false;
}

const char *proj_lookup_field_access(uint64_t func_addr,
                                     const char *base_reg,
                                     int64_t disp,
                                     char *out_expr,
                                     size_t cap) {
    if (!out_expr || cap == 0) return NULL;
    out_expr[0] = '\0';

    // Mode 1: Register-based pointer field access `[base_reg + disp]` -> `ptr->field`
    if (base_reg && base_reg[0] != '\0') {
        if (disp < 0 || disp > 0xFFFF) return NULL;

        uint64_t fn_start = resolve_containing_func_start(func_addr);
        const char *alias = proj_lookup_var_alias(fn_start, base_reg);

        for (int i = 0; i < PROJ_MAX_STRUCT_BINDS; i++) {
            const proj_struct_bind_t *b = &g_struct_binds[i];
            if (!b->used || b->func_addr != fn_start || !b->reg_name[0]) continue;

            bool reg_match = var_names_equivalent(b->reg_name, base_reg) ||
                             (alias && kstrcmp(b->reg_name, alias) == 0);
            if (!reg_match) continue;

            const proj_struct_def_t *st = proj_struct_find(b->struct_name);
            if (!st) continue;

            for (int f = 0; f < st->field_count; f++) {
                if ((int64_t)st->fields[f].offset == disp) {
                    const char *ptr_name = (alias && alias[0]) ? alias : base_reg;
                    ksnprintf(out_expr, cap, "%s->%s", ptr_name, st->fields[f].field_name);
                    return out_expr;
                }
            }
        }
        return NULL;
    }

    // Mode 2: Global address struct binding (func_addr holds target vaddr, disp added)
    uint64_t target_vaddr = (uint64_t)((int64_t)func_addr + disp);
    for (int i = 0; i < PROJ_MAX_STRUCT_BINDS; i++) {
        const proj_struct_bind_t *b = &g_struct_binds[i];
        if (!b->used || b->func_addr != 0 || b->global_vaddr == 0) continue;

        const proj_struct_def_t *st = proj_struct_find(b->struct_name);
        if (!st || st->total_size == 0) continue;

        if (target_vaddr >= b->global_vaddr &&
            target_vaddr < b->global_vaddr + (uint64_t)st->total_size) {
            uint16_t off = (uint16_t)(target_vaddr - b->global_vaddr);
            for (int f = 0; f < st->field_count; f++) {
                if (st->fields[f].offset == off) {
                    char gsym[40];
                    if (!re_symbol_at(b->global_vaddr, gsym, sizeof(gsym), NULL) || !gsym[0]) {
                        ksnprintf(gsym, sizeof(gsym), "g_%s_%llx",
                                  st->name, (unsigned long long)b->global_vaddr);
                    }
                    ksnprintf(out_expr, cap, "%s.%s", gsym, st->fields[f].field_name);
                    return out_expr;
                }
            }
        }
    }

    return NULL;
}

bool proj_save_nxproj(const char *proj_filename) {
    if (!g_target.loaded || !g_target.filepath[0]) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[PROJ] Cannot save .nxproj: no target binary currently loaded\n");
        return false;
    }

    char clean_name[52];
    if (!normalize_nxproj_name(proj_filename, clean_name, sizeof(clean_name))) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[PROJ] Invalid .nxproj filename: '%s'\n",
                      proj_filename ? proj_filename : "(null)");
        return false;
    }

    // Allocate nxproj_image_t on kernel heap (NEVER on Ring-0 stack!)
    nxproj_image_t *img = (nxproj_image_t *)kzalloc(sizeof(nxproj_image_t));
    if (!img) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[PROJ] Out of kernel heap serializing '%s'\n", clean_name);
        return false;
    }

    img->magic                = NXPROJ_MAGIC;
    img->version              = NXPROJ_VERSION;
    copy_str_safe(img->target_filepath, sizeof(img->target_filepath), g_target.filepath);
    img->disasm_cursor        = g_ui.disasm_cursor;
    img->hex_cursor           = g_ui.hex_cursor;
    img->left_pane_decompiler = g_ui.left_pane_decompiler ? 1U : 0U;
    img->right_mid_stack_view = g_ui.right_mid_stack_view ? 1U : 0U;

    uint32_t sym_cnt = g_sym_override_count;
    if (sym_cnt > PROJ_MAX_SYM_OVERRIDES) sym_cnt = PROJ_MAX_SYM_OVERRIDES;
    img->symbols_override_count = sym_cnt;
    if (sym_cnt > 0) {
        kmemcpy(img->sym_overrides, g_sym_overrides, sym_cnt * sizeof(nxproj_sym_override_t));
    }

    kmemcpy(img->var_renames, g_var_renames, sizeof(g_var_renames));
    kmemcpy(img->structs, g_structs, sizeof(g_structs));
    kmemcpy(img->struct_binds, g_struct_binds, sizeof(g_struct_binds));

    uint32_t cmt_cnt = (g_target.comment_count > 0) ? (uint32_t)g_target.comment_count : 0U;
    if (cmt_cnt > RE_MAX_COMMENTS) cmt_cnt = RE_MAX_COMMENTS;
    img->comment_count = cmt_cnt;
    if (cmt_cnt > 0) {
        kmemcpy(img->comments, g_target.comments, cmt_cnt * sizeof(re_comment_t));
    }

    uint32_t bm_cnt = (g_target.bookmark_count > 0) ? (uint32_t)g_target.bookmark_count : 0U;
    if (bm_cnt > RE_MAX_BOOKMARKS) bm_cnt = RE_MAX_BOOKMARKS;
    img->bookmark_count = bm_cnt;
    if (bm_cnt > 0) {
        kmemcpy(img->bookmarks, g_target.bookmarks, bm_cnt * sizeof(re_bookmark_t));
    }

    uint32_t pat_cnt = (g_target.patch_count > 0) ? (uint32_t)g_target.patch_count : 0U;
    if (pat_cnt > RE_MAX_PATCHES) pat_cnt = RE_MAX_PATCHES;
    img->patch_count = pat_cnt;
    if (pat_cnt > 0) {
        kmemcpy(img->patches, g_target.patches, pat_cnt * sizeof(re_patch_t));
    }

    bool persisted_ata = false;
    bool ok            = false;
    if (ata_disk_is_present() && nxfs_write_file(clean_name, img, sizeof(nxproj_image_t))) {
        persisted_ata = true;
        ok            = true;
    } else {
        char tar_path[96];
        ksnprintf(tar_path, sizeof(tar_path), "disk/%s", clean_name);
        ok = tarfs_write_file(tar_path, img, sizeof(nxproj_image_t));
    }

    kfree(img);

    if (ok) {
        kprintf_color(COLOR_NEON_GREEN, "\x1b[92m",
                      "[PROJ] Saved '%s' (%u B -> %s) [syms:%u vars:%d structs:%d patches:%u cmts:%u]\n",
                      clean_name,
                      (unsigned)sizeof(nxproj_image_t),
                      persisted_ata ? "ATA NXFS /disk" : "RAM TarFS /disk",
                      (unsigned)sym_cnt,
                      [&]() {
                          int c = 0;
                          for (int i = 0; i < PROJ_MAX_VAR_RENAMES; i++) if (g_var_renames[i].used) c++;
                          return c;
                      }(),
                      proj_struct_count(),
                      (unsigned)pat_cnt,
                      (unsigned)cmt_cnt);
    } else {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[PROJ] Failed writing project database '%s'\n", clean_name);
    }
    return ok;
}

bool proj_load_nxproj(const char *proj_filename) {
    char clean_name[52];
    if (!normalize_nxproj_name(proj_filename, clean_name, sizeof(clean_name))) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[PROJ] Invalid .nxproj filename: '%s'\n",
                      proj_filename ? proj_filename : "(null)");
        return false;
    }

    nxproj_image_t *img = NULL;
    size_t          sz  = 0;

    // 1. Try persistent ATA NXFS volume first
    if (ata_disk_is_present()) {
        uint8_t *disk_buf = NULL;
        if (nxfs_read_file(clean_name, &disk_buf, &sz) && disk_buf) {
            if (sz >= sizeof(nxproj_image_t)) {
                img = (nxproj_image_t *)disk_buf;
            } else {
                kfree(disk_buf);
            }
        } else if (proj_filename && nxfs_read_file(proj_filename, &disk_buf, &sz) && disk_buf) {
            if (sz >= sizeof(nxproj_image_t)) {
                img = (nxproj_image_t *)disk_buf;
            } else {
                kfree(disk_buf);
            }
        }
    }

    // 2. Fallback to in-memory TarFS ("disk/<clean_name>" or raw path)
    if (!img) {
        char tar_path[96];
        ksnprintf(tar_path, sizeof(tar_path), "disk/%s", clean_name);
        const tarfs_entry_t *ent = tarfs_find(tar_path);
        if (!ent) ent = tarfs_find(clean_name);
        if (!ent && proj_filename) ent = tarfs_find(proj_filename);

        if (ent && ent->data && ent->size >= sizeof(nxproj_image_t)) {
            img = (nxproj_image_t *)kmalloc(sizeof(nxproj_image_t));
            if (!img) return false;
            kmemcpy(img, ent->data, sizeof(nxproj_image_t));
            sz = sizeof(nxproj_image_t);
        }
    }

    if (!img) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[PROJ] Project file not found: '%s'\n", clean_name);
        return false;
    }

    if (img->magic != NXPROJ_MAGIC || img->version != NXPROJ_VERSION) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[PROJ] Invalid .nxproj header in '%s' (magic=0x%08x ver=%u)\n",
                      clean_name, (unsigned)img->magic, (unsigned)img->version);
        kfree(img);
        return false;
    }

    img->target_filepath[sizeof(img->target_filepath) - 1] = '\0';
    if (!re_load_target(img->target_filepath)) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[PROJ] Failed reloading target binary '%s' for project '%s'\n",
                      img->target_filepath, clean_name);
        kfree(img);
        return false;
    }

    // Reset Project DB tables cleanly before restoring serialized snapshot
    proj_db_init();

    // Re-apply all saved binary patches directly into target mapped memory & patch table
    uint32_t pat_cnt = img->patch_count;
    if (pat_cnt > RE_MAX_PATCHES) pat_cnt = RE_MAX_PATCHES;
    for (uint32_t i = 0; i < pat_cnt; i++) {
        uint8_t nb = img->patches[i].new_byte;
        re_write_vmem(img->patches[i].vaddr, &nb, 1);
    }

    // Restore C struct definitions, variable renames & struct bindings
    kmemcpy(g_structs, img->structs, sizeof(g_structs));
    for (int i = 0; i < PROJ_MAX_STRUCTS; i++) {
        g_structs[i].name[sizeof(g_structs[i].name) - 1] = '\0';
        if (g_structs[i].field_count < 0 || g_structs[i].field_count > PROJ_MAX_STRUCT_FIELDS) {
            g_structs[i].field_count = 0;
        }
        for (int f = 0; f < g_structs[i].field_count; f++) {
            g_structs[i].fields[f].type_name[sizeof(g_structs[i].fields[f].type_name) - 1]   = '\0';
            g_structs[i].fields[f].field_name[sizeof(g_structs[i].fields[f].field_name) - 1] = '\0';
        }
    }

    kmemcpy(g_var_renames, img->var_renames, sizeof(g_var_renames));
    for (int i = 0; i < PROJ_MAX_VAR_RENAMES; i++) {
        g_var_renames[i].old_name[sizeof(g_var_renames[i].old_name) - 1] = '\0';
        g_var_renames[i].new_name[sizeof(g_var_renames[i].new_name) - 1] = '\0';
    }

    kmemcpy(g_struct_binds, img->struct_binds, sizeof(g_struct_binds));
    for (int i = 0; i < PROJ_MAX_STRUCT_BINDS; i++) {
        g_struct_binds[i].reg_name[sizeof(g_struct_binds[i].reg_name) - 1]       = '\0';
        g_struct_binds[i].struct_name[sizeof(g_struct_binds[i].struct_name) - 1] = '\0';
    }

    // Restore all renamed/added symbols into g_target.symbols[] & g_target.functions[]
    uint32_t sym_cnt = img->symbols_override_count;
    if (sym_cnt > PROJ_MAX_SYM_OVERRIDES) sym_cnt = PROJ_MAX_SYM_OVERRIDES;
    for (uint32_t i = 0; i < sym_cnt; i++) {
        img->sym_overrides[i].name[sizeof(img->sym_overrides[i].name) - 1] = '\0';
        if (img->sym_overrides[i].vaddr != 0 && img->sym_overrides[i].name[0] != '\0') {
            proj_rename_symbol(img->sym_overrides[i].vaddr, NULL, img->sym_overrides[i].name);
        }
    }

    // Restore user comments & bookmarks
    g_target.comment_count = 0;
    uint32_t cmt_cnt = img->comment_count;
    if (cmt_cnt > RE_MAX_COMMENTS) cmt_cnt = RE_MAX_COMMENTS;
    for (uint32_t i = 0; i < cmt_cnt; i++) {
        img->comments[i].text[sizeof(img->comments[i].text) - 1] = '\0';
        re_add_comment(img->comments[i].vaddr, img->comments[i].text);
    }

    g_target.bookmark_count = 0;
    uint32_t bm_cnt = img->bookmark_count;
    if (bm_cnt > RE_MAX_BOOKMARKS) bm_cnt = RE_MAX_BOOKMARKS;
    for (uint32_t i = 0; i < bm_cnt; i++) {
        img->bookmarks[i].label[sizeof(img->bookmarks[i].label) - 1] = '\0';
        re_add_bookmark(img->bookmarks[i].vaddr, img->bookmarks[i].label);
    }

    // Restore UI cursors & active decompiler pane state
    if (img->disasm_cursor != 0) g_ui.disasm_cursor = img->disasm_cursor;
    if (img->hex_cursor != 0)    g_ui.hex_cursor    = img->hex_cursor;
    g_ui.left_pane_decompiler = (img->left_pane_decompiler != 0);
    g_ui.right_mid_stack_view = (img->right_mid_stack_view != 0);
    g_ui.dirty                = true;

    kprintf_color(COLOR_NEON_GREEN, "\x1b[92m",
                  "[PROJ] Loaded '%s' -> target '%s' [syms:%u patches:%u cmts:%u structs:%d]\n",
                  clean_name, g_target.filepath,
                  (unsigned)sym_cnt, (unsigned)pat_cnt,
                  (unsigned)cmt_cnt, proj_struct_count());

    kfree(img);
    return true;
}

void proj_print_summary(void) {
    int var_cnt  = 0;
    int bind_cnt = 0;
    for (int i = 0; i < PROJ_MAX_VAR_RENAMES; i++) {
        if (g_var_renames[i].used) var_cnt++;
    }
    for (int i = 0; i < PROJ_MAX_STRUCT_BINDS; i++) {
        if (g_struct_binds[i].used) bind_cnt++;
    }
    int st_cnt = proj_struct_count();

    kprintf_color(COLOR_NEON_CYAN, "\x1b[96m",
                  "=== NEXUS-RE v4.0 Project DB & Type System Summary ===\n");
    kprintf_color(COLOR_FG_PRIMARY, "\x1b[37m",
                  "  Target Binary   : %s (ATA Disk: %s)\n",
                  g_target.loaded ? g_target.filepath : "(none)",
                  ata_disk_is_present() ? "MOUNTED /disk" : "RAM TarFS fallback");
    kprintf_color(COLOR_FG_PRIMARY, "\x1b[37m",
                  "  Symbol Renames  : %u   | Var Renames : %d\n",
                  (unsigned)g_sym_override_count, var_cnt);
    kprintf_color(COLOR_FG_PRIMARY, "\x1b[37m",
                  "  C Struct Types  : %d   | Bindings    : %d\n",
                  st_cnt, bind_cnt);
    kprintf_color(COLOR_FG_PRIMARY, "\x1b[37m",
                  "  Comments / BMs  : %d / %d | Live Patches: %d\n",
                  g_target.comment_count, g_target.bookmark_count, g_target.patch_count);

    if (g_sym_override_count > 0) {
        kprintf_color(COLOR_NEON_YELLOW, "\x1b[93m", "  [Renamed Symbols]\n");
        for (uint32_t i = 0; i < g_sym_override_count; i++) {
            kprintf("    0x%08llx -> %s\n",
                    (unsigned long long)g_sym_overrides[i].vaddr,
                    g_sym_overrides[i].name);
        }
    }

    if (var_cnt > 0) {
        kprintf_color(COLOR_NEON_YELLOW, "\x1b[93m", "  [Variable / Register Aliases]\n");
        for (int i = 0; i < PROJ_MAX_VAR_RENAMES; i++) {
            if (g_var_renames[i].used) {
                kprintf("    fn@0x%08llx : %-12s -> %s\n",
                        (unsigned long long)g_var_renames[i].func_addr,
                        g_var_renames[i].old_name,
                        g_var_renames[i].new_name);
            }
        }
    }

    if (st_cnt > 0) {
        kprintf_color(COLOR_NEON_YELLOW, "\x1b[93m", "  [C Struct Definitions]\n");
        for (int i = 0; i < PROJ_MAX_STRUCTS; i++) {
            if (g_structs[i].used) {
                kprintf("    struct %-18s (%2u bytes, %d fields)\n",
                        g_structs[i].name,
                        (unsigned)g_structs[i].total_size,
                        g_structs[i].field_count);
            }
        }
    }

    if (bind_cnt > 0) {
        kprintf_color(COLOR_NEON_YELLOW, "\x1b[93m", "  [Struct Pointer / Global Bindings]\n");
        for (int i = 0; i < PROJ_MAX_STRUCT_BINDS; i++) {
            const proj_struct_bind_t *b = &g_struct_binds[i];
            if (!b->used) continue;
            if (b->func_addr != 0) {
                kprintf("    fn@0x%08llx reg %-8s -> struct %s *\n",
                        (unsigned long long)b->func_addr, b->reg_name, b->struct_name);
            } else {
                kprintf("    global@0x%08llx          -> struct %s\n",
                        (unsigned long long)b->global_vaddr, b->struct_name);
            }
        }
    }
}

EXTERN_C_END
