#include "cpp_rtti_vtable.h"
#include "re_core.h"
#include "project_db.h"
#include "memory.h"
#include "klibc.h"

// ============================================================================
// NEXUS-RE OS v7.0 SINGULARITY — C++ ABI Demangler, RTTI & VTable Recovery
// Freestanding Ring-0 Implementation (-mno-sse, zero FPU/MMX, bounded stack)
// ============================================================================

namespace {

constexpr uint64_t ELF_SHF_WRITE_BIT     = 0x1ULL;
constexpr uint64_t ELF_SHF_ALLOC_BIT     = 0x2ULL;
constexpr uint64_t ELF_SHF_EXECINSTR_BIT = 0x4ULL;
constexpr uint32_t ELF_SHT_NOBITS_VAL    = 8U;
constexpr uint32_t ELF_PT_LOAD_VAL       = 1U;
constexpr uint32_t ELF_PF_X_VAL          = 0x1U;
constexpr uint16_t ELF_EM_X86_64_VAL     = 62U;

constexpr int      DEMANGLE_MAX_SUBS     = 24;
constexpr size_t   DEMANGLE_SUB_CAP      = 72;
constexpr size_t   DEMANGLE_WORK_CAP     = 256;
constexpr int      DEMANGLE_MAX_DEPTH    = 12;

// Persistent recovered C++ polymorphic class table (.bss)
cpp_class_info_t g_cpp_classes[CPP_MAX_CLASSES];
int              g_cpp_class_count      = 0;
int              g_last_vcalls_annot    = 0;
int              g_last_syms_annot      = 0;
int              g_last_structs_defined = 0;
const uint8_t   *g_last_analyzed_raw       = nullptr;
size_t           g_last_analyzed_size      = 0;
int              g_last_analyzed_sym_count = -1;
bool             g_last_registered         = false;

// ============================================================================
// Safe Bounded String Helpers (Zero FPU/SSE)
// ============================================================================

void copy_str_safe(char *dst, size_t cap, const char *src) {
    if (!dst || cap == 0) {
        return;
    }
    size_t i = 0;
    if (src) {
        while (i + 1 < cap && src[i] != '\0') {
            dst[i] = src[i];
            ++i;
        }
    }
    dst[i] = '\0';
}

struct str_buf_t {
    char  *buf;
    size_t cap;
    size_t len;
};

void sb_init(str_buf_t *sb, char *storage, size_t cap) {
    sb->buf = storage;
    sb->cap = cap;
    sb->len = 0;
    if (storage && cap > 0) {
        storage[0] = '\0';
    }
}

void sb_putc(str_buf_t *sb, char c) {
    if (!sb || !sb->buf || sb->cap == 0) {
        return;
    }
    if (sb->len + 1 < sb->cap) {
        sb->buf[sb->len++] = c;
        sb->buf[sb->len]   = '\0';
    }
}

void sb_putn(str_buf_t *sb, const char *s, size_t n) {
    if (!sb || !s) {
        return;
    }
    for (size_t i = 0; i < n && s[i] != '\0'; ++i) {
        sb_putc(sb, s[i]);
    }
}

void sb_puts(str_buf_t *sb, const char *s) {
    if (!sb || !s) {
        return;
    }
    while (*s != '\0') {
        sb_putc(sb, *s++);
    }
}


bool is_ident_char(char c) {
    return (c >= 'a' && c <= 'z') ||
           (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') ||
           c == '_' || c == '$';
}

bool is_mangled_end_char(char c) {
    return (c == '\0' || c == '@' || c == '.');
}

// ============================================================================
// Part 1A: Itanium C++ ABI (_Z...) Demangler
// ============================================================================

struct itanium_op_entry_t {
    char        code[3];
    const char *name;
};

const itanium_op_entry_t kItaniumOps[] = {
    { "nw", "operator new" },
    { "na", "operator new[]" },
    { "dl", "operator delete" },
    { "da", "operator delete[]" },
    { "ps", "operator+" },
    { "ng", "operator-" },
    { "ad", "operator&" },
    { "de", "operator*" },
    { "co", "operator~" },
    { "pl", "operator+" },
    { "mi", "operator-" },
    { "ml", "operator*" },
    { "dv", "operator/" },
    { "rm", "operator%" },
    { "an", "operator&" },
    { "or", "operator|" },
    { "eo", "operator^" },
    { "aS", "operator=" },
    { "pL", "operator+=" },
    { "mI", "operator-=" },
    { "mL", "operator*=" },
    { "dV", "operator/=" },
    { "rM", "operator%=" },
    { "aN", "operator&=" },
    { "oR", "operator|=" },
    { "eO", "operator^=" },
    { "ls", "operator<<" },
    { "rs", "operator>>" },
    { "lS", "operator<<=" },
    { "rS", "operator>>=" },
    { "eq", "operator==" },
    { "ne", "operator!=" },
    { "lt", "operator<" },
    { "gt", "operator>" },
    { "le", "operator<=" },
    { "ge", "operator>=" },
    { "ss", "operator<=>" },
    { "nt", "operator!" },
    { "aa", "operator&&" },
    { "oo", "operator||" },
    { "pp", "operator++" },
    { "mm", "operator--" },
    { "cm", "operator," },
    { "pm", "operator->*" },
    { "pt", "operator->" },
    { "cl", "operator()" },
    { "ix", "operator[]" },
};

constexpr size_t kItaniumOpCount = sizeof(kItaniumOps) / sizeof(kItaniumOps[0]);

const char *lookup_itanium_op(const char *p) {
    if (!p || p[0] == '\0' || p[1] == '\0') {
        return nullptr;
    }
    for (size_t i = 0; i < kItaniumOpCount; ++i) {
        if (kItaniumOps[i].code[0] == p[0] && kItaniumOps[i].code[1] == p[1]) {
            return kItaniumOps[i].name;
        }
    }
    return nullptr;
}

struct itanium_ctx_t {
    const char *p;
    int         sub_count;
    char        subs[DEMANGLE_MAX_SUBS][DEMANGLE_SUB_CAP];
};

// Keep heavy substitution table off the Ring-0 stack (.bss)
itanium_ctx_t s_it_ctx;

void it_add_sub(itanium_ctx_t *ctx, const char *s) {
    if (!ctx || !s || s[0] == '\0') {
        return;
    }
    if (ctx->sub_count < DEMANGLE_MAX_SUBS) {
        copy_str_safe(ctx->subs[ctx->sub_count], DEMANGLE_SUB_CAP, s);
        ctx->sub_count++;
    }
}

void extract_last_scope_token(const char *qualified, char *out_last, size_t cap) {
    if (!out_last || cap == 0) {
        return;
    }
    out_last[0] = '\0';
    if (!qualified || qualified[0] == '\0') {
        return;
    }

    // Strip any trailing template "<...>" before finding the last "::"
    size_t end = kstrlen(qualified);
    int    angle_depth = 0;
    while (end > 0 && qualified[end - 1] == '>') {
        size_t k = end;
        while (k > 0) {
            --k;
            if (qualified[k] == '>') {
                ++angle_depth;
            } else if (qualified[k] == '<') {
                --angle_depth;
                if (angle_depth == 0) {
                    end = k;
                    break;
                }
            }
        }
        if (angle_depth != 0) {
            break;
        }
    }

    size_t start = 0;
    for (size_t i = 0; i + 1 < end; ++i) {
        if (qualified[i] == ':' && qualified[i + 1] == ':') {
            start = i + 2;
            ++i;
        }
    }

    size_t len = (end > start) ? (end - start) : 0;
    if (len >= cap) {
        len = cap - 1;
    }
    if (len > 0) {
        kmemcpy(out_last, qualified + start, len);
    }
    out_last[len] = '\0';
}

bool it_parse_decimal_len(const char **pp, size_t *out_len) {
    const char *p = *pp;
    if (!p || *p < '1' || *p > '9') {
        return false;
    }
    size_t val = 0;
    while (*p >= '0' && *p <= '9') {
        val = val * 10U + static_cast<size_t>(*p - '0');
        if (val > 512U) {
            return false;
        }
        ++p;
    }
    // Verify at least `val` non-null bytes remain in the symbol string
    for (size_t i = 0; i < val; ++i) {
        if (p[i] == '\0') {
            return false;
        }
    }
    *pp      = p;
    *out_len = val;
    return true;
}

bool it_parse_type(itanium_ctx_t *ctx, char *out_type, size_t cap, int depth);
bool it_parse_nested_name(itanium_ctx_t *ctx,
                          str_buf_t     *out_name,
                          bool          *out_is_const,
                          bool          *out_is_volatile,
                          char          *out_ref_qual,
                          bool          *out_func_is_tpl,
                          bool          *out_is_ctor_dtor,
                          int            depth);

bool it_parse_template_args(itanium_ctx_t *ctx, str_buf_t *out, int depth) {
    if (!ctx || *ctx->p != 'I' || depth > DEMANGLE_MAX_DEPTH) {
        return false;
    }
    ctx->p++; // consume 'I'
    sb_putc(out, '<');

    bool first = true;
    while (*ctx->p != '\0' && *ctx->p != 'E') {
        // Parameter pack J ... E inside template argument list
        if (*ctx->p == 'J') {
            ctx->p++;
            while (*ctx->p != '\0' && *ctx->p != 'E') {
                char pack_arg[80];
                if (!it_parse_type(ctx, pack_arg, sizeof(pack_arg), depth + 1)) {
                    return false;
                }
                if (!first) {
                    sb_puts(out, ", ");
                }
                sb_puts(out, pack_arg);
                first = false;
            }
            if (*ctx->p != 'E') {
                return false;
            }
            ctx->p++;
            continue;
        }

        // Non-type literal template argument: L <type> <value> E
        if (*ctx->p == 'L') {
            ctx->p++;
            char lit_ty[48];
            if (!it_parse_type(ctx, lit_ty, sizeof(lit_ty), depth + 1)) {
                return false;
            }
            if (!first) {
                sb_puts(out, ", ");
            }
            if (*ctx->p == 'n') {
                sb_putc(out, '-');
                ctx->p++;
            }
            const char *val_start = ctx->p;
            while (*ctx->p != '\0' && *ctx->p != 'E') {
                ctx->p++;
            }
            if (*ctx->p != 'E') {
                return false;
            }
            if (ctx->p > val_start) {
                sb_putn(out, val_start, static_cast<size_t>(ctx->p - val_start));
            } else {
                sb_putc(out, '0');
            }
            ctx->p++; // consume 'E'
            first = false;
            continue;
        }

        char targ[80];
        if (!it_parse_type(ctx, targ, sizeof(targ), depth + 1)) {
            return false;
        }
        if (!first) {
            sb_puts(out, ", ");
        }
        sb_puts(out, targ);
        first = false;
    }

    if (*ctx->p != 'E') {
        return false;
    }
    ctx->p++; // consume 'E'
    sb_putc(out, '>');
    return true;
}

bool it_parse_substitution(itanium_ctx_t *ctx, char *out, size_t cap, bool *out_is_std_prefix) {
    if (out_is_std_prefix) {
        *out_is_std_prefix = false;
    }
    if (*ctx->p != 'S') {
        return false;
    }
    const char next = ctx->p[1];

    // Built-in standard library abbreviations (do not consume '_')
    const char *std_abbr = nullptr;
    switch (next) {
        case 't':
            std_abbr = "std";
            if (out_is_std_prefix) *out_is_std_prefix = true;
            break;
        case 'a': std_abbr = "std::allocator"; break;
        case 'b': std_abbr = "std::basic_string"; break;
        case 's': std_abbr = "std::string"; break;
        case 'i': std_abbr = "std::istream"; break;
        case 'o': std_abbr = "std::ostream"; break;
        case 'd': std_abbr = "std::iostream"; break;
        default: break;
    }
    if (std_abbr) {
        ctx->p += 2;
        copy_str_safe(out, cap, std_abbr);
        return true;
    }

    // Numbered substitutions: S_ (0), S0_ (1), S1_ (2), ..., SA_ (11), ...
    ctx->p++; // consume 'S'
    if (*ctx->p == '_') {
        ctx->p++;
        if (ctx->sub_count > 0) {
            copy_str_safe(out, cap, ctx->subs[0]);
        } else {
            copy_str_safe(out, cap, "T");
        }
        return true;
    }

    int seq = 0;
    bool has_digit = false;
    while ((*ctx->p >= '0' && *ctx->p <= '9') || (*ctx->p >= 'A' && *ctx->p <= 'Z')) {
        has_digit = true;
        int d = (*ctx->p <= '9') ? (*ctx->p - '0') : (10 + (*ctx->p - 'A'));
        seq = seq * 36 + d;
        if (seq > 1024) {
            return false;
        }
        ctx->p++;
    }
    if (!has_digit || *ctx->p != '_') {
        return false;
    }
    ctx->p++; // consume '_'

    const int idx = seq + 1;
    if (idx >= 0 && idx < ctx->sub_count) {
        copy_str_safe(out, cap, ctx->subs[idx]);
    } else if (ctx->sub_count > 0) {
        copy_str_safe(out, cap, ctx->subs[ctx->sub_count - 1]);
    } else {
        copy_str_safe(out, cap, "T");
    }
    return true;
}

bool it_parse_nested_name(itanium_ctx_t *ctx,
                          str_buf_t     *out_name,
                          bool          *out_is_const,
                          bool          *out_is_volatile,
                          char          *out_ref_qual,
                          bool          *out_func_is_tpl,
                          bool          *out_is_ctor_dtor,
                          int            depth) {
    if (!ctx || *ctx->p != 'N' || depth > DEMANGLE_MAX_DEPTH) {
        return false;
    }
    ctx->p++; // consume 'N'

    bool is_const    = false;
    bool is_volatile = false;
    char ref_qual    = '\0';

    while (*ctx->p == 'K' || *ctx->p == 'V') {
        if (*ctx->p == 'K') is_const = true;
        if (*ctx->p == 'V') is_volatile = true;
        ctx->p++;
    }
    if (*ctx->p == 'R' || *ctx->p == 'O') {
        ref_qual = *ctx->p;
        ctx->p++;
    }

    if (out_is_const)     *out_is_const     = is_const;
    if (out_is_volatile)  *out_is_volatile  = is_volatile;
    if (out_ref_qual)     *out_ref_qual     = ref_qual;
    if (out_func_is_tpl)  *out_func_is_tpl  = false;
    if (out_is_ctor_dtor) *out_is_ctor_dtor = false;

    char last_class[64];
    last_class[0] = '\0';

    int  comp_count       = 0;
    bool last_was_tpl     = false;
    bool is_ctor_or_dtor  = false;

    while (*ctx->p != '\0' && *ctx->p != 'E') {
        bool comp_was_bare_std = false;
        bool comp_was_bare_sub = false;
        last_was_tpl           = false;

        if (*ctx->p == 'I') {
            // Template arguments attached directly to preceding component
            if (comp_count == 0) {
                return false;
            }
            if (!it_parse_template_args(ctx, out_name, depth + 1)) {
                return false;
            }
            last_was_tpl = true;
            if (*ctx->p != 'E') {
                it_add_sub(ctx, out_name->buf);
            }
            continue;
        }

        if (comp_count > 0) {
            sb_puts(out_name, "::");
        }

        if (*ctx->p == 'S') {
            char sub_str[80];
            bool is_std_pfx = false;
            if (!it_parse_substitution(ctx, sub_str, sizeof(sub_str), &is_std_pfx)) {
                return false;
            }
            sb_puts(out_name, sub_str);
            extract_last_scope_token(sub_str, last_class, sizeof(last_class));
            comp_was_bare_std = is_std_pfx;
            comp_was_bare_sub = !is_std_pfx;
        } else if (*ctx->p >= '1' && *ctx->p <= '9') {
            size_t id_len = 0;
            if (!it_parse_decimal_len(&ctx->p, &id_len)) {
                return false;
            }
            sb_putn(out_name, ctx->p, id_len);
            size_t clen = (id_len < sizeof(last_class) - 1) ? id_len : (sizeof(last_class) - 1);
            kmemcpy(last_class, ctx->p, clen);
            last_class[clen] = '\0';
            ctx->p += id_len;
        } else if (*ctx->p == 'C' &&
                   (ctx->p[1] == '1' || ctx->p[1] == '2' || ctx->p[1] == '3' ||
                    (ctx->p[1] == 'I' && (ctx->p[2] == '1' || ctx->p[2] == '2')))) {
            if (last_class[0] == '\0') {
                return false;
            }
            if (ctx->p[1] == 'I') {
                ctx->p += 3;
                // Inheriting constructor CI1<BaseType>
                char dummy_base[64];
                if (!it_parse_type(ctx, dummy_base, sizeof(dummy_base), depth + 1)) {
                    return false;
                }
            } else {
                ctx->p += 2;
            }
            sb_puts(out_name, last_class);
            is_ctor_or_dtor = true;
        } else if (*ctx->p == 'D' &&
                   (ctx->p[1] == '0' || ctx->p[1] == '1' || ctx->p[1] == '2')) {
            if (last_class[0] == '\0') {
                return false;
            }
            ctx->p += 2;
            sb_putc(out_name, '~');
            sb_puts(out_name, last_class);
            is_ctor_or_dtor = true;
        } else if (ctx->p[0] == 'c' && ctx->p[1] == 'v') {
            ctx->p += 2;
            char conv_ty[64];
            if (!it_parse_type(ctx, conv_ty, sizeof(conv_ty), depth + 1)) {
                return false;
            }
            sb_puts(out_name, "operator ");
            sb_puts(out_name, conv_ty);
        } else if (ctx->p[0] == 'U' && ctx->p[1] == 'l') {
            // Lambda closure type: Ul <types...> E [digits] _
            ctx->p += 2;
            while (*ctx->p != '\0' && *ctx->p != 'E') {
                ctx->p++;
            }
            if (*ctx->p == 'E') ctx->p++;
            while (*ctx->p >= '0' && *ctx->p <= '9') ctx->p++;
            if (*ctx->p == '_') ctx->p++;
            sb_puts(out_name, "{lambda}");
            copy_str_safe(last_class, sizeof(last_class), "{lambda}");
        } else {
            const char *op_name = lookup_itanium_op(ctx->p);
            if (!op_name) {
                return false;
            }
            ctx->p += 2;
            sb_puts(out_name, op_name);
        }

        comp_count++;

        // If followed immediately by template args `I...E`, attach them before recording substitution
        if (*ctx->p == 'I') {
            if (!it_parse_template_args(ctx, out_name, depth + 1)) {
                return false;
            }
            last_was_tpl      = true;
            comp_was_bare_std = false;
            comp_was_bare_sub = false;
        }

        if (*ctx->p != 'E' && !comp_was_bare_std && !comp_was_bare_sub) {
            it_add_sub(ctx, out_name->buf);
        }
    }

    if (comp_count == 0 || *ctx->p != 'E') {
        return false;
    }
    ctx->p++; // consume 'E'

    if (out_func_is_tpl)  *out_func_is_tpl  = last_was_tpl;
    if (out_is_ctor_dtor) *out_is_ctor_dtor = is_ctor_or_dtor;
    return true;
}

bool it_parse_type(itanium_ctx_t *ctx, char *out_type, size_t cap, int depth) {
    if (!ctx || !out_type || cap == 0 || depth > DEMANGLE_MAX_DEPTH || *ctx->p == '\0') {
        return false;
    }
    out_type[0] = '\0';

    const char c = *ctx->p;

    // 1. CV-qualifiers: K (const), V (volatile), r (restrict)
    if (c == 'K' || c == 'V' || c == 'r') {
        bool has_const    = false;
        bool has_volatile = false;
        while (*ctx->p == 'K' || *ctx->p == 'V' || *ctx->p == 'r') {
            if (*ctx->p == 'K') has_const = true;
            if (*ctx->p == 'V') has_volatile = true;
            ctx->p++;
        }
        char inner[80];
        if (!it_parse_type(ctx, inner, sizeof(inner), depth + 1)) {
            return false;
        }

        str_buf_t sb;
        sb_init(&sb, out_type, cap);
        const size_t ilen = kstrlen(inner);
        const bool   inner_is_ptr_or_ref =
            (ilen > 0 && (inner[ilen - 1] == '*' || inner[ilen - 1] == '&'));

        if (inner_is_ptr_or_ref) {
            sb_puts(&sb, inner);
            if (has_const)    sb_puts(&sb, " const");
            if (has_volatile) sb_puts(&sb, " volatile");
        } else {
            if (has_const)    sb_puts(&sb, "const ");
            if (has_volatile) sb_puts(&sb, "volatile ");
            sb_puts(&sb, inner);
        }
        it_add_sub(ctx, out_type);
        return true;
    }

    // 2. Pointer (P), Lvalue Reference (R), Rvalue Reference (O)
    if (c == 'P' || c == 'R' || c == 'O') {
        ctx->p++;
        char inner[80];
        if (!it_parse_type(ctx, inner, sizeof(inner), depth + 1)) {
            return false;
        }
        str_buf_t sb;
        sb_init(&sb, out_type, cap);
        sb_puts(&sb, inner);
        if (c == 'P') {
            sb_putc(&sb, '*');
        } else if (c == 'R') {
            sb_putc(&sb, '&');
        } else {
            sb_puts(&sb, "&&");
        }
        it_add_sub(ctx, out_type);
        return true;
    }

    // 3. Array type: A <dimension_or_expr> _ <elem_type>
    if (c == 'A') {
        ctx->p++;
        char dim_buf[24];
        size_t di = 0;
        while (*ctx->p != '\0' && *ctx->p != '_') {
            if (di + 1 < sizeof(dim_buf)) {
                dim_buf[di++] = *ctx->p;
            }
            ctx->p++;
        }
        dim_buf[di] = '\0';
        if (*ctx->p != '_') {
            return false;
        }
        ctx->p++;
        char elem[64];
        if (!it_parse_type(ctx, elem, sizeof(elem), depth + 1)) {
            return false;
        }
        str_buf_t sb;
        sb_init(&sb, out_type, cap);
        sb_puts(&sb, elem);
        sb_putc(&sb, '[');
        sb_puts(&sb, dim_buf);
        sb_putc(&sb, ']');
        it_add_sub(ctx, out_type);
        return true;
    }

    // 4. Function type: F <ret_type> <arg_types...> E
    if (c == 'F') {
        ctx->p++;
        char ret_ty[48];
        if (!it_parse_type(ctx, ret_ty, sizeof(ret_ty), depth + 1)) {
            return false;
        }
        str_buf_t sb;
        sb_init(&sb, out_type, cap);
        sb_puts(&sb, ret_ty);
        sb_putc(&sb, '(');
        if (*ctx->p == 'v' && ctx->p[1] == 'E') {
            ctx->p++;
        } else {
            bool first = true;
            while (*ctx->p != '\0' && *ctx->p != 'E') {
                char arg_ty[48];
                if (!it_parse_type(ctx, arg_ty, sizeof(arg_ty), depth + 1)) {
                    return false;
                }
                if (!first) sb_puts(&sb, ", ");
                sb_puts(&sb, arg_ty);
                first = false;
            }
        }
        if (*ctx->p != 'E') {
            return false;
        }
        ctx->p++;
        sb_putc(&sb, ')');
        it_add_sub(ctx, out_type);
        return true;
    }

    // 5. Template parameter reference: T_ (T0), T0_ (T1), ...
    if (c == 'T') {
        ctx->p++;
        int t_idx = 0;
        if (*ctx->p != '_') {
            while (*ctx->p >= '0' && *ctx->p <= '9') {
                t_idx = t_idx * 10 + (*ctx->p - '0') + 1;
                ctx->p++;
            }
        }
        if (*ctx->p != '_') {
            return false;
        }
        ctx->p++;
        ksnprintf(out_type, cap, "T%d", t_idx);
        if (*ctx->p == 'I') {
            const size_t cur_len = kstrlen(out_type);
            str_buf_t sb = { out_type, cap, cur_len };
            if (!it_parse_template_args(ctx, &sb, depth + 1)) {
                return false;
            }
        }
        it_add_sub(ctx, out_type);
        return true;
    }

    // 6. Substitution or std:: abbreviation: S...
    if (c == 'S') {
        bool is_std_pfx = false;
        if (!it_parse_substitution(ctx, out_type, cap, &is_std_pfx)) {
            return false;
        }
        const size_t cur_len = kstrlen(out_type);
        str_buf_t sb = { out_type, cap, cur_len };
        bool added_more = false;

        // `St` inside a type means `std::<unqualified-name>` (e.g. `St6vectorIi...E`)
        if (is_std_pfx) {
            if (*ctx->p >= '1' && *ctx->p <= '9') {
                size_t len = 0;
                if (!it_parse_decimal_len(&ctx->p, &len)) {
                    return false;
                }
                sb_puts(&sb, "::");
                sb_putn(&sb, ctx->p, len);
                ctx->p += len;
                added_more = true;
            }
        }
        if (*ctx->p == 'I') {
            if (added_more) {
                it_add_sub(ctx, out_type);
            }
            if (!it_parse_template_args(ctx, &sb, depth + 1)) {
                return false;
            }
            added_more = true;
        }
        if (added_more) {
            it_add_sub(ctx, out_type);
        }
        return true;
    }

    // 7. Nested user type: N ... E
    if (c == 'N') {
        str_buf_t sb;
        sb_init(&sb, out_type, cap);
        if (!it_parse_nested_name(ctx, &sb, nullptr, nullptr, nullptr, nullptr, nullptr, depth + 1)) {
            return false;
        }
        it_add_sub(ctx, out_type);
        return true;
    }

    // 8. Length-prefixed user class/struct/enum type: <decimal_len><Class>[I...E]
    if (c >= '1' && c <= '9') {
        size_t len = 0;
        if (!it_parse_decimal_len(&ctx->p, &len)) {
            return false;
        }
        str_buf_t sb;
        sb_init(&sb, out_type, cap);
        sb_putn(&sb, ctx->p, len);
        ctx->p += len;
        it_add_sub(ctx, out_type);
        if (*ctx->p == 'I') {
            if (!it_parse_template_args(ctx, &sb, depth + 1)) {
                return false;
            }
            it_add_sub(ctx, out_type);
        }
        return true;
    }

    // 9. Two-character extended builtin types: D[s|i|u|n|a|d|e|f]
    if (c == 'D') {
        const char d2 = ctx->p[1];
        const char *ext_ty = nullptr;
        switch (d2) {
            case 's': ext_ty = "char16_t"; break;
            case 'i': ext_ty = "char32_t"; break;
            case 'u': ext_ty = "char8_t"; break;
            case 'n': ext_ty = "std::nullptr_t"; break;
            case 'a': ext_ty = "auto"; break;
            default: break;
        }
        if (ext_ty) {
            ctx->p += 2;
            copy_str_safe(out_type, cap, ext_ty);
            return true;
        }
        return false;
    }

    // 10. Single-character Itanium builtin types
    const char *builtin = nullptr;
    switch (c) {
        case 'v': builtin = "void"; break;
        case 'w': builtin = "wchar_t"; break;
        case 'b': builtin = "bool"; break;
        case 'c': builtin = "char"; break;
        case 'a': builtin = "signed char"; break;
        case 'h': builtin = "unsigned char"; break;
        case 's': builtin = "short"; break;
        case 't': builtin = "unsigned short"; break;
        case 'i': builtin = "int"; break;
        case 'j': builtin = "unsigned int"; break;
        case 'l': builtin = "long"; break;
        case 'm': builtin = "unsigned long"; break;
        case 'x': builtin = "long long"; break;
        case 'y': builtin = "unsigned long long"; break;
        case 'n': builtin = "__int128"; break;
        case 'o': builtin = "unsigned __int128"; break;
        case 'f': builtin = "float"; break;
        case 'd': builtin = "double"; break;
        case 'e': builtin = "long double"; break;
        case 'z': builtin = "..."; break;
        default: break;
    }

    if (builtin) {
        ctx->p++;
        copy_str_safe(out_type, cap, builtin);
        return true;
    }

    return false;
}

bool it_parse_param_list(itanium_ctx_t *ctx, str_buf_t *out, char stop_char) {
    sb_putc(out, '(');
    if (*ctx->p == 'v' && (ctx->p[1] == stop_char || is_mangled_end_char(ctx->p[1]))) {
        ctx->p++;
        sb_putc(out, ')');
        return true;
    }

    bool first = true;
    int  guard = 0;
    while (*ctx->p != stop_char && !is_mangled_end_char(*ctx->p)) {
        if (++guard > 32) {
            return false;
        }
        char arg_ty[88];
        if (!it_parse_type(ctx, arg_ty, sizeof(arg_ty), 0)) {
            return false;
        }
        if (!first) {
            sb_puts(out, ", ");
        }
        sb_puts(out, arg_ty);
        first = false;
    }
    sb_putc(out, ')');
    return true;
}

bool it_parse_encoding(itanium_ctx_t *ctx, str_buf_t *out, char stop_char, bool name_only, int depth) {
    if (!ctx || depth > DEMANGLE_MAX_DEPTH || *ctx->p == '\0') {
        return false;
    }

    // 1. Special tables, RTTI descriptors, guard variables, and thunks
    if (ctx->p[0] == 'T') {
        const char t2 = ctx->p[1];
        const char *pfx = nullptr;
        if (t2 == 'V')      pfx = "vtable for ";
        else if (t2 == 'I') pfx = "typeinfo for ";
        else if (t2 == 'S') pfx = "typeinfo name for ";
        else if (t2 == 'T') pfx = "VTT for ";

        if (pfx) {
            ctx->p += 2;
            char ty_name[160];
            if (!it_parse_type(ctx, ty_name, sizeof(ty_name), depth + 1)) {
                return false;
            }
            sb_puts(out, pfx);
            sb_puts(out, ty_name);
            return true;
        }

        // Non-virtual / virtual thunk: Th[n]<off>_<enc> or Tv<off>_<vcall>_<enc>
        if (t2 == 'h' || t2 == 'v') {
            ctx->p += 2;
            int underscores_needed = (t2 == 'v') ? 2 : 1;
            while (*ctx->p != '\0' && underscores_needed > 0) {
                if (*ctx->p == '_') {
                    --underscores_needed;
                }
                ctx->p++;
            }
            if (underscores_needed != 0 || *ctx->p == '\0') {
                return false;
            }
            sb_puts(out, (t2 == 'v') ? "virtual thunk to " : "non-virtual thunk to ");
            return it_parse_encoding(ctx, out, stop_char, name_only, depth + 1);
        }
    }

    if (ctx->p[0] == 'G' && ctx->p[1] == 'V') {
        ctx->p += 2;
        sb_puts(out, "guard variable for ");
        if (*ctx->p == 'N') {
            return it_parse_nested_name(ctx, out, nullptr, nullptr, nullptr, nullptr, nullptr, depth + 1);
        }
        char gv_ty[128];
        if (!it_parse_type(ctx, gv_ty, sizeof(gv_ty), depth + 1)) {
            return false;
        }
        sb_puts(out, gv_ty);
        return true;
    }

    // 2. Function-local static / entity: Z <enclosing_func_encoding> E <entity_name> [_<disc>]
    if (ctx->p[0] == 'Z') {
        ctx->p++; // consume 'Z'
        char enc_storage[128];
        str_buf_t enc_sb;
        sb_init(&enc_sb, enc_storage, sizeof(enc_storage));
        if (!it_parse_encoding(ctx, &enc_sb, 'E', true, depth + 1)) {
            return false;
        }
        if (*ctx->p != 'E') {
            return false;
        }
        ctx->p++; // consume 'E'

        sb_puts(out, enc_storage);
        sb_puts(out, "::");
        if (*ctx->p == 's') {
            ctx->p++;
            sb_puts(out, "string literal");
        } else {
            if (!it_parse_encoding(ctx, out, stop_char, name_only, depth + 1)) {
                return false;
            }
        }
        if (*ctx->p == '_') {
            ctx->p++;
            while (*ctx->p >= '0' && *ctx->p <= '9') {
                ctx->p++;
            }
        }
        return true;
    }

    // 3. Nested function / method / static member: N [V][K][R|O] <comp>+ E [args...]
    if (ctx->p[0] == 'N') {
        bool is_const     = false;
        bool is_volatile  = false;
        char ref_qual     = '\0';
        bool func_is_tpl  = false;
        bool is_ctor_dtor = false;

        char name_storage[160];
        str_buf_t name_sb;
        sb_init(&name_sb, name_storage, sizeof(name_storage));

        if (!it_parse_nested_name(ctx,
                                  &name_sb,
                                  &is_const,
                                  &is_volatile,
                                  &ref_qual,
                                  &func_is_tpl,
                                  &is_ctor_dtor,
                                  depth + 1)) {
            return false;
        }

        // Check if parameter types follow `E`
        if (*ctx->p == stop_char || is_mangled_end_char(*ctx->p)) {
            sb_puts(out, name_storage);
            return true;
        }

        if (func_is_tpl && !is_ctor_dtor) {
            char ret_ty[64];
            if (!it_parse_type(ctx, ret_ty, sizeof(ret_ty), depth + 1)) {
                return false;
            }
            if (!name_only) {
                sb_puts(out, ret_ty);
                sb_putc(out, ' ');
            }
        }

        sb_puts(out, name_storage);

        if (name_only) {
            // Skip remaining parameter tokens up to `stop_char`
            while (*ctx->p != '\0' && *ctx->p != stop_char) {
                char dummy[64];
                if (!it_parse_type(ctx, dummy, sizeof(dummy), depth + 1)) {
                    break;
                }
            }
            return true;
        }

        if (!it_parse_param_list(ctx, out, stop_char)) {
            return false;
        }
        if (is_volatile)   sb_puts(out, " volatile");
        if (is_const)      sb_puts(out, " const");
        if (ref_qual == 'R') sb_puts(out, " &");
        if (ref_qual == 'O') sb_puts(out, " &&");
        return true;
    }

    // 4. Unscoped top-level function, std:: helper, or global operator (_ZdlPv, _Znwm, _Z3fooi, _ZSt9terminatev)
    char base_storage[128];
    str_buf_t base_sb;
    sb_init(&base_sb, base_storage, sizeof(base_storage));
    bool func_is_tpl = false;

    if (ctx->p[0] == 'S' && ctx->p[1] == 't') {
        ctx->p += 2;
        sb_puts(&base_sb, "std::");
    }

    if (*ctx->p >= '1' && *ctx->p <= '9') {
        size_t len = 0;
        if (!it_parse_decimal_len(&ctx->p, &len)) {
            return false;
        }
        sb_putn(&base_sb, ctx->p, len);
        ctx->p += len;
    } else {
        const char *op_name = lookup_itanium_op(ctx->p);
        if (!op_name) {
            return false;
        }
        ctx->p += 2;
        sb_puts(&base_sb, op_name);
    }

    if (*ctx->p == 'I') {
        it_add_sub(ctx, base_storage);
        if (!it_parse_template_args(ctx, &base_sb, depth + 1)) {
            return false;
        }
        func_is_tpl = true;
    }

    if (*ctx->p == stop_char || is_mangled_end_char(*ctx->p)) {
        sb_puts(out, base_storage);
        return true;
    }

    if (func_is_tpl) {
        char ret_ty[64];
        if (!it_parse_type(ctx, ret_ty, sizeof(ret_ty), depth + 1)) {
            return false;
        }
        if (!name_only) {
            sb_puts(out, ret_ty);
            sb_putc(out, ' ');
        }
    }

    sb_puts(out, base_storage);
    if (name_only) {
        while (*ctx->p != '\0' && *ctx->p != stop_char) {
            char dummy[64];
            if (!it_parse_type(ctx, dummy, sizeof(dummy), depth + 1)) {
                break;
            }
        }
        return true;
    }

    return it_parse_param_list(ctx, out, stop_char);
}

bool demangle_itanium_symbol(const char *mangled, char *out_buf, size_t out_cap) {
    const char *p = mangled;
    if (p[0] == '_' && p[1] == '_' && p[2] == 'Z') {
        ++p; // Darwin/Mach-O leading underscore compatibility
    }
    if (p[0] != '_' || p[1] != 'Z' || p[2] == '\0') {
        return false;
    }

    kmemset(&s_it_ctx, 0, sizeof(s_it_ctx));
    s_it_ctx.p = p + 2;

    char work[DEMANGLE_WORK_CAP];
    str_buf_t sb;
    sb_init(&sb, work, sizeof(work));

    if (!it_parse_encoding(&s_it_ctx, &sb, '\0', false, 0)) {
        return false;
    }
    if (!is_mangled_end_char(*s_it_ctx.p) || sb.len == 0) {
        return false;
    }

    copy_str_safe(out_buf, out_cap, work);
    return true;
}

// ============================================================================
// Part 1B: Microsoft Visual C++ (?name@Class@@...) Basic Demangler
// ============================================================================

constexpr int    MSVC_MAX_SCOPES = 8;
constexpr size_t MSVC_SCOPE_CAP  = 48;

bool msvc_read_token_until_at(const char **pp, char *out_tok, size_t cap) {
    const char *p = *pp;
    if (!p || *p == '\0' || *p == '@') {
        return false;
    }
    size_t i = 0;
    while (*p != '\0' && *p != '@') {
        if (i + 1 < cap) {
            out_tok[i++] = *p;
        }
        ++p;
    }
    if (*p != '@') {
        return false;
    }
    out_tok[i] = '\0';
    *pp = p + 1; // consume '@'
    return (i > 0);
}

int msvc_read_scope_chain(const char **pp, char scopes[MSVC_MAX_SCOPES][MSVC_SCOPE_CAP]) {
    int count = 0;
    while (**pp != '\0' && **pp != '@') {
        if (**pp >= '0' && **pp <= '9') {
            int back_idx = **pp - '0';
            (*pp)++;
            if (count < MSVC_MAX_SCOPES && back_idx < count) {
                copy_str_safe(scopes[count], MSVC_SCOPE_CAP, scopes[back_idx]);
                ++count;
            }
            continue;
        }
        char tok[MSVC_SCOPE_CAP];
        if (!msvc_read_token_until_at(pp, tok, sizeof(tok))) {
            return -1;
        }
        if (count < MSVC_MAX_SCOPES) {
            copy_str_safe(scopes[count], MSVC_SCOPE_CAP, tok);
            ++count;
        }
    }
    if (**pp == '@') {
        (*pp)++; // consume terminating '@' of scope list (`@@`)
    }
    return count;
}

void msvc_format_reversed_scopes(str_buf_t *sb,
                                 const char scopes[MSVC_MAX_SCOPES][MSVC_SCOPE_CAP],
                                 int count) {
    for (int i = count - 1; i >= 0; --i) {
        if (i != count - 1) {
            sb_puts(sb, "::");
        }
        sb_puts(sb, scopes[i]);
    }
}

bool msvc_parse_type(const char **pp,
                     char *out_ty,
                     size_t cap,
                     const char known_names[MSVC_MAX_SCOPES + 2][MSVC_SCOPE_CAP],
                     int known_count,
                     int depth) {
    if (!pp || !*pp || **pp == '\0' || depth > 8) {
        return false;
    }
    const char *p = *pp;
    const char  c = *p++;

    // Pointer (P/Q), Reference (A), Rvalue-ref ($$Q)
    if (c == 'P' || c == 'Q' || c == 'A') {
        if (*p == 'E') {
            ++p; // skip __ptr64 modifier on x64
        }
        bool is_const    = false;
        bool is_volatile = false;
        if (*p >= 'A' && *p <= 'D') {
            const char cv = *p++;
            if (cv == 'B' || cv == 'D') is_const = true;
            if (cv == 'C' || cv == 'D') is_volatile = true;
        }
        char inner[64];
        if (!msvc_parse_type(&p, inner, sizeof(inner), known_names, known_count, depth + 1)) {
            return false;
        }
        str_buf_t sb;
        sb_init(&sb, out_ty, cap);
        const size_t ilen = kstrlen(inner);
        const bool   inner_ptr = (ilen > 0 && (inner[ilen - 1] == '*' || inner[ilen - 1] == '&'));
        if (inner_ptr) {
            sb_puts(&sb, inner);
            if (is_const)    sb_puts(&sb, " const");
            if (is_volatile) sb_puts(&sb, " volatile");
        } else {
            if (is_const)    sb_puts(&sb, "const ");
            if (is_volatile) sb_puts(&sb, "volatile ");
            sb_puts(&sb, inner);
        }
        sb_putc(&sb, (c == 'A') ? '&' : '*');
        *pp = p;
        return true;
    }

    // Optional `?A` / `?B` cv-prefix before value types
    if (c == '?') {
        bool is_const = false;
        if (*p == 'B' || *p == 'D') is_const = true;
        if (*p >= 'A' && *p <= 'D') ++p;
        char inner[64];
        if (!msvc_parse_type(&p, inner, sizeof(inner), known_names, known_count, depth + 1)) {
            return false;
        }
        str_buf_t sb;
        sb_init(&sb, out_ty, cap);
        if (is_const) sb_puts(&sb, "const ");
        sb_puts(&sb, inner);
        *pp = p;
        return true;
    }

    // Struct / Class / Union / Enum: U / V / T / W4 <Name>@<Scopes>@
    if (c == 'U' || c == 'V' || c == 'T' || c == 'W') {
        if (c == 'W' && *p == '4') {
            ++p;
        }
        char tscopes[MSVC_MAX_SCOPES][MSVC_SCOPE_CAP];
        int sc = 0;
        if (*p >= '0' && *p <= '9') {
            int back = *p - '0';
            ++p;
            if (back < known_count) {
                copy_str_safe(tscopes[sc++], MSVC_SCOPE_CAP, known_names[back]);
            }
            while (*p != '\0' && *p != '@') {
                if (*p >= '0' && *p <= '9') {
                    int b2 = *p - '0';
                    ++p;
                    if (b2 < known_count && sc < MSVC_MAX_SCOPES) {
                        copy_str_safe(tscopes[sc++], MSVC_SCOPE_CAP, known_names[b2]);
                    }
                } else {
                    char tok[MSVC_SCOPE_CAP];
                    if (!msvc_read_token_until_at(&p, tok, sizeof(tok))) break;
                    if (sc < MSVC_MAX_SCOPES) copy_str_safe(tscopes[sc++], MSVC_SCOPE_CAP, tok);
                }
            }
            if (*p == '@') ++p;
        } else {
            sc = msvc_read_scope_chain(&p, tscopes);
        }
        if (sc <= 0) {
            return false;
        }
        str_buf_t sb;
        sb_init(&sb, out_ty, cap);
        msvc_format_reversed_scopes(&sb, tscopes, sc);
        *pp = p;
        return true;
    }

    // Extended `_` primitives
    if (c == '_') {
        const char u2 = *p++;
        const char *ext = nullptr;
        switch (u2) {
            case 'N': ext = "bool"; break;
            case 'J': ext = "long long"; break;
            case 'K': ext = "unsigned long long"; break;
            case 'W': ext = "wchar_t"; break;
            default: break;
        }
        if (!ext) return false;
        copy_str_safe(out_ty, cap, ext);
        *pp = p;
        return true;
    }

    const char *prim = nullptr;
    switch (c) {
        case 'X': prim = "void"; break;
        case 'C': prim = "signed char"; break;
        case 'D': prim = "char"; break;
        case 'E': prim = "unsigned char"; break;
        case 'F': prim = "short"; break;
        case 'G': prim = "unsigned short"; break;
        case 'H': prim = "int"; break;
        case 'I': prim = "unsigned int"; break;
        case 'J': prim = "long"; break;
        case 'K': prim = "unsigned long"; break;
        case 'M': prim = "float"; break;
        case 'N': prim = "double"; break;
        case 'Z': prim = "..."; break;
        default: break;
    }
    if (prim) {
        copy_str_safe(out_ty, cap, prim);
        *pp = p;
        return true;
    }
    return false;
}

bool demangle_msvc_symbol(const char *mangled, char *out_buf, size_t out_cap) {
    if (!mangled || mangled[0] != '?' || kstrchr(mangled + 1, '@') == nullptr) {
        return false;
    }

    const char *p = mangled + 1;
    char work[DEMANGLE_WORK_CAP];
    str_buf_t sb;
    sb_init(&sb, work, sizeof(work));

    // Special RTTI Type Descriptor: ??_R0?AVClass@@@8
    if (kstrncmp(p, "?_R0?A", 6) == 0 && (p[6] == 'V' || p[6] == 'U')) {
        p += 7;
        char scopes[MSVC_MAX_SCOPES][MSVC_SCOPE_CAP];
        int sc = msvc_read_scope_chain(&p, scopes);
        if (sc <= 0) return false;
        sb_puts(&sb, "typeinfo for ");
        msvc_format_reversed_scopes(&sb, scopes, sc);
        copy_str_safe(out_buf, out_cap, work);
        return true;
    }

    bool        is_ctor      = false;
    bool        is_dtor      = false;
    bool        is_vftable   = false;
    const char *special_name = nullptr;
    char        member_name[MSVC_SCOPE_CAP];
    member_name[0] = '\0';

    if (*p == '?') {
        ++p; // `??...` operator / ctor / dtor / special table
        if (*p == '_') {
            ++p;
            switch (*p++) {
                case '7': is_vftable   = true; break;
                case 'G':
                case 'E': is_dtor      = true; break;
                case 'U': special_name = "operator new[]"; break;
                case 'V': special_name = "operator delete[]"; break;
                default:  special_name = "operator_special"; break;
            }
        } else {
            switch (*p++) {
                case '0': is_ctor      = true; break;
                case '1': is_dtor      = true; break;
                case '2': special_name = "operator new"; break;
                case '3': special_name = "operator delete"; break;
                case '4': special_name = "operator="; break;
                case '6': special_name = "operator<<"; break;
                case '5': special_name = "operator>>"; break;
                case '8': special_name = "operator=="; break;
                case '9': special_name = "operator!="; break;
                case 'A': special_name = "operator[]"; break;
                case 'C': special_name = "operator->"; break;
                case 'D': special_name = "operator*"; break;
                case 'E': special_name = "operator++"; break;
                case 'F': special_name = "operator--"; break;
                case 'G': special_name = "operator-"; break;
                case 'H': special_name = "operator+"; break;
                case 'R': special_name = "operator()"; break;
                default:  return false;
            }
        }
    } else {
        if (!msvc_read_token_until_at(&p, member_name, sizeof(member_name))) {
            return false;
        }
    }

    char scopes[MSVC_MAX_SCOPES][MSVC_SCOPE_CAP];
    const int scope_count = msvc_read_scope_chain(&p, scopes);
    if (scope_count < 0) {
        return false;
    }

    if (is_vftable) {
        if (scope_count == 0) return false;
        sb_puts(&sb, "vtable for ");
        msvc_format_reversed_scopes(&sb, scopes, scope_count);
        copy_str_safe(out_buf, out_cap, work);
        return true;
    }

    if ((is_ctor || is_dtor) && scope_count == 0) {
        return false;
    }

    if (scope_count > 0) {
        msvc_format_reversed_scopes(&sb, scopes, scope_count);
        sb_puts(&sb, "::");
    }

    if (is_ctor) {
        sb_puts(&sb, scopes[0]);
    } else if (is_dtor) {
        sb_putc(&sb, '~');
        sb_puts(&sb, scopes[0]);
    } else if (special_name) {
        sb_puts(&sb, special_name);
    } else {
        sb_puts(&sb, member_name);
    }

    // Build back-reference name table for parameter class decoding
    char known_names[MSVC_MAX_SCOPES + 2][MSVC_SCOPE_CAP];
    int  known_count = 0;
    if (member_name[0] != '\0') {
        copy_str_safe(known_names[known_count++], MSVC_SCOPE_CAP, member_name);
    }
    for (int i = 0; i < scope_count && known_count < MSVC_MAX_SCOPES + 2; ++i) {
        copy_str_safe(known_names[known_count++], MSVC_SCOPE_CAP, scopes[i]);
    }

    // Attempt optional MSVC signature & cv-qualifier decoding after `@@`
    bool is_const_method = false;
    bool parsed_params   = false;
    char param_storage[128];
    str_buf_t param_sb;
    sb_init(&param_sb, param_storage, sizeof(param_storage));

    if (*p != '\0') {
        const char *sp = p;
        const char access = *sp++;
        bool is_non_static_member = false;
        bool sig_ok = true;

        if (access == 'Y') {
            // Free / global function: Y <calling_conv>
            if (*sp != '\0') ++sp;
        } else if (access == 'S' || access == 'K' || access == 'C') {
            // Static member function: <access> <calling_conv>
            if (*sp != '\0') ++sp;
        } else if ((access >= 'A' && access <= 'V') && access != 'P') {
            // Instance / virtual member function
            is_non_static_member = true;
            if (*sp == 'E') ++sp; // __ptr64
            if (*sp >= 'A' && *sp <= 'D') {
                if (*sp == 'B' || *sp == 'D') is_const_method = true;
                ++sp;
            } else {
                sig_ok = false;
            }
            if (sig_ok && *sp != '\0') {
                ++sp; // calling convention (A = __cdecl, G = __stdcall, etc.)
            }
        } else {
            sig_ok = false;
        }

        // Return type: `@` for ctors/dtors, otherwise a single MSVC type
        if (sig_ok) {
            if (*sp == '@') {
                ++sp;
            } else {
                char ret_dummy[64];
                if (!msvc_parse_type(&sp, ret_dummy, sizeof(ret_dummy), known_names, known_count, 0)) {
                    sig_ok = false;
                }
            }
        }

        if (sig_ok && *sp != '\0') {
            if (*sp == 'X') {
                // `X` directly encodes `(void)` -> empty parameter list `()`
                ++sp;
                parsed_params = true;
            } else {
                bool first = true;
                int  pguard = 0;
                while (*sp != '\0' && *sp != '@' && *sp != 'Z') {
                    if (++pguard > 16) {
                        sig_ok = false;
                        break;
                    }
                    char pty[64];
                    if (!msvc_parse_type(&sp, pty, sizeof(pty), known_names, known_count, 0)) {
                        sig_ok = false;
                        break;
                    }
                    if (!first) sb_puts(&param_sb, ", ");
                    sb_puts(&param_sb, pty);
                    first = false;
                }
                if (sig_ok) {
                    parsed_params = true;
                }
            }
        }
        (void)is_non_static_member;
    }

    sb_putc(&sb, '(');
    if (parsed_params) {
        sb_puts(&sb, param_storage);
    }
    sb_putc(&sb, ')');
    if (is_const_method) {
        sb_puts(&sb, " const");
    }

    copy_str_safe(out_buf, out_cap, work);
    return true;
}

// ============================================================================
// Part 2: Target Section, RTTI (_ZTI/_ZTS) & VTable Discovery Helpers
// ============================================================================

bool is_exec_vaddr(uint64_t vaddr) {
    if (!g_target.loaded || vaddr == 0) {
        return false;
    }
    bool has_exec_sections = false;
    for (int i = 0; i < g_target.section_count; ++i) {
        const re_section_t &sec = g_target.sections[i];
        if ((sec.sh_flags & ELF_SHF_EXECINSTR_BIT) && sec.size > 0) {
            has_exec_sections = true;
            if (vaddr >= sec.vaddr && vaddr < sec.vaddr + sec.size) {
                return true;
            }
        }
    }
    if (!has_exec_sections) {
        for (int i = 0; i < g_target.segment_count; ++i) {
            const re_segment_t &seg = g_target.segments[i];
            if (seg.p_type == ELF_PT_LOAD_VAL &&
                (seg.p_flags & ELF_PF_X_VAL) &&
                seg.memsz > 0 &&
                vaddr >= seg.vaddr && vaddr < seg.vaddr + seg.memsz) {
                return true;
            }
        }
    }
    return false;
}

bool is_non_exec_mapped_vaddr(uint64_t vaddr) {
    if (!g_target.loaded || vaddr == 0 || is_exec_vaddr(vaddr)) {
        return false;
    }
    for (int i = 0; i < g_target.section_count; ++i) {
        const re_section_t &sec = g_target.sections[i];
        if ((sec.sh_flags & ELF_SHF_ALLOC_BIT) &&
            (sec.sh_flags & ELF_SHF_EXECINSTR_BIT) == 0 &&
            sec.size > 0 &&
            vaddr >= sec.vaddr && vaddr < sec.vaddr + sec.size) {
            return true;
        }
    }
    uint8_t probe = 0;
    return re_read_vmem(vaddr, &probe, 1);
}

bool is_scannable_vtable_data_section(const re_section_t &sec) {
    if (sec.size < 24ULL) return false;
    if ((sec.sh_flags & ELF_SHF_ALLOC_BIT) == 0) return false;
    if ((sec.sh_flags & ELF_SHF_EXECINSTR_BIT) != 0) return false;
    if (sec.sh_type == ELF_SHT_NOBITS_VAL) return false;

    // Exclude unwind, note, GOT/PLT, and ctor/dtor pointer array sections
    if (kstrncmp(sec.name, ".eh_frame", 9) == 0 ||
        kstrncmp(sec.name, ".gcc_except", 11) == 0 ||
        kstrncmp(sec.name, ".note", 5) == 0 ||
        kstrncmp(sec.name, ".got", 4) == 0 ||
        kstrncmp(sec.name, ".plt", 4) == 0 ||
        kstrncmp(sec.name, ".init_array", 11) == 0 ||
        kstrncmp(sec.name, ".fini_array", 11) == 0 ||
        kstrncmp(sec.name, ".ctors", 6) == 0 ||
        kstrncmp(sec.name, ".dtors", 6) == 0 ||
        kstrncmp(sec.name, ".dynamic", 8) == 0 ||
        kstrncmp(sec.name, ".dynsym", 7) == 0 ||
        kstrncmp(sec.name, ".dynstr", 7) == 0 ||
        kstrncmp(sec.name, ".rela", 5) == 0 ||
        kstrncmp(sec.name, ".gnu", 4) == 0 ||
        kstrncmp(sec.name, ".idata", 6) == 0 ||
        kstrncmp(sec.name, ".pdata", 6) == 0 ||
        kstrncmp(sec.name, ".xdata", 6) == 0) {
        return false;
    }
    return true;
}

bool has_exact_symbol_in_table(uint64_t vaddr) {
    for (int i = 0; i < g_target.symbol_count; ++i) {
        if (g_target.symbols[i].vaddr == vaddr) {
            return true;
        }
        if (g_target.symbols[i].vaddr > vaddr) {
            break;
        }
    }
    return false;
}

bool is_known_function_entry(uint64_t vaddr) {
    for (int i = 0; i < g_target.function_count; ++i) {
        if (g_target.functions[i].start_addr == vaddr) {
            return true;
        }
    }
    return has_exact_symbol_in_table(vaddr);
}

bool is_abi_internal_class_name(const char *cls_name) {
    if (!cls_name || cls_name[0] == '\0') {
        return true;
    }
    if (kstrncmp(cls_name, "__cxxabiv1::", 12) == 0 ||
        kstrncmp(cls_name, "10__cxxabiv1", 12) == 0 ||
        kstrcmp(cls_name, "std::type_info") == 0 ||
        kstrcmp(cls_name, "__class_type_info") == 0 ||
        kstrcmp(cls_name, "__si_class_type_info") == 0 ||
        kstrcmp(cls_name, "__vmi_class_type_info") == 0) {
        return true;
    }
    return false;
}

bool read_target_ascii_zstr(uint64_t vaddr, char *out_str, size_t cap) {
    if (!out_str || cap < 2 || !is_non_exec_mapped_vaddr(vaddr)) {
        return false;
    }
    size_t i = 0;
    while (i + 1 < cap) {
        uint8_t ch = 0;
        if (!re_read_vmem(vaddr + i, &ch, 1)) {
            return false;
        }
        if (ch == 0U) {
            out_str[i] = '\0';
            return (i >= 2);
        }
        if (ch < 0x20U || ch > 0x7EU) {
            return false;
        }
        out_str[i++] = static_cast<char>(ch);
    }
    out_str[cap - 1] = '\0';
    return false;
}

// Parse & validate an Itanium `_ZTS` typeinfo name string (e.g. "17ZenithVaultCipher" or "N3app3FooE")
bool parse_zts_class_name(const char *zts_raw, char *out_name, size_t out_cap) {
    if (!zts_raw || !out_name || out_cap < 2) {
        return false;
    }
    out_name[0] = '\0';

    // Anonymous namespace marker `*N...` in GCC local RTTI
    const char *s = (zts_raw[0] == '*') ? (zts_raw + 1) : zts_raw;
    const size_t slen = kstrlen(s);
    if (slen < 2 || slen > 96) {
        return false;
    }
    for (size_t i = 0; i < slen; ++i) {
        if (!is_ident_char(s[i])) {
            return false;
        }
    }

    // Standard single-scope length-prefixed class name: "<len><ClassName>" (or template "<len><Class>I...E")
    if (s[0] >= '1' && s[0] <= '9') {
        const char *p   = s;
        size_t      len = 0;
        while (*p >= '0' && *p <= '9') {
            len = len * 10U + static_cast<size_t>(*p - '0');
            if (len > 96U) return false;
            ++p;
        }
        const size_t rem = kstrlen(p);
        if (len == 0 || rem < len) {
            return false;
        }
        const char first_id = p[0];
        if (!((first_id >= 'A' && first_id <= 'Z') ||
              (first_id >= 'a' && first_id <= 'z') ||
              first_id == '_')) {
            return false;
        }

        if (rem == len) {
            copy_str_safe(out_name, out_cap, p);
            return true;
        }
        if (p[len] == 'I' && s[slen - 1] == 'E') {
            char synth[112];
            ksnprintf(synth, sizeof(synth), "_ZTS%s", s);
            char dem[160];
            if (re_cpp_demangle(synth, dem, sizeof(dem)) &&
                kstrncmp(dem, "typeinfo name for ", 18) == 0) {
                copy_str_safe(out_name, out_cap, dem + 18);
                return true;
            }
        }
        return false;
    }

    // Namespaced / nested class `_ZTS`: "N<len><ns><len><Class>E"
    if (s[0] == 'N' && s[slen - 1] == 'E') {
        char synth[112];
        ksnprintf(synth, sizeof(synth), "_ZTS%s", s);
        char dem[160];
        if (re_cpp_demangle(synth, dem, sizeof(dem)) &&
            kstrncmp(dem, "typeinfo name for ", 18) == 0) {
            copy_str_safe(out_name, out_cap, dem + 18);
            return true;
        }
    }

    return false;
}

// Resolve `class_name` and `base_class` from an Itanium `_ZTI` descriptor address
bool resolve_rtti_typeinfo(uint64_t ti_ptr,
                           char    *out_class,
                           size_t   class_cap,
                           char    *out_base,
                           size_t   base_cap,
                           int      depth) {
    if (out_class && class_cap > 0) out_class[0] = '\0';
    if (out_base && base_cap > 0)   out_base[0]  = '\0';

    if (depth > 4 || !is_non_exec_mapped_vaddr(ti_ptr)) {
        return false;
    }

    uint64_t hdr[2] = { 0, 0 }; // [0] = abi_vptr, [1] = zts_name_ptr
    if (!re_read_vmem(ti_ptr, hdr, sizeof(hdr))) {
        return false;
    }
    const uint64_t abi_vptr     = hdr[0];
    const uint64_t zts_name_ptr = hdr[1];

    char zts_raw[96];
    if (!read_target_ascii_zstr(zts_name_ptr, zts_raw, sizeof(zts_raw))) {
        return false;
    }
    if (!parse_zts_class_name(zts_raw, out_class, class_cap)) {
        return false;
    }

    if (!out_base || base_cap == 0 || depth > 0) {
        return true;
    }

    // Determine whether `_ZTI` is `__class_type_info` (root), `__si_class_type_info` (single inheritance),
    // or `__vmi_class_type_info` (multiple/virtual inheritance).
    char     abi_sym[64];
    uint64_t abi_delta   = 0;
    abi_sym[0]           = '\0';
    const bool has_abi_s = (abi_vptr != 0) &&
                           re_symbol_at(abi_vptr, abi_sym, sizeof(abi_sym), &abi_delta);

    if (has_abi_s && kstrstr(abi_sym, "__si_class_type_info") != nullptr) {
        uint64_t base_ti_ptr = 0;
        if (re_read_vmem(ti_ptr + 16ULL, &base_ti_ptr, 8) &&
            base_ti_ptr != 0 && base_ti_ptr != ti_ptr) {
            resolve_rtti_typeinfo(base_ti_ptr, out_base, base_cap, nullptr, 0, depth + 1);
        }
        return true;
    }

    if (has_abi_s && kstrstr(abi_sym, "__vmi_class_type_info") != nullptr) {
        uint64_t base_ti_ptr = 0;
        if (re_read_vmem(ti_ptr + 24ULL, &base_ti_ptr, 8) &&
            base_ti_ptr != 0 && base_ti_ptr != ti_ptr) {
            resolve_rtti_typeinfo(base_ti_ptr, out_base, base_cap, nullptr, 0, depth + 1);
        }
        return true;
    }

    if (has_abi_s && kstrstr(abi_sym, "__class_type_info") != nullptr) {
        // Root `__class_type_info` is 16 bytes and has no base class pointer at +16
        return true;
    }

    // Stripped / dynamically-relocated binary fallback:
    // Probe `ti_ptr + 16` (if not the start of another known symbol) for a valid `_ZTI` base descriptor.
    if (!has_exact_symbol_in_table(ti_ptr + 16ULL)) {
        uint64_t maybe_base_ti = 0;
        if (re_read_vmem(ti_ptr + 16ULL, &maybe_base_ti, 8) &&
            maybe_base_ti != 0 &&
            maybe_base_ti != ti_ptr &&
            (maybe_base_ti & 7ULL) == 0ULL) {
            if (resolve_rtti_typeinfo(maybe_base_ti, out_base, base_cap, nullptr, 0, depth + 1)) {
                return true;
            }
        }

        // Also check stripped `__vmi_class_type_info` layout: [uint32 flags, uint32 base_count] at +16, base_ti at +24
        uint32_t vmi_flags = 0;
        uint32_t vmi_cnt   = 0;
        uint64_t vmi_base  = 0;
        if (re_read_vmem(ti_ptr + 16ULL, &vmi_flags, 4) &&
            re_read_vmem(ti_ptr + 20ULL, &vmi_cnt, 4) &&
            vmi_flags <= 3U && vmi_cnt >= 1U && vmi_cnt <= 8U &&
            !has_exact_symbol_in_table(ti_ptr + 24ULL) &&
            re_read_vmem(ti_ptr + 24ULL, &vmi_base, 8) &&
            vmi_base != 0 && vmi_base != ti_ptr && (vmi_base & 7ULL) == 0ULL) {
            resolve_rtti_typeinfo(vmi_base, out_base, base_cap, nullptr, 0, depth + 1);
        }
    }

    return true;
}

int find_recovered_class_by_vtable(uint64_t vtable_vaddr) {
    for (int i = 0; i < g_cpp_class_count; ++i) {
        if (g_cpp_classes[i].used && g_cpp_classes[i].vtable_vaddr == vtable_vaddr) {
            return i;
        }
    }
    return -1;
}

int find_recovered_class_by_name(const char *cls_name) {
    if (!cls_name || cls_name[0] == '\0') {
        return -1;
    }
    for (int i = 0; i < g_cpp_class_count; ++i) {
        if (g_cpp_classes[i].used && kstrcmp(g_cpp_classes[i].class_name, cls_name) == 0) {
            return i;
        }
    }
    return -1;
}

void resolve_vmethod_full_name(uint64_t    fn_addr,
                               const char *owner_cls,
                               int         slot_idx,
                               char       *out_buf,
                               size_t      out_cap) {
    if (!out_buf || out_cap == 0) {
        return;
    }
    char raw_sym[64];
    raw_sym[0] = '\0';
    if (re_symbol_at(fn_addr, raw_sym, sizeof(raw_sym), nullptr) && raw_sym[0] != '\0') {
        if (re_cpp_demangle(raw_sym, out_buf, out_cap)) {
            return;
        }
        if (kstrncmp(raw_sym, "sub_", 4) != 0 && kstrncmp(raw_sym, "loc_", 4) != 0) {
            copy_str_safe(out_buf, out_cap, raw_sym);
            return;
        }
    }
    if (owner_cls && owner_cls[0] != '\0' && slot_idx >= 0) {
        ksnprintf(out_buf, out_cap, "%s::vslot_%d (sub_%llx)",
                  owner_cls, slot_idx, static_cast<unsigned long long>(fn_addr));
        return;
    }
    ksnprintf(out_buf, out_cap, "sub_%llx", static_cast<unsigned long long>(fn_addr));
}

bool try_register_itanium_vtable_at(uint64_t    tv_addr,
                                    const char *ztv_sym_or_null,
                                    uint64_t    ztv_sym_size,
                                    bool        from_raw_scan) {
    if (g_cpp_class_count >= CPP_MAX_CLASSES) {
        return false;
    }
    const uint64_t vtable_vaddr = tv_addr + 16ULL;
    if (find_recovered_class_by_vtable(vtable_vaddr) >= 0) {
        return false;
    }

    int64_t  offset_to_top = 0;
    uint64_t ti_ptr        = 0;
    if (!re_read_vmem(tv_addr, &offset_to_top, 8) ||
        !re_read_vmem(tv_addr + 8ULL, &ti_ptr, 8)) {
        return false;
    }

    if (from_raw_scan) {
        if (offset_to_top != 0) {
            return false;
        }
    } else {
        if (offset_to_top > 0 || offset_to_top < -4096LL) {
            return false;
        }
    }

    char cls_name[48];
    char base_name[48];
    cls_name[0]  = '\0';
    base_name[0] = '\0';

    bool has_valid_rtti = false;
    if (ti_ptr != 0) {
        if (resolve_rtti_typeinfo(ti_ptr, cls_name, sizeof(cls_name), base_name, sizeof(base_name), 0)) {
            if (is_abi_internal_class_name(cls_name)) {
                return false;
            }
            has_valid_rtti = true;
        } else if (from_raw_scan) {
            // In raw data scan, a non-zero `ti_ptr` MUST point to a valid `_ZTI` descriptor
            return false;
        }
    }

    // Fallback class name from `_ZTV...` symbol when `-fno-rtti` (`ti_ptr == 0`)
    if (!has_valid_rtti && ztv_sym_or_null && ztv_sym_or_null[0] != '\0') {
        char dem_tv[160];
        if (re_cpp_demangle(ztv_sym_or_null, dem_tv, sizeof(dem_tv)) &&
            kstrncmp(dem_tv, "vtable for ", 11) == 0) {
            copy_str_safe(cls_name, sizeof(cls_name), dem_tv + 11);
            if (is_abi_internal_class_name(cls_name)) {
                return false;
            }
        }
    }

    // Upper slot limit (respecting `_ZTV` symbol size if provided by ELF symtab)
    int max_slots = CPP_MAX_VMETHODS;
    if (ztv_sym_size >= 24ULL) {
        const uint64_t sym_slots = (ztv_sym_size - 16ULL) >> 3;
        if (sym_slots > 0 && sym_slots < static_cast<uint64_t>(max_slots)) {
            max_slots = static_cast<int>(sym_slots);
        }
    }

    uint64_t method_addrs[CPP_MAX_VMETHODS];
    int      method_count = 0;
    for (int s = 0; s < max_slots; ++s) {
        const uint64_t slot_vaddr = vtable_vaddr + static_cast<uint64_t>(s) * 8ULL;
        if (s > 0 && has_exact_symbol_in_table(slot_vaddr)) {
            break;
        }
        uint64_t fn_ptr = 0;
        if (!re_read_vmem(slot_vaddr, &fn_ptr, 8) || !is_exec_vaddr(fn_ptr)) {
            break;
        }
        method_addrs[method_count++] = fn_ptr;
    }

    if (method_count == 0) {
        return false;
    }

    // Stripped `-fno-rtti` raw scan guard: require `ti_ptr == 0`, >= 2 methods, known function entry,
    // and ensure `tv_addr - 8` was not an executable pointer (avoid mid-array false matches).
    if (from_raw_scan && !has_valid_rtti) {
        if (ti_ptr != 0 || method_count < 2 || !is_known_function_entry(method_addrs[0])) {
            return false;
        }
        uint64_t prev_qword = 0;
        if (tv_addr >= 8ULL && re_read_vmem(tv_addr - 8ULL, &prev_qword, 8) && is_exec_vaddr(prev_qword)) {
            return false;
        }
        ksnprintf(cls_name, sizeof(cls_name), "Polymorphic_%llx",
                  static_cast<unsigned long long>(vtable_vaddr));
    }

    if (cls_name[0] == '\0') {
        ksnprintf(cls_name, sizeof(cls_name), "Class_%llx",
                  static_cast<unsigned long long>(vtable_vaddr));
    }

    // Deduplicate if the same class primary vtable was already recorded
    if (offset_to_top != 0 && find_recovered_class_by_name(cls_name) >= 0) {
        return false;
    }

    cpp_class_info_t &dst = g_cpp_classes[g_cpp_class_count++];
    kmemset(&dst, 0, sizeof(dst));
    dst.used           = true;
    dst.vtable_vaddr   = vtable_vaddr;
    dst.typeinfo_vaddr = has_valid_rtti ? ti_ptr : 0ULL;
    dst.method_count   = method_count;
    copy_str_safe(dst.class_name, sizeof(dst.class_name), cls_name);
    copy_str_safe(dst.base_class, sizeof(dst.base_class), base_name);

    for (int s = 0; s < method_count; ++s) {
        dst.method_addrs[s] = method_addrs[s];
        char full_mname[192];
        resolve_vmethod_full_name(method_addrs[s], dst.class_name, s, full_mname, sizeof(full_mname));
        copy_str_safe(dst.method_names[s], sizeof(dst.method_names[s]), full_mname);
    }

    return true;
}

// Also support MSVC `??_7Class@@6B@` vftable symbols on Win64 PE32+ targets
bool try_register_msvc_vftable_symbol(uint64_t vf_addr, const char *sym_name) {
    if (g_cpp_class_count >= CPP_MAX_CLASSES || find_recovered_class_by_vtable(vf_addr) >= 0) {
        return false;
    }
    char dem_vf[160];
    if (!re_cpp_demangle(sym_name, dem_vf, sizeof(dem_vf)) ||
        kstrncmp(dem_vf, "vtable for ", 11) != 0) {
        return false;
    }
    const char *cls_name = dem_vf + 11;

    uint64_t method_addrs[CPP_MAX_VMETHODS];
    int      method_count = 0;
    for (int s = 0; s < CPP_MAX_VMETHODS; ++s) {
        const uint64_t slot_vaddr = vf_addr + static_cast<uint64_t>(s) * 8ULL;
        if (s > 0 && has_exact_symbol_in_table(slot_vaddr)) {
            break;
        }
        uint64_t fn_ptr = 0;
        if (!re_read_vmem(slot_vaddr, &fn_ptr, 8) || !is_exec_vaddr(fn_ptr)) {
            break;
        }
        method_addrs[method_count++] = fn_ptr;
    }
    if (method_count == 0) {
        return false;
    }

    cpp_class_info_t &dst = g_cpp_classes[g_cpp_class_count++];
    kmemset(&dst, 0, sizeof(dst));
    dst.used           = true;
    dst.vtable_vaddr   = vf_addr;
    dst.typeinfo_vaddr = 0ULL;
    dst.method_count   = method_count;
    copy_str_safe(dst.class_name, sizeof(dst.class_name), cls_name);

    for (int s = 0; s < method_count; ++s) {
        dst.method_addrs[s] = method_addrs[s];
        char full_mname[192];
        resolve_vmethod_full_name(method_addrs[s], dst.class_name, s, full_mname, sizeof(full_mname));
        copy_str_safe(dst.method_names[s], sizeof(dst.method_names[s]), full_mname);
    }
    return true;
}

// ============================================================================
// Part 3: Project DB VTable Struct Generation & Concise Comment Formatting
// ============================================================================

// Shortens `Ns::Class::method(long, param, list) const` -> `Ns::Class::method(...) const` when needed
void format_concise_sig_for_limit(const char *full_sig, char *out_buf, size_t max_chars) {
    if (!out_buf || max_chars == 0) {
        return;
    }
    if (!full_sig) {
        out_buf[0] = '\0';
        return;
    }
    const size_t flen = kstrlen(full_sig);
    if (flen < max_chars) {
        copy_str_safe(out_buf, max_chars, full_sig);
        return;
    }

    // Collapse parameter list `(...)` to `(...)` while preserving trailing ` const`
    const char *lparen = kstrchr(full_sig, '(');
    const char *rparen = kstrrchr(full_sig, ')');
    if (lparen && rparen && rparen > lparen + 1 &&
        !(lparen >= full_sig + 8 && kstrncmp(lparen - 8, "operator", 8) == 0 && rparen == lparen + 1)) {
        char collapsed[160];
        str_buf_t sb;
        sb_init(&sb, collapsed, sizeof(collapsed));
        sb_putn(&sb, full_sig, static_cast<size_t>(lparen - full_sig));
        sb_puts(&sb, "(...)");
        sb_puts(&sb, rparen + 1);

        if (sb.len < max_chars) {
            copy_str_safe(out_buf, max_chars, collapsed);
            return;
        }
        full_sig = collapsed;
    }

    copy_str_safe(out_buf, max_chars, full_sig);
    if (max_chars >= 5) {
        out_buf[max_chars - 4] = '.';
        out_buf[max_chars - 3] = '.';
        out_buf[max_chars - 2] = '.';
        out_buf[max_chars - 1] = '\0';
    }
}

void build_vtable_struct_name(const char *class_name, char *out_name, size_t cap) {
    char base[32];
    extract_last_scope_token(class_name, base, sizeof(base));
    if (base[0] == '\0') {
        copy_str_safe(base, sizeof(base), class_name ? class_name : "CppClass");
    }

    // Sanitize into a clean C struct identifier and leave 5 chars for "_vtbl"
    char clean[27];
    size_t ci = 0;
    for (size_t i = 0; base[i] != '\0' && ci + 1 < sizeof(clean); ++i) {
        char ch = base[i];
        if ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
            (ch >= '0' && ch <= '9') || ch == '_') {
            clean[ci++] = ch;
        } else {
            clean[ci++] = '_';
        }
    }
    if (ci == 0) {
        copy_str_safe(clean, sizeof(clean), "CppClass");
    } else {
        clean[ci] = '\0';
    }
    ksnprintf(out_name, cap, "%s_vtbl", clean);
}

void build_short_vslot_field_name(uint64_t    fn_addr,
                                  const char *full_demangled,
                                  int         slot_idx,
                                  char       *out_field,
                                  size_t      cap) {
    char raw_sym[64];
    raw_sym[0] = '\0';
    re_symbol_at(fn_addr, raw_sym, sizeof(raw_sym), nullptr);

    if (kstrcmp(raw_sym, "__cxa_pure_virtual") == 0 || kstrcmp(raw_sym, "_purecall") == 0) {
        ksnprintf(out_field, cap, "pure_virt_%d", slot_idx);
        return;
    }

    if (raw_sym[0] == '\0' ||
        kstrncmp(raw_sym, "sub_", 4) == 0 ||
        kstrncmp(raw_sym, "loc_", 4) == 0 ||
        !full_demangled || full_demangled[0] == '\0' ||
        kstrncmp(full_demangled, "sub_", 4) == 0 ||
        kstrncmp(full_demangled, "loc_", 4) == 0) {
        ksnprintf(out_field, cap, "vslot_%d", slot_idx);
        return;
    }

    // Check operator names before splitting on '(' (e.g. `operator()`)
    const char *op_pos = kstrstr(full_demangled, "operator");
    if (op_pos != nullptr) {
        const char *after_op = op_pos + 8;
        if (kstrncmp(after_op, "()", 2) == 0)      copy_str_safe(out_field, cap, "op_call");
        else if (kstrncmp(after_op, "[]", 2) == 0) copy_str_safe(out_field, cap, "op_index");
        else if (kstrncmp(after_op, "==", 2) == 0) copy_str_safe(out_field, cap, "op_eq");
        else if (kstrncmp(after_op, "!=", 2) == 0) copy_str_safe(out_field, cap, "op_ne");
        else if (kstrncmp(after_op, "=", 1) == 0)  copy_str_safe(out_field, cap, "op_assign");
        else                                       ksnprintf(out_field, cap, "op_slot_%d", slot_idx);
        return;
    }

    const char *lparen = kstrchr(full_demangled, '(');
    const size_t name_end = lparen ? static_cast<size_t>(lparen - full_demangled)
                                   : kstrlen(full_demangled);

    size_t start = 0;
    for (size_t i = 0; i + 1 < name_end; ++i) {
        if (full_demangled[i] == ':' && full_demangled[i + 1] == ':') {
            start = i + 2;
            ++i;
        }
    }
    // Strip leading return type space if function template had `ret_type Class::fn`
    for (size_t i = start; i < name_end; ++i) {
        if (full_demangled[i] == ' ') {
            start = i + 1;
        }
    }

    if (start >= name_end) {
        ksnprintf(out_field, cap, "vslot_%d", slot_idx);
        return;
    }

    if (full_demangled[start] == '~') {
        const bool is_deleting = (kstrstr(raw_sym, "D0E") != nullptr) ||
                                 (kstrncmp(raw_sym, "??_G", 4) == 0) ||
                                 (kstrncmp(raw_sym, "??_E", 4) == 0);
        copy_str_safe(out_field, cap, is_deleting ? "dtor_del" : "dtor");
        return;
    }

    size_t out_i = 0;
    const size_t max_base = (cap > 6) ? (cap - 5) : (cap - 1);
    for (size_t i = start; i < name_end && out_i < max_base; ++i) {
        const char ch = full_demangled[i];
        if (ch == '<') {
            break; // strip template `<...>` suffix from field identifier
        }
        if ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
            (ch >= '0' && ch <= '9') || ch == '_') {
            out_field[out_i++] = ch;
        }
    }
    out_field[out_i] = '\0';

    if (out_i == 0 || (out_field[0] >= '0' && out_field[0] <= '9')) {
        ksnprintf(out_field, cap, "vslot_%d", slot_idx);
    }
}

void register_class_vtable_struct(const cpp_class_info_t &cls) {
    if (!cls.used || cls.method_count <= 0) {
        return;
    }
    const int fcount = (cls.method_count <= PROJ_MAX_STRUCT_FIELDS)
                           ? cls.method_count
                           : PROJ_MAX_STRUCT_FIELDS;

    char struct_name[32];
    build_vtable_struct_name(cls.class_name, struct_name, sizeof(struct_name));

    char field_names[PROJ_MAX_STRUCT_FIELDS][28];
    char spec_bufs[PROJ_MAX_STRUCT_FIELDS][48];
    const char *spec_ptrs[PROJ_MAX_STRUCT_FIELDS];

    for (int s = 0; s < fcount; ++s) {
        char full_mname[192];
        resolve_vmethod_full_name(cls.method_addrs[s], cls.class_name, s, full_mname, sizeof(full_mname));

        char candidate[28];
        build_short_vslot_field_name(cls.method_addrs[s], full_mname, s, candidate, sizeof(candidate));

        // Deduplicate field identifier within the same vtable struct (e.g. overloaded virtual methods)
        bool collision = false;
        for (int prev = 0; prev < s; ++prev) {
            if (kstrcmp(field_names[prev], candidate) == 0) {
                collision = true;
                break;
            }
        }
        if (collision) {
            char dedup[28];
            ksnprintf(dedup, sizeof(dedup), "%.22s_%d", candidate, s);
            copy_str_safe(field_names[s], sizeof(field_names[s]), dedup);
        } else {
            copy_str_safe(field_names[s], sizeof(field_names[s]), candidate);
        }

        ksnprintf(spec_bufs[s], sizeof(spec_bufs[s]), "%u:void*:%s",
                  static_cast<unsigned>(s * 8), field_names[s]);
        spec_ptrs[s] = spec_bufs[s];
    }

    if (proj_struct_define(struct_name, fcount, spec_ptrs)) {
        g_last_structs_defined++;
        if (cls.vtable_vaddr != 0) {
            proj_struct_bind(cls.vtable_vaddr, "", struct_name);
        }
    }
}

void register_cpp_symbol_comments(void) {
    for (int i = 0; i < g_target.symbol_count; ++i) {
        const re_symbol_t &sym = g_target.symbols[i];
        if (sym.vaddr == 0 || sym.name[0] == '\0') {
            continue;
        }
        const bool is_itanium = (sym.name[0] == '_' && sym.name[1] == 'Z') ||
                                (sym.name[0] == '_' && sym.name[1] == '_' && sym.name[2] == 'Z');
        const bool is_msvc    = (sym.name[0] == '?' && kstrchr(sym.name + 1, '@') != nullptr);
        if (!is_itanium && !is_msvc) {
            continue;
        }
        if (kstrncmp(sym.name, "_ZTVN10__cxxabiv1", 17) == 0) {
            continue;
        }
        if (re_get_comment(sym.vaddr) != nullptr) {
            continue;
        }

        char demangled[192];
        if (!re_cpp_demangle(sym.name, demangled, sizeof(demangled))) {
            continue;
        }

        char concise[74];
        format_concise_sig_for_limit(demangled, concise, sizeof(concise));

        char comment_text[80];
        ksnprintf(comment_text, sizeof(comment_text), "[C++] %s", concise);
        re_add_comment(sym.vaddr, comment_text);
        g_last_syms_annot++;
    }
}

// ============================================================================
// Part 4: Virtual Call (`call/jmp qword ptr [reg + disp]`) Scanner & Tracker
// ============================================================================

int reg_name_to_idx64(const char *r) {
    static const char *const kGpr64[16] = {
        "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
        "r8",  "r9",  "r10", "r11", "r12", "r13", "r14", "r15"
    };
    if (!r || r[0] == '\0') return -1;
    for (int i = 0; i < 16; ++i) {
        if (kstrcmp(r, kGpr64[i]) == 0) {
            return i;
        }
    }
    return -1;
}

// Parses `qword ptr [reg]` or `qword ptr [reg + 0xHEX]` (rejects SIB `*`, `rip`, `rsp`, negative disp)
bool parse_mem_base_disp_operand(const char *op_str,
                                 bool        allow_stack_base,
                                 int        *out_reg_idx,
                                 int64_t    *out_disp) {
    if (!op_str) return false;
    const char *p = op_str;
    if (kstrncmp(p, "qword ptr ", 10) == 0) {
        p += 10;
    }
    if (*p != '[') {
        return false;
    }
    ++p;

    const char *rbrack = kstrchr(p, ']');
    if (!rbrack || rbrack == p) {
        return false;
    }
    // Reject scaled index addressing `[base + idx*8]` (e.g. switch jump tables)
    for (const char *q = p; q < rbrack; ++q) {
        if (*q == '*') {
            return false;
        }
    }

    char reg_tok[12];
    size_t ri = 0;
    while (p < rbrack && *p != ' ' && *p != '+' && *p != '-') {
        if (ri + 1 < sizeof(reg_tok)) {
            reg_tok[ri++] = *p;
        }
        ++p;
    }
    reg_tok[ri] = '\0';

    const int reg_idx = reg_name_to_idx64(reg_tok);
    if (reg_idx < 0) {
        return false;
    }
    if (!allow_stack_base && (reg_idx == 4 || reg_idx == 5)) {
        // Exclude `rsp` (4) and `rbp` (5) as direct vtable pointer registers
        return false;
    }

    while (p < rbrack && *p == ' ') ++p;
    int64_t disp = 0;
    if (p < rbrack) {
        const char sign = *p++;
        if (sign != '+' && sign != '-') {
            return false;
        }
        while (p < rbrack && *p == ' ') ++p;
        char num_tok[24];
        size_t ni = 0;
        while (p < rbrack && *p != ' ') {
            if (ni + 1 < sizeof(num_tok)) {
                num_tok[ni++] = *p;
            }
            ++p;
        }
        num_tok[ni] = '\0';
        const char *endp = nullptr;
        const uint64_t mag = kstrtoull(num_tok, &endp, 0);
        if (!endp || *endp != '\0') {
            return false;
        }
        disp = (sign == '-') ? -static_cast<int64_t>(mag) : static_cast<int64_t>(mag);
    }

    if (out_reg_idx) *out_reg_idx = reg_idx;
    if (out_disp)    *out_disp    = disp;
    return true;
}

// Pick best matching class for `slot` when vptr register class wasn't statically pinned:
// Prefers concrete derived classes (`base_class[0] != '\0'`) over abstract/base interfaces.
int choose_best_class_for_vslot(int slot, int pinned_cls_idx) {
    if (pinned_cls_idx >= 0 && pinned_cls_idx < g_cpp_class_count &&
        g_cpp_classes[pinned_cls_idx].used &&
        slot < g_cpp_classes[pinned_cls_idx].method_count) {
        return pinned_cls_idx;
    }

    int best_derived = -1;
    int best_any     = -1;
    for (int c = 0; c < g_cpp_class_count; ++c) {
        const cpp_class_info_t &cls = g_cpp_classes[c];
        if (!cls.used || slot >= cls.method_count) {
            continue;
        }
        char raw_sym[48];
        raw_sym[0] = '\0';
        re_symbol_at(cls.method_addrs[slot], raw_sym, sizeof(raw_sym), nullptr);
        const bool is_pure = (kstrcmp(raw_sym, "__cxa_pure_virtual") == 0);

        if (best_any < 0 || is_pure) {
            if (best_any < 0) best_any = c;
        }
        if (!is_pure && cls.base_class[0] != '\0') {
            best_derived = c;
        } else if (!is_pure && best_any >= 0) {
            // Keep first concrete root if no derived class overrides it
        }
    }
    return (best_derived >= 0) ? best_derived : best_any;
}

struct stack_obj_slot_t {
    bool    valid;
    int     base_reg; // 4 = rsp, 5 = rbp
    int64_t disp;
    int     cls_idx;
};

void scan_and_annotate_vcalls_in_range(uint64_t start_addr, uint64_t end_addr) {
    if (g_cpp_class_count <= 0 || end_addr <= start_addr) {
        return;
    }

    // Lightweight intra-procedural object & vptr provenance tracker:
    //   stack_objs[] : stack frame offsets where `[rsp+off] = <vtable_vaddr>` was initialized
    //   reg_obj_cls[]: register points to an object of class `c` (`this` pointer)
    //   reg_vptr_cls[]: register holds `vtable_vaddr` of class `c` (`mov rax, [rdi]`)
    stack_obj_slot_t stack_objs[8];
    kmemset(stack_objs, 0, sizeof(stack_objs));
    int reg_obj_cls[16];
    int reg_vptr_cls[16];
    for (int r = 0; r < 16; ++r) {
        reg_obj_cls[r]  = -1;
        reg_vptr_cls[r] = -1;
    }

    uint64_t     pc    = start_addr;
    int          steps = 0;
    nexus_insn_t insn;

    while (pc < end_addr && steps < 2048) {
        ++steps;
        const int ilen = re_disasm_one(pc, &insn);
        if (ilen <= 0) {
            ++pc;
            continue;
        }

        const char *comma = kstrchr(insn.operands, ',');

        // Track `mov` / `movabs` / `lea` provenance for exact vtable call resolution
        if (comma != nullptr &&
            (kstrcmp(insn.mnemonic, "mov") == 0 ||
             kstrcmp(insn.mnemonic, "movabs") == 0 ||
             kstrcmp(insn.mnemonic, "lea") == 0)) {
            char lhs[40];
            size_t llen = static_cast<size_t>(comma - insn.operands);
            if (llen >= sizeof(lhs)) llen = sizeof(lhs) - 1;
            kmemcpy(lhs, insn.operands, llen);
            lhs[llen] = '\0';

            const char *rhs = comma + 1;
            while (*rhs == ' ') ++rhs;

            const int dst_reg = reg_name_to_idx64(lhs);
            const int src_reg = reg_name_to_idx64(rhs);

            if (kstrcmp(insn.mnemonic, "lea") == 0 && dst_reg >= 0) {
                reg_obj_cls[dst_reg]  = -1;
                reg_vptr_cls[dst_reg] = -1;
                int     breg = -1;
                int64_t bdisp = 0;
                if (insn.has_target) {
                    const int vcls = find_recovered_class_by_vtable(insn.target_addr);
                    if (vcls >= 0) {
                        reg_vptr_cls[dst_reg] = vcls;
                    }
                } else if (parse_mem_base_disp_operand(rhs, true, &breg, &bdisp)) {
                    for (int k = 0; k < 8; ++k) {
                        if (stack_objs[k].valid &&
                            stack_objs[k].base_reg == breg &&
                            stack_objs[k].disp == bdisp) {
                            reg_obj_cls[dst_reg] = stack_objs[k].cls_idx;
                            break;
                        }
                    }
                }
            } else if (dst_reg >= 0) {
                // `mov dst_reg, ...`
                if (src_reg >= 0) {
                    if (src_reg == 4) {
                        // `mov rbx, rsp` -> check stack object at `[rsp + 0]`
                        reg_obj_cls[dst_reg]  = -1;
                        reg_vptr_cls[dst_reg] = -1;
                        for (int k = 0; k < 8; ++k) {
                            if (stack_objs[k].valid &&
                                stack_objs[k].base_reg == 4 &&
                                stack_objs[k].disp == 0) {
                                reg_obj_cls[dst_reg] = stack_objs[k].cls_idx;
                                break;
                            }
                        }
                    } else {
                        reg_obj_cls[dst_reg]  = reg_obj_cls[src_reg];
                        reg_vptr_cls[dst_reg] = reg_vptr_cls[src_reg];
                    }
                } else {
                    reg_obj_cls[dst_reg]  = -1;
                    reg_vptr_cls[dst_reg] = -1;

                    int     mreg  = -1;
                    int64_t mdisp = 0;
                    if (parse_mem_base_disp_operand(rhs, true, &mreg, &mdisp)) {
                        if (mdisp == 0 && mreg >= 0 && reg_obj_cls[mreg] >= 0) {
                            // `mov rax, qword ptr [rdi]` -> loads object's `vptr`!
                            reg_vptr_cls[dst_reg] = reg_obj_cls[mreg];
                        }
                    } else {
                        const char *endp = nullptr;
                        const uint64_t imm = kstrtoull(rhs, &endp, 0);
                        if (endp && (*endp == '\0' || *endp == ' ') && imm != 0) {
                            const int vcls = find_recovered_class_by_vtable(imm);
                            if (vcls >= 0) {
                                reg_vptr_cls[dst_reg] = vcls;
                            }
                        }
                    }
                }
            } else {
                // `mov qword ptr [base + disp], imm_or_reg`
                int     mreg  = -1;
                int64_t mdisp = 0;
                if (parse_mem_base_disp_operand(lhs, true, &mreg, &mdisp)) {
                    int assigned_cls = -1;
                    if (src_reg >= 0 && reg_vptr_cls[src_reg] >= 0) {
                        assigned_cls = reg_vptr_cls[src_reg];
                    } else {
                        const char *endp = nullptr;
                        const uint64_t imm = kstrtoull(rhs, &endp, 0);
                        if (endp && (*endp == '\0' || *endp == ' ') && imm != 0) {
                            assigned_cls = find_recovered_class_by_vtable(imm);
                        }
                    }
                    if (assigned_cls >= 0) {
                        if (mreg == 4 || mreg == 5) {
                            int slot_k = -1;
                            for (int k = 0; k < 8; ++k) {
                                if (stack_objs[k].valid &&
                                    stack_objs[k].base_reg == mreg &&
                                    stack_objs[k].disp == mdisp) {
                                    slot_k = k;
                                    break;
                                }
                                if (!stack_objs[k].valid && slot_k < 0) {
                                    slot_k = k;
                                }
                            }
                            if (slot_k >= 0) {
                                stack_objs[slot_k].valid    = true;
                                stack_objs[slot_k].base_reg = mreg;
                                stack_objs[slot_k].disp     = mdisp;
                                stack_objs[slot_k].cls_idx  = assigned_cls;
                            }
                        } else if (mdisp == 0 && mreg >= 0) {
                            reg_obj_cls[mreg] = assigned_cls;
                        }
                    }
                }
            }
        }

        // Detect indirect virtual calls: `call qword ptr [reg + disp]` / `jmp qword ptr [reg + disp]`
        if (!insn.has_target &&
            (kstrcmp(insn.mnemonic, "call") == 0 || kstrcmp(insn.mnemonic, "jmp") == 0)) {
            int     vreg  = -1;
            int64_t vdisp = 0;
            if (parse_mem_base_disp_operand(insn.operands, false, &vreg, &vdisp) &&
                vdisp >= 0 && (vdisp & 7LL) == 0LL) {
                const int slot = static_cast<int>(vdisp >> 3);
                if (slot >= 0 && slot < CPP_MAX_VMETHODS) {
                    const int pinned = (vreg >= 0 && vreg < 16) ? reg_vptr_cls[vreg] : -1;
                    const int cls_i  = choose_best_class_for_vslot(slot, pinned);
                    if (cls_i >= 0) {
                        const char *existing = re_get_comment(pc);
                        if (!existing || kstrncmp(existing, "[C++ VCALL]", 11) == 0) {
                            char full_mname[192];
                            resolve_vmethod_full_name(g_cpp_classes[cls_i].method_addrs[slot],
                                                      g_cpp_classes[cls_i].class_name,
                                                      slot,
                                                      full_mname, sizeof(full_mname));

                            char prefix[40];
                            ksnprintf(prefix, sizeof(prefix), "[C++ VCALL] vtable slot #%d -> ", slot);
                            const size_t pfx_len = kstrlen(prefix);
                            const size_t rem_cap = (sizeof(re_comment_t().text) > pfx_len)
                                                       ? (sizeof(re_comment_t().text) - pfx_len)
                                                       : 16U;

                            char concise_mname[64];
                            format_concise_sig_for_limit(full_mname, concise_mname,
                                                         (rem_cap < sizeof(concise_mname))
                                                             ? rem_cap
                                                             : sizeof(concise_mname));

                            char vcall_comment[80];
                            ksnprintf(vcall_comment, sizeof(vcall_comment), "%s%s", prefix, concise_mname);
                            re_add_comment(pc, vcall_comment);
                            g_last_vcalls_annot++;
                        }
                    }
                }
            }
            // Volatile caller-saved rax/rcx/rdx/rsi/rdi/r8..r11 may change across a call
            if (kstrcmp(insn.mnemonic, "call") == 0) {
                const int kCallerSaved[] = { 0, 1, 2, 6, 7, 8, 9, 10, 11 };
                for (size_t c = 0; c < sizeof(kCallerSaved) / sizeof(kCallerSaved[0]); ++c) {
                    reg_vptr_cls[kCallerSaved[c]] = -1;
                    reg_obj_cls[kCallerSaved[c]]  = -1;
                }
            }
        } else if (insn.is_call) {
            const int kCallerSaved[] = { 0, 1, 2, 6, 7, 8, 9, 10, 11 };
            for (size_t c = 0; c < sizeof(kCallerSaved) / sizeof(kCallerSaved[0]); ++c) {
                reg_vptr_cls[kCallerSaved[c]] = -1;
                reg_obj_cls[kCallerSaved[c]]  = -1;
            }
        }

        pc += static_cast<uint64_t>(ilen);
    }
}

void register_vcall_annotations(void) {
    if (g_cpp_class_count <= 0) {
        return;
    }
    const bool is_x86_64 = g_target.is_pe64 ||
                           (g_target.is_elf64 && g_target.elf_machine == ELF_EM_X86_64_VAL);
    if (!is_x86_64) {
        return;
    }

    if (g_target.function_count > 0) {
        for (int f = 0; f < g_target.function_count; ++f) {
            const re_function_t &fn = g_target.functions[f];
            if (fn.end_addr > fn.start_addr && is_exec_vaddr(fn.start_addr)) {
                scan_and_annotate_vcalls_in_range(fn.start_addr, fn.end_addr);
            }
        }
    } else {
        for (int s = 0; s < g_target.section_count; ++s) {
            const re_section_t &sec = g_target.sections[s];
            if ((sec.sh_flags & ELF_SHF_EXECINSTR_BIT) && sec.size > 0) {
                scan_and_annotate_vcalls_in_range(sec.vaddr, sec.vaddr + sec.size);
            }
        }
    }
}

} // namespace

// ============================================================================
// Public Extern "C" API Implementation (include/cpp_rtti_vtable.h)
// ============================================================================

EXTERN_C_BEGIN

bool re_cpp_demangle(const char *mangled, char *out_buf, size_t out_cap) {
    if (!mangled || !out_buf || out_cap < 4) {
        return false;
    }
    out_buf[0] = '\0';

    if ((mangled[0] == '_' && mangled[1] == 'Z') ||
        (mangled[0] == '_' && mangled[1] == '_' && mangled[2] == 'Z')) {
        return demangle_itanium_symbol(mangled, out_buf, out_cap);
    }

    if (mangled[0] == '?' && kstrchr(mangled + 1, '@') != nullptr) {
        return demangle_msvc_symbol(mangled, out_buf, out_cap);
    }

    return false;
}

int re_cpp_analyze_rtti_vtables(bool register_structs_and_comments) {
    kmemset(g_cpp_classes, 0, sizeof(g_cpp_classes));
    g_cpp_class_count      = 0;
    g_last_vcalls_annot    = 0;
    g_last_syms_annot      = 0;
    g_last_structs_defined = 0;

    if (!g_target.loaded) {
        g_last_analyzed_raw       = nullptr;
        g_last_analyzed_size      = 0;
        g_last_analyzed_sym_count = -1;
        g_last_registered         = false;
        return 0;
    }

    // Step A.1: Scan ELF / PE symbol table for `_ZTV*` (excluding `_ZTVN10__cxxabiv1*`) & MSVC `??_7*`
    for (int i = 0; i < g_target.symbol_count && g_cpp_class_count < CPP_MAX_CLASSES; ++i) {
        const re_symbol_t &sym = g_target.symbols[i];
        if (sym.vaddr == 0 || sym.name[0] == '\0') {
            continue;
        }
        const char *sname = sym.name;
        if (sname[0] == '_' && sname[1] == '_' && sname[2] == 'Z') {
            ++sname;
        }
        if (kstrncmp(sname, "_ZTV", 4) == 0) {
            if (kstrncmp(sname, "_ZTVN10__cxxabiv1", 17) == 0 ||
                kstrncmp(sname, "_ZTVSt9type_info", 16) == 0) {
                continue;
            }
            try_register_itanium_vtable_at(sym.vaddr, sname, sym.size, false);
        } else if (kstrncmp(sym.name, "??_7", 4) == 0) {
            try_register_msvc_vftable_symbol(sym.vaddr, sym.name);
        }
    }

    // Step A.2: Raw 8-byte aligned data/rodata section scan for `[0ULL, typeinfo_ptr, fn_ptr_0, ...]`
    // Recovers C++ polymorphic vtables & RTTI hierarchies even in 100% stripped binaries!
    for (int s = 0; s < g_target.section_count && g_cpp_class_count < CPP_MAX_CLASSES; ++s) {
        const re_section_t &sec = g_target.sections[s];
        if (!is_scannable_vtable_data_section(sec)) {
            continue;
        }
        const uint64_t aligned_start = (sec.vaddr + 7ULL) & ~7ULL;
        const uint64_t sec_end       = sec.vaddr + sec.size;
        if (aligned_start >= sec_end || sec_end - aligned_start < 24ULL) {
            continue;
        }

        for (uint64_t cur = aligned_start;
             cur + 24ULL <= sec_end && g_cpp_class_count < CPP_MAX_CLASSES;
             cur += 8ULL) {
            if (find_recovered_class_by_vtable(cur + 16ULL) >= 0) {
                continue;
            }
            uint64_t q0 = 1ULL;
            if (!re_read_vmem(cur, &q0, 8) || q0 != 0ULL) {
                continue;
            }
            if (try_register_itanium_vtable_at(cur, nullptr, 0, true)) {
                const int last_mc = g_cpp_classes[g_cpp_class_count - 1].method_count;
                if (last_mc > 0) {
                    // Advance past `[offset_to_top, ti_ptr, fn_0 .. fn_{m-1}]`
                    cur += (1ULL + static_cast<uint64_t>(last_mc)) * 8ULL;
                }
            }
        }
    }

    // Step B: Register demangled comments, `<Cls>_vtbl` structs, and `[C++ VCALL]` inline annotations
    if (register_structs_and_comments) {
        register_cpp_symbol_comments();
        for (int c = 0; c < g_cpp_class_count; ++c) {
            register_class_vtable_struct(g_cpp_classes[c]);
        }
        register_vcall_annotations();
    }

    g_last_analyzed_raw       = g_target.raw_data;
    g_last_analyzed_size      = g_target.raw_size;
    g_last_analyzed_sym_count = g_target.symbol_count;
    g_last_registered         = register_structs_and_comments;

    return g_cpp_class_count;
}

void re_cpp_print_classes(void) {
    if (!g_target.loaded) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[C++ ABI] No target binary loaded.\n");
        return;
    }

    if (!g_last_registered ||
        g_last_analyzed_raw != g_target.raw_data ||
        g_last_analyzed_size != g_target.raw_size ||
        g_last_analyzed_sym_count != g_target.symbol_count) {
        re_cpp_analyze_rtti_vtables(true);
    }

    int total_vmethods = 0;
    int derived_count  = 0;
    for (int i = 0; i < g_cpp_class_count; ++i) {
        total_vmethods += g_cpp_classes[i].method_count;
        if (g_cpp_classes[i].base_class[0] != '\0') {
            ++derived_count;
        }
    }

    kprintf_color(COLOR_NEON_CYAN, "\x1b[96m",
                  "=== NEXUS-RE v7.0 C++ ABI RTTI, Inheritance Hierarchy & VTable Layout Report ===\n");
    kprintf_color(COLOR_FG_PRIMARY, "\x1b[37m",
                  "  Target Binary   : %s (%s)\n",
                  g_target.filepath[0] ? g_target.filepath : "<in-memory>",
                  g_target.is_pe64 ? "Win64 PE32+ / MSVC-Itanium C++ ABI"
                                   : "ELF64 / Itanium C++ ABI (_ZTV / _ZTI / _ZTS)");
    kprintf_color(COLOR_NEON_GREEN, "\x1b[92m",
                  "  Recovered RTTI  : %d polymorphic classes (%d derived) | %d virtual slots | %d vtable structs | %d vcalls\n",
                  g_cpp_class_count, derived_count, total_vmethods,
                  g_last_structs_defined, g_last_vcalls_annot);

    if (g_cpp_class_count == 0) {
        kprintf_color(COLOR_NEON_YELLOW, "\x1b[93m",
                      "  [C++ ABI] No polymorphic vtables detected (demangled C++ symbols annotated: %d).\n",
                      g_last_syms_annot);
        return;
    }

    // Visual Inheritance Hierarchy Tree
    kprintf_color(COLOR_FG_DIM, "\x1b[90m",
                  "  ------------------------------------------------------------------------------\n");
    kprintf_color(COLOR_NEON_YELLOW, "\x1b[93m",
                  "  [Polymorphic Class Inheritance Hierarchy]\n");
    for (int i = 0; i < g_cpp_class_count; ++i) {
        const cpp_class_info_t &cls = g_cpp_classes[i];
        if (cls.base_class[0] == '\0') {
            kprintf_color(COLOR_NEON_CYAN, "\x1b[96m",
                          "    [*] %s  (vptr=0x%08llx, %d vmethods)\n",
                          cls.class_name,
                          static_cast<unsigned long long>(cls.vtable_vaddr),
                          cls.method_count);
            for (int d = 0; d < g_cpp_class_count; ++d) {
                if (d != i && kstrcmp(g_cpp_classes[d].base_class, cls.class_name) == 0) {
                    kprintf_color(COLOR_NEON_GREEN, "\x1b[92m",
                                  "         `--> %s : public %s  (vptr=0x%08llx, %d vmethods)\n",
                                  g_cpp_classes[d].class_name,
                                  cls.class_name,
                                  static_cast<unsigned long long>(g_cpp_classes[d].vtable_vaddr),
                                  g_cpp_classes[d].method_count);
                }
            }
        } else if (find_recovered_class_by_name(cls.base_class) < 0) {
            kprintf_color(COLOR_NEON_GREEN, "\x1b[92m",
                          "    [*] %s : public %s  (vptr=0x%08llx, %d vmethods)\n",
                          cls.class_name,
                          cls.base_class,
                          static_cast<unsigned long long>(cls.vtable_vaddr),
                          cls.method_count);
        }
    }

    // Per-Class Detailed RTTI & VTable Slot Layout
    for (int i = 0; i < g_cpp_class_count; ++i) {
        const cpp_class_info_t &cls = g_cpp_classes[i];
        const int base_idx          = find_recovered_class_by_name(cls.base_class);

        char vtbl_struct_name[32];
        build_vtable_struct_name(cls.class_name, vtbl_struct_name, sizeof(vtbl_struct_name));

        kprintf_color(COLOR_FG_DIM, "\x1b[90m",
                      "  ------------------------------------------------------------------------------\n");
        if (cls.base_class[0] != '\0') {
            kprintf_color(COLOR_NEON_MAGENTA, "\x1b[95m",
                          "  [Class #%d] %s : public %s   (%s -> %s)\n",
                          i, cls.class_name, cls.base_class, cls.class_name, cls.base_class);
        } else {
            kprintf_color(COLOR_NEON_CYAN, "\x1b[96m",
                          "  [Class #%d] %s   [Root Polymorphic Base]\n",
                          i, cls.class_name);
        }

        if (cls.typeinfo_vaddr != 0) {
            kprintf_color(COLOR_NEON_AMBER, "\x1b[93m",
                          "    vptr (_ZTV+0x10): 0x%08llx | _ZTI (typeinfo): 0x%08llx | DB Struct: %s (%uB)\n",
                          static_cast<unsigned long long>(cls.vtable_vaddr),
                          static_cast<unsigned long long>(cls.typeinfo_vaddr),
                          vtbl_struct_name,
                          static_cast<unsigned>(cls.method_count * 8));
        } else {
            kprintf_color(COLOR_NEON_AMBER, "\x1b[93m",
                          "    vptr (_ZTV+0x10): 0x%08llx | _ZTI (typeinfo): <stripped/-fno-rtti> | DB Struct: %s (%uB)\n",
                          static_cast<unsigned long long>(cls.vtable_vaddr),
                          vtbl_struct_name,
                          static_cast<unsigned>(cls.method_count * 8));
        }

        for (int s = 0; s < cls.method_count; ++s) {
            char full_sig[192];
            resolve_vmethod_full_name(cls.method_addrs[s], cls.class_name, s, full_sig, sizeof(full_sig));

            const char *tag      = "";
            uint32_t    slot_col = COLOR_FG_PRIMARY;
            const char *ansi_col = "\x1b[37m";

            if (kstrcmp(full_sig, "__cxa_pure_virtual") == 0) {
                tag      = " [pure virtual = 0]";
                slot_col = COLOR_NEON_RED;
                ansi_col = "\x1b[91m";
            } else if (base_idx >= 0 && s < g_cpp_classes[base_idx].method_count) {
                if (g_cpp_classes[base_idx].method_addrs[s] != cls.method_addrs[s]) {
                    slot_col = COLOR_NEON_GREEN;
                    ansi_col = "\x1b[92m";
                } else {
                    tag      = " [inherited]";
                    slot_col = COLOR_FG_DIM;
                    ansi_col = "\x1b[90m";
                }
            }

            kprintf_color(slot_col, ansi_col,
                          "    [slot #%d +0x%02x] 0x%08llx -> %s%s\n",
                          s,
                          static_cast<unsigned>(s * 8),
                          static_cast<unsigned long long>(cls.method_addrs[s]),
                          full_sig,
                          tag);
        }
    }
    kprintf_color(COLOR_FG_DIM, "\x1b[90m",
                  "  ==============================================================================\n");
}

EXTERN_C_END
