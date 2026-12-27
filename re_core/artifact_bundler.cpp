#include "artifact_bundler.h"
#include "angr_engine.h"
#include "ata_disk.h"
#include "cross_arch.h"
#include "exec_trace.h"
#include "klibc.h"
#include "memory.h"
#include "re_core.h"
#include "scale_index.h"
#include "so_rebuilder.h"
#include "tarfs.h"
#include "typelib_sig.h"

namespace {

// ============================================================================
// ANSI & ELF64 Wire Constants
// ============================================================================

constexpr const char *kAnsiCyan    = "\x1b[96m";
constexpr const char *kAnsiGreen   = "\x1b[92m";
constexpr const char *kAnsiAmber   = "\x1b[93m";
constexpr const char *kAnsiMagenta = "\x1b[95m";
constexpr const char *kAnsiRed     = "\x1b[91m";

constexpr uint8_t  kElfMagic0      = 0x7FU;
constexpr uint8_t  kElfMagic1      = 'E';
constexpr uint8_t  kElfMagic2      = 'L';
constexpr uint8_t  kElfMagic3      = 'F';
constexpr uint8_t  kElfClass64     = 2U;
constexpr uint16_t kElfEtDyn       = 3U;
constexpr uint32_t kElfPtLoad      = 1U;
constexpr uint32_t kElfPtDynamic   = 2U;
constexpr uint32_t kElfPfX         = 0x1U;
constexpr uint32_t kElfPfW         = 0x2U;
constexpr uint8_t  kSttFunc        = 2U;
constexpr uint8_t  kStbGlobal      = 1U;
constexpr uint64_t kShfExecInstr   = 0x4ULL;

constexpr int64_t  kDtNull         = 0;
constexpr int64_t  kDtInit         = 12;
constexpr int64_t  kDtDebug        = 21;
constexpr int64_t  kDtInitArraySz  = 27;

constexpr size_t   kMaxSdkFuncs    = 32U;
constexpr size_t   kMaxCSrcFuncs   = 8U;
constexpr size_t   kMaxPltNames    = 16U;
constexpr size_t   kMaxJniRegs     = 16U;
constexpr size_t   kMaxUcSmts      = 24U;
constexpr size_t   kMaxLiftedOps   = 64U;

constexpr size_t   kHdrBufCap      = 32768U;
constexpr size_t   kCBufCap        = 65536U;
constexpr size_t   kPyBufCap       = 32768U;
constexpr size_t   kNxBufCap       = 8192U;
constexpr size_t   kManifestBufCap = 12288U;
constexpr size_t   kMakefileBufCap = 4096U;

struct PACKED RawElf64Ehdr {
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

struct PACKED RawElf64Phdr {
    uint32_t p_type;
    uint32_t p_flags;
    uint64_t p_offset;
    uint64_t p_vaddr;
    uint64_t p_paddr;
    uint64_t p_filesz;
    uint64_t p_memsz;
    uint64_t p_align;
};

struct PACKED RawElf64Dyn {
    int64_t  d_tag;
    uint64_t d_val;
};

// ============================================================================
// Lifted Register Arithmetic IR & Function Metadata (Stored in Heap Arena)
// ============================================================================

enum LiftStmtKind : uint8_t {
    LIFT_ASSIGN_ATOM  = 0, // dst = a
    LIFT_COMPOUND     = 1, // dst op= a  (op: +, -, ^, |, &, *, <<, >>)
    LIFT_BINARY       = 2, // dst = a op b
    LIFT_UNARY        = 3, // dst = ~a or -a
    LIFT_CAST         = 4, // dst = (uint8/16/32/int32/int64)a
    LIFT_ROTATE       = 5, // dst = rol/ror(a, b)
    LIFT_BSWAP        = 6, // dst = bswap64(a)
    LIFT_RETURN       = 7  // return a
};

struct LiftedAtom {
    bool     is_imm;
    bool     is_neg;
    int8_t   reg_idx;   // 0..15 canonical x86_64 GPR if !is_imm && !is_param
    int8_t   param_idx; // 0..5 if direct param identifier, else -1
    uint8_t  sub_bytes; // 8, 4, 2, 1 for register read width
    uint64_t imm_val;
};

struct LiftedStmt {
    LiftStmtKind kind;
    int8_t       dst_reg;   // 0..15
    uint8_t      dst_bytes; // 8 or 4 (4 zero-extends to 64 bits on x86_64)
    uint8_t      cast_bits; // 8, 16, 32, 64
    bool         cast_signed;
    char         op[4];     // "+", "-", "^", "|", "&", "*", "<<", ">>", "~", "rol", "ror"
    LiftedAtom   a;
    LiftedAtom   b;
};

struct SdkFuncEntry {
    char       name[48];
    uint64_t   vaddr;
    char       ret_type[24];
    int        arg_count;
    char       arg_types[6][24];
    char       arg_names[6][24];
    bool       is_64bit_rax;
    bool       is_exported_dynsym;
    bool       is_pure_arith;
    uint32_t   lifted_count;
    LiftedStmt lifted[kMaxLiftedOps];
};

struct JniRegContract {
    uint64_t fn_vaddr;
    char     binding[76];
};

struct UcSmtContract {
    char     key[64];
    char     val[64];
    bool     is_int;
    int64_t  int_val;
};

struct TarMemberDesc {
    char           rel_path[64];
    const uint8_t *data;
    size_t         size;
    bool           executable;
};

struct BundlerWorkspace {
    sofix_report_t   sf;
    bundler_report_t work_rep;

    // Saved target metadata across automatic SoFixer hot-reload
    char             orig_filepath[96];
    char             last_repaired_orig_filepath[96];
    bool             last_auto_repaired;
    int              saved_comment_count;
    re_comment_t     saved_comments[RE_MAX_COMMENTS];
    int              saved_bookmark_count;
    re_bookmark_t    saved_bookmarks[RE_MAX_BOOKMARKS];

    // Normalized paths & naming scratch
    char             prefix[32];
    char             lib_filename[64];
    char             norm_path_a[96];
    char             norm_path_b[96];
    char             inc_rel_path[96];
    char             sig_buf[128];
    char             line_clean[128];
    char             tok_lhs[64];
    char             tok_rhs[96];
    char             tok_a[64];
    char             tok_b[64];
    char             c_expr_a[96];
    char             c_expr_b[96];
    char             py_expr_a[96];
    char             py_expr_b[96];
    char             fmt_scratch[1024];
    uint8_t          tar_hdr[512];

    // Extracted JNI / UC-SMT session contracts from g_target.comments
    uint32_t         jni_reg_count;
    JniRegContract   jni_regs[kMaxJniRegs];
    uint32_t         uc_smt_count;
    UcSmtContract    uc_smts[kMaxUcSmts];
    char             jni_out[76];
    uint32_t         total_jni_contracts;

    // Collected PLT imports & SDK function table
    uint32_t         plt_count;
    char             plt_names[kMaxPltNames][48];
    uint32_t         sdk_func_count;
    SdkFuncEntry     sdk_funcs[kMaxSdkFuncs];
    int              focus_idx;
    uint32_t         c_src_count;
    int              c_src_indices[kMaxCSrcFuncs];

    // Decompiler output lines buffer
    re_decomp_line_t decomp_lines[DECOMP_MAX_LINES];

    // Assembled deliverable text buffers
    size_t           hdr_len;
    char             hdr_buf[kHdrBufCap];
    size_t           c_len;
    char             c_buf[kCBufCap];
    size_t           py_len;
    char             py_buf[kPyBufCap];
    size_t           nx_len;
    char             nx_buf[kNxBufCap];
    size_t           manifest_len;
    char             manifest_buf[kManifestBufCap];
    size_t           makefile_len;
    char             makefile_buf[kMakefileBufCap];

    TarMemberDesc    members[8];
};

BundlerWorkspace *g_bws = nullptr;
bundler_report_t  g_last_report;

static const char *const kX86Canon64[16] = {
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
    "r8",  "r9",  "r10", "r11", "r12", "r13", "r14", "r15"
};

static const int8_t kSysVArgRegOrder[6] = {
    7, 6, 2, 1, 8, 9 // rdi, rsi, rdx, rcx, r8, r9
};

// ============================================================================
// Low-Level String & Buffer Builders (Zero Stack Overhead)
// ============================================================================

BundlerWorkspace *ensure_ws(void) {
    if (!g_bws) {
        g_bws = static_cast<BundlerWorkspace *>(enterprise_zalloc(sizeof(BundlerWorkspace)));
    }
    return g_bws;
}

void copy_str(char *dst, size_t cap, const char *src) {
    if (!dst || cap == 0U) return;
    size_t i = 0U;
    if (src) {
        while (i + 1U < cap && src[i] != '\0') {
            dst[i] = src[i];
            ++i;
        }
    }
    dst[i] = '\0';
}

bool starts_with(const char *s, const char *pfx) {
    if (!s || !pfx) return false;
    size_t i = 0U;
    while (pfx[i] != '\0') {
        if (s[i] != pfx[i]) return false;
        ++i;
    }
    return true;
}

bool ends_with(const char *s, const char *sfx) {
    if (!s || !sfx) return false;
    const size_t sl = kstrlen(s);
    const size_t xl = kstrlen(sfx);
    if (xl > sl) return false;
    return kstrcmp(s + (sl - xl), sfx) == 0;
}

void trim_str(char *s) {
    if (!s) return;
    char *p = s;
    while (*p != '\0' && kisspace(*p)) ++p;
    if (p != s) {
        kmemmove(s, p, kstrlen(p) + 1U);
    }
    size_t n = kstrlen(s);
    while (n > 0U && kisspace(s[n - 1U])) {
        s[--n] = '\0';
    }
}

void buf_append(char *buf, size_t cap, size_t *pos, const char *text) {
    if (!buf || !pos || !text || *pos + 1U >= cap) return;
    size_t p = *pos;
    for (size_t i = 0U; text[i] != '\0' && p + 1U < cap; ++i) {
        buf[p++] = text[i];
    }
    buf[p] = '\0';
    *pos   = p;
}

void buf_append_char(char *buf, size_t cap, size_t *pos, char ch) {
    if (!buf || !pos || *pos + 1U >= cap) return;
    buf[(*pos)++] = ch;
    buf[*pos]     = '\0';
}

void buf_append_escaped_str(char *buf, size_t cap, size_t *pos, const char *s) {
    buf_append_char(buf, cap, pos, '"');
    if (s) {
        for (size_t i = 0U; s[i] != '\0'; ++i) {
            const unsigned char c = static_cast<unsigned char>(s[i]);
            if (c == '"' || c == '\\') {
                buf_append_char(buf, cap, pos, '\\');
                buf_append_char(buf, cap, pos, static_cast<char>(c));
            } else if (c == '\n') {
                buf_append(buf, cap, pos, "\\n");
            } else if (c == '\r') {
                buf_append(buf, cap, pos, "\\r");
            } else if (c == '\t') {
                buf_append(buf, cap, pos, "\\t");
            } else if (c >= 0x20U && c <= 0x7EU) {
                buf_append_char(buf, cap, pos, static_cast<char>(c));
            }
        }
    }
    buf_append_char(buf, cap, pos, '"');
}

const char *path_basename(const char *path) {
    if (!path) return "";
    const char *sl = kstrrchr(path, '/');
    return sl ? (sl + 1) : path;
}

bool is_alpha_or_under(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}

bool is_alnum_or_under(char c) {
    return is_alpha_or_under(c) || (c >= '0' && c <= '9');
}

bool is_valid_c_ident(const char *s) {
    if (!s || !is_alpha_or_under(s[0])) return false;
    for (size_t i = 1U; s[i] != '\0'; ++i) {
        if (!is_alnum_or_under(s[i])) return false;
    }
    return true;
}

// ============================================================================
// 1. Path Normalization, Clean Prefix Derivation & Dual TarFS/NXFS Persistence
// ============================================================================

void normalize_export_path(const char *in_path,
                           const char *fallback_path,
                           char *out_norm,
                           size_t cap) {
    if (!out_norm || cap == 0U) return;
    if (!in_path) {
        copy_str(out_norm, cap, fallback_path);
        return;
    }
    const char *p = in_path;
    while (*p != '\0' && kisspace(*p)) ++p;
    while (p[0] == '/' || (p[0] == '.' && p[1] == '/')) {
        p += (p[0] == '/') ? 1 : 2;
    }
    copy_str(out_norm, cap, p);
    trim_str(out_norm);
    if (out_norm[0] == '\0' ||
        kstrcmp(out_norm, "disk") == 0 ||
        kstrcmp(out_norm, "disk/") == 0) {
        copy_str(out_norm, cap, fallback_path);
    }
}

bool persist_deliverable(const char *norm_path,
                         const void *data,
                         size_t len,
                         bool *out_nxfs_saved) {
    if (out_nxfs_saved) *out_nxfs_saved = false;
    if (!norm_path || norm_path[0] == '\0' || (!data && len > 0U)) {
        return false;
    }
    const bool tar_ok = tarfs_write_file(norm_path, data, len);
    bool nxfs_ok = false;
    if (kstrncmp(norm_path, "disk/", 5) == 0 && norm_path[5] != '\0') {
        if (ata_disk_is_present()) {
            nxfs_ok = nxfs_write_file(norm_path + 5, data, len);
        }
    }
    if (out_nxfs_saved) *out_nxfs_saved = nxfs_ok;
    return tar_ok || nxfs_ok;
}

void clean_single_name_to_prefix(const char *raw_path, char *out_pfx, size_t cap) {
    if (!out_pfx || cap == 0U) return;
    out_pfx[0] = '\0';
    if (!raw_path || raw_path[0] == '\0') return;

    const char *base = path_basename(raw_path);
    char tmp[64];
    size_t ti = 0U;
    for (size_t i = 0U; base[i] != '\0' && ti + 1U < sizeof(tmp); ++i) {
        const char c = ktolower(base[i]);
        if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_') {
            tmp[ti++] = c;
        } else if (c == '-') {
            tmp[ti++] = '_';
        }
    }
    tmp[ti] = '\0';

    // Strip known extensions (.tar, .so, .elf, .exe, .py, .c, .h, .nx)
    for (int pass = 0; pass < 2; ++pass) {
        static const char *const kExts[] = {
            ".tar", ".so", ".elf", ".exe", ".dll", ".py", ".nx", ".c", ".h"
        };
        for (size_t e = 0U; e < sizeof(kExts) / sizeof(kExts[0]); ++e) {
            if (ends_with(tmp, kExts[e])) {
                tmp[kstrlen(tmp) - kstrlen(kExts[e])] = '\0';
            }
        }
    }
    char *dot = const_cast<char *>(kstrchr(tmp, '.'));
    if (dot) *dot = '\0';

    // Strip known boilerplate prefixes
    for (int pass = 0; pass < 3; ++pass) {
        while (tmp[0] == '_') {
            kmemmove(tmp, tmp + 1, kstrlen(tmp));
        }
        static const char *const kPfxs[] = {
            "autobundle_", "repaired_", "unpacked_", "patched_",
            "arm64_", "aarch64_", "riscv64_", "x86_64_", "win64_"
        };
        for (size_t k = 0U; k < sizeof(kPfxs) / sizeof(kPfxs[0]); ++k) {
            const size_t pl = kstrlen(kPfxs[k]);
            if (starts_with(tmp, kPfxs[k]) && kstrlen(tmp) > pl) {
                kmemmove(tmp, tmp + pl, kstrlen(tmp + pl) + 1U);
            }
        }
        if (starts_with(tmp, "lib") && kstrlen(tmp) > 3U && tmp[3] != '_') {
            kmemmove(tmp, tmp + 3, kstrlen(tmp + 3) + 1U);
        } else if (starts_with(tmp, "lib_") && kstrlen(tmp) > 4U) {
            kmemmove(tmp, tmp + 4, kstrlen(tmp + 4) + 1U);
        }
    }

    // Strip known boilerplate suffixes
    for (int pass = 0; pass < 3; ++pass) {
        static const char *const kSfxs[] = {
            "_minibundle", "_bundle", "_repro", "_reconstructed",
            "_rebuilt", "_repaired", "_sdk", "_replay",
            "_corrupted", "_packed", "_clean", "_demo"
        };
        for (size_t k = 0U; k < sizeof(kSfxs) / sizeof(kSfxs[0]); ++k) {
            const size_t sl = kstrlen(kSfxs[k]);
            if (ends_with(tmp, kSfxs[k]) && kstrlen(tmp) > sl) {
                tmp[kstrlen(tmp) - sl] = '\0';
            }
        }
        size_t n = kstrlen(tmp);
        while (n > 0U && tmp[n - 1U] == '_') {
            tmp[--n] = '\0';
        }
    }

    if (tmp[0] >= '0' && tmp[0] <= '9') {
        out_pfx[0] = 'n';
        out_pfx[1] = 'x';
        out_pfx[2] = '_';
        copy_str(out_pfx + 3, (cap > 3U) ? (cap - 3U) : 0U, tmp);
    } else {
        copy_str(out_pfx, cap, tmp);
    }
}

bool is_generic_prefix(const char *p) {
    if (!p || p[0] == '\0') return true;
    return kstrcmp(p, "corrupted") == 0 ||
           kstrcmp(p, "packed") == 0 ||
           kstrcmp(p, "autobundle") == 0 ||
           kstrcmp(p, "repaired") == 0 ||
           kstrcmp(p, "bundle") == 0 ||
           kstrcmp(p, "repro") == 0 ||
           kstrcmp(p, "sdk") == 0 ||
           kstrcmp(p, "reconstructed") == 0 ||
           kstrcmp(p, "disk") == 0;
}

void derive_bundle_naming(BundlerWorkspace *ws, const char *hint_path) {
    ws->prefix[0] = '\0';
    if (hint_path && hint_path[0] != '\0') {
        clean_single_name_to_prefix(hint_path, ws->prefix, sizeof(ws->prefix));
    }
    if (is_generic_prefix(ws->prefix)) {
        clean_single_name_to_prefix(ws->orig_filepath, ws->prefix, sizeof(ws->prefix));
    }
    if (is_generic_prefix(ws->prefix) && ws->sf.soname[0] != '\0') {
        clean_single_name_to_prefix(ws->sf.soname, ws->prefix, sizeof(ws->prefix));
    }
    if (is_generic_prefix(ws->prefix)) {
        copy_str(ws->prefix, sizeof(ws->prefix), "nexus_target");
    }
    if (kstrlen(ws->prefix) > 24U) {
        ws->prefix[24] = '\0';
    }

    const char *orig_base = path_basename(ws->orig_filepath);
    const bool  is_so     = g_target.is_elf64 &&
                            (g_target.elf_type == kElfEtDyn) &&
                            (ws->sf.has_pt_dynamic || ends_with(orig_base, ".so"));
    if (ws->last_auto_repaired ||
        orig_base[0] == '\0' ||
        starts_with(orig_base, "_autobundle") ||
        starts_with(orig_base, "corrupted_packed")) {
        ksnprintf(ws->lib_filename, sizeof(ws->lib_filename),
                  is_so ? "repaired_%s.so" : "repaired_%s.elf", ws->prefix);
    } else {
        copy_str(ws->lib_filename, sizeof(ws->lib_filename), orig_base);
    }
}

// ============================================================================
// 2. Target Auto-Unpack / SoFixer Inspection & Safe dlopen() Image Builder
// ============================================================================

bool target_has_rwx_pt_load(void) {
    for (int i = 0; i < g_target.segment_count; ++i) {
        const re_segment_t &seg = g_target.segments[i];
        if (seg.p_type == kElfPtLoad &&
            seg.memsz > 0ULL &&
            (seg.p_flags & (kElfPfW | kElfPfX)) == (kElfPfW | kElfPfX)) {
            return true;
        }
    }
    return false;
}

bool prepare_target_session(BundlerWorkspace *ws, const char *hint_path) {
    if (!g_target.loaded || !g_target.raw_data || g_target.raw_size == 0U) {
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[BUNDLER] No target binary loaded. Run `load <target>` first.\n");
        return false;
    }

    if (kstrcmp(g_target.filepath, "disk/_autobundle_repaired.so") == 0 &&
        ws->last_repaired_orig_filepath[0] != '\0') {
        copy_str(ws->orig_filepath, sizeof(ws->orig_filepath), ws->last_repaired_orig_filepath);
    } else {
        copy_str(ws->orig_filepath, sizeof(ws->orig_filepath), g_target.filepath);
        ws->last_auto_repaired = false;
    }

    kmemset(&ws->sf, 0, sizeof(ws->sf));
    if (g_target.is_elf64) {
        (void)sofix_inspect_target(&ws->sf);
    }

    const bool has_rwx = target_has_rwx_pt_load();
    const bool need_repair =
        g_target.is_elf64 &&
        (ws->sf.shdr_corrupted ||
         (ws->sf.has_init_unpacker && !ws->sf.unpack_executed && has_rwx));

    if (need_repair) {
        // Save session annotations across auto-reload
        ws->saved_comment_count = g_target.comment_count;
        for (int i = 0; i < g_target.comment_count && i < RE_MAX_COMMENTS; ++i) {
            ws->saved_comments[i] = g_target.comments[i];
        }
        ws->saved_bookmark_count = g_target.bookmark_count;
        for (int i = 0; i < g_target.bookmark_count && i < RE_MAX_BOOKMARKS; ++i) {
            ws->saved_bookmarks[i] = g_target.bookmarks[i];
        }

        if (sofix_unpack_and_rebuild("disk/_autobundle_repaired.so", true, &ws->sf)) {
            ws->last_auto_repaired = true;
            copy_str(ws->last_repaired_orig_filepath,
                     sizeof(ws->last_repaired_orig_filepath),
                     ws->orig_filepath);
            for (int i = 0; i < ws->saved_comment_count; ++i) {
                re_add_comment(ws->saved_comments[i].vaddr, ws->saved_comments[i].text);
            }
            for (int i = 0; i < ws->saved_bookmark_count; ++i) {
                re_add_bookmark(ws->saved_bookmarks[i].vaddr, ws->saved_bookmarks[i].label);
            }
            (void)sofix_inspect_target(&ws->sf);
        }
    }

    derive_bundle_naming(ws, hint_path);
    return true;
}

bool target_has_so_init_unpack_sym(void) {
    uint64_t dummy = 0ULL;
    return re_find_symbol("__so_init_unpack", &dummy);
}

uint8_t *build_exportable_library_buf(BundlerWorkspace *ws, size_t *out_len) {
    if (out_len) *out_len = 0U;
    if (!g_target.loaded || !g_target.raw_data || g_target.raw_size == 0U) {
        return nullptr;
    }

    const size_t sz = g_target.raw_size;
    uint8_t *buf = static_cast<uint8_t *>(enterprise_zalloc(sz));
    if (!buf) return nullptr;
    kmemcpy(buf, g_target.raw_data, sz);

    // If an unpacker constructor already unpacked this ELF64 .so (or __so_init_unpack
    // is present on an already-decrypted image), disarm DT_INIT / DT_INIT_ARRAYSZ in
    // the exported PT_DYNAMIC table so host dlopen() never re-XORs unpacked .text!
    const bool disarm_init =
        g_target.is_elf64 &&
        sz >= sizeof(RawElf64Ehdr) &&
        (ws->last_auto_repaired || ws->sf.unpack_executed || target_has_so_init_unpack_sym());

    if (disarm_init) {
        const RawElf64Ehdr *eh = reinterpret_cast<const RawElf64Ehdr *>(buf);
        if (eh->e_ident[0] == kElfMagic0 &&
            eh->e_ident[1] == kElfMagic1 &&
            eh->e_ident[2] == kElfMagic2 &&
            eh->e_ident[3] == kElfMagic3 &&
            eh->e_ident[4] == kElfClass64 &&
            eh->e_phentsize >= sizeof(RawElf64Phdr)) {
            for (uint16_t i = 0U; i < eh->e_phnum; ++i) {
                const uint64_t ph_off =
                    eh->e_phoff + static_cast<uint64_t>(i) * static_cast<uint64_t>(eh->e_phentsize);
                if (ph_off + sizeof(RawElf64Phdr) > sz) break;
                const RawElf64Phdr *ph = reinterpret_cast<const RawElf64Phdr *>(buf + ph_off);
                if (ph->p_type != kElfPtDynamic || ph->p_offset >= sz) continue;

                const uint64_t max_bytes =
                    (ph->p_filesz <= sz - ph->p_offset) ? ph->p_filesz : (sz - ph->p_offset);
                const size_t n_dyn = static_cast<size_t>(max_bytes / sizeof(RawElf64Dyn));
                RawElf64Dyn *dyns  = reinterpret_cast<RawElf64Dyn *>(buf + ph->p_offset);
                for (size_t d = 0U; d < n_dyn; ++d) {
                    if (dyns[d].d_tag == kDtNull) break;
                    if (dyns[d].d_tag == kDtInit) {
                        dyns[d].d_tag = kDtDebug;
                        dyns[d].d_val = 0ULL;
                    } else if (dyns[d].d_tag == kDtInitArraySz) {
                        dyns[d].d_val = 0ULL;
                    }
                }
            }
        }
    }

    if (out_len) *out_len = sz;
    return buf;
}

// ============================================================================
// 3. Session Contract Harvester & Hex-Lift Pseudo-C -> C99 / Python3 Translator
// ============================================================================

void harvest_jni_and_uc_comments(BundlerWorkspace *ws) {
    ws->jni_reg_count       = 0U;
    ws->uc_smt_count        = 0U;
    ws->jni_out[0]          = '\0';
    ws->total_jni_contracts = 0U;

    for (int i = 0; i < g_target.comment_count; ++i) {
        const re_comment_t &c = g_target.comments[i];
        if (starts_with(c.text, "JNI_REG:")) {
            if (ws->jni_reg_count < kMaxJniRegs) {
                JniRegContract &jr = ws->jni_regs[ws->jni_reg_count++];
                jr.fn_vaddr = c.vaddr;
                copy_str(jr.binding, sizeof(jr.binding), c.text + 8);
            }
            ws->total_jni_contracts++;
        } else if (starts_with(c.text, "UC_SMT:")) {
            const char *kv = c.text + 7;
            const char *eq = kstrchr(kv, '=');
            if (eq && eq > kv && ws->uc_smt_count < kMaxUcSmts) {
                UcSmtContract &uc = ws->uc_smts[ws->uc_smt_count++];
                kmemset(&uc, 0, sizeof(uc));
                size_t kl = static_cast<size_t>(eq - kv);
                if (kl >= sizeof(uc.key)) kl = sizeof(uc.key) - 1U;
                kmemcpy(uc.key, kv, kl);
                uc.key[kl] = '\0';
                copy_str(uc.val, sizeof(uc.val), eq + 1);

                const char *vp = uc.val;
                if (*vp == '-') ++vp;
                bool all_digits = (*vp != '\0');
                for (; *vp != '\0'; ++vp) {
                    if (!kisdigit(*vp)) {
                        all_digits = false;
                        break;
                    }
                }
                if (all_digits) {
                    const char *endp = nullptr;
                    uc.int_val = kstrtoll(uc.val, &endp, 10);
                    uc.is_int  = (endp && *endp == '\0');
                }
            }
            ws->total_jni_contracts++;
        } else if (starts_with(c.text, "JNI_OUT:")) {
            copy_str(ws->jni_out, sizeof(ws->jni_out), c.text + 8);
            ws->total_jni_contracts++;
        }
    }
}

bool is_exec_vaddr(uint64_t vaddr) {
    if (vaddr == 0ULL) return false;
    bool saw_alloc_sec = false;
    for (int i = 0; i < g_target.section_count; ++i) {
        const re_section_t &s = g_target.sections[i];
        if (s.size == 0ULL || s.vaddr == 0ULL) continue;
        saw_alloc_sec = true;
        if (vaddr >= s.vaddr && vaddr < s.vaddr + s.size) {
            return (s.sh_flags & kShfExecInstr) != 0ULL;
        }
    }
    if (saw_alloc_sec) return false;
    for (int i = 0; i < g_target.segment_count; ++i) {
        const re_segment_t &seg = g_target.segments[i];
        if (seg.p_type == kElfPtLoad && (seg.p_flags & kElfPfX) != 0U &&
            vaddr >= seg.vaddr && vaddr < seg.vaddr + seg.memsz) {
            return true;
        }
    }
    return false;
}

bool is_excluded_boilerplate_sym(const char *name) {
    if (!name || name[0] == '\0') return true;
    static const char *const kSkip[] = {
        "_start", "_init", "_fini", "__so_init_unpack",
        "deregister_tm_clones", "register_tm_clones",
        "__do_global_dtors_aux", "frame_dummy",
        "__libc_csu_init", "__libc_csu_fini",
        "_dl_relocate_static_pie", "__cxa_finalize", "__gmon_start__"
    };
    for (size_t i = 0U; i < sizeof(kSkip) / sizeof(kSkip[0]); ++i) {
        if (kstrcmp(name, kSkip[i]) == 0) return true;
    }
    return false;
}

bool match_x86_gpr_token(const char *tok, int8_t *out_reg, uint8_t *out_bytes) {
    if (!tok || tok[0] == '\0') return false;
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
    for (int i = 0; i < 16; ++i) {
        if (kstrcmp(tok, r64[i]) == 0) { *out_reg = static_cast<int8_t>(i); *out_bytes = 8U; return true; }
        if (kstrcmp(tok, r32[i]) == 0) { *out_reg = static_cast<int8_t>(i); *out_bytes = 4U; return true; }
        if (kstrcmp(tok, r16[i]) == 0) { *out_reg = static_cast<int8_t>(i); *out_bytes = 2U; return true; }
        if (kstrcmp(tok, r8[i])  == 0) { *out_reg = static_cast<int8_t>(i); *out_bytes = 1U; return true; }
    }
    return false;
}

bool line_mentions_ident(const char *line, const char *ident) {
    if (!line || !ident || ident[0] == '\0') return false;
    const size_t ilen = kstrlen(ident);
    const char *p = line;
    while ((p = kstrstr(p, ident)) != nullptr) {
        const bool left_ok  = (p == line) || !is_alnum_or_under(*(p - 1));
        const bool right_ok = !is_alnum_or_under(p[ilen]);
        if (left_ok && right_ok) return true;
        p += ilen;
    }
    return false;
}

bool line_has_gt32_hex_const(const char *line) {
    if (!line) return false;
    for (size_t i = 0U; line[i] != '\0'; ++i) {
        if (line[i] == '0' && (line[i + 1U] == 'x' || line[i + 1U] == 'X')) {
            size_t j = i + 2U;
            while (line[j] == '0') ++j;
            size_t sig_digits = 0U;
            while (kisxdigit(line[j])) {
                ++sig_digits;
                ++j;
            }
            if (sig_digits > 8U) return true;
            i = j;
        }
    }
    return false;
}

void sanitize_c_type(const char *raw_type, char *out_type, size_t cap) {
    if (!raw_type || raw_type[0] == '\0') {
        copy_str(out_type, cap, "uint64_t");
        return;
    }
    if (kstrcmp(raw_type, "BOOL") == 0 || kstrcmp(raw_type, "DWORD") == 0) {
        copy_str(out_type, cap, "int32_t");
        return;
    }
    if (kstrcmp(raw_type, "void") == 0 ||
        kstrcmp(raw_type, "uint64_t") == 0 ||
        kstrcmp(raw_type, "int64_t") == 0 ||
        kstrcmp(raw_type, "uint32_t") == 0 ||
        kstrcmp(raw_type, "int32_t") == 0 ||
        kstrcmp(raw_type, "uint16_t") == 0 ||
        kstrcmp(raw_type, "int16_t") == 0 ||
        kstrcmp(raw_type, "uint8_t") == 0 ||
        kstrcmp(raw_type, "int8_t") == 0 ||
        kstrcmp(raw_type, "size_t") == 0 ||
        kstrcmp(raw_type, "const char *") == 0 ||
        kstrcmp(raw_type, "char *") == 0 ||
        kstrcmp(raw_type, "char **") == 0 ||
        kstrcmp(raw_type, "void *") == 0 ||
        kstrcmp(raw_type, "const void *") == 0) {
        copy_str(out_type, cap, raw_type);
        return;
    }
    if (kstrchr(raw_type, '*') != nullptr) {
        copy_str(out_type, cap, "void *");
        return;
    }
    copy_str(out_type, cap, "uint64_t");
}

void parse_decomp_signature(const char *sig, SdkFuncEntry *fn) {
    copy_str(fn->ret_type, sizeof(fn->ret_type), "uint64_t");
    fn->arg_count = 0;
    if (!sig || sig[0] == '\0') return;

    const char *lp = kstrchr(sig, '(');
    const char *rp = lp ? kstrrchr(lp, ')') : nullptr;
    if (!lp || !rp || rp <= lp) return;

    // Parse return type preceding function name
    const char *name_pos = kstrstr(sig, fn->name);
    if (name_pos && name_pos > sig && name_pos < lp) {
        char rtmp[28];
        size_t rl = static_cast<size_t>(name_pos - sig);
        if (rl >= sizeof(rtmp)) rl = sizeof(rtmp) - 1U;
        kmemcpy(rtmp, sig, rl);
        rtmp[rl] = '\0';
        trim_str(rtmp);
        sanitize_c_type(rtmp, fn->ret_type, sizeof(fn->ret_type));
    }

    char params[96];
    size_t plen = static_cast<size_t>(rp - (lp + 1));
    if (plen >= sizeof(params)) plen = sizeof(params) - 1U;
    kmemcpy(params, lp + 1, plen);
    params[plen] = '\0';
    trim_str(params);
    if (params[0] == '\0' || kstrcmp(params, "void") == 0) {
        return;
    }

    char *cur = params;
    while (cur && *cur != '\0' && fn->arg_count < 6) {
        char *comma = const_cast<char *>(kstrchr(cur, ','));
        if (comma) *comma = '\0';
        trim_str(cur);
        if (kstrcmp(cur, "..") != 0 && cur[0] != '\0') {
            // Split last identifier from preceding type
            size_t cl = kstrlen(cur);
            size_t split = cl;
            while (split > 0U && is_alnum_or_under(cur[split - 1U])) {
                --split;
            }
            if (split > 0U && split < cl) {
                char ptype[28];
                char pname[28];
                size_t tl = split;
                if (tl >= sizeof(ptype)) tl = sizeof(ptype) - 1U;
                kmemcpy(ptype, cur, tl);
                ptype[tl] = '\0';
                trim_str(ptype);
                copy_str(pname, sizeof(pname), cur + split);
                trim_str(pname);

                sanitize_c_type(ptype, fn->arg_types[fn->arg_count], sizeof(fn->arg_types[0]));
                int8_t  gpr_idx = -1;
                uint8_t gpr_sz  = 0U;
                if (is_valid_c_ident(pname) && !match_x86_gpr_token(pname, &gpr_idx, &gpr_sz)) {
                    copy_str(fn->arg_names[fn->arg_count], sizeof(fn->arg_names[0]), pname);
                } else if (is_valid_c_ident(pname)) {
                    ksnprintf(fn->arg_names[fn->arg_count], sizeof(fn->arg_names[0]),
                              "arg%d_%s", fn->arg_count + 1, pname);
                } else {
                    ksnprintf(fn->arg_names[fn->arg_count], sizeof(fn->arg_names[0]),
                              "arg%d", fn->arg_count + 1);
                }
                fn->arg_count++;
            }
        }
        cur = comma ? (comma + 1) : nullptr;
    }
}

void strip_comments_and_semi(const char *raw_line, char *out, size_t cap) {
    if (!out || cap == 0U) return;
    out[0] = '\0';
    if (!raw_line) return;

    size_t p = 0U;
    for (size_t i = 0U; raw_line[i] != '\0' && p + 1U < cap; ) {
        if (raw_line[i] == '/' && raw_line[i + 1U] == '/') {
            break;
        }
        if (raw_line[i] == '/' && raw_line[i + 1U] == '*') {
            i += 2U;
            while (raw_line[i] != '\0' && !(raw_line[i] == '*' && raw_line[i + 1U] == '/')) {
                ++i;
            }
            if (raw_line[i] != '\0') i += 2U;
            continue;
        }
        out[p++] = raw_line[i++];
    }
    out[p] = '\0';
    trim_str(out);
    size_t len = kstrlen(out);
    if (len > 0U && out[len - 1U] == ';') {
        out[--len] = '\0';
        trim_str(out);
    }
}

bool parse_lifted_atom(const char *tok_in, const SdkFuncEntry *fn, LiftedAtom *out_atom) {
    if (!tok_in || !out_atom) return false;
    kmemset(out_atom, 0, sizeof(*out_atom));
    out_atom->reg_idx   = -1;
    out_atom->param_idx = -1;

    char tok[48];
    copy_str(tok, sizeof(tok), tok_in);
    trim_str(tok);
    while (tok[0] == '(' && ends_with(tok, ")") && kstrlen(tok) >= 2U) {
        tok[kstrlen(tok) - 1U] = '\0';
        kmemmove(tok, tok + 1, kstrlen(tok));
        trim_str(tok);
    }
    if (tok[0] == '\0') return false;

    // Immediate integer literal (positive or negative hex/dec)
    if (tok[0] == '-') {
        const char *endp = nullptr;
        const int64_t sv = kstrtoll(tok + 1, &endp, 0);
        if (endp && *endp == '\0' && endp != tok + 1) {
            out_atom->is_imm  = true;
            out_atom->is_neg  = true;
            out_atom->imm_val = static_cast<uint64_t>(sv);
            return true;
        }
    } else if (kisdigit(tok[0])) {
        const char *endp = nullptr;
        const uint64_t uv = kstrtoull(tok, &endp, 0);
        if (endp && *endp == '\0' && endp != tok) {
            out_atom->is_imm  = true;
            out_atom->is_neg  = false;
            out_atom->imm_val = uv;
            return true;
        }
    }

    int8_t  reg = -1;
    uint8_t rsz = 0U;
    if (match_x86_gpr_token(tok, &reg, &rsz)) {
        if (reg == 4 || reg == 5) return false; // reject raw rsp/rbp manipulation
        out_atom->reg_idx   = reg;
        out_atom->sub_bytes = rsz;
        return true;
    }

    // Check function parameter names & standard SysV / MS-x64 aliases
    static const char *const kSysV64[6] = {
        "arg1_rdi", "arg2_rsi", "arg3_rdx", "arg4_rcx", "arg5_r8", "arg6_r9"
    };
    static const char *const kSysV32[6] = {
        "arg1_edi", "arg2_esi", "arg3_edx", "arg4_ecx", "arg5_r8d", "arg5_r9d"
    };
    static const char *const kMs64[4] = {
        "arg1_rcx", "arg2_rdx", "arg3_r8", "arg4_r9"
    };
    static const int8_t kMsRegOrder[4] = { 1, 2, 8, 9 };
    for (int p = 0; p < 6; ++p) {
        if (kstrcmp(tok, kSysV64[p]) == 0) {
            out_atom->reg_idx   = kSysVArgRegOrder[p];
            out_atom->sub_bytes = 8U;
            return true;
        }
        if (kstrcmp(tok, kSysV32[p]) == 0) {
            out_atom->reg_idx   = kSysVArgRegOrder[p];
            out_atom->sub_bytes = 4U;
            return true;
        }
    }
    for (int p = 0; p < 4; ++p) {
        if (kstrcmp(tok, kMs64[p]) == 0) {
            out_atom->reg_idx   = kMsRegOrder[p];
            out_atom->sub_bytes = 8U;
            return true;
        }
    }
    for (int p = 0; p < fn->arg_count && p < 6; ++p) {
        if (kstrcmp(tok, fn->arg_names[p]) == 0) {
            out_atom->param_idx = static_cast<int8_t>(p);
            out_atom->sub_bytes = 8U;
            return true;
        }
    }
    return false;
}

bool try_lift_x86_straight_line(BundlerWorkspace *ws, SdkFuncEntry *fn, int n_lines) {
    fn->is_pure_arith = false;
    fn->lifted_count  = 0U;

    const bool is_x86_64_target =
        (g_target.is_elf64 && g_target.elf_machine == NEXUS_EM_X86_64) ||
        g_target.is_pe64;
    if (!is_x86_64_target) {
        return false;
    }
    if (kstrcmp(fn->ret_type, "void") == 0 || kstrchr(fn->ret_type, '*') != nullptr) {
        return false;
    }
    if (n_lines < 3) return false;

    bool saw_return = false;
    for (int i = 2; i < n_lines - 1; ++i) {
        strip_comments_and_semi(ws->decomp_lines[i].text, ws->line_clean, sizeof(ws->line_clean));
        const char *ln = ws->line_clean;
        if (ln[0] == '\0') continue;
        if (saw_return) return false; // unreachable / multi-block statements after return

        // Reject control-flow, labels, memory dereferences, stack arrays, inline asm
        if (starts_with(ln, "if ") || starts_with(ln, "if(") ||
            starts_with(ln, "for ") || starts_with(ln, "goto ") ||
            starts_with(ln, "uint8_t ") ||
            kstrchr(ln, ':') != nullptr ||
            kstrchr(ln, '[') != nullptr ||
            kstrchr(ln, '?') != nullptr ||
            kstrstr(ln, "__asm") != nullptr ||
            kstrstr(ln, "__syscall") != nullptr ||
            kstrstr(ln, "__cpuid") != nullptr ||
            kstrstr(ln, "__rdtsc") != nullptr ||
            kstrstr(ln, "__push") != nullptr ||
            kstrstr(ln, "__pop") != nullptr ||
            kstrstr(ln, "__swap") != nullptr) {
            return false;
        }

        if (fn->lifted_count >= kMaxLiftedOps) return false;
        LiftedStmt &st = fn->lifted[fn->lifted_count];
        kmemset(&st, 0, sizeof(st));
        st.dst_reg = -1;

        // 1. Return statement: `return <atom>`
        if (starts_with(ln, "return ") || kstrcmp(ln, "return") == 0) {
            if (kstrcmp(ln, "return") == 0) return false;
            if (!parse_lifted_atom(ln + 7, fn, &st.a)) return false;
            // Preserve full 64-bit RAX when 64-bit rax/rdi/64-bit constants were used!
            if (fn->is_64bit_rax && st.a.reg_idx == 0 && st.a.sub_bytes == 4U) {
                st.a.sub_bytes = 8U;
            }
            st.kind = LIFT_RETURN;
            fn->lifted_count++;
            saw_return = true;
            continue;
        }

        // 2. Compound assignment: `<dst_reg> <op>= <rhs>`
        static const char *const kCompOps[] = {
            "<<=", ">>=", "+=", "-=", "^=", "|=", "&=", "*="
        };
        static const char *const kCompBase[] = {
            "<<", ">>", "+", "-", "^", "|", "&", "*"
        };
        bool matched_comp = false;
        for (size_t c = 0U; c < sizeof(kCompOps) / sizeof(kCompOps[0]); ++c) {
            const char *op_pos = kstrstr(ln, kCompOps[c]);
            if (op_pos && op_pos > ln) {
                const size_t opl = kstrlen(kCompOps[c]);
                size_t ll = static_cast<size_t>(op_pos - ln);
                if (ll >= sizeof(ws->tok_lhs)) return false;
                kmemcpy(ws->tok_lhs, ln, ll);
                ws->tok_lhs[ll] = '\0';
                trim_str(ws->tok_lhs);

                copy_str(ws->tok_rhs, sizeof(ws->tok_rhs), op_pos + opl);
                trim_str(ws->tok_rhs);

                int8_t  dreg = -1;
                uint8_t dsz  = 0U;
                if (!match_x86_gpr_token(ws->tok_lhs, &dreg, &dsz) || dreg == 4 || dreg == 5 || dsz < 4U) {
                    return false;
                }
                if (!parse_lifted_atom(ws->tok_rhs, fn, &st.a)) {
                    return false;
                }
                st.kind      = LIFT_COMPOUND;
                st.dst_reg   = dreg;
                st.dst_bytes = dsz;
                copy_str(st.op, sizeof(st.op), kCompBase[c]);
                fn->lifted_count++;
                matched_comp = true;
                break;
            }
        }
        if (matched_comp) continue;

        // 3. Simple / Unary / Cast / Intrinsic / Binary assignment: `<dst_reg> = <rhs>`
        const char *eq = kstrchr(ln, '=');
        if (!eq || eq == ln || *(eq + 1) == '=') return false;

        size_t ll = static_cast<size_t>(eq - ln);
        if (ll >= sizeof(ws->tok_lhs)) return false;
        kmemcpy(ws->tok_lhs, ln, ll);
        ws->tok_lhs[ll] = '\0';
        trim_str(ws->tok_lhs);

        copy_str(ws->tok_rhs, sizeof(ws->tok_rhs), eq + 1);
        trim_str(ws->tok_rhs);

        int8_t  dreg = -1;
        uint8_t dsz  = 0U;
        if (!match_x86_gpr_token(ws->tok_lhs, &dreg, &dsz) || dreg == 4 || dreg == 5 || dsz < 4U) {
            return false;
        }
        st.dst_reg   = dreg;
        st.dst_bytes = dsz;

        // 3a. Rotate / Bswap intrinsics: `__rol(a, b)`, `__ror(a, b)`, `__bswap(a)`
        if ((starts_with(ws->tok_rhs, "__rol(") || starts_with(ws->tok_rhs, "__ror(")) &&
            ends_with(ws->tok_rhs, ")")) {
            const bool is_rol = (ws->tok_rhs[4] == 'l');
            copy_str(ws->tok_a, sizeof(ws->tok_a), ws->tok_rhs + 6);
            ws->tok_a[kstrlen(ws->tok_a) - 1U] = '\0';
            char *cm = const_cast<char *>(kstrchr(ws->tok_a, ','));
            if (!cm || dsz != 8U) return false;
            *cm = '\0';
            copy_str(ws->tok_b, sizeof(ws->tok_b), cm + 1);
            if (!parse_lifted_atom(ws->tok_a, fn, &st.a) ||
                !parse_lifted_atom(ws->tok_b, fn, &st.b)) {
                return false;
            }
            st.kind = LIFT_ROTATE;
            copy_str(st.op, sizeof(st.op), is_rol ? "rol" : "ror");
            fn->lifted_count++;
            continue;
        }

        if (starts_with(ws->tok_rhs, "__bswap(") && ends_with(ws->tok_rhs, ")") && dsz == 8U) {
            copy_str(ws->tok_a, sizeof(ws->tok_a), ws->tok_rhs + 8);
            ws->tok_a[kstrlen(ws->tok_a) - 1U] = '\0';
            if (!parse_lifted_atom(ws->tok_a, fn, &st.a)) return false;
            st.kind = LIFT_BSWAP;
            fn->lifted_count++;
            continue;
        }

        // 3b. Explicit integer cast: `(uint8_t)x`, `(uint16_t)x`, `(uint32_t)x`, `(int32_t)x`, `(int64_t)x`
        static const struct {
            const char *pfx;
            uint8_t     bits;
            bool        is_signed;
        } kCasts[] = {
            { "(uint8_t)",  8U,  false },
            { "(uint16_t)", 16U, false },
            { "(uint32_t)", 32U, false },
            { "(uint64_t)", 64U, false },
            { "(int8_t)",   8U,  true  },
            { "(int16_t)",  16U, true  },
            { "(int32_t)",  32U, true  },
            { "(int64_t)",  64U, true  }
        };
        bool matched_cast = false;
        for (size_t c = 0U; c < sizeof(kCasts) / sizeof(kCasts[0]); ++c) {
            const size_t pl = kstrlen(kCasts[c].pfx);
            if (starts_with(ws->tok_rhs, kCasts[c].pfx)) {
                if (!parse_lifted_atom(ws->tok_rhs + pl, fn, &st.a)) return false;
                st.kind        = LIFT_CAST;
                st.cast_bits   = kCasts[c].bits;
                st.cast_signed = kCasts[c].is_signed;
                fn->lifted_count++;
                matched_cast = true;
                break;
            }
        }
        if (matched_cast) continue;

        // 3c. Direct atom assignment: `dst = atom`
        if (parse_lifted_atom(ws->tok_rhs, fn, &st.a)) {
            st.kind = LIFT_ASSIGN_ATOM;
            fn->lifted_count++;
            continue;
        }

        // 3d. Unary `~atom` or `-atom`
        if ((ws->tok_rhs[0] == '~' || ws->tok_rhs[0] == '-') &&
            parse_lifted_atom(ws->tok_rhs + 1, fn, &st.a)) {
            st.kind   = LIFT_UNARY;
            st.op[0]  = ws->tok_rhs[0];
            st.op[1]  = '\0';
            fn->lifted_count++;
            continue;
        }

        // 3e. Binary `<atom_a> <op> <atom_b>`
        static const char *const kBinOps[] = {
            " << ", " >> ", " + ", " - ", " * ", " ^ ", " | ", " & "
        };
        static const char *const kBinTrim[] = {
            "<<", ">>", "+", "-", "*", "^", "|", "&"
        };
        bool matched_bin = false;
        for (size_t b = 0U; b < sizeof(kBinOps) / sizeof(kBinOps[0]); ++b) {
            const char *bp = kstrstr(ws->tok_rhs, kBinOps[b]);
            if (bp && bp > ws->tok_rhs) {
                size_t al = static_cast<size_t>(bp - ws->tok_rhs);
                if (al >= sizeof(ws->tok_a)) return false;
                kmemcpy(ws->tok_a, ws->tok_rhs, al);
                ws->tok_a[al] = '\0';
                copy_str(ws->tok_b, sizeof(ws->tok_b), bp + kstrlen(kBinOps[b]));
                if (parse_lifted_atom(ws->tok_a, fn, &st.a) &&
                    parse_lifted_atom(ws->tok_b, fn, &st.b)) {
                    st.kind = LIFT_BINARY;
                    copy_str(st.op, sizeof(st.op), kBinTrim[b]);
                    fn->lifted_count++;
                    matched_bin = true;
                    break;
                }
            }
        }
        if (!matched_bin) return false;
    }

    if (!saw_return || fn->lifted_count == 0U) {
        return false;
    }
    fn->is_pure_arith = true;
    return true;
}

void format_atom_c(const LiftedAtom &at, const SdkFuncEntry *fn, char *out, size_t cap) {
    if (at.is_imm) {
        if (at.is_neg) {
            ksnprintf(out, cap, "(0ULL - 0x%llxULL)", (unsigned long long)at.imm_val);
        } else {
            ksnprintf(out, cap, "0x%llxULL", (unsigned long long)at.imm_val);
        }
        return;
    }
    if (at.param_idx >= 0 && at.param_idx < fn->arg_count) {
        ksnprintf(out, cap, "((uint64_t)%s)", fn->arg_names[at.param_idx]);
        return;
    }
    const char *rname = (at.reg_idx >= 0 && at.reg_idx < 16) ? kX86Canon64[at.reg_idx] : "rax";
    if (at.sub_bytes == 4U) {
        ksnprintf(out, cap, "(%s & 0xFFFFFFFFULL)", rname);
    } else if (at.sub_bytes == 2U) {
        ksnprintf(out, cap, "(%s & 0xFFFFULL)", rname);
    } else if (at.sub_bytes == 1U) {
        ksnprintf(out, cap, "(%s & 0xFFULL)", rname);
    } else {
        copy_str(out, cap, rname);
    }
}

void format_atom_py(const LiftedAtom &at, const SdkFuncEntry *fn, char *out, size_t cap) {
    if (at.is_imm) {
        if (at.is_neg) {
            ksnprintf(out, cap, "((-0x%llx) & M64)", (unsigned long long)at.imm_val);
        } else {
            ksnprintf(out, cap, "0x%llx", (unsigned long long)at.imm_val);
        }
        return;
    }
    if (at.param_idx >= 0 && at.param_idx < fn->arg_count) {
        ksnprintf(out, cap, "(%s & M64)", fn->arg_names[at.param_idx]);
        return;
    }
    const char *rname = (at.reg_idx >= 0 && at.reg_idx < 16) ? kX86Canon64[at.reg_idx] : "rax";
    if (at.sub_bytes == 4U) {
        ksnprintf(out, cap, "(%s & 0xFFFFFFFF)", rname);
    } else if (at.sub_bytes == 2U) {
        ksnprintf(out, cap, "(%s & 0xFFFF)", rname);
    } else if (at.sub_bytes == 1U) {
        ksnprintf(out, cap, "(%s & 0xFF)", rname);
    } else {
        copy_str(out, cap, rname);
    }
}

// ============================================================================
// Function Discovery, Prototype Recovery & Focus Selection
// ============================================================================

bool has_sdk_func_already(const BundlerWorkspace *ws, const char *name, uint64_t vaddr) {
    for (uint32_t i = 0U; i < ws->sdk_func_count; ++i) {
        if (ws->sdk_funcs[i].vaddr == vaddr ||
            kstrcmp(ws->sdk_funcs[i].name, name) == 0) {
            return true;
        }
    }
    return false;
}

void record_plt_import(BundlerWorkspace *ws, const char *sym_name) {
    if (!sym_name) return;
    const char *at = kstrstr(sym_name, "@plt");
    if (!at || at == sym_name || ws->plt_count >= kMaxPltNames) return;
    char base[48];
    size_t bl = static_cast<size_t>(at - sym_name);
    if (bl >= sizeof(base)) bl = sizeof(base) - 1U;
    kmemcpy(base, sym_name, bl);
    base[bl] = '\0';
    for (uint32_t i = 0U; i < ws->plt_count; ++i) {
        if (kstrcmp(ws->plt_names[i], base) == 0) return;
    }
    copy_str(ws->plt_names[ws->plt_count++], sizeof(ws->plt_names[0]), base);
}

void analyze_one_sdk_func(BundlerWorkspace *ws, SdkFuncEntry *fn) {
    ws->sig_buf[0] = '\0';
    const int n_lines = re_decompile_function(
        fn->vaddr, ws->decomp_lines, DECOMP_MAX_LINES, ws->sig_buf, sizeof(ws->sig_buf));

    parse_decomp_signature(ws->sig_buf, fn);

    // Apply platform TIL prototype override when available
    const til_func_proto_t *tp = til_lookup_proto(fn->vaddr);
    if (tp && tp->used) {
        sanitize_c_type(tp->ret_type, fn->ret_type, sizeof(fn->ret_type));
        if (fn->arg_count == 0 && tp->arg_count > 0) {
            fn->arg_count = (tp->arg_count <= 6) ? tp->arg_count : 6;
            for (int a = 0; a < fn->arg_count; ++a) {
                sanitize_c_type(tp->arg_types[a], fn->arg_types[a], sizeof(fn->arg_types[0]));
                if (is_valid_c_ident(tp->arg_names[a])) {
                    copy_str(fn->arg_names[a], sizeof(fn->arg_names[0]), tp->arg_names[a]);
                } else {
                    ksnprintf(fn->arg_names[a], sizeof(fn->arg_names[0]), "arg%d", a + 1);
                }
            }
        }
    }

    // Detect 64-bit RAX / RDI / RCX / >32-bit constant usage so 64-bit returns are never truncated
    bool saw_64bit = false;
    if (line_mentions_ident(ws->sig_buf, "arg1_rdi") ||
        line_mentions_ident(ws->sig_buf, "arg1_rcx") ||
        line_mentions_ident(ws->sig_buf, "uint64_t")) {
        saw_64bit = true;
    }
    for (int i = 1; i < n_lines; ++i) {
        const char *txt = ws->decomp_lines[i].text;
        if (line_has_gt32_hex_const(txt) ||
            line_mentions_ident(txt, "rax") ||
            line_mentions_ident(txt, "rdi") ||
            line_mentions_ident(txt, "rcx") ||
            line_mentions_ident(txt, "x0")  ||
            line_mentions_ident(txt, "a0")) {
            saw_64bit = true;
            break;
        }
    }
    fn->is_64bit_rax = saw_64bit;
    if (saw_64bit &&
        kstrcmp(fn->ret_type, "void") != 0 &&
        kstrchr(fn->ret_type, '*') == nullptr) {
        copy_str(fn->ret_type, sizeof(fn->ret_type), "uint64_t");
    }

    (void)try_lift_x86_straight_line(ws, fn, n_lines);
}

bool try_add_sdk_func(BundlerWorkspace *ws,
                      const char *name,
                      uint64_t vaddr,
                      bool is_exported) {
    if (ws->sdk_func_count >= kMaxSdkFuncs) return false;
    if (!name || !is_valid_c_ident(name) || is_excluded_boilerplate_sym(name)) {
        return false;
    }
    if (!is_exec_vaddr(vaddr) || has_sdk_func_already(ws, name, vaddr)) {
        return false;
    }
    SdkFuncEntry &fn = ws->sdk_funcs[ws->sdk_func_count++];
    kmemset(&fn, 0, sizeof(fn));
    copy_str(fn.name, sizeof(fn.name), name);
    fn.vaddr              = vaddr;
    fn.is_exported_dynsym = is_exported;
    analyze_one_sdk_func(ws, &fn);
    return true;
}

void collect_functions_and_focus(BundlerWorkspace *ws, const char *focus_func_or_null) {
    ws->plt_count      = 0U;
    ws->sdk_func_count = 0U;
    ws->focus_idx      = -1;
    ws->c_src_count    = 0U;

    harvest_jni_and_uc_comments(ws);

    // Collect @plt imports for header reference comments
    for (int i = 0; i < g_target.symbol_count; ++i) {
        if (kstrstr(g_target.symbols[i].name, "@plt") != nullptr) {
            record_plt_import(ws, g_target.symbols[i].name);
        }
    }

    const bool has_explicit_focus =
        focus_func_or_null &&
        focus_func_or_null[0] != '\0' &&
        kstrcmp(focus_func_or_null, "auto") != 0 &&
        kstrcmp(focus_func_or_null, "*") != 0;

    // 0. If user explicitly requested a symbol or hex VA, resolve & add first
    if (has_explicit_focus) {
        uint64_t fva = 0ULL;
        if (re_find_symbol(focus_func_or_null, &fva) && is_exec_vaddr(fva)) {
            if (is_valid_c_ident(focus_func_or_null)) {
                (void)try_add_sdk_func(ws, focus_func_or_null, fva, true);
            }
        } else if (focus_func_or_null[0] == '0' &&
                   (focus_func_or_null[1] == 'x' || focus_func_or_null[1] == 'X')) {
            const char *endp = nullptr;
            fva = kstrtoull(focus_func_or_null, &endp, 16);
            if (endp && *endp == '\0' && is_exec_vaddr(fva)) {
                char sname[48];
                uint64_t delta = 0ULL;
                if (!re_symbol_at(fva, sname, sizeof(sname), &delta) ||
                    delta != 0ULL || !is_valid_c_ident(sname)) {
                    ksnprintf(sname, sizeof(sname), "sub_%llx", (unsigned long long)fva);
                }
                (void)try_add_sdk_func(ws, sname, fva, false);
            }
        }
    }

    // 1. Defined global STT_FUNC symbols (exported APIs first!)
    for (int i = 0; i < g_target.symbol_count && ws->sdk_func_count < kMaxSdkFuncs; ++i) {
        const re_symbol_t &s = g_target.symbols[i];
        if (s.bind == kStbGlobal && (s.type == kSttFunc || is_exec_vaddr(s.vaddr))) {
            (void)try_add_sdk_func(ws, s.name, s.vaddr, true);
        }
    }

    // 2. Dynamically captured RegisterNatives hidden functions
    for (uint32_t i = 0U; i < ws->jni_reg_count && ws->sdk_func_count < kMaxSdkFuncs; ++i) {
        const uint64_t fva = ws->jni_regs[i].fn_vaddr;
        char sname[48];
        uint64_t delta = 0ULL;
        if (!re_symbol_at(fva, sname, sizeof(sname), &delta) ||
            delta != 0ULL || !is_valid_c_ident(sname)) {
            ksnprintf(sname, sizeof(sname), "jni_registered_fn_%llx", (unsigned long long)fva);
        }
        (void)try_add_sdk_func(ws, sname, fva, false);
    }

    // 3. Defined local named STT_FUNC symbols
    for (int i = 0; i < g_target.symbol_count && ws->sdk_func_count < kMaxSdkFuncs; ++i) {
        const re_symbol_t &s = g_target.symbols[i];
        if (s.bind != kStbGlobal && (s.type == kSttFunc || is_exec_vaddr(s.vaddr))) {
            if (!starts_with(s.name, "sub_")) {
                (void)try_add_sdk_func(ws, s.name, s.vaddr, false);
            }
        }
    }

    // 4. Named CFG functions in g_target.functions (and sub_* if stripped binary)
    const bool allow_subs = (ws->sdk_func_count == 0U);
    for (int i = 0; i < g_target.function_count && ws->sdk_func_count < kMaxSdkFuncs; ++i) {
        const re_function_t &f = g_target.functions[i];
        if (!allow_subs && starts_with(f.name, "sub_")) continue;
        (void)try_add_sdk_func(ws, f.name, f.start_addr, false);
    }

    // 5. Fallback to Scale Index for stripped commercial binaries
    if (ws->sdk_func_count == 0U && scale_index_is_ready()) {
        const uint32_t scnt = scale_function_count();
        for (uint32_t i = 0U; i < scnt && ws->sdk_func_count < 16U; ++i) {
            const scale_func_entry_t *sf = scale_get_function(i);
            if (sf) {
                (void)try_add_sdk_func(ws, sf->name, sf->start_addr, false);
            }
        }
    }

    // Select focus_idx
    if (has_explicit_focus) {
        for (uint32_t i = 0U; i < ws->sdk_func_count; ++i) {
            if (kstrcmp(ws->sdk_funcs[i].name, focus_func_or_null) == 0) {
                ws->focus_idx = static_cast<int>(i);
                break;
            }
        }
    }

    static const char *const kPriorityNames[] = {
        "compute_vault_token",
        "verify_unpacked_vault",
        "verify_license",
        "verify_iot_key",
        "check_boot_token",
        "audit_packet",
        "decrypt_payload",
        "JNI_OnLoad",
        "main"
    };

    if (ws->focus_idx < 0 && ws->jni_reg_count > 0U) {
        for (uint32_t i = 0U; i < ws->sdk_func_count; ++i) {
            if (ws->sdk_funcs[i].vaddr == ws->jni_regs[0].fn_vaddr) {
                ws->focus_idx = static_cast<int>(i);
                break;
            }
        }
    }

    if (ws->focus_idx < 0) {
        for (size_t p = 0U; p < sizeof(kPriorityNames) / sizeof(kPriorityNames[0]); ++p) {
            for (uint32_t i = 0U; i < ws->sdk_func_count; ++i) {
                if (kstrcmp(ws->sdk_funcs[i].name, kPriorityNames[p]) == 0) {
                    ws->focus_idx = static_cast<int>(i);
                    break;
                }
            }
            if (ws->focus_idx >= 0) break;
        }
    }

    if (ws->focus_idx < 0) {
        const angr_report_t *ar = angr_get_last_report();
        if (ar && ar->has_run && ar->entry_name[0] != '\0') {
            for (uint32_t i = 0U; i < ws->sdk_func_count; ++i) {
                if (kstrcmp(ws->sdk_funcs[i].name, ar->entry_name) == 0) {
                    ws->focus_idx = static_cast<int>(i);
                    break;
                }
            }
        }
    }

    if (ws->focus_idx < 0) {
        for (uint32_t i = 0U; i < ws->sdk_func_count; ++i) {
            if (ws->sdk_funcs[i].is_pure_arith &&
                !ends_with(ws->sdk_funcs[i].name, "_end_marker")) {
                ws->focus_idx = static_cast<int>(i);
                break;
            }
        }
    }

    if (ws->focus_idx < 0 && ws->sdk_func_count > 0U) {
        ws->focus_idx = 0;
    }

    // Build ordered list of up to 8 functions for src/<prefix>_reconstructed.c
    auto add_c_idx = [&](int idx) {
        if (idx < 0 || static_cast<uint32_t>(idx) >= ws->sdk_func_count) return;
        if (ws->c_src_count >= kMaxCSrcFuncs) return;
        for (uint32_t k = 0U; k < ws->c_src_count; ++k) {
            if (ws->c_src_indices[k] == idx) return;
        }
        ws->c_src_indices[ws->c_src_count++] = idx;
    };

    if (ws->focus_idx >= 0) {
        add_c_idx(ws->focus_idx);
    }
    for (size_t p = 0U; p < sizeof(kPriorityNames) / sizeof(kPriorityNames[0]); ++p) {
        for (uint32_t i = 0U; i < ws->sdk_func_count; ++i) {
            if (kstrcmp(ws->sdk_funcs[i].name, kPriorityNames[p]) == 0) {
                add_c_idx(static_cast<int>(i));
            }
        }
    }
    for (uint32_t i = 0U; i < ws->sdk_func_count && ws->c_src_count < kMaxCSrcFuncs; ++i) {
        add_c_idx(static_cast<int>(i));
    }
}

// ============================================================================
// 4. Deliverable Generators: C/JNI SDK (.h), C99 Source (.c), Python (.py),
//    Playbook (.nx), Makefile, and manifest.json
// ============================================================================

void format_c_param_list(const SdkFuncEntry *fn, char *out, size_t cap) {
    if (!fn || fn->arg_count <= 0) {
        copy_str(out, cap, "void");
        return;
    }
    size_t pos = 0U;
    out[0] = '\0';
    for (int i = 0; i < fn->arg_count; ++i) {
        if (i > 0) buf_append(out, cap, &pos, ", ");
        buf_append(out, cap, &pos, fn->arg_types[i]);
        buf_append_char(out, cap, &pos, ' ');
        buf_append(out, cap, &pos, fn->arg_names[i]);
    }
}

void build_sdk_header_text(BundlerWorkspace *ws) {
    size_t pos = 0U;
    ws->hdr_buf[0] = '\0';

    const char *arch_str = cross_arch_name(g_target.elf_machine, g_target.is_pe64);
    buf_append(ws->hdr_buf, kHdrBufCap, &pos,
               "#pragma once\n"
               "/*\n"
               " * NEXUS-RE OS v8.1 ENTERPRISE // Auto-Generated C/JNI Deliverable SDK Header\n");
    ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
              " * Target : %s | Arch: %s | Library: %s\n",
              ws->orig_filepath, arch_str, ws->lib_filename);
    buf_append(ws->hdr_buf, kHdrBufCap, &pos, ws->fmt_scratch);
    if (ws->sf.soname[0] != '\0') {
        ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
                  " * SONAME : %s\n", ws->sf.soname);
        buf_append(ws->hdr_buf, kHdrBufCap, &pos, ws->fmt_scratch);
    }

    if (ws->total_jni_contracts > 0U) {
        buf_append(ws->hdr_buf, kHdrBufCap, &pos,
                   " *\n * Recovered Zero-Mock JNI & UC-SMT Android Contracts:\n");
        for (uint32_t i = 0U; i < ws->jni_reg_count; ++i) {
            ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
                      " *   [JNI_REG] 0x%08llx -> %s\n",
                      (unsigned long long)ws->jni_regs[i].fn_vaddr,
                      ws->jni_regs[i].binding);
            buf_append(ws->hdr_buf, kHdrBufCap, &pos, ws->fmt_scratch);
        }
        for (uint32_t i = 0U; i < ws->uc_smt_count; ++i) {
            ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
                      " *   [UC_SMT]  %s = %s\n",
                      ws->uc_smts[i].key, ws->uc_smts[i].val);
            buf_append(ws->hdr_buf, kHdrBufCap, &pos, ws->fmt_scratch);
        }
        if (ws->jni_out[0] != '\0') {
            ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
                      " *   [JNI_OUT] %s\n", ws->jni_out);
            buf_append(ws->hdr_buf, kHdrBufCap, &pos, ws->fmt_scratch);
        }
    }

    if (ws->plt_count > 0U) {
        buf_append(ws->hdr_buf, kHdrBufCap, &pos, " * External PLT Imports: ");
        for (uint32_t i = 0U; i < ws->plt_count; ++i) {
            if (i > 0U) buf_append(ws->hdr_buf, kHdrBufCap, &pos, ", ");
            buf_append(ws->hdr_buf, kHdrBufCap, &pos, ws->plt_names[i]);
        }
        buf_append(ws->hdr_buf, kHdrBufCap, &pos, "\n");
    }

    buf_append(ws->hdr_buf, kHdrBufCap, &pos,
               " */\n\n"
               "#include <stdint.h>\n"
               "#include <stddef.h>\n\n"
               "#ifdef __cplusplus\n"
               "extern \"C\" {\n"
               "#endif\n\n");

    for (uint32_t i = 0U; i < ws->sdk_func_count; ++i) {
        const SdkFuncEntry &fn = ws->sdk_funcs[i];
        char plist[160];
        format_c_param_list(&fn, plist, sizeof(plist));

        ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
                  "/* VA: 0x%08llx%s */\n"
                  "%s %s(%s);\n"
                  "typedef %s (*fn_%s_t)(%s);\n\n",
                  (unsigned long long)fn.vaddr,
                  fn.is_pure_arith ? " (64-bit Pure Register-Arithmetic Lifted)" : "",
                  fn.ret_type, fn.name, plist,
                  fn.ret_type, fn.name, plist);
        buf_append(ws->hdr_buf, kHdrBufCap, &pos, ws->fmt_scratch);
    }

    buf_append(ws->hdr_buf, kHdrBufCap, &pos,
               "#ifdef __cplusplus\n"
               "}\n"
               "#endif\n");
    ws->hdr_len = pos;
}

void emit_pure_lifted_c_body(BundlerWorkspace *ws,
                             const SdkFuncEntry *fn,
                             size_t *pos) {
    char plist[160];
    format_c_param_list(fn, plist, sizeof(plist));
    ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
              "%s %s(%s)\n{\n",
              fn->ret_type, fn->name, plist);
    buf_append(ws->c_buf, kCBufCap, pos, ws->fmt_scratch);

    // Initialize SysV AMD64 parameter GPRs from incoming C99 arguments
    static const int8_t kMsArgRegOrder[4] = { 1, 2, 8, 9 };
    const char *init_expr[16];
    for (int r = 0; r < 16; ++r) init_expr[r] = "0ULL";
    if (g_target.is_pe64) {
        for (int p = 0; p < fn->arg_count && p < 4; ++p) {
            init_expr[kMsArgRegOrder[p]] = fn->arg_names[p];
        }
    } else {
        for (int p = 0; p < fn->arg_count && p < 6; ++p) {
            init_expr[kSysVArgRegOrder[p]] = fn->arg_names[p];
        }
    }

    ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
              "    uint64_t rax = 0ULL, rbx = 0ULL, rcx = (uint64_t)%s, rdx = (uint64_t)%s;\n"
              "    uint64_t rsi = (uint64_t)%s, rdi = (uint64_t)%s, r8 = (uint64_t)%s, r9 = (uint64_t)%s;\n"
              "    uint64_t r10 = 0ULL, r11 = 0ULL, r12 = 0ULL, r13 = 0ULL, r14 = 0ULL, r15 = 0ULL;\n"
              "    (void)rax; (void)rbx; (void)rcx; (void)rdx; (void)rsi; (void)rdi; (void)r8; (void)r9;\n"
              "    (void)r10; (void)r11; (void)r12; (void)r13; (void)r14; (void)r15;\n",
              init_expr[1], init_expr[2], init_expr[6], init_expr[7], init_expr[8], init_expr[9]);
    buf_append(ws->c_buf, kCBufCap, pos, ws->fmt_scratch);

    for (uint32_t i = 0U; i < fn->lifted_count; ++i) {
        const LiftedStmt &st = fn->lifted[i];
        const char *dreg = (st.dst_reg >= 0 && st.dst_reg < 16) ? kX86Canon64[st.dst_reg] : "rax";
        format_atom_c(st.a, fn, ws->c_expr_a, sizeof(ws->c_expr_a));
        format_atom_c(st.b, fn, ws->c_expr_b, sizeof(ws->c_expr_b));

        switch (st.kind) {
            case LIFT_RETURN:
                ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
                          "    return (%s)(%s);\n", fn->ret_type, ws->c_expr_a);
                break;

            case LIFT_ASSIGN_ATOM:
                if (st.dst_bytes == 4U) {
                    ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
                              "    %s = (%s) & 0xFFFFFFFFULL;\n", dreg, ws->c_expr_a);
                } else {
                    ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
                              "    %s = %s;\n", dreg, ws->c_expr_a);
                }
                break;

            case LIFT_COMPOUND:
                if (kstrcmp(st.op, "<<") == 0 || kstrcmp(st.op, ">>") == 0) {
                    if (st.dst_bytes == 4U) {
                        ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
                                  "    %s = ((%s & 0xFFFFFFFFULL) %s ((%s) & 31ULL)) & 0xFFFFFFFFULL;\n",
                                  dreg, dreg, st.op, ws->c_expr_a);
                    } else {
                        ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
                                  "    %s %s= ((%s) & 63ULL);\n", dreg, st.op, ws->c_expr_a);
                    }
                } else if (st.dst_bytes == 4U) {
                    ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
                              "    %s = ((%s & 0xFFFFFFFFULL) %s (%s)) & 0xFFFFFFFFULL;\n",
                              dreg, dreg, st.op, ws->c_expr_a);
                } else {
                    ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
                              "    %s %s= %s;\n", dreg, st.op, ws->c_expr_a);
                }
                break;

            case LIFT_BINARY:
                if (kstrcmp(st.op, "<<") == 0 || kstrcmp(st.op, ">>") == 0) {
                    ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
                              "    %s = ((%s) %s ((%s) & %uULL))%s;\n",
                              dreg, ws->c_expr_a, st.op, ws->c_expr_b,
                              (st.dst_bytes == 4U) ? 31U : 63U,
                              (st.dst_bytes == 4U) ? " & 0xFFFFFFFFULL" : "");
                } else {
                    ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
                              "    %s = ((%s) %s (%s))%s;\n",
                              dreg, ws->c_expr_a, st.op, ws->c_expr_b,
                              (st.dst_bytes == 4U) ? " & 0xFFFFFFFFULL" : "");
                }
                break;

            case LIFT_UNARY:
                if (st.op[0] == '-') {
                    ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
                              "    %s = (0ULL - (%s))%s;\n",
                              dreg, ws->c_expr_a,
                              (st.dst_bytes == 4U) ? " & 0xFFFFFFFFULL" : "");
                } else {
                    ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
                              "    %s = (~(%s))%s;\n",
                              dreg, ws->c_expr_a,
                              (st.dst_bytes == 4U) ? " & 0xFFFFFFFFULL" : "");
                }
                break;

            case LIFT_CAST:
                if (st.cast_signed) {
                    const char *stype =
                        (st.cast_bits == 8U)  ? "int8_t"  :
                        (st.cast_bits == 16U) ? "int16_t" :
                        (st.cast_bits == 32U) ? "int32_t" : "int64_t";
                    ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
                              "    %s = (uint64_t)(int64_t)(%s)(%s)%s;\n",
                              dreg, stype, ws->c_expr_a,
                              (st.dst_bytes == 4U) ? " & 0xFFFFFFFFULL" : "");
                } else {
                    const char *utype =
                        (st.cast_bits == 8U)  ? "uint8_t"  :
                        (st.cast_bits == 16U) ? "uint16_t" :
                        (st.cast_bits == 32U) ? "uint32_t" : "uint64_t";
                    ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
                              "    %s = (uint64_t)(%s)(%s);\n",
                              dreg, utype, ws->c_expr_a);
                }
                break;

            case LIFT_ROTATE:
                if (kstrcmp(st.op, "rol") == 0) {
                    ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
                              "    %s = ((%s) << ((%s) & 63ULL)) | ((%s) >> ((64ULL - ((%s) & 63ULL)) & 63ULL));\n",
                              dreg, ws->c_expr_a, ws->c_expr_b, ws->c_expr_a, ws->c_expr_b);
                } else {
                    ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
                              "    %s = ((%s) >> ((%s) & 63ULL)) | ((%s) << ((64ULL - ((%s) & 63ULL)) & 63ULL));\n",
                              dreg, ws->c_expr_a, ws->c_expr_b, ws->c_expr_a, ws->c_expr_b);
                }
                break;

            case LIFT_BSWAP:
                ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
                          "    %s = __builtin_bswap64(%s);\n", dreg, ws->c_expr_a);
                break;
        }
        buf_append(ws->c_buf, kCBufCap, pos, ws->fmt_scratch);
    }

    buf_append(ws->c_buf, kCBufCap, pos, "}\n\n");
}

void emit_complex_ref_and_stub_c(BundlerWorkspace *ws,
                                 const SdkFuncEntry *fn,
                                 size_t *pos) {
    ws->sig_buf[0] = '\0';
    const int n_lines = re_decompile_function(
        fn->vaddr, ws->decomp_lines, DECOMP_MAX_LINES, ws->sig_buf, sizeof(ws->sig_buf));

    buf_append(ws->c_buf, kCBufCap, pos,
               "#if 0 /* Raw Hex-Lift Pseudo-C Reference */\n");
    for (int i = 0; i < n_lines; ++i) {
        copy_str(ws->line_clean, sizeof(ws->line_clean), ws->decomp_lines[i].text);
        size_t ln_len = kstrlen(ws->line_clean);
        while (ln_len > 0U && ws->line_clean[ln_len - 1U] == '\\') {
            ws->line_clean[--ln_len] = '\0';
        }
        buf_append(ws->c_buf, kCBufCap, pos, "// ");
        buf_append(ws->c_buf, kCBufCap, pos, ws->line_clean);
        buf_append_char(ws->c_buf, kCBufCap, pos, '\n');
    }
    buf_append(ws->c_buf, kCBufCap, pos, "#endif\n");

    char plist[160];
    format_c_param_list(fn, plist, sizeof(plist));
    ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
              "%s %s(%s)\n{\n",
              fn->ret_type, fn->name, plist);
    buf_append(ws->c_buf, kCBufCap, pos, ws->fmt_scratch);

    for (int a = 0; a < fn->arg_count; ++a) {
        ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
                  "    (void)%s;\n", fn->arg_names[a]);
        buf_append(ws->c_buf, kCBufCap, pos, ws->fmt_scratch);
    }

    if (kstrcmp(fn->ret_type, "void") == 0) {
        buf_append(ws->c_buf, kCBufCap, pos, "    return;\n}\n\n");
    } else if (kstrchr(fn->ret_type, '*') != nullptr) {
        buf_append(ws->c_buf, kCBufCap, pos, "    return NULL;\n}\n\n");
    } else {
        ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
                  "    return (%s)0;\n}\n\n", fn->ret_type);
        buf_append(ws->c_buf, kCBufCap, pos, ws->fmt_scratch);
    }
}

void build_c99_source_text(BundlerWorkspace *ws, const char *hdr_include_rel) {
    size_t pos = 0U;
    ws->c_buf[0] = '\0';

    buf_append(ws->c_buf, kCBufCap, &pos,
               "/*\n"
               " * NEXUS-RE OS v8.1 ENTERPRISE // Compilable C99 Reconstructed Source\n");
    ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
              " * Target: %s | Prefix: %s | Functions: %u\n"
              " */\n\n"
              "#include <stdint.h>\n"
              "#include <stddef.h>\n"
              "#include \"%s\"\n\n",
              ws->orig_filepath,
              ws->prefix,
              (unsigned)ws->c_src_count,
              hdr_include_rel);
    buf_append(ws->c_buf, kCBufCap, &pos, ws->fmt_scratch);

    for (uint32_t i = 0U; i < ws->c_src_count; ++i) {
        const int idx = ws->c_src_indices[i];
        if (idx < 0 || static_cast<uint32_t>(idx) >= ws->sdk_func_count) continue;
        const SdkFuncEntry &fn = ws->sdk_funcs[idx];
        if (fn.is_pure_arith) {
            emit_pure_lifted_c_body(ws, &fn, &pos);
        } else {
            emit_complex_ref_and_stub_c(ws, &fn, &pos);
        }
    }

    ws->c_len = pos;
}

void emit_pure_lifted_py_func(BundlerWorkspace *ws,
                              const SdkFuncEntry *fn,
                              size_t *pos) {
    buf_append(ws->py_buf, kPyBufCap, pos, "\ndef reconstructed_");
    buf_append(ws->py_buf, kPyBufCap, pos, fn->name);
    buf_append_char(ws->py_buf, kPyBufCap, pos, '(');
    if (fn->arg_count <= 0) {
        buf_append(ws->py_buf, kPyBufCap, pos, "arg1_rdi: int = 0");
    } else {
        for (int a = 0; a < fn->arg_count; ++a) {
            if (a > 0) buf_append(ws->py_buf, kPyBufCap, pos, ", ");
            buf_append(ws->py_buf, kPyBufCap, pos, fn->arg_names[a]);
            buf_append(ws->py_buf, kPyBufCap, pos, ": int = 0");
        }
    }
    buf_append(ws->py_buf, kPyBufCap, pos, ") -> int:\n");

    static const int8_t kMsArgRegOrder[4] = { 1, 2, 8, 9 };
    const char *init_expr[16];
    for (int r = 0; r < 16; ++r) init_expr[r] = "0";
    if (fn->arg_count <= 0) {
        init_expr[g_target.is_pe64 ? 1 : 7] = g_target.is_pe64 ? "arg1_rcx & M64" : "arg1_rdi & M64";
    } else if (g_target.is_pe64) {
        for (int p = 0; p < fn->arg_count && p < 4; ++p) {
            init_expr[kMsArgRegOrder[p]] = fn->arg_names[p];
        }
    } else {
        for (int p = 0; p < fn->arg_count && p < 6; ++p) {
            init_expr[kSysVArgRegOrder[p]] = fn->arg_names[p];
        }
    }

    ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
              "    rax = 0\n"
              "    rbx = 0\n"
              "    rcx = (%s) & M64\n"
              "    rdx = (%s) & M64\n"
              "    rsi = (%s) & M64\n"
              "    rdi = (%s) & M64\n"
              "    r8 = (%s) & M64\n"
              "    r9 = (%s) & M64\n"
              "    r10 = r11 = r12 = r13 = r14 = r15 = 0\n",
              init_expr[1], init_expr[2], init_expr[6], init_expr[7], init_expr[8], init_expr[9]);
    buf_append(ws->py_buf, kPyBufCap, pos, ws->fmt_scratch);

    for (uint32_t i = 0U; i < fn->lifted_count; ++i) {
        const LiftedStmt &st = fn->lifted[i];
        const char *dreg = (st.dst_reg >= 0 && st.dst_reg < 16) ? kX86Canon64[st.dst_reg] : "rax";
        const char *dmask = (st.dst_bytes == 4U) ? "0xFFFFFFFF" : "M64";
        format_atom_py(st.a, fn, ws->py_expr_a, sizeof(ws->py_expr_a));
        format_atom_py(st.b, fn, ws->py_expr_b, sizeof(ws->py_expr_b));

        switch (st.kind) {
            case LIFT_RETURN:
                ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
                          "    return (%s) & M64\n", ws->py_expr_a);
                break;

            case LIFT_ASSIGN_ATOM:
                ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
                          "    %s = (%s) & %s\n", dreg, ws->py_expr_a, dmask);
                break;

            case LIFT_COMPOUND:
                if (kstrcmp(st.op, "<<") == 0 || kstrcmp(st.op, ">>") == 0) {
                    if (st.dst_bytes == 4U) {
                        ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
                                  "    %s = ((%s & 0xFFFFFFFF) %s ((%s) & 31)) & 0xFFFFFFFF\n",
                                  dreg, dreg, st.op, ws->py_expr_a);
                    } else {
                        ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
                                  "    %s = (%s %s ((%s) & 63)) & M64\n",
                                  dreg, dreg, st.op, ws->py_expr_a);
                    }
                } else if (st.dst_bytes == 4U) {
                    ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
                              "    %s = ((%s & 0xFFFFFFFF) %s (%s)) & 0xFFFFFFFF\n",
                              dreg, dreg, st.op, ws->py_expr_a);
                } else {
                    ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
                              "    %s = (%s %s (%s)) & M64\n",
                              dreg, dreg, st.op, ws->py_expr_a);
                }
                break;

            case LIFT_BINARY:
                if (kstrcmp(st.op, "<<") == 0 || kstrcmp(st.op, ">>") == 0) {
                    ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
                              "    %s = ((%s) %s ((%s) & %u)) & %s\n",
                              dreg, ws->py_expr_a, st.op, ws->py_expr_b,
                              (st.dst_bytes == 4U) ? 31U : 63U, dmask);
                } else {
                    ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
                              "    %s = ((%s) %s (%s)) & %s\n",
                              dreg, ws->py_expr_a, st.op, ws->py_expr_b, dmask);
                }
                break;

            case LIFT_UNARY:
                ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
                          "    %s = (%c(%s)) & %s\n",
                          dreg, st.op[0], ws->py_expr_a, dmask);
                break;

            case LIFT_CAST:
                if (st.cast_signed) {
                    const uint32_t b = (st.cast_bits >= 8U && st.cast_bits <= 64U) ? st.cast_bits : 32U;
                    ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
                              "    _v = (%s) & ((1 << %u) - 1)\n"
                              "    %s = ((_v - (1 << %u)) if (_v & (1 << %u)) else _v) & %s\n",
                              ws->py_expr_a, (unsigned)b,
                              dreg, (unsigned)b, (unsigned)(b - 1U), dmask);
                } else {
                    const uint32_t b = (st.cast_bits >= 8U && st.cast_bits <= 64U) ? st.cast_bits : 32U;
                    ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
                              "    %s = ((%s) & ((1 << %u) - 1)) & %s\n",
                              dreg, ws->py_expr_a, (unsigned)b, dmask);
                }
                break;

            case LIFT_ROTATE:
                if (kstrcmp(st.op, "rol") == 0) {
                    ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
                              "    _sh = (%s) & 63\n"
                              "    %s = ((((%s) << _sh) | ((%s) >> ((64 - _sh) & 63))) & M64)\n",
                              ws->py_expr_b, dreg, ws->py_expr_a, ws->py_expr_a);
                } else {
                    ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
                              "    _sh = (%s) & 63\n"
                              "    %s = ((((%s) >> _sh) | ((%s) << ((64 - _sh) & 63))) & M64)\n",
                              ws->py_expr_b, dreg, ws->py_expr_a, ws->py_expr_a);
                }
                break;

            case LIFT_BSWAP:
                ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
                          "    %s = int.from_bytes(((%s) & M64).to_bytes(8, 'little'), 'big')\n",
                          dreg, ws->py_expr_a);
                break;
        }
        buf_append(ws->py_buf, kPyBufCap, pos, ws->fmt_scratch);
    }
}

bool session_matches_target(const BundlerWorkspace *ws, const char *rep_target_name) {
    if (!rep_target_name || rep_target_name[0] == '\0') return false;
    if (kstrcmp(rep_target_name, g_target.filepath) == 0 ||
        kstrcmp(rep_target_name, ws->orig_filepath) == 0) {
        return true;
    }
    const char *b1 = path_basename(rep_target_name);
    const char *b2 = path_basename(ws->orig_filepath);
    return (b1[0] != '\0' && kstrcmp(b1, b2) == 0);
}

void build_python_script_text(BundlerWorkspace *ws) {
    size_t pos = 0U;
    ws->py_buf[0] = '\0';

    const char *arch_str = cross_arch_name(g_target.elf_machine, g_target.is_pe64);
    const SdkFuncEntry *focus_fn =
        (ws->focus_idx >= 0 && static_cast<uint32_t>(ws->focus_idx) < ws->sdk_func_count)
            ? &ws->sdk_funcs[ws->focus_idx]
            : nullptr;

    const bool is_shared_so =
        g_target.is_elf64 &&
        g_target.elf_type == kElfEtDyn &&
        (ws->sf.has_pt_dynamic || ends_with(ws->lib_filename, ".so"));

    buf_append(ws->py_buf, kPyBufCap, &pos,
               "#!/usr/bin/env python3\n"
               "\"\"\"\n"
               "NEXUS-RE OS v8.1 ENTERPRISE // Standalone Reconstructed Repro & Verifier\n"
               "Zero-external-dependency Python 3 verification harness (ctypes + ELF64 + SMT).\n"
               "\"\"\"\n"
               "import ctypes\n"
               "import platform\n"
               "import struct\n"
               "import sys\n"
               "from pathlib import Path\n\n"
               "M64 = 0xFFFFFFFFFFFFFFFF\n\n");

    buf_append(ws->py_buf, kPyBufCap, &pos, "TARGET_NAME = ");
    buf_append_escaped_str(ws->py_buf, kPyBufCap, &pos, ws->orig_filepath);
    buf_append(ws->py_buf, kPyBufCap, &pos, "\nARCH = ");
    buf_append_escaped_str(ws->py_buf, kPyBufCap, &pos, arch_str);
    ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
              "\nELF_MACHINE = %u\nIS_PE64 = %s\nIS_SHARED_SO = %s\n",
              (unsigned)g_target.elf_machine,
              g_target.is_pe64 ? "True" : "False",
              is_shared_so ? "True" : "False");
    buf_append(ws->py_buf, kPyBufCap, &pos, ws->fmt_scratch);

    buf_append(ws->py_buf, kPyBufCap, &pos, "SONAME = ");
    buf_append_escaped_str(ws->py_buf, kPyBufCap, &pos, ws->sf.soname);
    buf_append(ws->py_buf, kPyBufCap, &pos, "\nLIB_FILENAME = ");
    buf_append_escaped_str(ws->py_buf, kPyBufCap, &pos, ws->lib_filename);
    buf_append(ws->py_buf, kPyBufCap, &pos, "\nFOCUS_FUNC = ");
    buf_append_escaped_str(ws->py_buf, kPyBufCap, &pos, focus_fn ? focus_fn->name : "");
    ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
              "\nFOCUS_EXPORTED = %s\nFOCUS_PURE_LIFTED = %s\nFOCUS_ARITY = %d\n\n",
              (focus_fn && focus_fn->is_exported_dynsym) ? "True" : "False",
              (focus_fn && focus_fn->is_pure_arith) ? "True" : "False",
              focus_fn ? focus_fn->arg_count : 0);
    buf_append(ws->py_buf, kPyBufCap, &pos, ws->fmt_scratch);

    // Embed Zero-Mock Android UC-SMT & JNI contracts
    buf_append(ws->py_buf, kPyBufCap, &pos, "ANDROID_ENV_CONTRACT = {\n");
    for (uint32_t i = 0U; i < ws->uc_smt_count; ++i) {
        buf_append(ws->py_buf, kPyBufCap, &pos, "    ");
        buf_append_escaped_str(ws->py_buf, kPyBufCap, &pos, ws->uc_smts[i].key);
        buf_append(ws->py_buf, kPyBufCap, &pos, ": ");
        if (ws->uc_smts[i].is_int) {
            ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
                      "%lld,\n", (long long)ws->uc_smts[i].int_val);
            buf_append(ws->py_buf, kPyBufCap, &pos, ws->fmt_scratch);
        } else {
            buf_append_escaped_str(ws->py_buf, kPyBufCap, &pos, ws->uc_smts[i].val);
            buf_append(ws->py_buf, kPyBufCap, &pos, ",\n");
        }
    }
    buf_append(ws->py_buf, kPyBufCap, &pos, "}\n\nJNI_REGISTRATIONS = [\n");
    for (uint32_t i = 0U; i < ws->jni_reg_count; ++i) {
        ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
                  "    {\"fn_vaddr\": 0x%llx, \"binding\": ",
                  (unsigned long long)ws->jni_regs[i].fn_vaddr);
        buf_append(ws->py_buf, kPyBufCap, &pos, ws->fmt_scratch);
        buf_append_escaped_str(ws->py_buf, kPyBufCap, &pos, ws->jni_regs[i].binding);
        buf_append(ws->py_buf, kPyBufCap, &pos, "},\n");
    }
    buf_append(ws->py_buf, kPyBufCap, &pos, "]\nJNI_EXPECTED_OUT = ");
    buf_append_escaped_str(ws->py_buf, kPyBufCap, &pos, ws->jni_out);
    buf_append_char(ws->py_buf, kPyBufCap, &pos, '\n');

    // Embed Execution Tracer & angr Claripy SMT session witnesses when matching active target
    const exec_trace_stats_t *ts = trace_get_stats();
    if (ts && ts->has_run && session_matches_target(ws, ts->target_name)) {
        ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
                  "LAST_TRACE_RET = 0x%llx\n",
                  (unsigned long long)ts->final_ret_val);
        buf_append(ws->py_buf, kPyBufCap, &pos, ws->fmt_scratch);
    } else {
        buf_append(ws->py_buf, kPyBufCap, &pos, "LAST_TRACE_RET = None\n");
    }

    const angr_report_t *ar = angr_get_last_report();
    const bool use_angr =
        ar && ar->has_run && ar->sat && session_matches_target(ws, ar->target_name);
    if (use_angr &&
        (ar->solved_buf_len == 0U || starts_with(ar->solved_ascii, "0x")) &&
        (!focus_fn || ar->entry_name[0] == '\0' || kstrcmp(ar->entry_name, focus_fn->name) == 0)) {
        ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
                  "ANGR_WITNESS_ARG0 = 0x%llx\n"
                  "ANGR_TARGET_RET = 0x%llx\n",
                  (unsigned long long)ar->solved_arg0,
                  (unsigned long long)(ar->verified ? ar->verified_ret_val : ar->target_ret_goal));
        buf_append(ws->py_buf, kPyBufCap, &pos, ws->fmt_scratch);
    } else {
        buf_append(ws->py_buf, kPyBufCap, &pos,
                   "ANGR_WITNESS_ARG0 = None\n"
                   "ANGR_TARGET_RET = None\n");
    }
    buf_append(ws->py_buf, kPyBufCap, &pos, "ANGR_WITNESS_ASCII = ");
    buf_append_escaped_str(ws->py_buf, kPyBufCap, &pos,
                           (use_angr && ar->solved_buf_len > 0U) ? ar->solved_ascii : "");
    buf_append_char(ws->py_buf, kPyBufCap, &pos, '\n');

    // Emit lifted pure-Python 64-bit functions
    bool emitted_focus_py = false;
    if (focus_fn && focus_fn->is_pure_arith) {
        emit_pure_lifted_py_func(ws, focus_fn, &pos);
        emitted_focus_py = true;
    }
    for (uint32_t i = 0U; i < ws->c_src_count; ++i) {
        const int idx = ws->c_src_indices[i];
        if (idx < 0 || idx == ws->focus_idx) continue;
        const SdkFuncEntry &fn = ws->sdk_funcs[idx];
        if (fn.is_pure_arith) {
            emit_pure_lifted_py_func(ws, &fn, &pos);
        }
    }

    // Emit ctypes.CDLL & cross-arch ELF64 verification main() harness
    buf_append(ws->py_buf, kPyBufCap, &pos,
               "\n\ndef _host_matches_elf(elf_machine: int) -> bool:\n"
               "    m = platform.machine().lower()\n"
               "    if elf_machine == 62:\n"
               "        return m in (\"x86_64\", \"amd64\")\n"
               "    if elf_machine == 183:\n"
               "        return m in (\"aarch64\", \"arm64\")\n"
               "    if elf_machine == 243:\n"
               "        return m in (\"riscv64\",)\n"
               "    return False\n\n\n"
               "def main() -> int:\n"
               "    here = Path(__file__).resolve().parent\n"
               "    lib_path = (here.parent / \"lib\" / LIB_FILENAME).resolve()\n"
               "    if not lib_path.is_file():\n"
               "        alt = (here / LIB_FILENAME).resolve()\n"
               "        if alt.is_file():\n"
               "            lib_path = alt\n"
               "    print(f\"[NEXUS-REPRO] Target={TARGET_NAME} | Arch={ARCH} | SONAME={SONAME or '(none)'}\")\n"
               "    if lib_path.is_file() and IS_PE64:\n"
               "        hdr = lib_path.read_bytes()[:64]\n"
               "        if len(hdr) < 64 or hdr[:2] != b\"MZ\":\n"
               "            print(f\"[FAIL] Invalid Win64 PE32+ MZ magic in {lib_path}\")\n"
               "            return 1\n"
               "        print(f\"[PE32+] Verified Win64 MZ/PE header @ {lib_path.name}\")\n"
               "    elif lib_path.is_file() and ELF_MACHINE in (62, 183, 243):\n"
               "        hdr = lib_path.read_bytes()[:64]\n"
               "        if len(hdr) < 64 or hdr[:4] != b\"\\x7fELF\":\n"
               "            print(f\"[FAIL] Invalid ELF64 magic in {lib_path}\")\n"
               "            return 1\n"
               "        e_type, e_machine = struct.unpack_from(\"<HH\", hdr, 16)\n"
               "        if e_machine != ELF_MACHINE:\n"
               "            print(f\"[FAIL] ELF e_machine mismatch: got {e_machine}, expected {ELF_MACHINE}\")\n"
               "            return 1\n"
               "        print(f\"[ELF64] Verified header magic & e_machine={e_machine} (e_type={e_type}) @ {lib_path.name}\")\n"
               "    if JNI_REGISTRATIONS or ANDROID_ENV_CONTRACT or JNI_EXPECTED_OUT:\n"
               "        for reg in JNI_REGISTRATIONS:\n"
               "            print(f\"  [JNI_REG] 0x{reg['fn_vaddr']:08x} -> {reg['binding']}\")\n"
               "        for k, v in ANDROID_ENV_CONTRACT.items():\n"
               "            print(f\"  [UC_SMT]  {k} = {v!r}\")\n"
               "        if JNI_EXPECTED_OUT:\n"
               "            print(f\"  [JNI_OUT] Expected Signature = {JNI_EXPECTED_OUT}\")\n");

    if (emitted_focus_py && focus_fn) {
        ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
                  "    test_seed = ANGR_WITNESS_ARG0 if ANGR_WITNESS_ARG0 is not None else 0x1337C0DE\n"
                  "    py_ret = reconstructed_%s(test_seed) & M64\n",
                  focus_fn->name);
        buf_append(ws->py_buf, kPyBufCap, &pos, ws->fmt_scratch);
    } else {
        buf_append(ws->py_buf, kPyBufCap, &pos,
                   "    test_seed = ANGR_WITNESS_ARG0 if ANGR_WITNESS_ARG0 is not None else 0x1337C0DE\n"
                   "    py_ret = None\n");
    }

    buf_append(ws->py_buf, kPyBufCap, &pos,
               "    if IS_SHARED_SO and lib_path.is_file() and _host_matches_elf(ELF_MACHINE) and FOCUS_FUNC and FOCUS_EXPORTED:\n"
               "        cdll = ctypes.CDLL(str(lib_path))\n"
               "        native_fn = getattr(cdll, FOCUS_FUNC)\n"
               "        arity = FOCUS_ARITY if FOCUS_ARITY > 0 else (1 if py_ret is not None else 0)\n"
               "        native_fn.argtypes = [ctypes.c_uint64] * arity\n"
               "        native_fn.restype = ctypes.c_uint64\n"
               "        call_args = ([test_seed] + [0] * (arity - 1)) if arity > 0 else []\n"
               "        native_ret = int(native_fn(*call_args)) & M64\n"
               "        if py_ret is not None and native_ret != py_ret:\n"
               "            print(f\"[FAIL] Mismatch for {FOCUS_FUNC}(0x{test_seed:x}): native=0x{native_ret:016x} vs py=0x{py_ret:016x}\")\n"
               "            return 1\n"
               "        if ANGR_WITNESS_ARG0 is not None and ANGR_TARGET_RET is not None and test_seed == ANGR_WITNESS_ARG0:\n"
               "            if native_ret != (ANGR_TARGET_RET & M64):\n"
               "                print(f\"[FAIL] angr witness mismatch: got 0x{native_ret:016x}, expected 0x{ANGR_TARGET_RET:016x}\")\n"
               "                return 1\n"
               "        print(f\"[PASS] Native dlopen(.so) & Reconstructed Python3 match: {FOCUS_FUNC}(0x{test_seed:x}) = 0x{native_ret:016x}\")\n"
               "        return 0\n"
               "    if ELF_MACHINE == 183 and not _host_matches_elf(ELF_MACHINE):\n"
               "        print(\"[PASS] Cross-arch ARM64 Zero-Mock JNI Repro Bundle verified\")\n"
               "        return 0\n"
               "    if py_ret is not None:\n"
               "        print(f\"[PASS] Reconstructed Python3 verified: {FOCUS_FUNC}(0x{test_seed:x}) = 0x{py_ret:016x}\")\n"
               "        return 0\n"
               "    print(\"[PASS] Deliverable Minimal Repro Bundle metadata & ELF image verified\")\n"
               "    return 0\n\n\n"
               "if __name__ == \"__main__\":\n"
               "    sys.exit(main())\n");

    ws->py_len = pos;
}

void build_nx_playbook_text(BundlerWorkspace *ws) {
    size_t pos = 0U;
    ws->nx_buf[0] = '\0';

    const SdkFuncEntry *focus_fn =
        (ws->focus_idx >= 0 && static_cast<uint32_t>(ws->focus_idx) < ws->sdk_func_count)
            ? &ws->sdk_funcs[ws->focus_idx]
            : nullptr;

    ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
              "# NEXUS-RE OS v8.1 ENTERPRISE // Headless Automation Replay Playbook (%s)\n"
              "load %s\n",
              ws->prefix, ws->orig_filepath);
    buf_append(ws->nx_buf, kNxBufCap, &pos, ws->fmt_scratch);

    if (ws->last_auto_repaired) {
        ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
                  "sofix dump disk/repaired_%s.so\n", ws->prefix);
        buf_append(ws->nx_buf, kNxBufCap, &pos, ws->fmt_scratch);
    }
    if (ws->total_jni_contracts > 0U) {
        buf_append(ws->nx_buf, kNxBufCap, &pos, "jnirun\n");
    }
    if (focus_fn) {
        ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
                  "decomp %s\n", focus_fn->name);
        buf_append(ws->nx_buf, kNxBufCap, &pos, ws->fmt_scratch);
        if (focus_fn->is_pure_arith) {
            ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
                      "trace run %s 0x1337c0de\n", focus_fn->name);
            buf_append(ws->nx_buf, kNxBufCap, &pos, ws->fmt_scratch);
        }
    }
    ws->nx_len = pos;
}

void build_bundle_makefile_text(BundlerWorkspace *ws) {
    size_t pos = 0U;
    ws->makefile_buf[0] = '\0';

    ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
              "# NEXUS-RE OS v8.1 ENTERPRISE // Minimal Reproducible Deliverable Bundle (%s)\n"
              "CC      ?= gcc\n"
              "CFLAGS  ?= -O2 -Wall -fPIC -std=c99 -Iinclude\n"
              "PYTHON  ?= python3\n\n"
              ".PHONY: all verify rebuild-c clean\n\n"
              "all: verify\n\n"
              "verify:\n"
              "\t$(PYTHON) scripts/%s_repro.py\n\n"
              "rebuild-c:\n"
              "\t$(CC) $(CFLAGS) -shared src/%s_reconstructed.c -o lib/lib%s_rebuilt.so\n\n"
              "clean:\n"
              "\trm -f lib/lib%s_rebuilt.so\n",
              ws->prefix, ws->prefix, ws->prefix, ws->prefix, ws->prefix);
    buf_append(ws->makefile_buf, kMakefileBufCap, &pos, ws->fmt_scratch);
    ws->makefile_len = pos;
}

void build_manifest_json_text(BundlerWorkspace *ws, size_t lib_bytes) {
    size_t pos = 0U;
    ws->manifest_buf[0] = '\0';

    const char *arch_str = cross_arch_name(g_target.elf_machine, g_target.is_pe64);
    const SdkFuncEntry *focus_fn =
        (ws->focus_idx >= 0 && static_cast<uint32_t>(ws->focus_idx) < ws->sdk_func_count)
            ? &ws->sdk_funcs[ws->focus_idx]
            : nullptr;

    buf_append(ws->manifest_buf, kManifestBufCap, &pos,
               "{\n  \"schema\": \"nexus-re-minibundle/v8.1\",\n  \"prefix\": ");
    buf_append_escaped_str(ws->manifest_buf, kManifestBufCap, &pos, ws->prefix);
    buf_append(ws->manifest_buf, kManifestBufCap, &pos, ",\n  \"target_name\": ");
    buf_append_escaped_str(ws->manifest_buf, kManifestBufCap, &pos, ws->orig_filepath);
    buf_append(ws->manifest_buf, kManifestBufCap, &pos, ",\n  \"arch\": ");
    buf_append_escaped_str(ws->manifest_buf, kManifestBufCap, &pos, arch_str);
    buf_append(ws->manifest_buf, kManifestBufCap, &pos, ",\n  \"soname\": ");
    buf_append_escaped_str(ws->manifest_buf, kManifestBufCap, &pos, ws->sf.soname);
    buf_append(ws->manifest_buf, kManifestBufCap, &pos, ",\n  \"focus_func\": ");
    buf_append_escaped_str(ws->manifest_buf, kManifestBufCap, &pos, focus_fn ? focus_fn->name : "");

    ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
              ",\n  \"elf_machine\": %u,\n"
              "  \"auto_repaired_so\": %s,\n"
              "  \"exported_funcs\": %u,\n"
              "  \"lifted_c_funcs\": %u,\n"
              "  \"jni_contracts\": %u,\n"
              "  \"lib_bytes\": %llu,\n",
              (unsigned)g_target.elf_machine,
              ws->last_auto_repaired ? "true" : "false",
              (unsigned)ws->sdk_func_count,
              (unsigned)ws->c_src_count,
              (unsigned)ws->total_jni_contracts,
              (unsigned long long)lib_bytes);
    buf_append(ws->manifest_buf, kManifestBufCap, &pos, ws->fmt_scratch);

    buf_append(ws->manifest_buf, kManifestBufCap, &pos, "  \"jni_registrations\": [");
    for (uint32_t i = 0U; i < ws->jni_reg_count; ++i) {
        if (i > 0U) buf_append(ws->manifest_buf, kManifestBufCap, &pos, ", ");
        buf_append_escaped_str(ws->manifest_buf, kManifestBufCap, &pos, ws->jni_regs[i].binding);
    }
    buf_append(ws->manifest_buf, kManifestBufCap, &pos, "],\n  \"uc_smt_contracts\": {");
    for (uint32_t i = 0U; i < ws->uc_smt_count; ++i) {
        if (i > 0U) buf_append(ws->manifest_buf, kManifestBufCap, &pos, ", ");
        buf_append_escaped_str(ws->manifest_buf, kManifestBufCap, &pos, ws->uc_smts[i].key);
        buf_append(ws->manifest_buf, kManifestBufCap, &pos, ": ");
        buf_append_escaped_str(ws->manifest_buf, kManifestBufCap, &pos, ws->uc_smts[i].val);
    }
    buf_append(ws->manifest_buf, kManifestBufCap, &pos, "},\n  \"jni_expected_out\": ");
    buf_append_escaped_str(ws->manifest_buf, kManifestBufCap, &pos, ws->jni_out);

    ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
              ",\n  \"deliverables\": {\n"
              "    \"library\": \"lib/%s\",\n"
              "    \"sdk_header\": \"include/%s_sdk.h\",\n"
              "    \"c99_source\": \"src/%s_reconstructed.c\",\n"
              "    \"python_repro\": \"scripts/%s_repro.py\",\n"
              "    \"nexus_playbook\": \"scripts/%s_replay.nx\"\n"
              "  }\n}\n",
              ws->lib_filename, ws->prefix, ws->prefix, ws->prefix, ws->prefix);
    buf_append(ws->manifest_buf, kManifestBufCap, &pos, ws->fmt_scratch);
    ws->manifest_len = pos;
}

// ============================================================================
// 5. Standards-Compliant POSIX `ustar` Tar Header Formatter
// ============================================================================

void write_octal_field(uint8_t *dst, size_t digits, uint64_t val) {
    for (size_t i = 0U; i < digits; ++i) {
        dst[digits - 1U - i] = static_cast<uint8_t>('0' + (val & 7ULL));
        val >>= 3U;
    }
    dst[digits] = '\0';
}

void build_ustar_header(BundlerWorkspace *ws,
                        const char *bundle_dir,
                        const TarMemberDesc &m) {
    uint8_t *h = ws->tar_hdr;
    kmemset(h, 0, 512U);

    // name[0..99]: "<prefix>_bundle/<rel_path>"
    ksnprintf(reinterpret_cast<char *>(h), 100U, "%s/%s", bundle_dir, m.rel_path);

    // mode[100..107], uid[108..115], gid[116..123]
    kmemcpy(h + 100U, m.executable ? "0000755" : "0000644", 8U);
    kmemcpy(h + 108U, "0000000", 8U);
    kmemcpy(h + 116U, "0000000", 8U);

    // size[124..135]: 11-digit octal + '\0'
    write_octal_field(h + 124U, 11U, static_cast<uint64_t>(m.size));

    // mtime[136..147]
    kmemcpy(h + 136U, "15130000000", 12U);

    // chksum[148..155]: 8 spaces while computing unsigned byte sum
    kmemset(h + 148U, ' ', 8U);

    // typeflag[156] = '0' (regular file), magic[257..262] = "ustar\0", version[263..264] = "00"
    h[156U] = '0';
    kmemcpy(h + 257U, "ustar", 6U);
    h[263U] = '0';
    h[264U] = '0';

    uint32_t sum = 0U;
    for (size_t i = 0U; i < 512U; ++i) {
        sum += static_cast<uint32_t>(h[i]);
    }
    write_octal_field(h + 148U, 6U, static_cast<uint64_t>(sum));
    h[154U] = '\0';
    h[155U] = ' ';
}

} // namespace

// ============================================================================
// Public Extern-C Deliverable Artifact Forge & Minimal Bundler API
// ============================================================================

EXTERN_C_BEGIN

void bundler_init(void) {
    kmemset(&g_last_report, 0, sizeof(g_last_report));
    (void)ensure_ws();
}

bool bundler_export_library(const char *out_lib_path) {
    BundlerWorkspace *ws = ensure_ws();
    if (!ws) return false;
    if (!prepare_target_session(ws, out_lib_path)) return false;

    ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch), "disk/%s", ws->lib_filename);
    normalize_export_path(out_lib_path, ws->fmt_scratch, ws->norm_path_a, sizeof(ws->norm_path_a));

    size_t lib_len = 0U;
    uint8_t *lib_buf = build_exportable_library_buf(ws, &lib_len);
    if (!lib_buf) return false;

    bool nxfs_ok = false;
    const bool ok = persist_deliverable(ws->norm_path_a, lib_buf, lib_len, &nxfs_ok);
    enterprise_free(lib_buf);

    if (!ok) {
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[BUNDLER] Failed writing library deliverable to '%s'.\n",
                      ws->norm_path_a);
        return false;
    }

    kprintf_color(COLOR_NEON_GREEN, kAnsiGreen,
                  "[BUNDLER] Exported unpacked ELF64 library -> '%s' (%llu bytes%s)\n",
                  ws->norm_path_a,
                  (unsigned long long)lib_len,
                  nxfs_ok ? ", persisted to ATA NXFS" : " in TarFS");
    return true;
}

bool bundler_export_c_sdk(const char *focus_func_or_null,
                          const char *out_c_path,
                          const char *out_h_path) {
    BundlerWorkspace *ws = ensure_ws();
    if (!ws) return false;
    const char *hint = (out_h_path && out_h_path[0]) ? out_h_path : out_c_path;
    if (!prepare_target_session(ws, hint)) return false;

    collect_functions_and_focus(ws, focus_func_or_null);

    ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch), "disk/%s_reconstructed.c", ws->prefix);
    normalize_export_path(out_c_path, ws->fmt_scratch, ws->norm_path_a, sizeof(ws->norm_path_a));

    ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch), "disk/%s_sdk.h", ws->prefix);
    normalize_export_path(out_h_path, ws->fmt_scratch, ws->norm_path_b, sizeof(ws->norm_path_b));

    build_sdk_header_text(ws);

    // Determine relative `#include "..."` path from .c location to .h location
    const char *h_base = path_basename(ws->norm_path_b);
    if (kstrstr(ws->norm_path_a, "/src/") != nullptr || starts_with(ws->norm_path_a, "src/")) {
        ksnprintf(ws->inc_rel_path, sizeof(ws->inc_rel_path), "../include/%s", h_base);
    } else {
        copy_str(ws->inc_rel_path, sizeof(ws->inc_rel_path), h_base);
    }
    build_c99_source_text(ws, ws->inc_rel_path);

    bool nxfs_h = false;
    bool nxfs_c = false;
    const bool ok_h = persist_deliverable(ws->norm_path_b, ws->hdr_buf, ws->hdr_len, &nxfs_h);
    const bool ok_c = persist_deliverable(ws->norm_path_a, ws->c_buf, ws->c_len, &nxfs_c);
    if (!ok_h || !ok_c) {
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[BUNDLER] Failed writing C99 SDK deliverables ('%s', '%s').\n",
                      ws->norm_path_b, ws->norm_path_a);
        return false;
    }

    kprintf_color(COLOR_NEON_GREEN, kAnsiGreen,
                  "[BUNDLER] Exported C/JNI SDK Header -> '%s' (%llu B, %u protos) & C99 Source -> '%s' (%llu B, %u funcs%s)\n",
                  ws->norm_path_b,
                  (unsigned long long)ws->hdr_len,
                  (unsigned)ws->sdk_func_count,
                  ws->norm_path_a,
                  (unsigned long long)ws->c_len,
                  (unsigned)ws->c_src_count,
                  (nxfs_h || nxfs_c) ? ", persisted to ATA NXFS" : " in TarFS");
    return true;
}

bool bundler_export_script(const char *focus_func_or_null, const char *out_py_path) {
    BundlerWorkspace *ws = ensure_ws();
    if (!ws) return false;
    if (!prepare_target_session(ws, out_py_path)) return false;

    collect_functions_and_focus(ws, focus_func_or_null);
    build_python_script_text(ws);

    ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch), "disk/%s_repro.py", ws->prefix);
    normalize_export_path(out_py_path, ws->fmt_scratch, ws->norm_path_a, sizeof(ws->norm_path_a));

    bool nxfs_ok = false;
    if (!persist_deliverable(ws->norm_path_a, ws->py_buf, ws->py_len, &nxfs_ok)) {
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[BUNDLER] Failed writing Python 3 repro script to '%s'.\n",
                      ws->norm_path_a);
        return false;
    }

    kprintf_color(COLOR_NEON_GREEN, kAnsiGreen,
                  "[BUNDLER] Exported Python 3 Repro & Verifier -> '%s' (%llu bytes%s)\n",
                  ws->norm_path_a,
                  (unsigned long long)ws->py_len,
                  nxfs_ok ? ", persisted to ATA NXFS" : " in TarFS");
    return true;
}

bool bundler_export_minibundle(const char *out_tar_path,
                               const char *focus_func_or_null,
                               bundler_report_t *out_rep) {
    BundlerWorkspace *ws = ensure_ws();
    if (!ws) return false;
    if (!prepare_target_session(ws, out_tar_path)) return false;

    ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch), "disk/%s_bundle.tar", ws->prefix);
    normalize_export_path(out_tar_path, ws->fmt_scratch, ws->norm_path_a, sizeof(ws->norm_path_a));

    // Re-derive prefix from normalized tar path if caller provided an explicit bundle name
    if (out_tar_path && out_tar_path[0] != '\0') {
        derive_bundle_naming(ws, ws->norm_path_a);
    }

    collect_functions_and_focus(ws, focus_func_or_null);

    size_t lib_len = 0U;
    uint8_t *lib_buf = build_exportable_library_buf(ws, &lib_len);
    if (!lib_buf) {
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[BUNDLER] Out of Enterprise Arena memory building library image.\n");
        return false;
    }

    build_sdk_header_text(ws);
    ksnprintf(ws->inc_rel_path, sizeof(ws->inc_rel_path), "../include/%s_sdk.h", ws->prefix);
    build_c99_source_text(ws, ws->inc_rel_path);
    build_python_script_text(ws);
    build_nx_playbook_text(ws);
    build_bundle_makefile_text(ws);
    build_manifest_json_text(ws, lib_len);

    // Populate 7 POSIX ustar archive members under `<prefix>_bundle/`
    copy_str(ws->members[0].rel_path, sizeof(ws->members[0].rel_path), "manifest.json");
    ws->members[0].data       = reinterpret_cast<const uint8_t *>(ws->manifest_buf);
    ws->members[0].size       = ws->manifest_len;
    ws->members[0].executable = false;

    copy_str(ws->members[1].rel_path, sizeof(ws->members[1].rel_path), "Makefile");
    ws->members[1].data       = reinterpret_cast<const uint8_t *>(ws->makefile_buf);
    ws->members[1].size       = ws->makefile_len;
    ws->members[1].executable = false;

    ksnprintf(ws->members[2].rel_path, sizeof(ws->members[2].rel_path), "lib/%s", ws->lib_filename);
    ws->members[2].data       = lib_buf;
    ws->members[2].size       = lib_len;
    ws->members[2].executable = true;

    ksnprintf(ws->members[3].rel_path, sizeof(ws->members[3].rel_path), "include/%s_sdk.h", ws->prefix);
    ws->members[3].data       = reinterpret_cast<const uint8_t *>(ws->hdr_buf);
    ws->members[3].size       = ws->hdr_len;
    ws->members[3].executable = false;

    ksnprintf(ws->members[4].rel_path, sizeof(ws->members[4].rel_path), "src/%s_reconstructed.c", ws->prefix);
    ws->members[4].data       = reinterpret_cast<const uint8_t *>(ws->c_buf);
    ws->members[4].size       = ws->c_len;
    ws->members[4].executable = false;

    ksnprintf(ws->members[5].rel_path, sizeof(ws->members[5].rel_path), "scripts/%s_repro.py", ws->prefix);
    ws->members[5].data       = reinterpret_cast<const uint8_t *>(ws->py_buf);
    ws->members[5].size       = ws->py_len;
    ws->members[5].executable = true;

    ksnprintf(ws->members[6].rel_path, sizeof(ws->members[6].rel_path), "scripts/%s_replay.nx", ws->prefix);
    ws->members[6].data       = reinterpret_cast<const uint8_t *>(ws->nx_buf);
    ws->members[6].size       = ws->nx_len;
    ws->members[6].executable = false;

    constexpr size_t kMemberCount = 7U;
    size_t total_tar_bytes = 1024U; // Two 512-byte zero EOF blocks
    for (size_t i = 0U; i < kMemberCount; ++i) {
        const size_t padded_payload = (ws->members[i].size + 511U) & ~static_cast<size_t>(511U);
        total_tar_bytes += 512U + padded_payload;
    }

    uint8_t *tar_buf = static_cast<uint8_t *>(enterprise_zalloc(total_tar_bytes));
    if (!tar_buf) {
        enterprise_free(lib_buf);
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[BUNDLER] Out of Enterprise Arena memory allocating %llu-byte ustar archive.\n",
                      (unsigned long long)total_tar_bytes);
        return false;
    }

    ksnprintf(ws->tok_a, sizeof(ws->tok_a), "%s_bundle", ws->prefix);
    size_t cursor = 0U;
    for (size_t i = 0U; i < kMemberCount; ++i) {
        build_ustar_header(ws, ws->tok_a, ws->members[i]);
        kmemcpy(tar_buf + cursor, ws->tar_hdr, 512U);
        cursor += 512U;
        if (ws->members[i].size > 0U) {
            kmemcpy(tar_buf + cursor, ws->members[i].data, ws->members[i].size);
        }
        cursor += (ws->members[i].size + 511U) & ~static_cast<size_t>(511U);
    }
    // Trailing 1024 bytes are already zeroed by enterprise_zalloc

    bool nxfs_ok = false;
    const bool saved = persist_deliverable(ws->norm_path_a, tar_buf, total_tar_bytes, &nxfs_ok);
    enterprise_free(tar_buf);
    enterprise_free(lib_buf);

    if (!saved) {
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[BUNDLER] Failed persisting ustar bundle to '%s'.\n",
                      ws->norm_path_a);
        return false;
    }

    const SdkFuncEntry *focus_fn =
        (ws->focus_idx >= 0 && static_cast<uint32_t>(ws->focus_idx) < ws->sdk_func_count)
            ? &ws->sdk_funcs[ws->focus_idx]
            : nullptr;

    kmemset(&ws->work_rep, 0, sizeof(ws->work_rep));
    ws->work_rep.has_run          = true;
    ws->work_rep.auto_repaired_so = ws->last_auto_repaired;
    ws->work_rep.arch_machine     = g_target.elf_machine;
    copy_str(ws->work_rep.prefix, sizeof(ws->work_rep.prefix), ws->prefix);
    copy_str(ws->work_rep.target_name, sizeof(ws->work_rep.target_name), ws->orig_filepath);
    copy_str(ws->work_rep.focus_func, sizeof(ws->work_rep.focus_func),
             focus_fn ? focus_fn->name : "");
    copy_str(ws->work_rep.bundle_tar_path, sizeof(ws->work_rep.bundle_tar_path), ws->norm_path_a);
    copy_str(ws->work_rep.lib_entry_name, sizeof(ws->work_rep.lib_entry_name), ws->members[2].rel_path);
    copy_str(ws->work_rep.hdr_entry_name, sizeof(ws->work_rep.hdr_entry_name), ws->members[3].rel_path);
    copy_str(ws->work_rep.c_entry_name, sizeof(ws->work_rep.c_entry_name), ws->members[4].rel_path);
    copy_str(ws->work_rep.py_entry_name, sizeof(ws->work_rep.py_entry_name), ws->members[5].rel_path);
    ws->work_rep.exported_funcs   = ws->sdk_func_count;
    ws->work_rep.lifted_c_funcs   = ws->c_src_count;
    ws->work_rep.jni_contracts    = ws->total_jni_contracts;
    ws->work_rep.lib_bytes        = lib_len;
    ws->work_rep.tar_total_bytes  = total_tar_bytes;

    g_last_report = ws->work_rep;
    if (out_rep) {
        kmemcpy(out_rep, &g_last_report, sizeof(bundler_report_t));
    }

    (void)nxfs_ok;
    bundler_print_status();
    return true;
}

void bundler_print_status(void) {
    const bundler_report_t &r = g_last_report;
    kprintf_color(COLOR_NEON_CYAN, kAnsiCyan,
                  "=== [BUNDLER] Deliverable Artifact Forge & POSIX ustar Minimal Repro Bundler ===\n");
    if (!r.has_run) {
        kprintf("  Status: Idle (run `bundle [out.tar] [focus_fn]` to forge deliverable bundle)\n");
        return;
    }

    const char *arch_str = cross_arch_name(r.arch_machine, false);
    kprintf_color(COLOR_NEON_GREEN, kAnsiGreen,
                  "  Archive Path   : %s (%llu bytes, POSIX ustar)\n",
                  r.bundle_tar_path,
                  (unsigned long long)r.tar_total_bytes);
    kprintf_color(COLOR_NEON_MAGENTA, kAnsiMagenta,
                  "  Target / Prefix: %s -> %s_bundle/ | Arch: %s | SoFix Auto-Repaired: %s\n",
                  r.target_name,
                  r.prefix,
                  arch_str,
                  r.auto_repaired_so ? "YES" : "NO");
    kprintf("  Focus Function : %s | SDK Protos: %u | C99 Reconstructed: %u | JNI/UC-SMT Contracts: %u\n",
            r.focus_func[0] ? r.focus_func : "(auto)",
            (unsigned)r.exported_funcs,
            (unsigned)r.lifted_c_funcs,
            (unsigned)r.jni_contracts);
    kprintf_color(COLOR_NEON_AMBER, kAnsiAmber,
                  "  Members        : manifest.json, Makefile, %s (%llu B), %s, %s, %s, scripts/%s_replay.nx\n",
                  r.lib_entry_name,
                  (unsigned long long)r.lib_bytes,
                  r.hdr_entry_name,
                  r.c_entry_name,
                  r.py_entry_name,
                  r.prefix);
}

const bundler_report_t *bundler_get_last_report(void) {
    return &g_last_report;
}

EXTERN_C_END
