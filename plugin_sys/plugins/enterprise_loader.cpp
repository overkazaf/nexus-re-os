#include <nexus_plugin.h>

// ============================================================================
// NEXUS-RE OS v8.0 ENTERPRISE // Commercial Loader, Wide-String & Export Suite
// Plugin: enterprise_loader.rpl
// Strict Ring-0 Freestanding ABI: -mno-sse -mno-mmx -fno-exceptions -fno-rtti
// Zero floating-point instructions, < 512-byte stack frames, heap workspaces.
// Commands:
//   - wstrings [min_len] [filter] : UTF-16LE Wide-String Extractor & XREF Mapper
//   - exports  [filter]           : ELF64 PT_DYNAMIC/Shdr & PE32+ Export Auditor
//   - modgraph                    : ELF64/PE32+ Dependency Topology & Import Tree
// ============================================================================

namespace {

// ARGB Cyberpunk Palette & ANSI Console Escape Codes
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
constexpr const char *ANSI_PRIMARY = "\x1b[37m";
constexpr const char *ANSI_DIM     = "\x1b[90m";
constexpr const char *ANSI_RED     = "\x1b[91m";
constexpr const char *ANSI_WHITE   = "\x1b[97m";

// nexus_section_info_t::flags bits
constexpr uint32_t SEC_FLAG_WRITE = 0x1U;
constexpr uint32_t SEC_FLAG_ALLOC = 0x2U;
constexpr uint32_t SEC_FLAG_EXEC  = 0x4U;

// ELF64 Wire Constants
constexpr uint8_t  ELF_CLASS64     = 2U;
constexpr uint8_t  ELF_DATA2LSB    = 1U;
constexpr uint16_t ELF_ET_REL      = 1U;
constexpr uint16_t ELF_ET_EXEC     = 2U;
constexpr uint16_t ELF_ET_DYN      = 3U;
constexpr uint16_t ELF_EM_X86_64   = 62U;
constexpr uint16_t ELF_EM_AARCH64  = 183U;
constexpr uint16_t ELF_EM_RISCV    = 243U;

constexpr uint32_t ELF_PT_LOAD      = 1U;
constexpr uint32_t ELF_PT_DYNAMIC   = 2U;
constexpr uint32_t ELF_PT_INTERP    = 3U;
constexpr uint32_t ELF_PT_GNU_STACK = 0x6474E551U;
constexpr uint32_t ELF_PT_GNU_RELRO = 0x6474E552U;

constexpr uint32_t ELF_PF_X = 0x1U;
constexpr uint32_t ELF_PF_W = 0x2U;
constexpr uint32_t ELF_PF_R = 0x4U;

constexpr uint32_t ELF_SHT_SYMTAB = 2U;
constexpr uint32_t ELF_SHT_STRTAB = 3U;
constexpr uint32_t ELF_SHT_DYNSYM = 11U;

constexpr uint16_t ELF_SHN_UNDEF  = 0U;
constexpr uint16_t ELF_SHN_ABS    = 0xFFF1U;

constexpr uint8_t  ELF_STB_LOCAL  = 0U;
constexpr uint8_t  ELF_STB_GLOBAL = 1U;
constexpr uint8_t  ELF_STB_WEAK   = 2U;

constexpr uint8_t  ELF_STT_NOTYPE  = 0U;
constexpr uint8_t  ELF_STT_OBJECT  = 1U;
constexpr uint8_t  ELF_STT_FUNC    = 2U;
constexpr uint8_t  ELF_STT_SECTION = 3U;
constexpr uint8_t  ELF_STT_FILE    = 4U;
constexpr uint8_t  ELF_STT_GNU_IFUNC = 10U;

// ELF64 Dynamic Tags (Elf64_Dyn::d_tag)
constexpr int64_t ELF_DT_NULL         = 0;
constexpr int64_t ELF_DT_NEEDED       = 1;
constexpr int64_t ELF_DT_PLTRELSZ     = 2;
constexpr int64_t ELF_DT_HASH         = 4;
constexpr int64_t ELF_DT_STRTAB       = 5;
constexpr int64_t ELF_DT_SYMTAB       = 6;
constexpr int64_t ELF_DT_RELA         = 7;
constexpr int64_t ELF_DT_STRSZ        = 10;
constexpr int64_t ELF_DT_SYMENT       = 11;
constexpr int64_t ELF_DT_INIT         = 12;
constexpr int64_t ELF_DT_FINI         = 13;
constexpr int64_t ELF_DT_SONAME       = 14;
constexpr int64_t ELF_DT_RPATH        = 15;
constexpr int64_t ELF_DT_SYMBOLIC     = 16;
constexpr int64_t ELF_DT_REL          = 17;
constexpr int64_t ELF_DT_TEXTREL      = 22;
constexpr int64_t ELF_DT_JMPREL       = 23;
constexpr int64_t ELF_DT_BIND_NOW     = 24;
constexpr int64_t ELF_DT_INIT_ARRAY   = 25;
constexpr int64_t ELF_DT_INIT_ARRAYSZ = 27;
constexpr int64_t ELF_DT_RUNPATH      = 29;
constexpr int64_t ELF_DT_FLAGS        = 30;
constexpr int64_t ELF_DT_VERSYM       = 0x6FFFFFF0LL;
constexpr int64_t ELF_DT_GNU_HASH     = 0x6FFFFEF5LL;
constexpr int64_t ELF_DT_FLAGS_1      = 0x6FFFFFFBLL;

// DT_FLAGS & DT_FLAGS_1 bits
constexpr uint64_t ELF_DF_SYMBOLIC   = 0x00000002ULL;
constexpr uint64_t ELF_DF_TEXTREL    = 0x00000004ULL;
constexpr uint64_t ELF_DF_BIND_NOW   = 0x00000008ULL;
constexpr uint64_t ELF_DF_STATIC_TLS = 0x00000010ULL;

constexpr uint64_t ELF_DF_1_NOW      = 0x00000001ULL;
constexpr uint64_t ELF_DF_1_NODELETE = 0x00000008ULL;
constexpr uint64_t ELF_DF_1_PIE      = 0x08000000ULL;

// Win64 PE32+ Wire Constants
constexpr uint16_t PE_DOS_MAGIC          = 0x5A4DU;     // "MZ"
constexpr uint32_t PE_NT_SIG             = 0x00004550U; // "PE\0\0"
constexpr uint16_t PE_OPT_PE32PLUS       = 0x020BU;
constexpr uint16_t PE_FILE_DLL           = 0x2000U;
constexpr uint16_t PE_DLL_HIGH_ENTROPY   = 0x0020U;
constexpr uint16_t PE_DLL_DYNAMIC_BASE   = 0x0040U;
constexpr uint16_t PE_DLL_NX_COMPAT      = 0x0100U;
constexpr uint16_t PE_DLL_GUARD_CF       = 0x4000U;
constexpr uint32_t PE_SCN_MEM_EXECUTE    = 0x20000000U;
constexpr uint32_t PE_SCN_MEM_READ       = 0x40000000U;
constexpr uint32_t PE_SCN_MEM_DISCARD    = 0x02000000U;
constexpr uint64_t PE_ORDINAL_FLAG64     = (1ULL << 63);

const nexus_api_t *g_api = nullptr;

// ============================================================================
// Freestanding Memory, Byte-Order & String Utilities (Zero FPU, Tiny Frames)
// ============================================================================

struct scoped_heap_t {
    void *ptr;
    explicit scoped_heap_t(void *p) : ptr(p) {}
    ~scoped_heap_t() {
        if (ptr && g_api) {
            g_api->free(ptr);
        }
    }
};

void el_zero(void *dst, size_t n) {
    if (!dst) return;
    uint8_t *d = static_cast<uint8_t *>(dst);
    for (size_t i = 0; i < n; ++i) {
        d[i] = 0;
        __asm__ volatile("" ::: "memory");
    }
}

void el_memcpy(void *dst, const void *src, size_t n) {
    if (!dst || !src) return;
    uint8_t       *d = static_cast<uint8_t *>(dst);
    const uint8_t *s = static_cast<const uint8_t *>(src);
    for (size_t i = 0; i < n; ++i) {
        d[i] = s[i];
    }
}

size_t el_strlen(const char *s) {
    if (!s) return 0;
    size_t n = 0;
    while (s[n] != '\0') {
        ++n;
    }
    return n;
}

void el_copy_str(char *dst, size_t cap, const char *src) {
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

char el_tolower(char c) {
    if (c >= 'A' && c <= 'Z') {
        return static_cast<char>(c + ('a' - 'A'));
    }
    return c;
}

bool el_streq(const char *a, const char *b) {
    if (!a || !b) return false;
    size_t i = 0;
    while (a[i] != '\0' && b[i] != '\0') {
        if (a[i] != b[i]) return false;
        ++i;
    }
    return a[i] == b[i];
}

bool el_starts_with(const char *s, const char *pfx) {
    if (!s || !pfx) return false;
    size_t i = 0;
    while (pfx[i] != '\0') {
        if (s[i] != pfx[i]) return false;
        ++i;
    }
    return true;
}

bool el_contains_ci(const char *hay, const char *needle) {
    if (!needle || needle[0] == '\0') return true;
    if (!hay) return false;
    const size_t nlen = el_strlen(needle);
    for (size_t i = 0; hay[i] != '\0'; ++i) {
        size_t k = 0;
        while (k < nlen && hay[i + k] != '\0' &&
               el_tolower(hay[i + k]) == el_tolower(needle[k])) {
            ++k;
        }
        if (k == nlen) return true;
    }
    return false;
}

bool el_parse_uint(const char *s, uint64_t *out_val) {
    if (!s || s[0] == '\0' || !out_val) return false;
    size_t i = 0;
    while (s[i] == ' ' || s[i] == '\t') ++i;
    if (s[i] == '\0') return false;

    uint64_t val = 0;
    bool     any = false;
    if (s[i] == '0' && (s[i + 1] == 'x' || s[i + 1] == 'X')) {
        i += 2;
        while (s[i] != '\0') {
            const char c = s[i];
            uint64_t   d = 0;
            if (c >= '0' && c <= '9')      d = static_cast<uint64_t>(c - '0');
            else if (c >= 'a' && c <= 'f') d = static_cast<uint64_t>(10 + c - 'a');
            else if (c >= 'A' && c <= 'F') d = static_cast<uint64_t>(10 + c - 'A');
            else return false;
            val = (val << 4) | d;
            any = true;
            ++i;
        }
    } else {
        while (s[i] != '\0') {
            const char c = s[i];
            if (c < '0' || c > '9') return false;
            val = val * 10ULL + static_cast<uint64_t>(c - '0');
            any = true;
            ++i;
        }
    }
    if (!any) return false;
    *out_val = val;
    return true;
}

bool range_ok(uint64_t off, uint64_t len, size_t total) {
    if (off > static_cast<uint64_t>(total)) return false;
    return len <= (static_cast<uint64_t>(total) - off);
}

uint16_t rd_u16(const uint8_t *p) {
    return static_cast<uint16_t>(p[0]) |
           (static_cast<uint16_t>(p[1]) << 8);
}

uint32_t rd_u32(const uint8_t *p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

int32_t rd_s32(const uint8_t *p) {
    return static_cast<int32_t>(rd_u32(p));
}

uint64_t rd_u64(const uint8_t *p) {
    return static_cast<uint64_t>(rd_u32(p)) |
           (static_cast<uint64_t>(rd_u32(p + 4)) << 32);
}

int64_t rd_s64(const uint8_t *p) {
    return static_cast<int64_t>(rd_u64(p));
}

struct buf_writer_t {
    char  *buf;
    size_t cap;
    size_t len;
};

void bw_init(buf_writer_t *w, char *buf, size_t cap) {
    w->buf = buf;
    w->cap = cap;
    w->len = 0;
    if (buf && cap > 0) buf[0] = '\0';
}

void bw_putc(buf_writer_t *w, char c) {
    if (!w || !w->buf || w->len + 1 >= w->cap) return;
    w->buf[w->len++] = c;
    w->buf[w->len]   = '\0';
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
        bw_putc(w, s[n++]);
    }
    if (s[n] != '\0') {
        bw_puts(w, "...");
    }
}

void bw_put_u64(buf_writer_t *w, uint64_t val) {
    char rev[24];
    int  n = 0;
    if (val == 0) {
        bw_putc(w, '0');
        return;
    }
    while (val > 0 && n < 22) {
        rev[n++] = static_cast<char>('0' + (val % 10ULL));
        val /= 10ULL;
    }
    while (n > 0) {
        bw_putc(w, rev[--n]);
    }
}

void bw_put_hex(buf_writer_t *w, uint64_t val, int min_digits, bool with_prefix) {
    static const char HX[] = "0123456789abcdef";
    if (with_prefix) bw_puts(w, "0x");
    char rev[20];
    int  n = 0;
    if (val == 0) {
        rev[n++] = '0';
    } else {
        while (val > 0 && n < 16) {
            rev[n++] = HX[val & 0xFULL];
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

// ============================================================================
// Shared Binary Format Inspectors (ELF64 PT_LOAD/PT_DYNAMIC & Win64 PE32+)
// ============================================================================

constexpr int MAX_ELF_LOADS  = 32;
constexpr int MAX_ELF_NEEDED = 32;
constexpr int MAX_ELF_INITS  = 16;

struct elf_load_seg_t {
    uint64_t offset;
    uint64_t vaddr;
    uint64_t filesz;
    uint64_t memsz;
    uint32_t flags;
};

struct elf_image_ctx_t {
    const uint8_t *raw;
    size_t         raw_sz;
    uint16_t       e_type;
    uint16_t       e_machine;
    uint64_t       e_entry;
    uint64_t       e_phoff;
    uint64_t       e_shoff;
    uint16_t       e_phentsize;
    uint16_t       e_phnum;
    uint16_t       e_shentsize;
    uint16_t       e_shnum;
    uint16_t       e_shstrndx;

    bool           shdr_valid;
    bool           has_pt_dynamic;
    bool           has_gnu_relro;
    bool           has_nx_stack;
    uint64_t       dyn_offset;
    uint64_t       dyn_filesz;
    uint64_t       dyn_vaddr;

    uint64_t       load_bias;
    int            load_count;
    elf_load_seg_t loads[MAX_ELF_LOADS];

    // Parsed PT_DYNAMIC metadata
    uint64_t       dt_symtab;
    uint64_t       dt_strtab;
    uint64_t       dt_strsz;
    uint64_t       dt_syment;
    uint64_t       dt_hash;
    uint64_t       dt_gnu_hash;
    uint64_t       dt_versym;
    uint64_t       dt_rela;
    uint64_t       dt_rel;
    uint64_t       dt_jmprel;
    uint64_t       dt_init;
    uint64_t       dt_init_array;
    uint64_t       dt_init_arraysz;
    uint64_t       dt_soname_off;
    uint64_t       dt_rpath_off;
    uint64_t       dt_runpath_off;
    uint64_t       dt_flags;
    uint64_t       dt_flags_1;
    bool           dt_bind_now;
    bool           dt_textrel;
    bool           dt_symbolic;

    int            needed_count;
    uint64_t       needed_offs[MAX_ELF_NEEDED];

    uint32_t       dynsym_count;
    const char    *dynsym_count_src;
};

bool is_elf64_raw(const uint8_t *raw, size_t sz) {
    if (!raw || sz < 64U) return false;
    return raw[0] == 0x7FU && raw[1] == 'E' && raw[2] == 'L' && raw[3] == 'F' &&
           raw[4] == ELF_CLASS64 && raw[5] == ELF_DATA2LSB;
}

const char *elf_machine_name(uint16_t m) {
    switch (m) {
        case ELF_EM_X86_64:  return "x86_64";
        case ELF_EM_AARCH64: return "ARM64 (AArch64)";
        case ELF_EM_RISCV:   return "RISC-V 64";
        default:             return "ELF64";
    }
}

// Read bytes from an ELF link-time VMA via PT_LOAD file mapping, falling back to g_api->read_mem
bool elf_read_vma(const elf_image_ctx_t *ctx, uint64_t link_vma, void *dst, size_t len) {
    if (!ctx || !dst) return false;
    if (len == 0) return true;

    // Try direct link-time VMA against PT_LOAD file backing
    for (int i = 0; i < ctx->load_count; ++i) {
        const elf_load_seg_t &seg = ctx->loads[i];
        if (link_vma >= seg.vaddr && link_vma < seg.vaddr + seg.filesz) {
            const uint64_t delta = link_vma - seg.vaddr;
            if (seg.filesz - delta >= static_cast<uint64_t>(len) &&
                range_ok(seg.offset + delta, len, ctx->raw_sz)) {
                el_memcpy(dst, ctx->raw + seg.offset + delta, len);
                return true;
            }
        }
    }

    // Also try un-biasing in case d_ptr was already relocated by load_bias
    if (ctx->load_bias > 0 && link_vma >= ctx->load_bias) {
        const uint64_t unbiased = link_vma - ctx->load_bias;
        for (int i = 0; i < ctx->load_count; ++i) {
            const elf_load_seg_t &seg = ctx->loads[i];
            if (unbiased >= seg.vaddr && unbiased < seg.vaddr + seg.filesz) {
                const uint64_t delta = unbiased - seg.vaddr;
                if (seg.filesz - delta >= static_cast<uint64_t>(len) &&
                    range_ok(seg.offset + delta, len, ctx->raw_sz)) {
                    el_memcpy(dst, ctx->raw + seg.offset + delta, len);
                    return true;
                }
            }
        }
    }

    // Fallback to live virtual memory in sandbox
    if (g_api->read_mem(link_vma + ctx->load_bias, dst, len)) {
        return true;
    }
    if (ctx->load_bias > 0 && link_vma >= ctx->load_bias &&
        g_api->read_mem(link_vma, dst, len)) {
        return true;
    }
    return false;
}

bool elf_read_vma_u32(const elf_image_ctx_t *ctx, uint64_t vma, uint32_t *out) {
    uint8_t b[4];
    if (!elf_read_vma(ctx, vma, b, 4)) return false;
    *out = rd_u32(b);
    return true;
}

void elf_read_dynstr(const elf_image_ctx_t *ctx, uint64_t str_off, char *out, size_t cap) {
    if (!out || cap == 0) return;
    out[0] = '\0';
    if (!ctx || ctx->dt_strtab == 0) return;
    if (ctx->dt_strsz > 0 && str_off >= ctx->dt_strsz) return;

    const size_t max_len = (ctx->dt_strsz > 0 && (ctx->dt_strsz - str_off) < static_cast<uint64_t>(cap - 1))
                               ? static_cast<size_t>(ctx->dt_strsz - str_off)
                               : (cap - 1);

    // Read in small 32-byte chunks so strings near end of PT_LOAD don't fail boundary checks
    size_t pos = 0;
    while (pos < max_len) {
        uint8_t chunk[32];
        size_t  ask = max_len - pos;
        if (ask > sizeof(chunk)) ask = sizeof(chunk);

        if (!elf_read_vma(ctx, ctx->dt_strtab + str_off + static_cast<uint64_t>(pos), chunk, ask)) {
            // Try 1-byte reads up to NUL
            uint8_t ch = 0;
            if (!elf_read_vma(ctx, ctx->dt_strtab + str_off + static_cast<uint64_t>(pos), &ch, 1) || ch == 0) {
                break;
            }
            out[pos++] = static_cast<char>(ch);
            continue;
        }
        bool hit_nul = false;
        for (size_t k = 0; k < ask; ++k) {
            if (chunk[k] == 0) {
                hit_nul = true;
                break;
            }
            out[pos++] = static_cast<char>(chunk[k]);
        }
        if (hit_nul) break;
    }
    out[pos] = '\0';
}

uint32_t elf_calc_dynsym_count_gnu_hash(const elf_image_ctx_t *ctx) {
    if (!ctx || ctx->dt_gnu_hash == 0) return 0;
    uint8_t hdr[16];
    if (!elf_read_vma(ctx, ctx->dt_gnu_hash, hdr, sizeof(hdr))) return 0;

    const uint32_t nbuckets   = rd_u32(hdr + 0);
    const uint32_t symoffset  = rd_u32(hdr + 4);
    const uint32_t bloom_size = rd_u32(hdr + 8);

    if (nbuckets == 0 || nbuckets > 65536U || symoffset > 65536U || bloom_size > 65536U) {
        return 0;
    }

    const uint64_t buckets_vma = ctx->dt_gnu_hash + 16ULL + static_cast<uint64_t>(bloom_size) * 8ULL;
    const uint64_t chains_vma  = buckets_vma + static_cast<uint64_t>(nbuckets) * 4ULL;

    uint32_t max_sym = 0;
    for (uint32_t i = 0; i < nbuckets; ++i) {
        uint32_t bval = 0;
        if (!elf_read_vma_u32(ctx, buckets_vma + static_cast<uint64_t>(i) * 4ULL, &bval)) {
            return 0;
        }
        if (bval > max_sym) {
            max_sym = bval;
        }
    }

    // If all buckets are 0, only unhashed symbols [0 .. symoffset - 1] exist in .dynsym
    if (max_sym == 0) {
        return symoffset;
    }
    if (max_sym < symoffset || max_sym > 65536U) {
        return 0;
    }

    uint32_t cur = max_sym;
    while (cur < 65536U) {
        const uint32_t chain_idx = cur - symoffset;
        uint32_t       chain_val = 0;
        if (!elf_read_vma_u32(ctx, chains_vma + static_cast<uint64_t>(chain_idx) * 4ULL, &chain_val)) {
            break;
        }
        ++cur;
        if ((chain_val & 1U) != 0U) {
            break;
        }
    }
    return cur;
}

bool parse_elf64_image(const uint8_t *raw, size_t raw_sz, elf_image_ctx_t *ctx) {
    if (!ctx || !is_elf64_raw(raw, raw_sz)) return false;
    el_zero(ctx, sizeof(*ctx));

    ctx->raw         = raw;
    ctx->raw_sz      = raw_sz;
    ctx->e_type      = rd_u16(raw + 16);
    ctx->e_machine   = rd_u16(raw + 18);
    ctx->e_entry     = rd_u64(raw + 24);
    ctx->e_phoff     = rd_u64(raw + 32);
    ctx->e_shoff     = rd_u64(raw + 40);
    ctx->e_phentsize = rd_u16(raw + 54);
    ctx->e_phnum     = rd_u16(raw + 56);
    ctx->e_shentsize = rd_u16(raw + 58);
    ctx->e_shnum     = rd_u16(raw + 60);
    ctx->e_shstrndx  = rd_u16(raw + 62);

    // Validate Elf64_Shdr table (deliberately corrupted in packed/anti-RE .so files!)
    if (ctx->e_shoff > 0 && ctx->e_shnum > 0 && ctx->e_shnum <= 4096U &&
        ctx->e_shentsize >= 64U && ctx->e_shentsize <= 256U &&
        range_ok(ctx->e_shoff, static_cast<uint64_t>(ctx->e_shnum) * ctx->e_shentsize, raw_sz)) {
        ctx->shdr_valid = true;
    }

    // Parse Elf64_Phdr table
    uint64_t lowest_load_v = ~0ULL;
    bool     has_load      = false;
    if (ctx->e_phoff > 0 && ctx->e_phnum > 0 && ctx->e_phnum <= 512U &&
        ctx->e_phentsize >= 56U && ctx->e_phentsize <= 256U) {
        for (uint16_t i = 0; i < ctx->e_phnum; ++i) {
            const uint64_t poff = ctx->e_phoff + static_cast<uint64_t>(i) * ctx->e_phentsize;
            if (!range_ok(poff, 56U, raw_sz)) break;

            const uint8_t *ph      = raw + poff;
            const uint32_t p_type  = rd_u32(ph + 0);
            const uint32_t p_flags = rd_u32(ph + 4);
            const uint64_t p_off   = rd_u64(ph + 8);
            const uint64_t p_vaddr = rd_u64(ph + 16);
            const uint64_t p_fsz   = rd_u64(ph + 32);
            const uint64_t p_msz   = rd_u64(ph + 40);

            if (p_type == ELF_PT_LOAD && p_msz > 0) {
                if (!has_load || p_vaddr < lowest_load_v) {
                    lowest_load_v = p_vaddr;
                    has_load      = true;
                }
                if (ctx->load_count < MAX_ELF_LOADS) {
                    elf_load_seg_t &seg = ctx->loads[ctx->load_count++];
                    seg.offset          = p_off;
                    seg.vaddr           = p_vaddr;
                    seg.filesz          = p_fsz;
                    seg.memsz           = p_msz;
                    seg.flags           = p_flags;
                }
            } else if (p_type == ELF_PT_DYNAMIC) {
                ctx->has_pt_dynamic = true;
                ctx->dyn_offset     = p_off;
                ctx->dyn_filesz     = p_fsz;
                ctx->dyn_vaddr      = p_vaddr;
            } else if (p_type == ELF_PT_GNU_RELRO) {
                ctx->has_gnu_relro = true;
            } else if (p_type == ELF_PT_GNU_STACK) {
                ctx->has_nx_stack = ((p_flags & ELF_PF_X) == 0U);
            }
        }
    }

    const uint64_t tbase = g_api->target_base();
    if (has_load && tbase >= lowest_load_v) {
        ctx->load_bias = tbase - lowest_load_v;
    } else if (ctx->e_type == ELF_ET_DYN || ctx->e_type == ELF_ET_REL) {
        ctx->load_bias = tbase;
    } else {
        ctx->load_bias = 0ULL;
    }

    // Parse PT_DYNAMIC entries (via raw file offset or VMA fallback)
    ctx->dt_syment = 24ULL;
    if (ctx->has_pt_dynamic) {
        const uint64_t max_entries = (ctx->dyn_filesz >= 16ULL && ctx->dyn_filesz <= 65536ULL)
                                         ? (ctx->dyn_filesz / 16ULL)
                                         : 512ULL;
        for (uint64_t i = 0; i < max_entries; ++i) {
            uint8_t dbytes[16];
            bool    got = false;
            if (ctx->dyn_filesz >= (i + 1ULL) * 16ULL &&
                range_ok(ctx->dyn_offset + i * 16ULL, 16U, raw_sz)) {
                el_memcpy(dbytes, raw + ctx->dyn_offset + i * 16ULL, 16U);
                got = true;
            } else if (ctx->dyn_vaddr != 0 &&
                       elf_read_vma(ctx, ctx->dyn_vaddr + i * 16ULL, dbytes, 16U)) {
                got = true;
            }
            if (!got) break;

            const int64_t  d_tag = rd_s64(dbytes + 0);
            const uint64_t d_val = rd_u64(dbytes + 8);
            if (d_tag == ELF_DT_NULL) break;

            switch (d_tag) {
                case ELF_DT_NEEDED:
                    if (ctx->needed_count < MAX_ELF_NEEDED) {
                        ctx->needed_offs[ctx->needed_count++] = d_val;
                    }
                    break;
                case ELF_DT_HASH:         ctx->dt_hash         = d_val; break;
                case ELF_DT_GNU_HASH:     ctx->dt_gnu_hash     = d_val; break;
                case ELF_DT_STRTAB:       ctx->dt_strtab       = d_val; break;
                case ELF_DT_SYMTAB:       ctx->dt_symtab       = d_val; break;
                case ELF_DT_STRSZ:        ctx->dt_strsz        = d_val; break;
                case ELF_DT_SYMENT:       if (d_val >= 24ULL) ctx->dt_syment = d_val; break;
                case ELF_DT_VERSYM:       ctx->dt_versym       = d_val; break;
                case ELF_DT_RELA:         ctx->dt_rela         = d_val; break;
                case ELF_DT_REL:          ctx->dt_rel          = d_val; break;
                case ELF_DT_JMPREL:       ctx->dt_jmprel       = d_val; break;
                case ELF_DT_INIT:         ctx->dt_init         = d_val; break;
                case ELF_DT_INIT_ARRAY:   ctx->dt_init_array   = d_val; break;
                case ELF_DT_INIT_ARRAYSZ: ctx->dt_init_arraysz = d_val; break;
                case ELF_DT_SONAME:       ctx->dt_soname_off   = d_val; break;
                case ELF_DT_RPATH:        ctx->dt_rpath_off    = d_val; break;
                case ELF_DT_RUNPATH:      ctx->dt_runpath_off  = d_val; break;
                case ELF_DT_FLAGS:        ctx->dt_flags        = d_val; break;
                case ELF_DT_FLAGS_1:      ctx->dt_flags_1      = d_val; break;
                case ELF_DT_BIND_NOW:     ctx->dt_bind_now     = true;  break;
                case ELF_DT_TEXTREL:      ctx->dt_textrel      = true;  break;
                case ELF_DT_SYMBOLIC:     ctx->dt_symbolic     = true;  break;
                default: break;
            }
        }
    }

    // Accurately determine .dynsym entry count even when Section Headers are corrupted!
    ctx->dynsym_count_src = "NONE";
    if (ctx->dt_symtab != 0) {
        // 1) DT_HASH: nchain at offset +4 equals exact .dynsym entry count
        if (ctx->dt_hash != 0) {
            uint32_t nchain = 0;
            if (elf_read_vma_u32(ctx, ctx->dt_hash + 4ULL, &nchain) &&
                nchain > 0 && nchain <= 65536U) {
                ctx->dynsym_count     = nchain;
                ctx->dynsym_count_src = "DT_HASH(nchain)";
            }
        }

        // 2) DT_GNU_HASH: walk buckets & chain stop bit (chain_val & 1)
        if (ctx->dt_gnu_hash != 0) {
            const uint32_t gnu_cnt = elf_calc_dynsym_count_gnu_hash(ctx);
            if (gnu_cnt > ctx->dynsym_count && gnu_cnt <= 65536U) {
                ctx->dynsym_count     = gnu_cnt;
                ctx->dynsym_count_src = (ctx->dt_hash != 0) ? "DT_HASH+DT_GNU_HASH" : "DT_GNU_HASH";
            }
        }

        // 3) Valid SHT_DYNSYM cross-check if Elf64_Shdr is intact
        if (ctx->shdr_valid) {
            for (uint16_t s = 0; s < ctx->e_shnum; ++s) {
                const uint64_t soff = ctx->e_shoff + static_cast<uint64_t>(s) * ctx->e_shentsize;
                const uint32_t styp = rd_u32(raw + soff + 4);
                if (styp == ELF_SHT_DYNSYM) {
                    const uint64_t ssz  = rd_u64(raw + soff + 32);
                    const uint64_t esz  = rd_u64(raw + soff + 56);
                    const uint64_t step = (esz >= 24ULL) ? esz : 24ULL;
                    const uint32_t cnt  = static_cast<uint32_t>(ssz / step);
                    if (cnt > ctx->dynsym_count && cnt <= 65536U) {
                        ctx->dynsym_count     = cnt;
                        ctx->dynsym_count_src = "SHT_DYNSYM";
                    }
                    break;
                }
            }
        }

        // 4) (DT_STRTAB - DT_SYMTAB) / 24 (and adjacent PT_DYNAMIC table clamp) heuristic
        if (ctx->dynsym_count == 0 && ctx->dt_strtab > ctx->dt_symtab) {
            uint64_t next_vma = ctx->dt_strtab;
            if (ctx->dt_versym > ctx->dt_symtab && ctx->dt_versym < next_vma) {
                next_vma = ctx->dt_versym;
            }
            const uint64_t span = next_vma - ctx->dt_symtab;
            if (span >= 24ULL && (span / ctx->dt_syment) <= 65536ULL) {
                ctx->dynsym_count     = static_cast<uint32_t>(span / ctx->dt_syment);
                ctx->dynsym_count_src = "(DT_STRTAB-DT_SYMTAB)/24";
            }
        }
    }

    return true;
}

// ============================================================================
// Win64 PE32+ Raw Image Parser & RVA-to-File Translator
// ============================================================================

constexpr int MAX_PE_SECS = 48;

struct pe_sec_t {
    char     name[12];
    uint32_t v_size;
    uint32_t v_rva;
    uint32_t raw_size;
    uint32_t raw_ptr;
    uint32_t chars;
};

struct pe_image_ctx_t {
    const uint8_t *raw;
    size_t         raw_sz;
    uint16_t       machine;
    uint16_t       num_secs;
    uint16_t       opt_size;
    uint16_t       file_chars;
    uint16_t       opt_magic;
    uint16_t       dll_chars;
    uint32_t       entry_rva;
    uint64_t       orig_image_base;
    uint64_t       mapped_base;
    uint32_t       size_of_image;
    uint32_t       size_of_headers;
    uint32_t       num_rva_sizes;

    uint32_t       export_rva;
    uint32_t       export_size;
    uint32_t       import_rva;
    uint32_t       import_size;

    int            sec_count;
    pe_sec_t       secs[MAX_PE_SECS];
};

bool parse_pe64_image(const uint8_t *raw, size_t raw_sz, pe_image_ctx_t *ctx) {
    if (!ctx || !raw || raw_sz < 128U) return false;
    if (rd_u16(raw) != PE_DOS_MAGIC) return false;

    const int32_t lfanew_s = rd_s32(raw + 60);
    if (lfanew_s < 0) return false;
    const uint64_t pe_off = static_cast<uint64_t>(static_cast<uint32_t>(lfanew_s));
    if (!range_ok(pe_off, 24U, raw_sz)) return false;
    if (rd_u32(raw + pe_off) != PE_NT_SIG) return false;

    el_zero(ctx, sizeof(*ctx));
    ctx->raw        = raw;
    ctx->raw_sz     = raw_sz;
    const uint8_t *fh = raw + pe_off + 4U;
    ctx->machine    = rd_u16(fh + 0);
    ctx->num_secs   = rd_u16(fh + 2);
    ctx->opt_size   = rd_u16(fh + 16);
    ctx->file_chars = rd_u16(fh + 18);

    const uint64_t opt_off = pe_off + 24ULL;
    if (ctx->opt_size < 112U || !range_ok(opt_off, ctx->opt_size, raw_sz)) return false;
    const uint8_t *opt = raw + opt_off;
    ctx->opt_magic = rd_u16(opt + 0);
    if (ctx->opt_magic != PE_OPT_PE32PLUS) return false;

    ctx->entry_rva       = rd_u32(opt + 16);
    ctx->orig_image_base = rd_u64(opt + 24);
    ctx->size_of_image   = rd_u32(opt + 56);
    ctx->size_of_headers = rd_u32(opt + 60);
    ctx->dll_chars       = rd_u16(opt + 70);
    ctx->num_rva_sizes   = rd_u32(opt + 108);
    ctx->mapped_base     = g_api->target_base();
    if (ctx->mapped_base == 0ULL) {
        ctx->mapped_base = ctx->orig_image_base;
    }

    // DataDirectory[0] (Export) & DataDirectory[1] (Import) start at opt + 112
    const uint32_t max_dirs = (ctx->num_rva_sizes < 16U) ? ctx->num_rva_sizes : 16U;
    if (max_dirs >= 1U && ctx->opt_size >= 112U + 8U) {
        ctx->export_rva  = rd_u32(opt + 112U);
        ctx->export_size = rd_u32(opt + 116U);
    }
    if (max_dirs >= 2U && ctx->opt_size >= 112U + 16U) {
        ctx->import_rva  = rd_u32(opt + 120U);
        ctx->import_size = rd_u32(opt + 124U);
    }

    const uint64_t sec_table_off = opt_off + static_cast<uint64_t>(ctx->opt_size);
    const uint16_t clamp_secs    = (ctx->num_secs < MAX_PE_SECS) ? ctx->num_secs : MAX_PE_SECS;
    for (uint16_t i = 0; i < clamp_secs; ++i) {
        const uint64_t soff = sec_table_off + static_cast<uint64_t>(i) * 40ULL;
        if (!range_ok(soff, 40U, raw_sz)) break;
        const uint8_t *sh = raw + soff;

        pe_sec_t &dst = ctx->secs[ctx->sec_count++];
        for (int c = 0; c < 8 && sh[c] != 0; ++c) {
            dst.name[c]     = static_cast<char>(sh[c]);
            dst.name[c + 1] = '\0';
        }
        dst.v_size   = rd_u32(sh + 8);
        dst.v_rva    = rd_u32(sh + 12);
        dst.raw_size = rd_u32(sh + 16);
        dst.raw_ptr  = rd_u32(sh + 20);
        dst.chars    = rd_u32(sh + 36);
    }
    return true;
}

const uint8_t *pe_rva_to_raw(const pe_image_ctx_t *pe, uint32_t rva, size_t min_len, size_t *out_avail) {
    if (!pe || rva == 0) return nullptr;
    for (int i = 0; i < pe->sec_count; ++i) {
        const pe_sec_t &s = pe->secs[i];
        const uint32_t span = (s.v_size > s.raw_size) ? s.v_size : s.raw_size;
        if (rva >= s.v_rva && (rva - s.v_rva) < span) {
            const uint32_t delta = rva - s.v_rva;
            if (delta < s.raw_size) {
                const uint64_t foff = static_cast<uint64_t>(s.raw_ptr) + delta;
                if (foff < pe->raw_sz) {
                    size_t avail = pe->raw_sz - static_cast<size_t>(foff);
                    const size_t sec_rem = static_cast<size_t>(s.raw_size - delta);
                    if (avail > sec_rem) avail = sec_rem;
                    if (avail >= min_len) {
                        if (out_avail) *out_avail = avail;
                        return pe->raw + foff;
                    }
                }
            }
            return nullptr;
        }
    }
    if (rva < pe->size_of_headers && range_ok(rva, min_len, pe->raw_sz)) {
        if (out_avail) *out_avail = pe->raw_sz - rva;
        return pe->raw + rva;
    }
    return nullptr;
}

void pe_read_rva_cstr(const pe_image_ctx_t *pe, uint32_t rva, char *out, size_t cap) {
    if (!out || cap == 0) return;
    out[0] = '\0';
    size_t avail = 0;
    const uint8_t *p = pe_rva_to_raw(pe, rva, 1, &avail);
    if (!p) return;
    size_t i = 0;
    while (i + 1 < cap && i < avail && p[i] != 0) {
        out[i] = (p[i] >= 0x20U && p[i] <= 0x7EU) ? static_cast<char>(p[i]) : '?';
        ++i;
    }
    out[i] = '\0';
}

// ============================================================================
// COMMAND 1: `wstrings [min_len]` — UTF-16LE Wide-String Extractor & XREF Mapper
// ============================================================================

constexpr int    MAX_SCAN_REGIONS   = 64;
constexpr int    MAX_WIDE_STRINGS   = 384;
constexpr int    MAX_WSTR_PREVIEW   = 96;
constexpr int    MAX_WSTR_FIRST_REF = 4;
constexpr size_t WSTR_CHUNK_BYTES   = 4096;
constexpr size_t WSTR_OVERLAP_BYTES = 260; // Up to 128 UTF-16LE code units + NUL

struct scan_region_t {
    uint64_t vaddr;
    uint64_t size;
    bool     is_exec;
    char     name[24];
};

struct wide_str_entry_t {
    uint64_t vaddr;
    uint32_t char_count;
    uint32_t byte_span;
    uint32_t xref_count;
    uint64_t xref_addrs[MAX_WSTR_FIRST_REF];
    char     utf8_preview[MAX_WSTR_PREVIEW];
    char     ascii_comment[72];
};

struct arm64_adrp_slot_t {
    bool     valid;
    uint8_t  age;
    uint64_t page_base;
};

struct wstrings_workspace_t {
    int               read_reg_count;
    scan_region_t     read_regs[MAX_SCAN_REGIONS];
    int               exec_reg_count;
    scan_region_t     exec_regs[MAX_SCAN_REGIONS];

    int               wstr_count;
    wide_str_entry_t  wstrs[MAX_WIDE_STRINGS];
    wide_str_entry_t  sort_tmp;

    elf_image_ctx_t   elf_ctx;
    pe_image_ctx_t    pe_ctx;
    arm64_adrp_slot_t adrp_regs[31];

    uint8_t           chunk_buf[WSTR_CHUNK_BYTES + WSTR_OVERLAP_BYTES];
    char              fmt_xref[40];
    char              sym_buf[32];
};

bool is_metadata_skip_section(const char *name) {
    if (!name || name[0] == '\0') return false;
    return el_starts_with(name, ".eh_frame") ||
           el_starts_with(name, ".rela")     ||
           el_starts_with(name, ".rel.")     ||
           el_starts_with(name, ".note")     ||
           el_streq(name, ".reloc")          ||
           el_streq(name, ".pdata")          ||
           el_streq(name, ".xdata")          ||
           el_streq(name, ".dynsym")         ||
           el_streq(name, ".symtab")         ||
           el_streq(name, ".dynstr")         ||
           el_streq(name, ".strtab")         ||
           el_streq(name, ".shstrtab")       ||
           el_streq(name, ".interp")         ||
           el_streq(name, ".comment")        ||
           el_streq(name, ".gnu.hash")       ||
           el_streq(name, ".hash")           ||
           el_streq(name, ".dynamic")        ||
           el_starts_with(name, ".plt");
}

void add_unique_region(scan_region_t *arr, int *cnt, uint64_t vaddr, uint64_t size, bool is_exec, const char *name) {
    if (!arr || !cnt || *cnt >= MAX_SCAN_REGIONS || size < 2ULL || vaddr == 0ULL) return;
    for (int i = 0; i < *cnt; ++i) {
        if (arr[i].vaddr == vaddr && arr[i].size == size) return;
    }
    scan_region_t &r = arr[(*cnt)++];
    r.vaddr          = vaddr;
    r.size           = size;
    r.is_exec        = is_exec;
    el_copy_str(r.name, sizeof(r.name), (name && name[0]) ? name : "MEM");
}

void collect_scan_regions(wstrings_workspace_t *ws, uint16_t *out_arch) {
    *out_arch = ELF_EM_X86_64;
    size_t         raw_sz = 0;
    const uint8_t *raw    = g_api->raw_image(&raw_sz);
    const bool     has_elf = parse_elf64_image(raw, raw_sz, &ws->elf_ctx);
    const bool     has_pe  = (!has_elf) && parse_pe64_image(raw, raw_sz, &ws->pe_ctx);

    if (has_elf) {
        *out_arch = ws->elf_ctx.e_machine;
    } else if (has_pe) {
        *out_arch = ELF_EM_X86_64;
    }

    const int sec_cnt = g_api->section_count();
    if (sec_cnt > 0) {
        for (int i = 0; i < sec_cnt; ++i) {
            nexus_section_info_t sec;
            if (!g_api->section_get(i, &sec)) continue;
            if (sec.vaddr == 0ULL || sec.size < 4ULL) continue;

            const bool is_exec  = ((sec.flags & SEC_FLAG_EXEC) != 0U);
            const bool is_alloc = ((sec.flags & SEC_FLAG_ALLOC) != 0U) || is_exec;
            if (is_exec) {
                add_unique_region(ws->exec_regs, &ws->exec_reg_count,
                                  sec.vaddr, sec.size, true, sec.name);
            }
            if (is_alloc && !is_metadata_skip_section(sec.name)) {
                add_unique_region(ws->read_regs, &ws->read_reg_count,
                                  sec.vaddr, sec.size, is_exec, sec.name);
            }
        }
    }

    // Fallback when section_count() == 0 (e.g. corrupted .so where e_shoff is wiped!)
    if (ws->read_reg_count == 0 || ws->exec_reg_count == 0) {
        if (has_elf && ws->elf_ctx.load_count > 0) {
            for (int i = 0; i < ws->elf_ctx.load_count; ++i) {
                const elf_load_seg_t &seg = ws->elf_ctx.loads[i];
                const uint64_t vma  = seg.vaddr + ws->elf_ctx.load_bias;
                const uint64_t span = (seg.filesz > 0) ? seg.filesz : seg.memsz;
                const bool     is_x = ((seg.flags & ELF_PF_X) != 0U);
                if (ws->read_reg_count < MAX_SCAN_REGIONS && span >= 4ULL) {
                    add_unique_region(ws->read_regs, &ws->read_reg_count,
                                      vma, span, is_x, "PT_LOAD");
                }
                if (is_x && span >= 4ULL) {
                    add_unique_region(ws->exec_regs, &ws->exec_reg_count,
                                      vma, span, true, "PT_LOAD[X]");
                }
            }
        } else if (has_pe && ws->pe_ctx.sec_count > 0) {
            for (int i = 0; i < ws->pe_ctx.sec_count; ++i) {
                const pe_sec_t &s = ws->pe_ctx.secs[i];
                if ((s.chars & PE_SCN_MEM_DISCARD) != 0U) continue;
                const uint64_t vma  = ws->pe_ctx.mapped_base + s.v_rva;
                const uint64_t span = (s.v_size != 0) ? s.v_size : s.raw_size;
                const bool     is_x = ((s.chars & PE_SCN_MEM_EXECUTE) != 0U);
                if (((s.chars & PE_SCN_MEM_READ) != 0U || is_x) && !is_metadata_skip_section(s.name)) {
                    add_unique_region(ws->read_regs, &ws->read_reg_count,
                                      vma, span, is_x, s.name);
                }
                if (is_x) {
                    add_unique_region(ws->exec_regs, &ws->exec_reg_count,
                                      vma, span, true, s.name);
                }
            }
        }
    }

    // Ultimate raw virtual window fallback [target_base .. target_base + target_size)
    const uint64_t tbase = g_api->target_base();
    const uint64_t tsize = static_cast<uint64_t>(g_api->target_size());
    if (ws->read_reg_count == 0 && tbase != 0ULL && tsize >= 4ULL) {
        add_unique_region(ws->read_regs, &ws->read_reg_count, tbase, tsize, false, "TARGET_VMEM");
    }
    if (ws->exec_reg_count == 0 && tbase != 0ULL && tsize >= 4ULL) {
        add_unique_region(ws->exec_regs, &ws->exec_reg_count, tbase, tsize, true, "TARGET_VMEM");
    }
}

bool classify_utf16le_unit(uint16_t u, bool in_exec_region, bool *out_high_zero) {
    // Standard printable ASCII (0x0020..0x007E) or TAB (0x0009): low byte printable, high byte 0x00
    if ((u >= 0x0020U && u <= 0x007EU) || u == 0x0009U) {
        *out_high_zero = true;
        return true;
    }
    // Basic Latin-1 printable supplement (0x00A0..0x00FF): high byte is also 0x00
    if (u >= 0x00A0U && u <= 0x00FFU) {
        *out_high_zero = true;
        return true;
    }
    *out_high_zero = false;
    // Basic Multilingual Plane CJK Unified Ideographs (0x4E00..0x9FFF), disallowing low-byte 0x00
    // misalignment artifacts and disallowing raw opcode false-positives inside executable regions
    if (!in_exec_region && u >= 0x4E00U && u <= 0x9FFFU && (u & 0x00FFU) != 0x0000U) {
        return true;
    }
    return false;
}

void encode_utf16_to_previews(const uint8_t *bytes, uint32_t char_count,
                              char *utf8_out, size_t utf8_cap,
                              char *comment_out, size_t comment_cap) {
    buf_writer_t wu;
    buf_writer_t wc;
    bw_init(&wu, utf8_out, utf8_cap);
    bw_init(&wc, comment_out, comment_cap);

    bw_puts(&wc, "WSTR: \"");

    const uint32_t max_preview_chars = 68U;
    const uint32_t max_comment_chars = 54U;

    for (uint32_t i = 0; i < char_count; ++i) {
        const uint16_t u = rd_u16(bytes + static_cast<size_t>(i) * 2U);

        // 1) UTF-8 / ASCII preview buffer
        if (i < max_preview_chars && wu.len + 6 < utf8_cap) {
            if (u == 0x0009U) {
                bw_puts(&wu, "\\t");
            } else if (u == '"' || u == '\\') {
                bw_putc(&wu, '\\');
                bw_putc(&wu, static_cast<char>(u));
            } else if (u >= 0x0020U && u <= 0x007EU) {
                bw_putc(&wu, static_cast<char>(u));
            } else if (u <= 0x07FFU) {
                bw_putc(&wu, static_cast<char>(0xC0U | ((u >> 6) & 0x1FU)));
                bw_putc(&wu, static_cast<char>(0x80U | (u & 0x3FU)));
            } else {
                bw_putc(&wu, static_cast<char>(0xE0U | ((u >> 12) & 0x0FU)));
                bw_putc(&wu, static_cast<char>(0x80U | ((u >> 6) & 0x3FU)));
                bw_putc(&wu, static_cast<char>(0x80U | (u & 0x3FU)));
            }
        }

        // 2) Pure 7-bit ASCII disasm/decompiler HUD comment buffer
        if (i < max_comment_chars && wc.len + 8 < comment_cap) {
            if (u == 0x0009U) {
                bw_puts(&wc, "\\t");
            } else if (u == '"') {
                bw_putc(&wc, '\'');
            } else if (u >= 0x0020U && u <= 0x007EU) {
                bw_putc(&wc, static_cast<char>(u));
            } else {
                bw_puts(&wc, "\\u");
                bw_put_hex(&wc, u, 4, false);
            }
        }
    }

    if (char_count > max_preview_chars) {
        bw_puts(&wu, "...");
    }
    if (char_count > max_comment_chars) {
        bw_puts(&wc, "...");
    }
    bw_putc(&wc, '"');
}

void sort_wide_strings(wide_str_entry_t *arr, int n, wide_str_entry_t *tmp) {
    for (int i = 1; i < n; ++i) {
        *tmp = arr[i];
        int j = i - 1;
        while (j >= 0 && arr[j].vaddr > tmp->vaddr) {
            arr[j + 1] = arr[j];
            --j;
        }
        arr[j + 1] = *tmp;
    }
}

void extract_wide_strings(wstrings_workspace_t *ws, uint32_t min_len) {
    const uint64_t dynstr_lo = (ws->elf_ctx.dt_strtab != 0ULL)
                                   ? (ws->elf_ctx.dt_strtab + ws->elf_ctx.load_bias)
                                   : 0ULL;
    const uint64_t dynstr_hi = (dynstr_lo != 0ULL && ws->elf_ctx.dt_strsz != 0ULL)
                                   ? (dynstr_lo + ws->elf_ctx.dt_strsz)
                                   : 0ULL;

    for (int r = 0; r < ws->read_reg_count; ++r) {
        if (ws->wstr_count >= MAX_WIDE_STRINGS) break;
        const scan_region_t &reg = ws->read_regs[r];

        uint64_t off = 0;
        while (off < reg.size && ws->wstr_count < MAX_WIDE_STRINGS) {
            const uint64_t rem      = reg.size - off;
            const size_t   read_len = (rem > (WSTR_CHUNK_BYTES + WSTR_OVERLAP_BYTES))
                                          ? (WSTR_CHUNK_BYTES + WSTR_OVERLAP_BYTES)
                                          : static_cast<size_t>(rem);
            if (read_len < static_cast<size_t>(min_len) * 2U + 2U) break;
            if (!g_api->read_mem(reg.vaddr + off, ws->chunk_buf, read_len)) {
                off += WSTR_CHUNK_BYTES;
                continue;
            }

            const size_t start_limit = (rem > WSTR_CHUNK_BYTES)
                                           ? WSTR_CHUNK_BYTES
                                           : (read_len - (static_cast<size_t>(min_len) * 2U + 1U));

            size_t pos = 0;
            while (pos < start_limit && ws->wstr_count < MAX_WIDE_STRINGS) {
                const uint64_t cand_vaddr = reg.vaddr + off + static_cast<uint64_t>(pos);
                if (dynstr_hi > dynstr_lo && cand_vaddr >= dynstr_lo && cand_vaddr < dynstr_hi) {
                    pos += 1U;
                    continue;
                }

                uint32_t chars          = 0;
                uint32_t high_zero_cnt  = 0;
                uint32_t raw_ascii_cnt  = 0;
                uint32_t high_bit_bytes = 0;
                size_t   cur            = pos;
                bool     terminated     = false;

                while (cur + 1 < read_len && chars < 126U) {
                    const uint8_t  b0 = ws->chunk_buf[cur];
                    const uint8_t  b1 = ws->chunk_buf[cur + 1U];
                    const uint16_t u  = static_cast<uint16_t>(b0) | (static_cast<uint16_t>(b1) << 8);
                    if (u == 0x0000U) {
                        terminated = true;
                        break;
                    }
                    bool hi_zero = false;
                    if (!classify_utf16le_unit(u, reg.is_exec, &hi_zero)) {
                        break;
                    }
                    if (hi_zero) ++high_zero_cnt;
                    if (b0 >= 0x20U && b0 <= 0x7EU) ++raw_ascii_cnt;
                    if (b1 >= 0x20U && b1 <= 0x7EU) ++raw_ascii_cnt;
                    if ((b0 & 0x80U) != 0U) ++high_bit_bytes;
                    if ((b1 & 0x80U) != 0U) ++high_bit_bytes;
                    ++chars;
                    cur += 2U;
                }

                // Require NUL 0x0000 termination, length >= min_len, and high signal quality:
                // - Standard ASCII/Latin-1 UTF-16LE (high byte 0x00): >= 85% in code, >= 75% in data
                // - Pure CJK UTF-16LE in data: 2-byte aligned, contains high-bit (>=0x80) bytes, and NOT
                //   an 8-bit ASCII pair sequence ("Bush hid the facts" mojibake guard: raw_ascii < 60%)
                bool quality_ok = false;
                if (terminated && chars >= min_len) {
                    if (reg.is_exec) {
                        quality_ok = (high_zero_cnt * 100U >= chars * 85U);
                    } else if (high_zero_cnt * 100U >= chars * 75U) {
                        quality_ok = true;
                    } else if ((cand_vaddr & 1ULL) == 0ULL &&
                               high_bit_bytes >= 2U &&
                               raw_ascii_cnt * 100U < (chars * 2U) * 60U) {
                        quality_ok = true;
                    }
                }

                if (quality_ok) {
                    // Ensure not duplicate across chunk overlap
                    bool dup = false;
                    for (int e = ws->wstr_count - 1; e >= 0; --e) {
                        if (ws->wstrs[e].vaddr == cand_vaddr) {
                            dup = true;
                            break;
                        }
                    }
                    if (!dup) {
                        wide_str_entry_t &ent = ws->wstrs[ws->wstr_count++];
                        el_zero(&ent, sizeof(ent));
                        ent.vaddr      = cand_vaddr;
                        ent.char_count = chars;
                        ent.byte_span  = chars * 2U + 2U;
                        encode_utf16_to_previews(ws->chunk_buf + pos, chars,
                                                 ent.utf8_preview, sizeof(ent.utf8_preview),
                                                 ent.ascii_comment, sizeof(ent.ascii_comment));
                        g_api->add_comment(ent.vaddr, ent.ascii_comment);
                    }
                    pos += static_cast<size_t>(chars) * 2U + 2U;
                } else {
                    pos += 1U;
                }
            }

            if (rem <= WSTR_CHUNK_BYTES) break;
            off += WSTR_CHUNK_BYTES;
        }
    }

    sort_wide_strings(ws->wstrs, ws->wstr_count, &ws->sort_tmp);
}

// O(log N) lookup for target_vma hitting [wstr.vaddr .. wstr.vaddr + 4)
int match_wide_string_target(const wstrings_workspace_t *ws, uint64_t target_vma) {
    if (ws->wstr_count <= 0) return -1;
    int lo = 0;
    int hi = ws->wstr_count - 1;
    int cand = -1;
    while (lo <= hi) {
        const int mid = lo + ((hi - lo) >> 1);
        if (ws->wstrs[mid].vaddr <= target_vma) {
            cand = mid;
            lo   = mid + 1;
        } else {
            hi = mid - 1;
        }
    }
    if (cand >= 0) {
        const uint64_t base  = ws->wstrs[cand].vaddr;
        const uint64_t limit = base + ((ws->wstrs[cand].byte_span < 4U) ? ws->wstrs[cand].byte_span : 4U);
        if (target_vma >= base && target_vma < limit) {
            return cand;
        }
    }
    return -1;
}

bool record_wstr_xref(wstrings_workspace_t *ws, int wstr_idx, uint64_t code_addr) {
    if (wstr_idx < 0 || wstr_idx >= ws->wstr_count || code_addr == 0ULL) return false;
    wide_str_entry_t &ent = ws->wstrs[wstr_idx];
    for (uint32_t i = 0; i < ent.xref_count && i < MAX_WSTR_FIRST_REF; ++i) {
        if (ent.xref_addrs[i] == code_addr) return false;
    }
    if (ent.xref_count < MAX_WSTR_FIRST_REF) {
        ent.xref_addrs[ent.xref_count] = code_addr;
    }
    ++ent.xref_count;
    g_api->add_comment(code_addr, ent.ascii_comment);
    return true;
}

// Verify exact x86_64 instruction start address (checking 0..2 prefix bytes before opcode)
uint64_t resolve_x86_insn_start(const uint8_t *buf, size_t opc_idx, uint64_t chunk_vaddr, uint64_t expected_end) {
    nexus_insn_t insn;
    // Try 2 prefix bytes (e.g. 0x66 + REX 0x40..0x4F)
    if (opc_idx >= 2U && buf[opc_idx - 2U] == 0x66U &&
        (buf[opc_idx - 1U] >= 0x40U && buf[opc_idx - 1U] <= 0x4FU)) {
        const uint64_t try_pc = chunk_vaddr + static_cast<uint64_t>(opc_idx - 2U);
        const int      ilen   = g_api->disasm_one(try_pc, &insn);
        if (ilen > 0 && try_pc + static_cast<uint64_t>(ilen) == expected_end) {
            return try_pc;
        }
    }
    // Try 1 prefix byte (REX 0x40..0x4F or operand-size 0x66)
    if (opc_idx >= 1U &&
        ((buf[opc_idx - 1U] >= 0x40U && buf[opc_idx - 1U] <= 0x4FU) || buf[opc_idx - 1U] == 0x66U)) {
        const uint64_t try_pc = chunk_vaddr + static_cast<uint64_t>(opc_idx - 1U);
        const int      ilen   = g_api->disasm_one(try_pc, &insn);
        if (ilen > 0 && try_pc + static_cast<uint64_t>(ilen) == expected_end) {
            return try_pc;
        }
    }
    // Try unprefixed opcode start
    const uint64_t bare_pc = chunk_vaddr + static_cast<uint64_t>(opc_idx);
    const int      ilen    = g_api->disasm_one(bare_pc, &insn);
    if (ilen > 0 && bare_pc + static_cast<uint64_t>(ilen) == expected_end) {
        return bare_pc;
    }
    return 0ULL;
}

uint32_t sweep_x86_64_wstr_xrefs(wstrings_workspace_t *ws) {
    if (ws->wstr_count == 0) return 0;
    const uint64_t min_target = ws->wstrs[0].vaddr;
    const uint64_t max_target = ws->wstrs[ws->wstr_count - 1].vaddr + 4ULL;
    uint32_t       total_refs = 0;

    for (int r = 0; r < ws->exec_reg_count; ++r) {
        const scan_region_t &reg = ws->exec_regs[r];
        uint64_t off = 0;
        while (off < reg.size) {
            const uint64_t rem      = reg.size - off;
            const size_t   read_len = (rem > (WSTR_CHUNK_BYTES + 16U))
                                          ? (WSTR_CHUNK_BYTES + 16U)
                                          : static_cast<size_t>(rem);
            if (read_len < 6U) break;
            const uint64_t chunk_vaddr = reg.vaddr + off;
            if (!g_api->read_mem(chunk_vaddr, ws->chunk_buf, read_len)) {
                off += WSTR_CHUNK_BYTES;
                continue;
            }

            const size_t scan_lim = (rem > WSTR_CHUNK_BYTES) ? WSTR_CHUNK_BYTES : (read_len - 5U);
            const uint8_t *b      = ws->chunk_buf;

            for (size_t i = 0; i < scan_lim; ++i) {
                const uint8_t op = b[i];

                // 1) 1-byte RIP-relative opcodes: LEA (0x8D), MOV (0x8B/0x8A), CMP (0x3B/0x39/0x3A/0x38)
                if ((op == 0x8DU || op == 0x8BU || op == 0x8AU ||
                     op == 0x3BU || op == 0x39U || op == 0x3AU || op == 0x38U) &&
                    i + 6U <= read_len && (b[i + 1U] & 0xC7U) == 0x05U) {
                    const int32_t  disp     = rd_s32(b + i + 2U);
                    const uint64_t insn_end = chunk_vaddr + static_cast<uint64_t>(i + 6U);
                    const uint64_t target   = static_cast<uint64_t>(static_cast<int64_t>(insn_end) + disp);
                    if (target >= min_target && target < max_target) {
                        const int idx = match_wide_string_target(ws, target);
                        if (idx >= 0) {
                            const uint64_t pc = resolve_x86_insn_start(b, i, chunk_vaddr, insn_end);
                            if (pc != 0ULL && record_wstr_xref(ws, idx, pc)) {
                                ++total_refs;
                            }
                        }
                    }
                }
                // 2) 2-byte RIP-relative MOVZX: 0x0F 0xB7 (movzwl) / 0x0F 0xB6 (movzbl)
                else if (op == 0x0FU && i + 7U <= read_len &&
                         (b[i + 1U] == 0xB7U || b[i + 1U] == 0xB6U) &&
                         (b[i + 2U] & 0xC7U) == 0x05U) {
                    const int32_t  disp     = rd_s32(b + i + 3U);
                    const uint64_t insn_end = chunk_vaddr + static_cast<uint64_t>(i + 7U);
                    const uint64_t target   = static_cast<uint64_t>(static_cast<int64_t>(insn_end) + disp);
                    if (target >= min_target && target < max_target) {
                        const int idx = match_wide_string_target(ws, target);
                        if (idx >= 0) {
                            const uint64_t pc = resolve_x86_insn_start(b, i, chunk_vaddr, insn_end);
                            if (pc != 0ULL && record_wstr_xref(ws, idx, pc)) {
                                ++total_refs;
                            }
                        }
                    }
                }
                // 3) Fixed-base non-PIE immediate MOV reg32, imm32 (0xB8..0xBF) or MOV r/m64, imm32 (0xC7 /0)
                else if (max_target <= 0x7FFFFFFFULL && op >= 0xB8U && op <= 0xBFU && i + 5U <= read_len) {
                    // Skip if preceded by REX.W (64-bit movabs handled or rare in kernel/small model)
                    if (i == 0U || (b[i - 1U] & 0xF8U) != 0x48U) {
                        const uint64_t imm = rd_u32(b + i + 1U);
                        if (imm >= min_target && imm < max_target) {
                            const int idx = match_wide_string_target(ws, imm);
                            if (idx >= 0) {
                                const uint64_t insn_end = chunk_vaddr + static_cast<uint64_t>(i + 5U);
                                const uint64_t pc = resolve_x86_insn_start(b, i, chunk_vaddr, insn_end);
                                if (pc != 0ULL && record_wstr_xref(ws, idx, pc)) {
                                    ++total_refs;
                                }
                            }
                        }
                    }
                }
            }

            if (rem <= WSTR_CHUNK_BYTES) break;
            off += WSTR_CHUNK_BYTES;
        }
    }
    return total_refs;
}

int64_t sign_extend_21(uint32_t v) {
    if ((v & (1U << 20)) != 0U) {
        return static_cast<int64_t>(static_cast<uint64_t>(v) | ~0x1FFFFFULL);
    }
    return static_cast<int64_t>(v & 0x1FFFFFU);
}

uint32_t sweep_arm64_wstr_xrefs(wstrings_workspace_t *ws) {
    if (ws->wstr_count == 0) return 0;
    const uint64_t min_target = ws->wstrs[0].vaddr;
    const uint64_t max_target = ws->wstrs[ws->wstr_count - 1].vaddr + 4ULL;
    uint32_t       total_refs = 0;

    for (int r = 0; r < ws->exec_reg_count; ++r) {
        const scan_region_t &reg = ws->exec_regs[r];
        el_zero(ws->adrp_regs, sizeof(ws->adrp_regs));

        uint64_t off = 0;
        while (off + 4ULL <= reg.size) {
            const uint64_t rem      = reg.size - off;
            size_t         read_len = (rem > WSTR_CHUNK_BYTES) ? WSTR_CHUNK_BYTES : static_cast<size_t>(rem);
            read_len &= ~static_cast<size_t>(3U);
            if (read_len < 4U) break;

            const uint64_t chunk_vaddr = reg.vaddr + off;
            if (!g_api->read_mem(chunk_vaddr, ws->chunk_buf, read_len)) {
                off += WSTR_CHUNK_BYTES;
                continue;
            }

            for (size_t i = 0; i + 4U <= read_len; i += 4U) {
                const uint32_t w  = rd_u32(ws->chunk_buf + i);
                const uint64_t pc = chunk_vaddr + static_cast<uint64_t>(i);

                // Age active ADRP slots so stale page bases don't leak across functions
                for (int k = 0; k < 31; ++k) {
                    if (ws->adrp_regs[k].valid && ++ws->adrp_regs[k].age > 20U) {
                        ws->adrp_regs[k].valid = false;
                    }
                }

                // 1) ADRP Xd, page_label: (w & 0x9F000000) == 0x90000000
                if ((w & 0x9F000000U) == 0x90000000U) {
                    const uint32_t rd    = w & 0x1FU;
                    const uint32_t immlo = (w >> 29) & 0x3U;
                    const uint32_t immhi = (w >> 5) & 0x7FFFFU;
                    const int64_t  pages = sign_extend_21((immhi << 2) | immlo);
                    const uint64_t pbase = static_cast<uint64_t>(
                        static_cast<int64_t>(pc & ~0xFFFULL) + (pages << 12));
                    if (rd < 31U) {
                        ws->adrp_regs[rd].valid     = true;
                        ws->adrp_regs[rd].age       = 0U;
                        ws->adrp_regs[rd].page_base = pbase;
                    }
                    continue;
                }

                // 2) ADR Xd, label: (w & 0x9F000000) == 0x10000000
                if ((w & 0x9F000000U) == 0x10000000U) {
                    const uint32_t rd    = w & 0x1FU;
                    const uint32_t immlo = (w >> 29) & 0x3U;
                    const uint32_t immhi = (w >> 5) & 0x7FFFFU;
                    const uint64_t tgt   = static_cast<uint64_t>(
                        static_cast<int64_t>(pc) + sign_extend_21((immhi << 2) | immlo));
                    if (rd < 31U) ws->adrp_regs[rd].valid = false;
                    if (tgt >= min_target && tgt < max_target) {
                        const int idx = match_wide_string_target(ws, tgt);
                        if (idx >= 0 && record_wstr_xref(ws, idx, pc)) {
                            ++total_refs;
                        }
                    }
                    continue;
                }

                // 3) ADD Xd, Xn, #imm12: (w & 0xFF800000) == 0x91000000
                if ((w & 0xFF800000U) == 0x91000000U) {
                    const uint32_t rd    = w & 0x1FU;
                    const uint32_t rn    = (w >> 5) & 0x1FU;
                    const uint32_t sh    = (w >> 22) & 0x1U;
                    const uint32_t imm12 = (w >> 10) & 0xFFFU;
                    const uint64_t delta = sh ? (static_cast<uint64_t>(imm12) << 12)
                                              : static_cast<uint64_t>(imm12);
                    if (rn < 31U && ws->adrp_regs[rn].valid) {
                        const uint64_t tgt = ws->adrp_regs[rn].page_base + delta;
                        if (tgt >= min_target && tgt < max_target) {
                            const int idx = match_wide_string_target(ws, tgt);
                            if (idx >= 0 && record_wstr_xref(ws, idx, pc)) {
                                ++total_refs;
                            }
                        }
                    }
                    if (rd < 31U) ws->adrp_regs[rd].valid = false;
                    continue;
                }

                // 4) LDR/LDRH/LDRB Wt/Xt, [Xn, #pimm] unsigned offset: (w & 0x3B000000) == 0x39000000
                if ((w & 0x3B000000U) == 0x39000000U) {
                    const uint32_t size  = (w >> 30) & 0x3U;
                    const uint32_t opc   = (w >> 22) & 0x3U;
                    const uint32_t imm12 = (w >> 10) & 0xFFFU;
                    const uint32_t rn    = (w >> 5) & 0x1FU;
                    const uint32_t rt    = w & 0x1FU;
                    if (opc != 0U && rn < 31U && ws->adrp_regs[rn].valid) {
                        const uint64_t tgt = ws->adrp_regs[rn].page_base + (static_cast<uint64_t>(imm12) << size);
                        if (tgt >= min_target && tgt < max_target) {
                            const int idx = match_wide_string_target(ws, tgt);
                            if (idx >= 0 && record_wstr_xref(ws, idx, pc)) {
                                ++total_refs;
                            }
                        }
                    }
                    if (opc != 0U && rt < 31U) ws->adrp_regs[rt].valid = false;
                    continue;
                }

                // Invalidate caller-saved X0..X17 on BL/BLR or all on RET
                if ((w & 0xFC000000U) == 0x94000000U || (w & 0xFFFFFC1FU) == 0xD63F0000U) {
                    for (int k = 0; k < 18; ++k) ws->adrp_regs[k].valid = false;
                } else if ((w & 0xFFFFFC1FU) == 0xD65F0000U) {
                    el_zero(ws->adrp_regs, sizeof(ws->adrp_regs));
                }
            }

            off += read_len;
        }
    }
    return total_refs;
}

void format_wstr_xref_col(wstrings_workspace_t *ws, const wide_str_entry_t &ent) {
    buf_writer_t w;
    bw_init(&w, ws->fmt_xref, sizeof(ws->fmt_xref));
    if (ent.xref_count == 0U) {
        bw_puts(&w, "-");
        return;
    }

    const uint64_t first = ent.xref_addrs[0];
    bw_put_hex(&w, first, 8, true);

    if (ent.xref_count > 1U) {
        bw_puts(&w, " (+");
        bw_put_u64(&w, ent.xref_count - 1U);
        bw_puts(&w, " more)");
    } else {
        uint64_t delta = 0;
        ws->sym_buf[0] = '\0';
        if (g_api->symbol_at(first, ws->sym_buf, sizeof(ws->sym_buf), &delta) && ws->sym_buf[0] != '\0') {
            bw_puts(&w, " <");
            bw_puts_trunc(&w, ws->sym_buf, 11);
            if (delta > 0) {
                bw_puts(&w, "+0x");
                bw_put_hex(&w, delta, 1, false);
            }
            bw_putc(&w, '>');
        }
    }
}

extern "C" int cmd_wstrings(int argc, char **argv) {
    if (!g_api || !g_api->has_target()) {
        if (g_api) {
            g_api->printf_color(COL_RED, ANSI_RED, "[wstrings] No target binary loaded.\n");
        }
        return -1;
    }

    uint32_t    min_len = 5U;
    const char *filter  = nullptr;
    if (argc >= 2 && argv[1] && argv[1][0] != '\0') {
        uint64_t parsed = 0;
        if (el_parse_uint(argv[1], &parsed)) {
            if (parsed < 2ULL)   parsed = 2ULL;
            if (parsed > 120ULL) parsed = 120ULL;
            min_len = static_cast<uint32_t>(parsed);
            if (argc >= 3 && argv[2] && argv[2][0] != '\0') {
                filter = argv[2];
            }
        } else {
            filter = argv[1];
        }
    }

    wstrings_workspace_t *ws = static_cast<wstrings_workspace_t *>(
        g_api->malloc(sizeof(wstrings_workspace_t)));
    if (!ws) {
        g_api->printf_color(COL_RED, ANSI_RED, "[wstrings] Out of heap memory for scan workspace.\n");
        return -1;
    }
    scoped_heap_t guard(ws);
    el_zero(ws, sizeof(*ws));

    uint16_t arch = ELF_EM_X86_64;
    collect_scan_regions(ws, &arch);
    extract_wide_strings(ws, min_len);

    uint32_t total_xrefs = 0;
    if (arch == ELF_EM_AARCH64) {
        total_xrefs = sweep_arm64_wstr_xrefs(ws);
    } else {
        total_xrefs = sweep_x86_64_wstr_xrefs(ws);
    }

    g_api->printf_color(COL_CYAN, ANSI_CYAN,
        "=== [ ENTERPRISE_LOADER // UTF-16LE Wide-String Extractor & Code XREF Mapper ] ===\n");
    g_api->printf_color(COL_DIM, ANSI_DIM,
        "Target: %s | Arch: %s | Min Chars: %u | Regions: %d data, %d code\n",
        g_api->target_name(), elf_machine_name(arch), (unsigned)min_len,
        ws->read_reg_count, ws->exec_reg_count);
    g_api->printf_color(COL_DIM, ANSI_DIM,
        "VADDR          | CHARS | XREF_FROM                  | UTF-16LE LITERAL\n");
    g_api->printf_color(COL_DIM, ANSI_DIM,
        "---------------+-------+----------------------------+----------------------------------------------\n");

    int shown          = 0;
    int referenced_str = 0;
    for (int i = 0; i < ws->wstr_count; ++i) {
        const wide_str_entry_t &ent = ws->wstrs[i];
        if (ent.xref_count > 0U) {
            ++referenced_str;
        }
        if (filter && !el_contains_ci(ent.utf8_preview, filter)) {
            continue;
        }
        format_wstr_xref_col(ws, ent);

        const uint32_t    col  = (ent.xref_count > 0U) ? COL_GREEN : COL_PRIMARY;
        const char *const ansi = (ent.xref_count > 0U) ? ANSI_GREEN : ANSI_PRIMARY;
        g_api->printf_color(col, ansi,
            "0x%012llx | %5u | %-26s | \"%s\"\n",
            (unsigned long long)ent.vaddr,
            (unsigned)ent.char_count,
            ws->fmt_xref,
            ent.utf8_preview);
        ++shown;
    }

    g_api->printf_color(COL_DIM, ANSI_DIM,
        "---------------+-------+----------------------------+----------------------------------------------\n");
    if (ws->wstr_count == 0) {
        g_api->printf_color(COL_AMBER, ANSI_AMBER,
            "[wstrings] 0 UTF-16LE wide strings (min_len=%u) found in %s.\n",
            (unsigned)min_len, g_api->target_name());
    } else {
        g_api->printf_color(COL_MAGENTA, ANSI_MAGENTA,
            "[wstrings] Total: %d UTF-16LE string(s) (%d shown, %d referenced) | %u code XREF(s) annotated.\n",
            ws->wstr_count, shown, referenced_str, (unsigned)total_xrefs);
        if (total_xrefs > 0U) {
            g_api->ui_notify("enterprise_loader: UTF-16LE wide-string code XREFs annotated!");
        }
    }
    return 0;
}

// ============================================================================
// COMMAND 2: `exports [filter]` — Commercial Shared-Library / DLL Export Auditor
// ============================================================================

constexpr int MAX_EXPORT_ITEMS = 512;

struct export_item_t {
    uint64_t vaddr;
    uint64_t size_or_rva;
    uint32_t ordinal;
    uint8_t  st_bind;
    uint8_t  st_type;
    uint8_t  jni_kind;    // 0=normal, 1=JNI_OnLoad/OnUnload, 2=Java_*
    bool     from_symtab;
    bool     is_forwarder;
    char     name[64];
    char     fwd_target[48];
};

struct exports_workspace_t {
    elf_image_ctx_t elf;
    pe_image_ctx_t  pe;
    char            soname[64];
    char            dll_name[64];
    char            tmp_name[64];
    char            cmt_buf[76];
    uint8_t         visited_ords[MAX_EXPORT_ITEMS];
    int             count;
    export_item_t   items[MAX_EXPORT_ITEMS];
    export_item_t   sort_tmp;
};

uint8_t detect_jni_kind(const char *sym) {
    if (!sym) return 0U;
    if (el_streq(sym, "JNI_OnLoad") || el_streq(sym, "JNI_OnUnload")) {
        return 1U;
    }
    if (el_starts_with(sym, "Java_") || el_starts_with(sym, "JavaCritical_")) {
        return 2U;
    }
    return 0U;
}

const char *elf_bind_label(uint8_t b) {
    switch (b) {
        case ELF_STB_GLOBAL: return "GLOBAL";
        case ELF_STB_WEAK:   return "WEAK";
        case ELF_STB_LOCAL:  return "LOCAL";
        default:             return "OTHER";
    }
}

const char *elf_type_label(uint8_t t) {
    switch (t) {
        case ELF_STT_FUNC:      return "FUNC";
        case ELF_STT_OBJECT:    return "OBJECT";
        case ELF_STT_GNU_IFUNC: return "IFUNC";
        case ELF_STT_NOTYPE:    return "NOTYPE";
        default:                return "SYM";
    }
}

void push_elf_export_dedup(exports_workspace_t *ws, uint64_t vaddr, uint64_t sz,
                           uint32_t sym_idx, uint8_t bind, uint8_t type,
                           bool from_symtab, const char *name) {
    if (!name || name[0] == '\0' || ws->count >= MAX_EXPORT_ITEMS) return;
    for (int i = 0; i < ws->count; ++i) {
        if (ws->items[i].vaddr == vaddr && el_streq(ws->items[i].name, name)) {
            if (ws->items[i].size_or_rva == 0ULL && sz > 0ULL) {
                ws->items[i].size_or_rva = sz;
            }
            return;
        }
    }
    export_item_t &it = ws->items[ws->count++];
    el_zero(&it, sizeof(it));
    it.vaddr       = vaddr;
    it.size_or_rva = sz;
    it.ordinal     = sym_idx;
    it.st_bind     = bind;
    it.st_type     = type;
    it.jni_kind    = detect_jni_kind(name);
    it.from_symtab = from_symtab;
    el_copy_str(it.name, sizeof(it.name), name);

    if (it.jni_kind != 0U && vaddr != 0ULL) {
        buf_writer_t cw;
        bw_init(&cw, ws->cmt_buf, sizeof(ws->cmt_buf));
        bw_puts(&cw, (it.jni_kind == 1U) ? "[JNI_LIFECYCLE] " : "[JNI_EXPORT] ");
        bw_puts_trunc(&cw, name, 52);
        g_api->add_comment(vaddr, ws->cmt_buf);
    }
}

void sort_export_items(export_item_t *arr, int n, bool by_ordinal, export_item_t *tmp) {
    for (int i = 1; i < n; ++i) {
        *tmp = arr[i];
        int j = i - 1;
        while (j >= 0) {
            const bool swap = by_ordinal
                                  ? (arr[j].ordinal > tmp->ordinal)
                                  : ((tmp->jni_kind != 0U && arr[j].jni_kind == 0U) ||
                                     ((tmp->jni_kind != 0U) == (arr[j].jni_kind != 0U) && arr[j].vaddr > tmp->vaddr));
            if (!swap) break;
            arr[j + 1] = arr[j];
            --j;
        }
        arr[j + 1] = *tmp;
    }
}

int audit_elf64_exports(exports_workspace_t *ws, const char *filter) {
    const elf_image_ctx_t &elf = ws->elf;
    if (elf.dt_soname_off != 0ULL) {
        elf_read_dynstr(&elf, elf.dt_soname_off, ws->soname, sizeof(ws->soname));
    }

    // Pass 1: Recover exports directly from PT_DYNAMIC (.dynsym + .dynstr)
    // Works even when e_shoff == 0xDEAD0000DEAD0000 (corrupted/wiped section headers)!
    if (elf.dt_symtab != 0ULL && elf.dt_strtab != 0ULL && elf.dynsym_count > 0U) {
        for (uint32_t k = 1U; k < elf.dynsym_count; ++k) {
            uint8_t sbytes[24];
            if (!elf_read_vma(&elf, elf.dt_symtab + static_cast<uint64_t>(k) * elf.dt_syment, sbytes, 24U)) {
                break;
            }
            const uint32_t st_name  = rd_u32(sbytes + 0);
            const uint8_t  st_info  = sbytes[4];
            const uint16_t st_shndx = rd_u16(sbytes + 6);
            const uint64_t st_value = rd_u64(sbytes + 8);
            const uint64_t st_size  = rd_u64(sbytes + 16);

            const uint8_t bind = (st_info >> 4) & 0xFU;
            const uint8_t type = st_info & 0xFU;
            if (st_shndx == ELF_SHN_UNDEF) continue;
            if (bind != ELF_STB_GLOBAL && bind != ELF_STB_WEAK) continue;
            if (type == ELF_STT_SECTION || type == ELF_STT_FILE) continue;

            elf_read_dynstr(&elf, st_name, ws->tmp_name, sizeof(ws->tmp_name));
            if (ws->tmp_name[0] == '\0') continue;

            const uint64_t vaddr = (st_shndx == ELF_SHN_ABS) ? st_value : (st_value + elf.load_bias);
            push_elf_export_dedup(ws, vaddr, st_size, k, bind, type, false, ws->tmp_name);
        }
    }

    // Pass 2: Also inspect Elf64_Shdr SHT_DYNSYM & SHT_SYMTAB when section headers are valid
    if (elf.shdr_valid) {
        for (uint16_t pass = 0; pass < 2U; ++pass) {
            const uint32_t want_type = (pass == 0U) ? ELF_SHT_DYNSYM : ELF_SHT_SYMTAB;
            for (uint16_t s = 0; s < elf.e_shnum; ++s) {
                const uint64_t soff  = elf.e_shoff + static_cast<uint64_t>(s) * elf.e_shentsize;
                const uint8_t *sh    = elf.raw + soff;
                const uint32_t stype = rd_u32(sh + 4);
                if (stype != want_type) continue;

                const uint64_t sym_off = rd_u64(sh + 24);
                const uint64_t sym_sz  = rd_u64(sh + 32);
                const uint32_t sh_link = rd_u32(sh + 40);
                const uint64_t ent_sz  = (rd_u64(sh + 56) >= 24ULL) ? rd_u64(sh + 56) : 24ULL;
                if (!range_ok(sym_off, sym_sz, elf.raw_sz) || sh_link >= elf.e_shnum) continue;

                const uint8_t *str_sh  = elf.raw + elf.e_shoff + static_cast<uint64_t>(sh_link) * elf.e_shentsize;
                const uint64_t str_off = rd_u64(str_sh + 24);
                const uint64_t str_sz  = rd_u64(str_sh + 32);
                if (!range_ok(str_off, str_sz, elf.raw_sz)) continue;

                const uint64_t nsyms = sym_sz / ent_sz;
                for (uint64_t k = 1ULL; k < nsyms && k < 65536ULL; ++k) {
                    const uint8_t *es       = elf.raw + sym_off + k * ent_sz;
                    const uint32_t st_name  = rd_u32(es + 0);
                    const uint8_t  st_info  = es[4];
                    const uint16_t st_shndx = rd_u16(es + 6);
                    const uint64_t st_value = rd_u64(es + 8);
                    const uint64_t st_size  = rd_u64(es + 16);

                    const uint8_t bind = (st_info >> 4) & 0xFU;
                    const uint8_t type = st_info & 0xFU;
                    if (st_shndx == ELF_SHN_UNDEF) continue;
                    if (bind != ELF_STB_GLOBAL && bind != ELF_STB_WEAK) continue;
                    if (type == ELF_STT_SECTION || type == ELF_STT_FILE) continue;
                    if (st_name >= str_sz) continue;

                    size_t n = 0;
                    while (n + 1 < sizeof(ws->tmp_name) && (st_name + n) < str_sz &&
                           elf.raw[str_off + st_name + n] != 0) {
                        ws->tmp_name[n] = static_cast<char>(elf.raw[str_off + st_name + n]);
                        ++n;
                    }
                    ws->tmp_name[n] = '\0';
                    if (ws->tmp_name[0] == '\0' || ws->tmp_name[0] == '$') continue;

                    uint64_t vaddr = st_value;
                    if (st_shndx != ELF_SHN_ABS) {
                        if (elf.e_type == ELF_ET_REL && st_shndx < elf.e_shnum) {
                            const uint8_t *tsh = elf.raw + elf.e_shoff + static_cast<uint64_t>(st_shndx) * elf.e_shentsize;
                            vaddr = elf.load_bias + rd_u64(tsh + 24) + st_value;
                        } else {
                            vaddr = st_value + elf.load_bias;
                        }
                    }
                    push_elf_export_dedup(ws, vaddr, st_size, static_cast<uint32_t>(k),
                                          bind, type, (want_type == ELF_SHT_SYMTAB), ws->tmp_name);
                }
            }
        }
    }

    sort_export_items(ws->items, ws->count, false, &ws->sort_tmp);

    g_api->printf_color(COL_CYAN, ANSI_CYAN,
        "=== [ ENTERPRISE_LOADER // ELF64 Shared-Object & Binary Export Surface Auditor ] ===\n");
    g_api->printf_color(COL_DIM, ANSI_DIM,
        "Module: %s | SONAME: %s | Arch: %s | LoadBias: 0x%llx\n",
        g_api->target_name(),
        ws->soname[0] ? ws->soname : "<none>",
        elf_machine_name(elf.e_machine),
        (unsigned long long)elf.load_bias);
    g_api->printf_color(elf.shdr_valid ? COL_DIM : COL_AMBER,
        elf.shdr_valid ? ANSI_DIM : ANSI_AMBER,
        "Elf64_Shdr: %s | .dynsym Count: %u via %s\n",
        elf.shdr_valid ? "VALID" : "CORRUPTED/WIPED (Recovered 100% via PT_DYNAMIC!)",
        (unsigned)elf.dynsym_count,
        elf.dynsym_count_src);
    g_api->printf_color(COL_DIM, ANSI_DIM,
        "IDX  | VADDR          | SIZE   | BIND   | TYPE   | TABLE   | TAG          | EXPORTED SYMBOL\n");
    g_api->printf_color(COL_DIM, ANSI_DIM,
        "-----+----------------+--------+--------+--------+---------+--------------+---------------------------------\n");

    int shown     = 0;
    int jni_count = 0;
    for (int i = 0; i < ws->count; ++i) {
        const export_item_t &it = ws->items[i];
        if (it.jni_kind != 0U) ++jni_count;
        if (filter && !el_contains_ci(it.name, filter)) continue;

        const char *tag  = "[EXPORT]";
        uint32_t    col  = (it.st_type == ELF_STT_FUNC) ? COL_GREEN : COL_PRIMARY;
        const char *ansi = (it.st_type == ELF_STT_FUNC) ? ANSI_GREEN : ANSI_PRIMARY;
        if (it.jni_kind == 1U) {
            tag  = "[JNI:OnLoad]";
            col  = COL_MAGENTA;
            ansi = ANSI_MAGENTA;
        } else if (it.jni_kind == 2U) {
            tag  = "[JNI:Java_*]";
            col  = COL_MAGENTA;
            ansi = ANSI_MAGENTA;
        }

        g_api->printf_color(col, ansi,
            "%4u | 0x%012llx | %6llu | %-6s | %-6s | %-7s | %-12s | %s\n",
            (unsigned)it.ordinal,
            (unsigned long long)it.vaddr,
            (unsigned long long)it.size_or_rva,
            elf_bind_label(it.st_bind),
            elf_type_label(it.st_type),
            it.from_symtab ? "SYMTAB" : "DYNSYM",
            tag,
            it.name);
        ++shown;
    }

    g_api->printf_color(COL_DIM, ANSI_DIM,
        "-----+----------------+--------+--------+--------+---------+--------------+---------------------------------\n");
    g_api->printf_color(COL_MAGENTA, ANSI_MAGENTA,
        "[exports] Total Defined Exports: %d (%d shown) | JNI Entrypoints: %d | Source: %s\n",
        ws->count, shown, jni_count,
        elf.has_pt_dynamic ? "PT_DYNAMIC (.dynsym)" : "Elf64_Shdr (.symtab)");
    return 0;
}

int audit_pe64_exports(exports_workspace_t *ws, const char *filter) {
    const pe_image_ctx_t &pe = ws->pe;
    g_api->printf_color(COL_CYAN, ANSI_CYAN,
        "=== [ ENTERPRISE_LOADER // Win64 PE32+ DLL Export Directory Auditor ] ===\n");

    if (pe.export_rva == 0U) {
        g_api->printf_color(COL_AMBER, ANSI_AMBER,
            "Module: %s (PE32+ %s) | ImageBase: 0x%llx -> MappedBase: 0x%llx\n",
            g_api->target_name(),
            (pe.file_chars & PE_FILE_DLL) ? "DLL" : "EXE",
            (unsigned long long)pe.orig_image_base,
            (unsigned long long)pe.mapped_base);
        g_api->printf_color(COL_AMBER, ANSI_AMBER,
            "[exports] DataDirectory[0] (IMAGE_EXPORT_DIRECTORY) is empty (0 DLL exports; EntryPoint VA=0x%llx).\n",
            (unsigned long long)(pe.mapped_base + pe.entry_rva));
        return 0;
    }

    const uint8_t *edir = pe_rva_to_raw(&pe, pe.export_rva, 40U, nullptr);
    if (!edir) {
        g_api->printf_color(COL_RED, ANSI_RED,
            "[exports] Corrupt IMAGE_EXPORT_DIRECTORY at RVA 0x%08x.\n", (unsigned)pe.export_rva);
        return -1;
    }

    const uint32_t name_rva       = rd_u32(edir + 12);
    const uint32_t ord_base       = rd_u32(edir + 16);
    const uint32_t num_funcs      = rd_u32(edir + 20);
    const uint32_t num_names      = rd_u32(edir + 24);
    const uint32_t addr_funcs_rva = rd_u32(edir + 28);
    const uint32_t addr_names_rva = rd_u32(edir + 32);
    const uint32_t addr_ords_rva  = rd_u32(edir + 36);

    pe_read_rva_cstr(&pe, name_rva, ws->dll_name, sizeof(ws->dll_name));
    if (ws->dll_name[0] == '\0') {
        el_copy_str(ws->dll_name, sizeof(ws->dll_name), g_api->target_name());
    }

    const uint32_t clamp_funcs = (num_funcs < MAX_EXPORT_ITEMS) ? num_funcs : MAX_EXPORT_ITEMS;
    const uint32_t clamp_names = (num_names < MAX_EXPORT_ITEMS) ? num_names : MAX_EXPORT_ITEMS;

    // 1) Named exports via AddressOfNames + AddressOfNameOrdinals
    for (uint32_t i = 0; i < clamp_names && ws->count < MAX_EXPORT_ITEMS; ++i) {
        const uint8_t *np = pe_rva_to_raw(&pe, addr_names_rva + i * 4U, 4U, nullptr);
        const uint8_t *op = pe_rva_to_raw(&pe, addr_ords_rva + i * 2U, 2U, nullptr);
        if (!np || !op) break;

        const uint32_t fn_name_rva = rd_u32(np);
        const uint16_t ord_idx     = rd_u16(op);
        if (ord_idx >= clamp_funcs) continue;

        const uint8_t *fp = pe_rva_to_raw(&pe, addr_funcs_rva + static_cast<uint32_t>(ord_idx) * 4U, 4U, nullptr);
        if (!fp) continue;
        const uint32_t fn_rva = rd_u32(fp);
        if (fn_rva == 0U) continue;

        ws->visited_ords[ord_idx] = 1U;
        export_item_t &it         = ws->items[ws->count++];
        el_zero(&it, sizeof(it));
        it.ordinal     = ord_base + ord_idx;
        it.size_or_rva = fn_rva;
        it.vaddr       = pe.mapped_base + fn_rva;
        pe_read_rva_cstr(&pe, fn_name_rva, it.name, sizeof(it.name));
        it.jni_kind = detect_jni_kind(it.name);

        if (pe.export_size > 0U && fn_rva >= pe.export_rva && fn_rva < pe.export_rva + pe.export_size) {
            it.is_forwarder = true;
            pe_read_rva_cstr(&pe, fn_rva, it.fwd_target, sizeof(it.fwd_target));
        }
    }

    // 2) Ordinal-only exports not referenced in AddressOfNameOrdinals
    for (uint32_t idx = 0; idx < clamp_funcs && ws->count < MAX_EXPORT_ITEMS; ++idx) {
        if (ws->visited_ords[idx]) continue;
        const uint8_t *fp = pe_rva_to_raw(&pe, addr_funcs_rva + idx * 4U, 4U, nullptr);
        if (!fp) break;
        const uint32_t fn_rva = rd_u32(fp);
        if (fn_rva == 0U) continue;

        export_item_t &it = ws->items[ws->count++];
        el_zero(&it, sizeof(it));
        it.ordinal     = ord_base + idx;
        it.size_or_rva = fn_rva;
        it.vaddr       = pe.mapped_base + fn_rva;
        buf_writer_t nw;
        bw_init(&nw, it.name, sizeof(it.name));
        bw_puts(&nw, "<ordinal_#");
        bw_put_u64(&nw, it.ordinal);
        bw_putc(&nw, '>');
    }

    sort_export_items(ws->items, ws->count, true, &ws->sort_tmp);

    g_api->printf_color(COL_DIM, ANSI_DIM,
        "DLL Export Name: %s | Ordinal Base: %u | ImageBase: 0x%llx -> RelocatedBase: 0x%llx\n",
        ws->dll_name, (unsigned)ord_base,
        (unsigned long long)pe.orig_image_base, (unsigned long long)pe.mapped_base);
    g_api->printf_color(COL_DIM, ANSI_DIM,
        "ORDINAL | RVA        | RELOCATED VA   | EXPORTED FUNCTION / FORWARDER\n");
    g_api->printf_color(COL_DIM, ANSI_DIM,
        "--------+------------+----------------+---------------------------------------------------\n");

    int shown = 0;
    for (int i = 0; i < ws->count; ++i) {
        const export_item_t &it = ws->items[i];
        if (filter && !el_contains_ci(it.name, filter) && !el_contains_ci(ws->dll_name, filter)) {
            continue;
        }
        const uint32_t    col  = (it.jni_kind != 0U) ? COL_MAGENTA : COL_GREEN;
        const char *const ansi = (it.jni_kind != 0U) ? ANSI_MAGENTA : ANSI_GREEN;
        if (it.is_forwarder) {
            g_api->printf_color(COL_AMBER, ANSI_AMBER,
                "%7u | 0x%08x | 0x%012llx | %s -> [FWD: %s]\n",
                (unsigned)it.ordinal, (unsigned)it.size_or_rva,
                (unsigned long long)it.vaddr, it.name, it.fwd_target);
        } else {
            g_api->printf_color(col, ansi,
                "%7u | 0x%08x | 0x%012llx | %s%s\n",
                (unsigned)it.ordinal, (unsigned)it.size_or_rva,
                (unsigned long long)it.vaddr, it.name,
                (it.jni_kind != 0U) ? "  [JNI]" : "");
        }
        ++shown;
    }

    g_api->printf_color(COL_DIM, ANSI_DIM,
        "--------+------------+----------------+---------------------------------------------------\n");
    g_api->printf_color(COL_MAGENTA, ANSI_MAGENTA,
        "[exports] DLL '%s': %d exported symbol(s) (%d shown).\n",
        ws->dll_name, ws->count, shown);
    return 0;
}

extern "C" int cmd_exports(int argc, char **argv) {
    if (!g_api || !g_api->has_target()) {
        if (g_api) {
            g_api->printf_color(COL_RED, ANSI_RED, "[exports] No target binary loaded.\n");
        }
        return -1;
    }

    const char *filter = (argc >= 2 && argv[1] && argv[1][0] != '\0') ? argv[1] : nullptr;

    size_t         raw_sz = 0;
    const uint8_t *raw    = g_api->raw_image(&raw_sz);
    if (!raw || raw_sz < 64U) {
        g_api->printf_color(COL_RED, ANSI_RED, "[exports] Raw target image unavailable.\n");
        return -1;
    }

    exports_workspace_t *ws = static_cast<exports_workspace_t *>(
        g_api->malloc(sizeof(exports_workspace_t)));
    if (!ws) {
        g_api->printf_color(COL_RED, ANSI_RED, "[exports] Out of heap memory.\n");
        return -1;
    }
    scoped_heap_t guard(ws);
    el_zero(ws, sizeof(*ws));

    if (parse_elf64_image(raw, raw_sz, &ws->elf)) {
        return audit_elf64_exports(ws, filter);
    }
    if (parse_pe64_image(raw, raw_sz, &ws->pe)) {
        return audit_pe64_exports(ws, filter);
    }

    g_api->printf_color(COL_RED, ANSI_RED,
        "[exports] Unsupported binary container (expected ELF64 or Win64 PE32+).\n");
    return -1;
}

// ============================================================================
// COMMAND 3: `modgraph` — Multi-Module Dependency Topology & Import Analyzer
// ============================================================================

constexpr int MAX_UNDEF_IMPORTS = 96;
constexpr int MAX_PE_DLL_NODES  = 24;
constexpr int MAX_PE_APIS_SHOWN = 16;

struct elf_undef_sym_t {
    uint8_t bind;
    uint8_t type;
    char    name[56];
};

struct pe_dll_node_t {
    char     dll_name[40];
    uint32_t api_count;
    uint64_t iat_start_va;
    uint64_t iat_end_va;
    uint32_t ilt_rva;
    uint32_t iat_rva;
    int      sample_count;
    uint64_t sample_iat_va[MAX_PE_APIS_SHOWN];
    uint16_t sample_hint[MAX_PE_APIS_SHOWN];
    char     sample_names[MAX_PE_APIS_SHOWN][44];
};

struct modgraph_workspace_t {
    elf_image_ctx_t elf;
    pe_image_ctx_t  pe;

    char            soname[64];
    char            rpath[96];
    char            runpath[96];
    char            needed_names[MAX_ELF_NEEDED][64];

    int             ctor_addr_count;
    uint64_t        ctor_addrs[MAX_ELF_INITS];

    uint32_t        total_undef_count;
    int             stored_undef_count;
    elf_undef_sym_t undef_syms[MAX_UNDEF_IMPORTS];

    int             pe_dll_count;
    uint32_t        pe_total_apis;
    pe_dll_node_t   pe_dlls[MAX_PE_DLL_NODES];

    char            tmp_str[64];
};

int run_elf64_modgraph(modgraph_workspace_t *ws) {
    const elf_image_ctx_t &elf = ws->elf;

    if (elf.dt_soname_off != 0ULL) {
        elf_read_dynstr(&elf, elf.dt_soname_off, ws->soname, sizeof(ws->soname));
    }
    if (elf.dt_rpath_off != 0ULL) {
        elf_read_dynstr(&elf, elf.dt_rpath_off, ws->rpath, sizeof(ws->rpath));
    }
    if (elf.dt_runpath_off != 0ULL) {
        elf_read_dynstr(&elf, elf.dt_runpath_off, ws->runpath, sizeof(ws->runpath));
    }
    for (int i = 0; i < elf.needed_count; ++i) {
        elf_read_dynstr(&elf, elf.needed_offs[i], ws->needed_names[i], sizeof(ws->needed_names[i]));
        if (ws->needed_names[i][0] == '\0') {
            el_copy_str(ws->needed_names[i], sizeof(ws->needed_names[i]), "<corrupt_dt_needed>");
        }
    }

    // Extract DT_INIT & DT_INIT_ARRAY constructor count and resolved target VMAs
    const uint32_t has_dt_init      = (elf.dt_init != 0ULL) ? 1U : 0U;
    const uint32_t init_array_count = (elf.dt_init_array != 0ULL && elf.dt_init_arraysz >= 8ULL)
                                          ? static_cast<uint32_t>(elf.dt_init_arraysz / 8ULL)
                                          : 0U;
    const uint32_t total_ctors      = has_dt_init + init_array_count;

    if (has_dt_init && ws->ctor_addr_count < MAX_ELF_INITS) {
        ws->ctor_addrs[ws->ctor_addr_count++] = elf.dt_init + elf.load_bias;
    }
    for (uint32_t i = 0; i < init_array_count && ws->ctor_addr_count < MAX_ELF_INITS; ++i) {
        uint8_t ptr_b[8];
        if (elf_read_vma(&elf, elf.dt_init_array + static_cast<uint64_t>(i) * 8ULL, ptr_b, 8U)) {
            uint64_t fn = rd_u64(ptr_b);
            if (fn != 0ULL && elf.load_bias > 0ULL && fn < elf.load_bias) {
                fn += elf.load_bias;
            }
            ws->ctor_addrs[ws->ctor_addr_count++] = fn;
        }
    }

    // Count & collect undefined imported dynamic symbols (st_shndx == SHN_UNDEF)
    if (elf.dt_symtab != 0ULL && elf.dt_strtab != 0ULL && elf.dynsym_count > 1U) {
        for (uint32_t k = 1U; k < elf.dynsym_count; ++k) {
            uint8_t sbytes[24];
            if (!elf_read_vma(&elf, elf.dt_symtab + static_cast<uint64_t>(k) * elf.dt_syment, sbytes, 24U)) {
                break;
            }
            const uint32_t st_name  = rd_u32(sbytes + 0);
            const uint8_t  st_info  = sbytes[4];
            const uint16_t st_shndx = rd_u16(sbytes + 6);
            if (st_shndx != ELF_SHN_UNDEF) continue;

            elf_read_dynstr(&elf, st_name, ws->tmp_str, sizeof(ws->tmp_str));
            if (ws->tmp_str[0] == '\0') continue;

            ++ws->total_undef_count;
            if (ws->stored_undef_count < MAX_UNDEF_IMPORTS) {
                elf_undef_sym_t &u = ws->undef_syms[ws->stored_undef_count++];
                u.bind             = (st_info >> 4) & 0xFU;
                u.type             = st_info & 0xFU;
                el_copy_str(u.name, sizeof(u.name), ws->tmp_str);
            }
        }
    }

    // Security & Dynamic Linker Flags (PIE, BIND_NOW, RELRO)
    const bool is_pie_flag = ((elf.dt_flags_1 & ELF_DF_1_PIE) != 0ULL) ||
                             (elf.e_type == ELF_ET_DYN && ws->soname[0] == '\0');
    const bool is_dso      = (elf.e_type == ELF_ET_DYN && !is_pie_flag);
    const bool bind_now    = elf.dt_bind_now ||
                             ((elf.dt_flags & ELF_DF_BIND_NOW) != 0ULL) ||
                             ((elf.dt_flags_1 & ELF_DF_1_NOW) != 0ULL);
    const char *pie_mode   = is_pie_flag ? "PIE (ET_DYN)"
                                         : (is_dso ? "DSO/PIC (ET_DYN .so)" : "NO-PIE (ET_EXEC)");
    const char *relro_mode = (elf.has_gnu_relro && bind_now)
                                 ? "FULL RELRO"
                                 : (elf.has_gnu_relro ? "PARTIAL RELRO" : "NO RELRO");

    g_api->printf_color(COL_CYAN, ANSI_CYAN,
        "=== [ ENTERPRISE_LOADER // ELF64 Multi-Module Dependency Topology & Hardening ] ===\n");
    g_api->printf_color(COL_PRIMARY, ANSI_PRIMARY,
        "  Root Binary  : %s (%s)\n", g_api->target_name(), elf_machine_name(elf.e_machine));
    g_api->printf_color(COL_PRIMARY, ANSI_PRIMARY,
        "  DT_SONAME    : %s\n", ws->soname[0] ? ws->soname : "<none>");
    if (ws->runpath[0] || ws->rpath[0]) {
        g_api->printf_color(COL_PRIMARY, ANSI_PRIMARY,
            "  Search Path  : %s (%s)\n",
            ws->runpath[0] ? ws->runpath : ws->rpath,
            ws->runpath[0] ? "DT_RUNPATH" : "DT_RPATH");
    } else {
        g_api->printf_color(COL_DIM, ANSI_DIM,
            "  Search Path  : <default system linker path> (no DT_RUNPATH/DT_RPATH)\n");
    }
    g_api->printf_color(COL_GREEN, ANSI_GREEN,
        "  Hardening    : %s | BIND_NOW: %s | RELRO: %s | NX_STACK: %s\n",
        pie_mode,
        bind_now ? "YES (Eager)" : "NO (Lazy PLT)",
        relro_mode,
        elf.has_nx_stack ? "YES" : "NO/ABSENT");
    g_api->printf_color(COL_DIM, ANSI_DIM,
        "  Dyn Flags    : DT_FLAGS=0x%llx DT_FLAGS_1=0x%llx | Constructors: %u (DT_INIT=%u, DT_INIT_ARRAY=%u)\n",
        (unsigned long long)elf.dt_flags,
        (unsigned long long)elf.dt_flags_1,
        (unsigned)total_ctors,
        (unsigned)has_dt_init,
        (unsigned)init_array_count);
    g_api->printf_color(COL_DIM, ANSI_DIM,
        "--------------------------------------------------------------------------------------------\n");

    // ASCII Dependency & Import Topology Tree
    g_api->printf_color(COL_WHITE, ANSI_WHITE,
        "[ROOT MODULE: %s%s%s] (Base 0x%llx)\n",
        g_api->target_name(),
        ws->soname[0] ? " / SONAME=" : "",
        ws->soname[0] ? ws->soname : "",
        (unsigned long long)g_api->target_base());

    // Branch 1: DT_NEEDED Shared Libraries
    g_api->printf_color(COL_CYAN, ANSI_CYAN,
        " |--+-> [DT_NEEDED SHARED LIBRARIES] (%d)\n", elf.needed_count);
    if (elf.needed_count == 0) {
        g_api->printf_color(COL_DIM, ANSI_DIM,
            " |       '-- (none — freestanding / -nostdlib self-contained module)\n");
    } else {
        for (int i = 0; i < elf.needed_count; ++i) {
            const char *edge = (i + 1 == elf.needed_count) ? "'--" : "|--";
            g_api->printf_color(COL_GREEN, ANSI_GREEN,
                " |       %s [SO #%d] -> %s\n", edge, i + 1, ws->needed_names[i]);
        }
    }

    // Branch 2: DT_INIT / DT_INIT_ARRAY Constructors
    g_api->printf_color(total_ctors > 0U ? COL_AMBER : COL_CYAN,
        total_ctors > 0U ? ANSI_AMBER : ANSI_CYAN,
        " |--+-> [INIT CONSTRUCTORS: DT_INIT + DT_INIT_ARRAY] (%u)\n", (unsigned)total_ctors);
    if (total_ctors == 0U) {
        g_api->printf_color(COL_DIM, ANSI_DIM, " |       '-- (none)\n");
    } else {
        for (int i = 0; i < ws->ctor_addr_count; ++i) {
            const char *edge = (i + 1 == ws->ctor_addr_count) ? "'--" : "|--";
            const char *kind = (has_dt_init && i == 0) ? "DT_INIT" : "DT_INIT_ARRAY";
            g_api->printf_color(COL_AMBER, ANSI_AMBER,
                " |       %s [%s] -> 0x%012llx\n",
                edge, kind, (unsigned long long)ws->ctor_addrs[i]);
        }
    }

    // Branch 3: Undefined Imported Dynamic Symbols (st_shndx == 0)
    g_api->printf_color(COL_MAGENTA, ANSI_MAGENTA,
        " '--+-> [UNDEFINED DYNAMIC IMPORTS (st_shndx == 0)] (%u)\n",
        (unsigned)ws->total_undef_count);
    if (ws->stored_undef_count == 0) {
        g_api->printf_color(COL_DIM, ANSI_DIM, "         '-- (0 undefined external symbols)\n");
    } else {
        const int show_lim = (ws->stored_undef_count < 24) ? ws->stored_undef_count : 24;
        for (int i = 0; i < show_lim; ++i) {
            const bool last = (i + 1 == show_lim) && (ws->total_undef_count <= static_cast<uint32_t>(show_lim));
            const elf_undef_sym_t &u = ws->undef_syms[i];
            g_api->printf_color(COL_PRIMARY, ANSI_PRIMARY,
                "         %s [%-6s %-6s] -> %s\n",
                last ? "'--" : "|--",
                elf_bind_label(u.bind),
                elf_type_label(u.type),
                u.name);
        }
        if (ws->total_undef_count > static_cast<uint32_t>(show_lim)) {
            g_api->printf_color(COL_DIM, ANSI_DIM,
                "         '-- ... (+%u additional undefined imports)\n",
                (unsigned)(ws->total_undef_count - static_cast<uint32_t>(show_lim)));
        }
    }

    g_api->printf_color(COL_MAGENTA, ANSI_MAGENTA,
        "[modgraph] Summary: %d DT_NEEDED lib(s) | %u constructor(s) | %u undefined import(s) | %s.\n",
        elf.needed_count, (unsigned)total_ctors, (unsigned)ws->total_undef_count, relro_mode);
    return 0;
}

int run_pe64_modgraph(modgraph_workspace_t *ws) {
    const pe_image_ctx_t &pe = ws->pe;

    if (pe.import_rva != 0U) {
        uint32_t desc_off = 0U;
        while (ws->pe_dll_count < MAX_PE_DLL_NODES) {
            if (pe.import_size >= 20U && desc_off + 20U > pe.import_size) break;
            const uint8_t *d = pe_rva_to_raw(&pe, pe.import_rva + desc_off, 20U, nullptr);
            if (!d) break;

            const uint32_t oft_rva  = rd_u32(d + 0);
            const uint32_t name_rva = rd_u32(d + 12);
            const uint32_t ft_rva   = rd_u32(d + 16);
            if (oft_rva == 0U && name_rva == 0U && ft_rva == 0U) break;

            desc_off += 20U;
            if (ft_rva == 0U) continue;

            pe_dll_node_t &node = ws->pe_dlls[ws->pe_dll_count++];
            el_zero(&node, sizeof(node));
            pe_read_rva_cstr(&pe, name_rva, node.dll_name, sizeof(node.dll_name));
            if (node.dll_name[0] == '\0') {
                el_copy_str(node.dll_name, sizeof(node.dll_name), "<unnamed.dll>");
            }

            const uint32_t ilt_rva = (oft_rva != 0U) ? oft_rva : ft_rva;
            node.ilt_rva           = ilt_rva;
            node.iat_rva           = ft_rva;
            node.iat_start_va      = pe.mapped_base + ft_rva;
            node.iat_end_va        = node.iat_start_va;

            uint32_t slot = 0U;
            while (slot < 4096U) {
                const uint8_t *tp = pe_rva_to_raw(&pe, ilt_rva + slot * 8U, 8U, nullptr);
                if (!tp) break;
                const uint64_t thunk = rd_u64(tp);
                if (thunk == 0ULL) break;

                const uint64_t slot_va = pe.mapped_base + ft_rva + static_cast<uint64_t>(slot) * 8ULL;
                node.iat_end_va        = slot_va + 8ULL;
                ++node.api_count;
                ++ws->pe_total_apis;

                if (node.sample_count < MAX_PE_APIS_SHOWN) {
                    const int sidx            = node.sample_count++;
                    node.sample_iat_va[sidx]  = slot_va;
                    if ((thunk & PE_ORDINAL_FLAG64) != 0ULL) {
                        node.sample_hint[sidx] = static_cast<uint16_t>(thunk & 0xFFFFULL);
                        buf_writer_t ow;
                        bw_init(&ow, node.sample_names[sidx], sizeof(node.sample_names[sidx]));
                        bw_puts(&ow, "Ordinal_#");
                        bw_put_u64(&ow, node.sample_hint[sidx]);
                    } else {
                        const uint32_t ibn_rva = static_cast<uint32_t>(thunk & 0x7FFFFFFFULL);
                        const uint8_t *ibn     = pe_rva_to_raw(&pe, ibn_rva, 3U, nullptr);
                        node.sample_hint[sidx] = ibn ? rd_u16(ibn) : 0U;
                        pe_read_rva_cstr(&pe, ibn_rva + 2U,
                                         node.sample_names[sidx], sizeof(node.sample_names[sidx]));
                        if (node.sample_names[sidx][0] == '\0') {
                            el_copy_str(node.sample_names[sidx], sizeof(node.sample_names[sidx]), "<corrupt_import>");
                        }
                    }
                }
                ++slot;
            }
        }
    }

    const bool has_aslr  = (pe.dll_chars & PE_DLL_DYNAMIC_BASE) != 0U;
    const bool has_heva  = (pe.dll_chars & PE_DLL_HIGH_ENTROPY) != 0U;
    const bool has_dep   = (pe.dll_chars & PE_DLL_NX_COMPAT) != 0U;
    const bool has_cfg   = (pe.dll_chars & PE_DLL_GUARD_CF) != 0U;

    g_api->printf_color(COL_CYAN, ANSI_CYAN,
        "=== [ ENTERPRISE_LOADER // Win64 PE32+ Multi-DLL Import Topology & IAT Surface ] ===\n");
    g_api->printf_color(COL_PRIMARY, ANSI_PRIMARY,
        "  Root Module  : %s (PE32+ %s | ImageBase 0x%llx -> Mapped 0x%llx)\n",
        g_api->target_name(),
        (pe.file_chars & PE_FILE_DLL) ? "DLL" : "EXE",
        (unsigned long long)pe.orig_image_base,
        (unsigned long long)pe.mapped_base);
    g_api->printf_color(COL_GREEN, ANSI_GREEN,
        "  Mitigations  : ASLR=%s | HIGH_ENTROPY_VA=%s | DEP/NX=%s | CFG=%s\n",
        has_aslr ? "YES" : "NO",
        has_heva ? "YES" : "NO",
        has_dep  ? "YES" : "NO",
        has_cfg  ? "YES" : "NO");
    g_api->printf_color(COL_DIM, ANSI_DIM,
        "--------------------------------------------------------------------------------------------\n");

    g_api->printf_color(COL_WHITE, ANSI_WHITE,
        "[ROOT MODULE: %s] (Entry VA 0x%012llx | %d DLLs | %u Imported APIs)\n",
        g_api->target_name(),
        (unsigned long long)(pe.mapped_base + pe.entry_rva),
        ws->pe_dll_count,
        (unsigned)ws->pe_total_apis);

    if (ws->pe_dll_count == 0) {
        g_api->printf_color(COL_AMBER, ANSI_AMBER,
            " '-- (No IMAGE_IMPORT_DESCRIPTOR entries in DataDirectory[1])\n");
    } else {
        for (int i = 0; i < ws->pe_dll_count; ++i) {
            const bool           last_dll = (i + 1 == ws->pe_dll_count);
            const pe_dll_node_t &node     = ws->pe_dlls[i];
            g_api->printf_color(COL_CYAN, ANSI_CYAN,
                " %s+-> [%s]  (%u API%s | IAT VA: 0x%010llx..0x%010llx)\n",
                last_dll ? "'--" : "|--",
                node.dll_name,
                (unsigned)node.api_count,
                (node.api_count == 1U) ? "" : "s",
                (unsigned long long)node.iat_start_va,
                (unsigned long long)node.iat_end_va);

            const char *trunk = last_dll ? "     " : " |   ";
            for (int k = 0; k < node.sample_count; ++k) {
                const bool last_api = (k + 1 == node.sample_count) &&
                                      (node.api_count <= static_cast<uint32_t>(node.sample_count));
                g_api->printf_color(COL_GREEN, ANSI_GREEN,
                    "%s%s [IAT 0x%010llx] %s (Hint 0x%04x)\n",
                    trunk,
                    last_api ? "'--" : "|--",
                    (unsigned long long)node.sample_iat_va[k],
                    node.sample_names[k],
                    (unsigned)node.sample_hint[k]);
            }
            if (node.api_count > static_cast<uint32_t>(node.sample_count)) {
                g_api->printf_color(COL_DIM, ANSI_DIM,
                    "%s'-- ... (+%u more APIs in %s)\n",
                    trunk,
                    (unsigned)(node.api_count - static_cast<uint32_t>(node.sample_count)),
                    node.dll_name);
            }
        }
    }

    g_api->printf_color(COL_MAGENTA, ANSI_MAGENTA,
        "[modgraph] Summary: %d imported DLL module(s) | %u total IAT slot(s) mapped.\n",
        ws->pe_dll_count, (unsigned)ws->pe_total_apis);
    return 0;
}

extern "C" int cmd_modgraph(int argc, char **argv) {
    (void)argc;
    (void)argv;
    if (!g_api || !g_api->has_target()) {
        if (g_api) {
            g_api->printf_color(COL_RED, ANSI_RED, "[modgraph] No target binary loaded.\n");
        }
        return -1;
    }

    size_t         raw_sz = 0;
    const uint8_t *raw    = g_api->raw_image(&raw_sz);
    if (!raw || raw_sz < 64U) {
        g_api->printf_color(COL_RED, ANSI_RED, "[modgraph] Raw target image unavailable.\n");
        return -1;
    }

    modgraph_workspace_t *ws = static_cast<modgraph_workspace_t *>(
        g_api->malloc(sizeof(modgraph_workspace_t)));
    if (!ws) {
        g_api->printf_color(COL_RED, ANSI_RED, "[modgraph] Out of heap memory.\n");
        return -1;
    }
    scoped_heap_t guard(ws);
    el_zero(ws, sizeof(*ws));

    if (parse_elf64_image(raw, raw_sz, &ws->elf)) {
        return run_elf64_modgraph(ws);
    }
    if (parse_pe64_image(raw, raw_sz, &ws->pe)) {
        return run_pe64_modgraph(ws);
    }

    g_api->printf_color(COL_RED, ANSI_RED,
        "[modgraph] Unsupported binary container (expected ELF64 or Win64 PE32+).\n");
    return -1;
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
        "wstrings",
        "wstrings [min_len]",
        "Extract UTF-16LE wide strings, map RIP/ADRP code XREFs & annotate disasm",
        &cmd_wstrings
    );

    g_api->register_cmd(
        plugin_id,
        "exports",
        "exports [filter]",
        "Audit ELF64 PT_DYNAMIC/Shdr & Win64 PE32+ DLL export surface + JNI hooks",
        &cmd_exports
    );

    g_api->register_cmd(
        plugin_id,
        "modgraph",
        "modgraph",
        "Analyze ELF64 DT_NEEDED/RELRO/ctors & Win64 PE32+ multi-DLL import tree",
        &cmd_modgraph
    );

    return 0;
}

extern "C" void plugin_on_unload(int plugin_id) {
    (void)plugin_id;
    g_api = nullptr;
}

} // namespace

NEXUS_DECLARE_PLUGIN(
    "enterprise_loader",
    "8.0.0",
    "NEXUS Enterprise Systems Lab",
    "Commercial UTF-16LE Wide-String XREF Engine, PT_DYNAMIC/PE32+ Export Auditor & Module Dependency Graph",
    &plugin_on_load,
    &plugin_on_unload
);
