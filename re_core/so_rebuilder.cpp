#include "so_rebuilder.h"
#include "ata_disk.h"
#include "klibc.h"
#include "memory.h"
#include "paging_ring3.h"
#include "re_core.h"
#include "sandbox.h"
#include "scale_index.h"
#include "tarfs.h"

namespace {

// ============================================================================
// ELF64 Wire Constants & Packed Structures
// ============================================================================

constexpr uint8_t  kElfMagic0      = 0x7FU;
constexpr uint8_t  kElfMagic1      = 'E';
constexpr uint8_t  kElfMagic2      = 'L';
constexpr uint8_t  kElfMagic3      = 'F';
constexpr uint8_t  kElfClass64     = 2U;
constexpr uint8_t  kElfData2Lsb    = 1U;

constexpr uint16_t kEtExec         = 2U;
constexpr uint16_t kEtDyn          = 3U;

constexpr uint16_t kEmX86_64       = 62U;
constexpr uint16_t kEmAarch64      = 183U;
constexpr uint16_t kEmRiscv        = 243U;

constexpr uint32_t kPtLoad         = 1U;
constexpr uint32_t kPtDynamic      = 2U;
constexpr uint32_t kPtGnuEhFrame   = 0x6474E550U;

constexpr uint32_t kPfX            = 0x1U;
constexpr uint32_t kPfW            = 0x2U;
constexpr uint32_t kPfR            = 0x4U;

constexpr uint32_t kShtNull        = 0U;
constexpr uint32_t kShtProgbits    = 1U;
constexpr uint32_t kShtStrtab      = 3U;
constexpr uint32_t kShtRela        = 4U;
constexpr uint32_t kShtHash        = 5U;
constexpr uint32_t kShtDynamic     = 6U;
constexpr uint32_t kShtNobits      = 8U;
constexpr uint32_t kShtDynsym      = 11U;
constexpr uint32_t kShtInitArray   = 14U;
constexpr uint32_t kShtFiniArray   = 15U;
constexpr uint32_t kShtGnuHash     = 0x6FFFFFF6U;

constexpr uint64_t kShfWrite       = 0x1ULL;
constexpr uint64_t kShfAlloc       = 0x2ULL;
constexpr uint64_t kShfExecInstr   = 0x4ULL;

constexpr uint16_t kShnUndef       = 0U;
constexpr uint16_t kShnAbs         = 0xFFF1U;

constexpr uint8_t  kSttObject      = 1U;
constexpr uint8_t  kSttFunc        = 2U;
constexpr uint8_t  kSttSection     = 3U;
constexpr uint8_t  kSttFile        = 4U;

// PT_DYNAMIC d_tag constants
constexpr uint64_t kDtNull         = 0ULL;
constexpr uint64_t kDtPltRelSz     = 2ULL;
constexpr uint64_t kDtPltGot       = 3ULL;
constexpr uint64_t kDtHash         = 4ULL;
constexpr uint64_t kDtStrTab       = 5ULL;
constexpr uint64_t kDtSymTab       = 6ULL;
constexpr uint64_t kDtRela         = 7ULL;
constexpr uint64_t kDtRelaSz       = 8ULL;
constexpr uint64_t kDtRelaEnt      = 9ULL;
constexpr uint64_t kDtStrSz        = 10ULL;
constexpr uint64_t kDtSymEnt       = 11ULL;
constexpr uint64_t kDtInit         = 12ULL;
constexpr uint64_t kDtFini         = 13ULL;
constexpr uint64_t kDtSoName       = 14ULL;
constexpr uint64_t kDtPltRel       = 20ULL;
constexpr uint64_t kDtJmpRel       = 23ULL;
constexpr uint64_t kDtInitArray    = 25ULL;
constexpr uint64_t kDtFiniArray    = 26ULL;
constexpr uint64_t kDtInitArraySz  = 27ULL;
constexpr uint64_t kDtFiniArraySz  = 28ULL;
constexpr uint64_t kDtGnuHash      = 0x6FFFFEF5ULL;

// x86_64 Dynamic Relocation Types
constexpr uint32_t kRX86_64_64         = 1U;
constexpr uint32_t kRX86_64_GlobDat    = 6U;
constexpr uint32_t kRX86_64_JumpSlot   = 7U;
constexpr uint32_t kRX86_64_Relative   = 8U;

// AArch64 Dynamic Relocation Types
constexpr uint32_t kRAarch64_Abs64     = 257U;
constexpr uint32_t kRAarch64_GlobDat   = 1025U;
constexpr uint32_t kRAarch64_JumpSlot  = 1026U;
constexpr uint32_t kRAarch64_Relative  = 1027U;

constexpr uint64_t kMaxRebuildVmaSpan  = 32ULL * 1024ULL * 1024ULL; // 32 MiB sanity cap
constexpr uint32_t kMaxDynsymSanity    = 65536U;
constexpr uint32_t kFallbackDynsymCap  = 4096U;
constexpr size_t   kMaxSynthShdrs      = 24U;
constexpr size_t   kMaxShstrtabBytes   = 512U;

struct PACKED elf64_ehdr_t {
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

struct PACKED elf64_phdr_t {
    uint32_t p_type;
    uint32_t p_flags;
    uint64_t p_offset;
    uint64_t p_vaddr;
    uint64_t p_paddr;
    uint64_t p_filesz;
    uint64_t p_memsz;
    uint64_t p_align;
};

struct PACKED elf64_shdr_t {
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

struct PACKED elf64_dyn_t {
    int64_t  d_tag;
    uint64_t d_val;
};

struct PACKED elf64_sym_t {
    uint32_t st_name;
    uint8_t  st_info;
    uint8_t  st_other;
    uint16_t st_shndx;
    uint64_t st_value;
    uint64_t st_size;
};

struct PACKED elf64_rela_t {
    uint64_t r_offset;
    uint64_t r_info;
    int64_t  r_addend;
};

struct PACKED gnu_hash_hdr_t {
    uint32_t nbuckets;
    uint32_t symoffset;
    uint32_t bloom_size;
    uint32_t bloom_shift;
};

static_assert(sizeof(elf64_ehdr_t) == 64, "Elf64_Ehdr must be 64 bytes");
static_assert(sizeof(elf64_phdr_t) == 56, "Elf64_Phdr must be 56 bytes");
static_assert(sizeof(elf64_shdr_t) == 64, "Elf64_Shdr must be 64 bytes");
static_assert(sizeof(elf64_dyn_t)  == 16, "Elf64_Dyn must be 16 bytes");
static_assert(sizeof(elf64_sym_t)  == 24, "Elf64_Sym must be 24 bytes");
static_assert(sizeof(elf64_rela_t) == 24, "Elf64_Rela must be 24 bytes");

enum sh_link_kind_t : uint8_t {
    SH_LINK_NONE   = 0,
    SH_LINK_DYNSTR = 1,
    SH_LINK_DYNSYM = 2
};

struct shdr_cand_t {
    char           name[24];
    uint32_t       sh_type;
    uint64_t       sh_flags;
    uint64_t       sh_addr;
    uint64_t       sh_offset;
    uint64_t       sh_size;
    uint32_t       sh_info;
    uint64_t       sh_addralign;
    uint64_t       sh_entsize;
    sh_link_kind_t link_kind;
};

// Enterprise-heap-allocated work buffer so every function stack frame stays < 256 bytes
struct sofix_work_ctx_t {
    sofix_report_t rep;

    bool     valid_elf64;
    uint16_t orig_e_shentsize;
    uint16_t orig_e_shstrndx;

    bool     has_pt_load;
    uint64_t min_load_rva;
    uint64_t max_load_rva;

    uint64_t dyn_ph_rva;
    uint64_t dyn_ph_off;
    uint64_t dyn_ph_filesz;
    uint64_t dyn_ph_memsz;

    bool     has_eh_frame_hdr;
    uint64_t eh_frame_hdr_rva;
    uint64_t eh_frame_hdr_sz;

    bool     has_dt_hash;
    uint64_t dt_hash_rva;
    uint64_t dt_hash_sz;

    bool     has_dt_gnu_hash;
    uint64_t dt_gnu_hash_rva;
    uint64_t dt_gnu_hash_sz;

    bool     has_dt_symtab;
    uint64_t dt_symtab_rva;
    uint64_t dt_syment;

    bool     has_dt_strtab;
    uint64_t dt_strtab_rva;
    uint64_t dt_strsz;

    bool     has_dt_rela;
    uint64_t dt_rela_rva;
    uint64_t dt_relasz;
    uint64_t dt_relaent;

    bool     has_dt_jmprel;
    uint64_t dt_jmprel_rva;
    uint64_t dt_pltrelsz;
    uint64_t dt_pltrel;

    bool     has_dt_pltgot;
    uint64_t dt_pltgot_rva;

    bool     has_dt_init;
    uint64_t dt_init_rva;

    bool     has_dt_fini;
    uint64_t dt_fini_rva;

    bool     has_dt_init_array;
    uint64_t dt_init_array_rva;
    uint64_t dt_init_arraysz;

    bool     has_dt_fini_array;
    uint64_t dt_fini_array_rva;
    uint64_t dt_fini_arraysz;

    bool     has_dt_soname;
    uint64_t dt_soname_off;

    uint32_t dynsym_total_count;
    uint32_t dynsym_first_global;

    // Scratch buffers for section synthesis, string formatting & path normalization
    shdr_cand_t cands[kMaxSynthShdrs];
    size_t      cand_count;
    char        shstrtab[kMaxShstrtabBytes];
    size_t      shstrtab_len;

    char        sym_name_buf[56];
    char        norm_out_path[96];
    char        disk_tar_path[96];
    char        nxfs_clean_name[64];
};

// Cached telemetry for the last unpack/rebuild run if user inspects before reloading
struct sofix_last_run_t {
    bool     valid;
    char     filepath[96];
    bool     unpack_executed;
    uint32_t relocs_applied;
    uint32_t init_funcs_executed;
    uint32_t rebuilt_shnum;
    size_t   rebuilt_file_size;
    char     output_path[96];
};

sofix_last_run_t g_last_sofix;

// ============================================================================
// Safe String, Bounds & Address Resolution Helpers
// ============================================================================

void copy_str_safe(char *dst, size_t cap, const char *src) {
    if (!dst || cap == 0) {
        return;
    }
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t i = 0;
    while (i + 1 < cap && src[i] != '\0') {
        dst[i] = src[i];
        ++i;
    }
    dst[i] = '\0';
}

void normalize_rel_path(const char *raw, char *out, size_t out_cap) {
    if (!out || out_cap == 0) {
        return;
    }
    out[0] = '\0';
    if (!raw) {
        return;
    }
    const char *p = raw;
    for (;;) {
        if (p[0] == '/') {
            ++p;
        } else if (p[0] == '.' && p[1] == '/') {
            p += 2;
        } else {
            break;
        }
    }
    size_t len = 0;
    while (p[len] != '\0' && len + 1 < out_cap) {
        out[len] = p[len];
        ++len;
    }
    while (len > 0 && out[len - 1] == '/') {
        --len;
    }
    out[len] = '\0';
}

const elf64_ehdr_t *get_raw_ehdr() {
    if (!g_target.is_elf64 || !g_target.raw_data || g_target.raw_size < sizeof(elf64_ehdr_t)) {
        return nullptr;
    }
    const elf64_ehdr_t *eh = reinterpret_cast<const elf64_ehdr_t *>(g_target.raw_data);
    if (eh->e_ident[0] != kElfMagic0 ||
        eh->e_ident[1] != kElfMagic1 ||
        eh->e_ident[2] != kElfMagic2 ||
        eh->e_ident[3] != kElfMagic3 ||
        eh->e_ident[4] != kElfClass64 ||
        eh->e_ident[5] != kElfData2Lsb) {
        return nullptr;
    }
    return eh;
}

const elf64_phdr_t *get_raw_phdr(const elf64_ehdr_t *eh, uint16_t idx) {
    if (!eh || idx >= eh->e_phnum || eh->e_phentsize < sizeof(elf64_phdr_t)) {
        return nullptr;
    }
    const uint64_t off = eh->e_phoff + (uint64_t)idx * (uint64_t)eh->e_phentsize;
    if (off > g_target.raw_size || g_target.raw_size - off < sizeof(elf64_phdr_t)) {
        return nullptr;
    }
    return reinterpret_cast<const elf64_phdr_t *>(g_target.raw_data + off);
}

bool detect_shdr_corrupted(const elf64_ehdr_t *eh, size_t raw_sz) {
    if (!eh) {
        return true;
    }
    if (eh->e_shnum == 0 ||
        eh->e_shoff == 0 ||
        eh->e_shoff >= raw_sz ||
        eh->e_shentsize < sizeof(elf64_shdr_t) ||
        (uint64_t)eh->e_shnum * (uint64_t)eh->e_shentsize > raw_sz - eh->e_shoff ||
        eh->e_shstrndx >= eh->e_shnum) {
        return true;
    }

    // Also verify .shstrtab header entry itself is a valid bounds-checked SHT_STRTAB
    const uint64_t shstr_hdr_off =
        eh->e_shoff + (uint64_t)eh->e_shstrndx * (uint64_t)eh->e_shentsize;
    if (shstr_hdr_off > raw_sz || raw_sz - shstr_hdr_off < sizeof(elf64_shdr_t)) {
        return true;
    }
    const elf64_shdr_t *shstr =
        reinterpret_cast<const elf64_shdr_t *>(g_target.raw_data + shstr_hdr_off);
    if (shstr->sh_type != kShtStrtab ||
        shstr->sh_offset > raw_sz ||
        shstr->sh_size > raw_sz - shstr->sh_offset) {
        return true;
    }
    return false;
}

uint64_t normalize_to_rva(uint64_t rva_or_va) {
    if (rva_or_va == 0ULL) {
        return 0ULL;
    }
    if (g_target.load_bias != 0ULL &&
        rva_or_va >= g_target.load_bias &&
        rva_or_va < NEXUS_SANDBOX_EXT_LIMIT) {
        return rva_or_va - g_target.load_bias;
    }
    return rva_or_va;
}

const elf64_phdr_t *find_pt_load_for_rva(const elf64_ehdr_t *eh, uint64_t rva, size_t len) {
    if (!eh) {
        return nullptr;
    }
    const uint64_t end_rva = rva + len;
    if (end_rva < rva) {
        return nullptr;
    }
    for (uint16_t i = 0; i < eh->e_phnum; ++i) {
        const elf64_phdr_t *ph = get_raw_phdr(eh, i);
        if (!ph) {
            break;
        }
        if (ph->p_type == kPtLoad && ph->p_memsz > 0) {
            const uint64_t seg_end = ph->p_vaddr + ph->p_memsz;
            if (seg_end >= ph->p_vaddr && rva >= ph->p_vaddr &&
                (len == 0 ? (rva < seg_end) : (end_rva <= seg_end))) {
                return ph;
            }
        }
    }
    return nullptr;
}

// Resolves an un-biased ELF segment RVA (or already-biased VA if >= g_target.load_bias)
// by reading live mapped memory at g_target.load_bias + rva (via re_read_vmem / sandbox)
// or falling back to PT_LOAD file offset in g_target.raw_data.
bool vma_to_live_or_raw(uint64_t rva_or_va, void *out_buf, size_t len) {
    if (!out_buf) {
        return false;
    }
    if (len == 0) {
        return true;
    }
    const elf64_ehdr_t *eh = get_raw_ehdr();
    if (!eh) {
        return false;
    }

    const uint64_t rva     = normalize_to_rva(rva_or_va);
    const uint64_t live_va = g_target.load_bias + rva;

    // 1) Primary fast-path: live virtual memory via re_read_vmem (handles 0xCC SW BPs too)
    if (g_target.loaded && re_read_vmem(live_va, out_buf, len)) {
        return true;
    }

    // 2) Fallback across PT_LOAD segments (supports early calls inside re_load_target()
    //    before g_target.loaded is set, as well as large segments up to NEXUS_SANDBOX_EXT_LIMIT)
    uint8_t *dst = static_cast<uint8_t *>(out_buf);
    for (size_t i = 0; i < len; ++i) {
        const uint64_t      cur_rva = rva + (uint64_t)i;
        const elf64_phdr_t *ph      = find_pt_load_for_rva(eh, cur_rva, 1);
        if (!ph) {
            return false;
        }

        const uint64_t cur_live = g_target.load_bias + cur_rva;
        if (g_target.loaded &&
            cur_live >= NEXUS_SANDBOX_BASE &&
            cur_live < NEXUS_SANDBOX_EXT_LIMIT) {
            dst[i] = *reinterpret_cast<const volatile uint8_t *>(static_cast<uintptr_t>(cur_live));
            continue;
        }

        const uint64_t seg_delta = cur_rva - ph->p_vaddr;
        if (seg_delta < ph->p_filesz &&
            ph->p_offset < g_target.raw_size &&
            seg_delta < g_target.raw_size - ph->p_offset) {
            dst[i] = g_target.raw_data[ph->p_offset + seg_delta];
        } else {
            dst[i] = 0U;
        }
    }
    return true;
}

bool read_dynstr_string(const sofix_work_ctx_t *ctx, uint64_t str_off, char *dst, size_t dst_cap) {
    if (!dst || dst_cap == 0) {
        return false;
    }
    dst[0] = '\0';
    if (!ctx || !ctx->has_dt_strtab) {
        return false;
    }
    if (ctx->dt_strsz > 0 && str_off >= ctx->dt_strsz) {
        return false;
    }

    const uint64_t max_rem = (ctx->dt_strsz > 0) ? (ctx->dt_strsz - str_off) : (uint64_t)dst_cap;
    size_t         i       = 0;
    while (i + 1 < dst_cap && (uint64_t)i < max_rem) {
        uint8_t ch = 0;
        if (!vma_to_live_or_raw(ctx->dt_strtab_rva + str_off + (uint64_t)i, &ch, 1)) {
            break;
        }
        if (ch == 0U) {
            dst[i] = '\0';
            return true;
        }
        dst[i] = static_cast<char>(ch);
        ++i;
    }
    dst[i] = '\0';
    return i > 0;
}

bool read_dynsym_entry(const sofix_work_ctx_t *ctx, uint32_t sym_idx, elf64_sym_t *out_sym) {
    if (!ctx || !out_sym || !ctx->has_dt_symtab || sym_idx >= ctx->dynsym_total_count) {
        return false;
    }
    const uint64_t ent_sz  = (ctx->dt_syment >= sizeof(elf64_sym_t))
                                 ? ctx->dt_syment
                                 : (uint64_t)sizeof(elf64_sym_t);
    const uint64_t sym_rva = ctx->dt_symtab_rva + (uint64_t)sym_idx * ent_sz;
    return vma_to_live_or_raw(sym_rva, out_sym, sizeof(elf64_sym_t));
}

// ============================================================================
// 1. PT_DYNAMIC & DT_GNU_HASH / DT_HASH Parser Helper
// ============================================================================

uint32_t compute_dynsym_count(sofix_work_ctx_t *ctx) {
    if (!ctx || !ctx->has_dt_symtab) {
        return 0U;
    }

    // 1) SysV DT_HASH (tag 4): header is { uint32_t nbucket, uint32_t nchain } -> dynsym_count = nchain
    if (ctx->has_dt_hash && ctx->dt_hash_rva != 0ULL) {
        uint32_t hash_hdr[2] = {0U, 0U};
        if (vma_to_live_or_raw(ctx->dt_hash_rva, hash_hdr, sizeof(hash_hdr))) {
            const uint32_t nbucket = hash_hdr[0];
            const uint32_t nchain  = hash_hdr[1];
            if (nchain > 0U && nchain <= kMaxDynsymSanity && nbucket <= kMaxDynsymSanity) {
                ctx->dt_hash_sz = (2ULL + (uint64_t)nbucket + (uint64_t)nchain) * 4ULL;
                // Still compute DT_GNU_HASH byte size if also present for Elf64_Shdr synthesis
                if (ctx->has_dt_gnu_hash && ctx->dt_gnu_hash_rva != 0ULL) {
                    gnu_hash_hdr_t gh;
                    if (vma_to_live_or_raw(ctx->dt_gnu_hash_rva, &gh, sizeof(gh)) &&
                        gh.nbuckets <= kMaxDynsymSanity && gh.bloom_size <= kMaxDynsymSanity) {
                        const uint64_t chains_cnt =
                            (nchain > gh.symoffset) ? (uint64_t)(nchain - gh.symoffset) : 0ULL;
                        ctx->dt_gnu_hash_sz = 16ULL + (uint64_t)gh.bloom_size * 8ULL +
                                              (uint64_t)gh.nbuckets * 4ULL + chains_cnt * 4ULL;
                    }
                }
                return nchain;
            }
        }
    }

    // 2) GNU DT_GNU_HASH (tag 0x6ffffef5): walk buckets + chain stopper bit (bit 0 == 1)
    if (ctx->has_dt_gnu_hash && ctx->dt_gnu_hash_rva != 0ULL) {
        gnu_hash_hdr_t gh;
        if (vma_to_live_or_raw(ctx->dt_gnu_hash_rva, &gh, sizeof(gh)) &&
            gh.nbuckets <= kMaxDynsymSanity &&
            gh.bloom_size <= kMaxDynsymSanity &&
            gh.symoffset <= kMaxDynsymSanity) {
            const uint64_t buckets_rva =
                ctx->dt_gnu_hash_rva + 16ULL + (uint64_t)gh.bloom_size * 8ULL;
            const uint64_t chains_rva =
                buckets_rva + (uint64_t)gh.nbuckets * 4ULL;

            uint32_t max_sym = 0U;
            for (uint32_t b = 0; b < gh.nbuckets; ++b) {
                uint32_t bval = 0U;
                if (!vma_to_live_or_raw(buckets_rva + (uint64_t)b * 4ULL, &bval, sizeof(bval))) {
                    break;
                }
                if (bval > max_sym && bval <= kMaxDynsymSanity) {
                    max_sym = bval;
                }
            }

            uint32_t dynsym_cnt = 0U;
            if (max_sym == 0U || max_sym < gh.symoffset) {
                dynsym_cnt = gh.symoffset;
            } else {
                uint32_t steps = 0U;
                while (steps < kMaxDynsymSanity) {
                    uint32_t chain_val = 0U;
                    const uint64_t c_off =
                        chains_rva + (uint64_t)(max_sym - gh.symoffset) * 4ULL;
                    if (!vma_to_live_or_raw(c_off, &chain_val, sizeof(chain_val))) {
                        break;
                    }
                    if ((chain_val & 1U) != 0U) {
                        break;
                    }
                    ++max_sym;
                    ++steps;
                }
                dynsym_cnt = max_sym + 1U;
            }

            const uint64_t chains_cnt =
                (dynsym_cnt > gh.symoffset) ? (uint64_t)(dynsym_cnt - gh.symoffset) : 0ULL;
            ctx->dt_gnu_hash_sz = 16ULL + (uint64_t)gh.bloom_size * 8ULL +
                                  (uint64_t)gh.nbuckets * 4ULL + chains_cnt * 4ULL;
            if (dynsym_cnt > 0U) {
                return dynsym_cnt;
            }
        }
    }

    // 3) Fallback heuristic when neither hash table exists: (DT_STRTAB - DT_SYMTAB) / 24 capped to 4096
    if (ctx->has_dt_strtab && ctx->dt_strtab_rva > ctx->dt_symtab_rva) {
        const uint64_t ent_sz = (ctx->dt_syment >= sizeof(elf64_sym_t))
                                    ? ctx->dt_syment
                                    : (uint64_t)sizeof(elf64_sym_t);
        uint64_t est = (ctx->dt_strtab_rva - ctx->dt_symtab_rva) / ent_sz;
        if (est > kFallbackDynsymCap) {
            est = kFallbackDynsymCap;
        }
        return static_cast<uint32_t>(est);
    }

    return 0U;
}

bool parse_target_dynamic_ctx(sofix_work_ctx_t *ctx) {
    if (!ctx) {
        return false;
    }
    kmemset(ctx, 0, sizeof(*ctx));

    const elf64_ehdr_t *eh = get_raw_ehdr();
    if (!eh) {
        return false;
    }

    ctx->valid_elf64           = true;
    ctx->orig_e_shentsize      = eh->e_shentsize;
    ctx->orig_e_shstrndx       = eh->e_shstrndx;
    ctx->rep.is_shared_so      = (eh->e_type == kEtDyn);
    ctx->rep.shdr_corrupted    = detect_shdr_corrupted(eh, g_target.raw_size);
    ctx->rep.orig_e_shnum      = eh->e_shnum;
    ctx->rep.orig_e_shoff      = eh->e_shoff;
    ctx->dt_syment             = sizeof(elf64_sym_t);
    ctx->dt_relaent            = sizeof(elf64_rela_t);
    ctx->min_load_rva          = ~0ULL;
    ctx->max_load_rva          = 0ULL;

    // Scan Program Headers for PT_LOAD, PT_DYNAMIC, and PT_GNU_EH_FRAME
    for (uint16_t i = 0; i < eh->e_phnum; ++i) {
        const elf64_phdr_t *ph = get_raw_phdr(eh, i);
        if (!ph) {
            break;
        }
        if (ph->p_type == kPtLoad && ph->p_memsz > 0) {
            ++ctx->rep.pt_load_count;
            ctx->has_pt_load = true;
            if (ph->p_vaddr < ctx->min_load_rva) {
                ctx->min_load_rva = ph->p_vaddr;
            }
            if (ph->p_vaddr + ph->p_memsz > ctx->max_load_rva) {
                ctx->max_load_rva = ph->p_vaddr + ph->p_memsz;
            }
        } else if (ph->p_type == kPtDynamic && (ph->p_memsz >= sizeof(elf64_dyn_t) ||
                                                ph->p_filesz >= sizeof(elf64_dyn_t))) {
            ctx->rep.has_pt_dynamic = true;
            ctx->dyn_ph_rva         = ph->p_vaddr;
            ctx->dyn_ph_off         = ph->p_offset;
            ctx->dyn_ph_filesz      = ph->p_filesz;
            ctx->dyn_ph_memsz       = (ph->p_memsz >= ph->p_filesz) ? ph->p_memsz : ph->p_filesz;
        } else if (ph->p_type == kPtGnuEhFrame && ph->p_memsz > 0) {
            ctx->has_eh_frame_hdr  = true;
            ctx->eh_frame_hdr_rva  = ph->p_vaddr;
            ctx->eh_frame_hdr_sz   = ph->p_memsz;
        }
    }

    if (!ctx->has_pt_load) {
        ctx->min_load_rva = 0ULL;
        ctx->max_load_rva = g_target.raw_size;
    }

    // Parse PT_DYNAMIC entries
    if (ctx->rep.has_pt_dynamic) {
        const uint64_t max_entries = ctx->dyn_ph_memsz / sizeof(elf64_dyn_t);
        for (uint64_t k = 0; k < max_entries && k < 512ULL; ++k) {
            elf64_dyn_t dyn;
            bool        ok = vma_to_live_or_raw(ctx->dyn_ph_rva + k * sizeof(elf64_dyn_t),
                                                &dyn, sizeof(dyn));
            if (!ok) {
                const uint64_t f_off = ctx->dyn_ph_off + k * sizeof(elf64_dyn_t);
                if (f_off <= g_target.raw_size &&
                    g_target.raw_size - f_off >= sizeof(elf64_dyn_t)) {
                    kmemcpy(&dyn, g_target.raw_data + f_off, sizeof(dyn));
                    ok = true;
                }
            }
            if (!ok) {
                break;
            }
            const uint64_t u_tag = static_cast<uint64_t>(dyn.d_tag);
            if (u_tag == kDtNull) {
                break;
            }
            ++ctx->rep.dyn_tag_count;

            switch (u_tag) {
                case kDtHash:
                    ctx->has_dt_hash = true;
                    ctx->dt_hash_rva = normalize_to_rva(dyn.d_val);
                    break;
                case kDtGnuHash:
                    ctx->has_dt_gnu_hash = true;
                    ctx->dt_gnu_hash_rva = normalize_to_rva(dyn.d_val);
                    break;
                case kDtSymTab:
                    ctx->has_dt_symtab = true;
                    ctx->dt_symtab_rva = normalize_to_rva(dyn.d_val);
                    break;
                case kDtSymEnt:
                    if (dyn.d_val >= sizeof(elf64_sym_t)) {
                        ctx->dt_syment = dyn.d_val;
                    }
                    break;
                case kDtStrTab:
                    ctx->has_dt_strtab = true;
                    ctx->dt_strtab_rva = normalize_to_rva(dyn.d_val);
                    break;
                case kDtStrSz:
                    ctx->dt_strsz = dyn.d_val;
                    break;
                case kDtRela:
                    ctx->has_dt_rela = true;
                    ctx->dt_rela_rva = normalize_to_rva(dyn.d_val);
                    break;
                case kDtRelaSz:
                    ctx->dt_relasz = dyn.d_val;
                    break;
                case kDtRelaEnt:
                    if (dyn.d_val >= sizeof(elf64_rela_t)) {
                        ctx->dt_relaent = dyn.d_val;
                    }
                    break;
                case kDtJmpRel:
                    ctx->has_dt_jmprel = true;
                    ctx->dt_jmprel_rva = normalize_to_rva(dyn.d_val);
                    break;
                case kDtPltRelSz:
                    ctx->dt_pltrelsz = dyn.d_val;
                    break;
                case kDtPltRel:
                    ctx->dt_pltrel = dyn.d_val;
                    break;
                case kDtPltGot:
                    ctx->has_dt_pltgot = true;
                    ctx->dt_pltgot_rva = normalize_to_rva(dyn.d_val);
                    break;
                case kDtInit:
                    if (dyn.d_val != 0ULL) {
                        ctx->has_dt_init = true;
                        ctx->dt_init_rva = normalize_to_rva(dyn.d_val);
                    }
                    break;
                case kDtFini:
                    if (dyn.d_val != 0ULL) {
                        ctx->has_dt_fini = true;
                        ctx->dt_fini_rva = normalize_to_rva(dyn.d_val);
                    }
                    break;
                case kDtInitArray:
                    if (dyn.d_val != 0ULL) {
                        ctx->has_dt_init_array = true;
                        ctx->dt_init_array_rva = normalize_to_rva(dyn.d_val);
                    }
                    break;
                case kDtInitArraySz:
                    ctx->dt_init_arraysz = dyn.d_val;
                    break;
                case kDtFiniArray:
                    if (dyn.d_val != 0ULL) {
                        ctx->has_dt_fini_array = true;
                        ctx->dt_fini_array_rva = normalize_to_rva(dyn.d_val);
                    }
                    break;
                case kDtFiniArraySz:
                    ctx->dt_fini_arraysz = dyn.d_val;
                    break;
                case kDtSoName:
                    ctx->has_dt_soname = true;
                    ctx->dt_soname_off = dyn.d_val;
                    break;
                default:
                    break;
            }
        }

        if (ctx->has_dt_soname) {
            read_dynstr_string(ctx, ctx->dt_soname_off, ctx->rep.soname, sizeof(ctx->rep.soname));
        }

        if (ctx->has_dt_init && ctx->dt_init_rva != 0ULL) {
            ctx->rep.dt_init_vaddr     = g_target.load_bias + ctx->dt_init_rva;
            ctx->rep.has_init_unpacker = true;
        }
        if (ctx->has_dt_init_array && ctx->dt_init_array_rva != 0ULL && ctx->dt_init_arraysz >= 8ULL) {
            ctx->rep.dt_init_array_vaddr = g_target.load_bias + ctx->dt_init_array_rva;
            ctx->rep.dt_init_array_count = static_cast<uint32_t>(ctx->dt_init_arraysz / 8ULL);
            if (ctx->rep.dt_init_array_count > 0U) {
                ctx->rep.has_init_unpacker = true;
            }
        }

        ctx->dynsym_total_count  = compute_dynsym_count(ctx);
        ctx->dynsym_first_global = 1U;

        // Count recovered defined symbols & determine sh_info (first non-STB_LOCAL symbol index)
        uint32_t recovered = 0U;
        for (uint32_t s = 1U; s < ctx->dynsym_total_count; ++s) {
            elf64_sym_t sym;
            if (!read_dynsym_entry(ctx, s, &sym)) {
                break;
            }
            const uint8_t st_type = sym.st_info & 0x0FU;
            const uint8_t st_bind = (sym.st_info >> 4) & 0x0FU;
            if (st_bind == 0U && s + 1U > ctx->dynsym_first_global) {
                ctx->dynsym_first_global = s + 1U;
            }
            if (st_type == kSttSection || st_type == kSttFile) {
                continue;
            }
            if (sym.st_shndx == kShnUndef || sym.st_value == 0ULL) {
                continue;
            }
            if (!read_dynstr_string(ctx, sym.st_name, ctx->sym_name_buf, sizeof(ctx->sym_name_buf))) {
                continue;
            }
            if (ctx->sym_name_buf[0] == '\0' || ctx->sym_name_buf[0] == '$') {
                continue;
            }
            ++recovered;
        }
        ctx->rep.dynsym_recovered = recovered;
    }

    // Preserve unpack telemetry if inspecting the same active target after an in-place unpack
    if (g_last_sofix.valid && kstrcmp(g_last_sofix.filepath, g_target.filepath) == 0) {
        ctx->rep.unpack_executed     = g_last_sofix.unpack_executed;
        ctx->rep.relocs_applied      = g_last_sofix.relocs_applied;
        ctx->rep.init_funcs_executed = g_last_sofix.init_funcs_executed;
        ctx->rep.rebuilt_shnum       = g_last_sofix.rebuilt_shnum;
        ctx->rep.rebuilt_file_size   = g_last_sofix.rebuilt_file_size;
        copy_str_safe(ctx->rep.output_path, sizeof(ctx->rep.output_path), g_last_sofix.output_path);
    }

    return true;
}

// ============================================================================
// 2. Fallback Section & Symbol Synthesizer (sofix_populate_dynamic_fallback)
// ============================================================================

uint64_t rva_to_raw_file_offset(const elf64_ehdr_t *eh, uint64_t rva, uint64_t *out_avail_filesz) {
    if (out_avail_filesz) {
        *out_avail_filesz = 0ULL;
    }
    const elf64_phdr_t *ph = find_pt_load_for_rva(eh, rva, 1);
    if (!ph) {
        return 0ULL;
    }
    const uint64_t delta = rva - ph->p_vaddr;
    if (delta < ph->p_filesz &&
        ph->p_offset < g_target.raw_size &&
        delta < g_target.raw_size - ph->p_offset) {
        const uint64_t f_off = ph->p_offset + delta;
        if (out_avail_filesz) {
            uint64_t rem_seg = ph->p_filesz - delta;
            uint64_t rem_raw = g_target.raw_size - f_off;
            *out_avail_filesz = (rem_seg < rem_raw) ? rem_seg : rem_raw;
        }
        return f_off;
    }
    return ph->p_offset + delta;
}

void push_target_section(const elf64_ehdr_t *eh,
                         const char *name,
                         uint32_t sh_type,
                         uint64_t sh_flags,
                         uint64_t rva,
                         uint64_t size) {
    if (size == 0ULL || g_target.section_count >= RE_MAX_SECTIONS) {
        return;
    }
    re_section_t *sec = &g_target.sections[g_target.section_count++];
    kmemset(sec, 0, sizeof(*sec));
    copy_str_safe(sec->name, sizeof(sec->name), name);
    sec->sh_type  = sh_type;
    sec->sh_flags = sh_flags;
    sec->vaddr    = g_target.load_bias + rva;
    sec->size     = size;

    uint64_t avail_filesz = 0ULL;
    sec->file_offset      = rva_to_raw_file_offset(eh, rva, &avail_filesz);
    if (sh_type != kShtNobits && avail_filesz > 0ULL) {
        const uint64_t ent_len = (size < avail_filesz) ? size : avail_filesz;
        sec->entropy_hundredths =
            re_calc_entropy_hundredths(g_target.raw_data + sec->file_offset, (size_t)ent_len);
    } else {
        sec->entropy_hundredths = 0U;
    }
}

uint64_t compute_exec_seg_code_start(const sofix_work_ctx_t *ctx,
                                     const elf64_ehdr_t *eh,
                                     const elf64_phdr_t *exec_ph) {
    uint64_t start = exec_ph->p_vaddr;
    const uint64_t seg_end = exec_ph->p_vaddr + exec_ph->p_memsz;

    // Only advance past ELF headers & dynamic symbol/reloc tables when PT_LOAD starts at min_load_rva (0x0)
    if (exec_ph->p_offset == 0ULL) {
        const uint64_t ph_end = eh->e_phoff + (uint64_t)eh->e_phnum * (uint64_t)eh->e_phentsize;
        if (exec_ph->p_vaddr + ph_end > start && exec_ph->p_vaddr + ph_end < seg_end) {
            start = exec_ph->p_vaddr + ph_end;
        }
        if (ctx->has_dt_hash && ctx->dt_hash_sz > 0ULL) {
            const uint64_t e = ctx->dt_hash_rva + ctx->dt_hash_sz;
            if (ctx->dt_hash_rva >= exec_ph->p_vaddr && e > start && e < seg_end) start = e;
        }
        if (ctx->has_dt_gnu_hash && ctx->dt_gnu_hash_sz > 0ULL) {
            const uint64_t e = ctx->dt_gnu_hash_rva + ctx->dt_gnu_hash_sz;
            if (ctx->dt_gnu_hash_rva >= exec_ph->p_vaddr && e > start && e < seg_end) start = e;
        }
        if (ctx->has_dt_symtab && ctx->dynsym_total_count > 0U) {
            const uint64_t e = ctx->dt_symtab_rva + (uint64_t)ctx->dynsym_total_count * ctx->dt_syment;
            if (ctx->dt_symtab_rva >= exec_ph->p_vaddr && e > start && e < seg_end) start = e;
        }
        if (ctx->has_dt_strtab && ctx->dt_strsz > 0ULL) {
            const uint64_t e = ctx->dt_strtab_rva + ctx->dt_strsz;
            if (ctx->dt_strtab_rva >= exec_ph->p_vaddr && e > start && e < seg_end) start = e;
        }
        if (ctx->has_dt_rela && ctx->dt_relasz > 0ULL) {
            const uint64_t e = ctx->dt_rela_rva + ctx->dt_relasz;
            if (ctx->dt_rela_rva >= exec_ph->p_vaddr && e > start && e < seg_end) start = e;
        }
        if (ctx->has_dt_jmprel && ctx->dt_pltrelsz > 0ULL) {
            const uint64_t e = ctx->dt_jmprel_rva + ctx->dt_pltrelsz;
            if (ctx->dt_jmprel_rva >= exec_ph->p_vaddr && e > start && e < seg_end) start = e;
        }
        start = (start + 15ULL) & ~15ULL;

        // Clamp so we never skip past any defined STT_FUNC symbol inside this segment
        for (uint32_t s = 1U; s < ctx->dynsym_total_count; ++s) {
            elf64_sym_t sym;
            if (!read_dynsym_entry(ctx, s, &sym)) break;
            if ((sym.st_info & 0x0FU) == kSttFunc && sym.st_shndx != kShnUndef &&
                sym.st_value >= exec_ph->p_vaddr && sym.st_value < seg_end &&
                sym.st_value < start) {
                start = sym.st_value;
            }
        }
        if (start >= seg_end) {
            start = exec_ph->p_vaddr;
        }
    }
    return start;
}

void synthesize_fallback_target_sections(const sofix_work_ctx_t *ctx, const elf64_ehdr_t *eh) {
    g_target.section_count = 0;

    uint32_t dedicated_ro_count = 0U;
    for (uint16_t i = 0; i < eh->e_phnum; ++i) {
        const elf64_phdr_t *ph = get_raw_phdr(eh, i);
        if (!ph) break;
        if (ph->p_type == kPtLoad && ph->p_memsz > 0 &&
            (ph->p_flags & (kPfX | kPfW)) == 0U && ph->p_offset != 0ULL) {
            ++dedicated_ro_count;
        }
    }

    uint32_t text_idx   = 0U;
    uint32_t rodata_idx = 0U;
    uint32_t data_idx   = 0U;

    for (uint16_t i = 0; i < eh->e_phnum; ++i) {
        const elf64_phdr_t *ph = get_raw_phdr(eh, i);
        if (!ph) break;
        if (ph->p_type != kPtLoad || ph->p_memsz == 0ULL) {
            continue;
        }

        const uint64_t seg_start = ph->p_vaddr;
        const uint64_t seg_end   = ph->p_vaddr + ph->p_memsz;

        // A) Executable PT_LOAD -> .text
        if ((ph->p_flags & kPfX) != 0U) {
            const uint64_t code_start = compute_exec_seg_code_start(ctx, eh, ph);
            if (code_start > seg_start) {
                push_target_section(eh, ".rodata.phdr", kShtProgbits, kShfAlloc,
                                    seg_start, code_start - seg_start);
            }
            char tname[24];
            if (text_idx == 0U) {
                copy_str_safe(tname, sizeof(tname), ".text");
            } else {
                ksnprintf(tname, sizeof(tname), ".text.%u", (unsigned)text_idx);
            }
            ++text_idx;
            push_target_section(eh, tname, kShtProgbits, kShfAlloc | kShfExecInstr,
                                code_start, seg_end - code_start);
            continue;
        }

        // B) Read-Only non-exec PT_LOAD -> .rodata.phdr / .rodata (+ .eh_frame_hdr / .eh_frame)
        if ((ph->p_flags & kPfW) == 0U) {
            if (ph->p_offset == 0ULL && dedicated_ro_count > 0U) {
                push_target_section(eh, ".rodata.phdr", kShtProgbits, kShfAlloc,
                                    seg_start, ph->p_memsz);
                continue;
            }

            if (ctx->has_eh_frame_hdr &&
                ctx->eh_frame_hdr_rva >= seg_start &&
                ctx->eh_frame_hdr_rva + ctx->eh_frame_hdr_sz <= seg_end) {
                if (ctx->eh_frame_hdr_rva > seg_start) {
                    char rname[24];
                    if (rodata_idx == 0U) {
                        copy_str_safe(rname, sizeof(rname), ".rodata");
                    } else {
                        ksnprintf(rname, sizeof(rname), ".rodata.%u", (unsigned)rodata_idx);
                    }
                    ++rodata_idx;
                    push_target_section(eh, rname, kShtProgbits, kShfAlloc,
                                        seg_start, ctx->eh_frame_hdr_rva - seg_start);
                }
                push_target_section(eh, ".eh_frame_hdr", kShtProgbits, kShfAlloc,
                                    ctx->eh_frame_hdr_rva, ctx->eh_frame_hdr_sz);

                const uint64_t hdr_end = ctx->eh_frame_hdr_rva + ctx->eh_frame_hdr_sz;
                uint64_t       eh_start = (hdr_end + 7ULL) & ~7ULL;
                uint8_t        hdr_peek[8] = {0};
                if (vma_to_live_or_raw(ctx->eh_frame_hdr_rva, hdr_peek, sizeof(hdr_peek)) &&
                    hdr_peek[0] == 1U && hdr_peek[1] == 0x1BU) {
                    int32_t rel32 = 0;
                    kmemcpy(&rel32, hdr_peek + 4, sizeof(rel32));
                    const uint64_t cand_eh =
                        (uint64_t)((int64_t)(ctx->eh_frame_hdr_rva + 4ULL) + (int64_t)rel32);
                    if (cand_eh >= hdr_end && cand_eh < seg_end) {
                        eh_start = cand_eh;
                    }
                }
                if (eh_start < seg_end) {
                    push_target_section(eh, ".eh_frame", kShtProgbits, kShfAlloc,
                                        eh_start, seg_end - eh_start);
                }
            } else {
                char rname[24];
                if (rodata_idx == 0U) {
                    copy_str_safe(rname, sizeof(rname), ".rodata");
                } else {
                    ksnprintf(rname, sizeof(rname), ".rodata.%u", (unsigned)rodata_idx);
                }
                ++rodata_idx;
                push_target_section(eh, rname, kShtProgbits, kShfAlloc,
                                    seg_start, ph->p_memsz);
            }
            continue;
        }

        // C) Writable PT_LOAD -> .init_array + .dynamic + .data
        uint64_t cursor = seg_start;
        if (ctx->has_dt_init_array &&
            ctx->dt_init_arraysz > 0ULL &&
            ctx->dt_init_array_rva >= cursor &&
            ctx->dt_init_array_rva + ctx->dt_init_arraysz <= seg_end) {
            if (ctx->dt_init_array_rva > cursor) {
                push_target_section(eh, ".data.rel.ro", kShtProgbits, kShfAlloc | kShfWrite,
                                    cursor, ctx->dt_init_array_rva - cursor);
            }
            push_target_section(eh, ".init_array", kShtInitArray, kShfAlloc | kShfWrite,
                                ctx->dt_init_array_rva, ctx->dt_init_arraysz);
            cursor = ctx->dt_init_array_rva + ctx->dt_init_arraysz;
        }

        if (ctx->rep.has_pt_dynamic &&
            ctx->dyn_ph_memsz > 0ULL &&
            ctx->dyn_ph_rva >= cursor &&
            ctx->dyn_ph_rva + ctx->dyn_ph_memsz <= seg_end) {
            if (ctx->dyn_ph_rva > cursor) {
                push_target_section(eh, ".data.rel.ro", kShtProgbits, kShfAlloc | kShfWrite,
                                    cursor, ctx->dyn_ph_rva - cursor);
            }
            push_target_section(eh, ".dynamic", kShtDynamic, kShfAlloc | kShfWrite,
                                ctx->dyn_ph_rva, ctx->dyn_ph_memsz);
            cursor = ctx->dyn_ph_rva + ctx->dyn_ph_memsz;
        }

        if (cursor < seg_end) {
            char dname[24];
            if (data_idx == 0U) {
                copy_str_safe(dname, sizeof(dname), ".data");
            } else {
                ksnprintf(dname, sizeof(dname), ".data.%u", (unsigned)data_idx);
            }
            ++data_idx;
            push_target_section(eh, dname, kShtProgbits, kShfAlloc | kShfWrite,
                                cursor, seg_end - cursor);
        }
    }
}

bool symbol_has_better_prio(const re_symbol_t &a, const re_symbol_t &b) {
    if (a.vaddr != b.vaddr) {
        return a.vaddr < b.vaddr;
    }
    const int pa = (a.type == kSttFunc) ? 0 : ((a.type == kSttObject) ? 1 : 2);
    const int pb = (b.type == kSttFunc) ? 0 : ((b.type == kSttObject) ? 1 : 2);
    return pa < pb;
}

void sort_g_target_symbols() {
    for (int i = 1; i < g_target.symbol_count; ++i) {
        const re_symbol_t key = g_target.symbols[i];
        int               j   = i - 1;
        while (j >= 0 && symbol_has_better_prio(key, g_target.symbols[j])) {
            g_target.symbols[j + 1] = g_target.symbols[j];
            --j;
        }
        g_target.symbols[j + 1] = key;
    }
}

void sort_g_target_functions() {
    for (int i = 1; i < g_target.function_count; ++i) {
        const re_function_t key = g_target.functions[i];
        int                 j   = i - 1;
        while (j >= 0 && key.start_addr < g_target.functions[j].start_addr) {
            g_target.functions[j + 1] = g_target.functions[j];
            --j;
        }
        g_target.functions[j + 1] = key;
    }
}

void populate_dynsym_into_target_and_scale(sofix_work_ctx_t *ctx, const elf64_ehdr_t *eh) {
    if (!ctx || !ctx->rep.has_pt_dynamic || ctx->dynsym_total_count == 0U) {
        return;
    }

    if (!scale_index_is_ready()) {
        scale_index_init();
    }

    bool     added_any        = false;
    uint64_t best_func_entry  = 0ULL;
    uint64_t jni_onload_entry = 0ULL;

    for (uint32_t s = 1U; s < ctx->dynsym_total_count; ++s) {
        elf64_sym_t esym;
        if (!read_dynsym_entry(ctx, s, &esym)) {
            break;
        }

        const uint8_t st_type = esym.st_info & 0x0FU;
        const uint8_t st_bind = (esym.st_info >> 4) & 0x0FU;
        if (st_type == kSttSection || st_type == kSttFile) {
            continue;
        }
        if (esym.st_shndx == kShnUndef || esym.st_value == 0ULL) {
            continue;
        }
        if (!read_dynstr_string(ctx, esym.st_name, ctx->sym_name_buf, sizeof(ctx->sym_name_buf))) {
            continue;
        }
        if (ctx->sym_name_buf[0] == '\0' || ctx->sym_name_buf[0] == '$') {
            continue;
        }

        uint64_t sym_vaddr = esym.st_value;
        if (esym.st_shndx != kShnAbs || sym_vaddr < g_target.load_bias) {
            sym_vaddr = g_target.load_bias + normalize_to_rva(esym.st_value);
        }

        // 1) Insert into High-Capacity Enterprise Scale Index
        (void)scale_add_symbol(ctx->sym_name_buf, sym_vaddr, esym.st_size, st_type, st_bind, 0U);
        if (st_type == kSttFunc && esym.st_size > 0ULL) {
            (void)scale_add_function(ctx->sym_name_buf, sym_vaddr, sym_vaddr + esym.st_size, 0U, 1U);
        }
        added_any = true;

        if (st_type == kSttFunc) {
            if (kstrcmp(ctx->sym_name_buf, "JNI_OnLoad") == 0) {
                jni_onload_entry = sym_vaddr;
            }
            if (best_func_entry == 0ULL || sym_vaddr < best_func_entry) {
                best_func_entry = sym_vaddr;
            }
        }

        // 2) Insert into g_target.symbols (deduplicating on vaddr + name)
        bool dup_sym = false;
        for (int i = 0; i < g_target.symbol_count; ++i) {
            if (g_target.symbols[i].vaddr == sym_vaddr &&
                kstrcmp(g_target.symbols[i].name, ctx->sym_name_buf) == 0) {
                if (g_target.symbols[i].size == 0ULL && esym.st_size > 0ULL) {
                    g_target.symbols[i].size = esym.st_size;
                }
                dup_sym = true;
                break;
            }
        }
        if (!dup_sym && g_target.symbol_count < RE_MAX_SYMBOLS) {
            re_symbol_t *dst = &g_target.symbols[g_target.symbol_count++];
            copy_str_safe(dst->name, sizeof(dst->name), ctx->sym_name_buf);
            dst->vaddr = sym_vaddr;
            dst->size  = esym.st_size;
            dst->type  = st_type;
            dst->bind  = st_bind;
        }

        // 3) Insert into g_target.functions (deduplicating on start_addr)
        if (st_type == kSttFunc && esym.st_size > 0ULL) {
            bool dup_fn = false;
            for (int f = 0; f < g_target.function_count; ++f) {
                if (g_target.functions[f].start_addr == sym_vaddr) {
                    if (g_target.functions[f].name[0] == '\0' ||
                        kstrncmp(g_target.functions[f].name, "sub_", 4) == 0) {
                        copy_str_safe(g_target.functions[f].name,
                                      sizeof(g_target.functions[f].name),
                                      ctx->sym_name_buf);
                    }
                    if (g_target.functions[f].end_addr <= sym_vaddr) {
                        g_target.functions[f].end_addr = sym_vaddr + esym.st_size;
                    }
                    dup_fn = true;
                    break;
                }
            }
            if (!dup_fn && g_target.function_count < RE_MAX_FUNCTIONS) {
                re_function_t *fn = &g_target.functions[g_target.function_count++];
                kmemset(fn, 0, sizeof(*fn));
                copy_str_safe(fn->name, sizeof(fn->name), ctx->sym_name_buf);
                fn->start_addr  = sym_vaddr;
                fn->end_addr    = sym_vaddr + esym.st_size;
                fn->insn_count  = 0U;
                fn->block_count = 1U;
            }
        }
    }

    if (added_any) {
        sort_g_target_symbols();
        sort_g_target_functions();
        scale_finalize_sort();
    }

    // Shared libraries (.so) commonly leave e_entry == 0; point g_target.entry_vaddr at
    // JNI_OnLoad / first exported STT_FUNC (or .text start) so HUD cursor & F6 decomp work directly
    if (eh && eh->e_entry == 0ULL) {
        if (jni_onload_entry != 0ULL) {
            g_target.entry_vaddr = jni_onload_entry;
        } else if (best_func_entry != 0ULL) {
            g_target.entry_vaddr = best_func_entry;
        } else {
            for (int i = 0; i < g_target.section_count; ++i) {
                if ((g_target.sections[i].sh_flags & kShfExecInstr) != 0ULL &&
                    g_target.sections[i].size > 0ULL) {
                    g_target.entry_vaddr = g_target.sections[i].vaddr;
                    break;
                }
            }
        }
    }
}

// ============================================================================
// 3. Relocation Application, Zero-Hook Unpacking & Elf64_Shdr Reconstruction
// ============================================================================

bool resolve_rela_value(const sofix_work_ctx_t *ctx,
                        uint16_t machine,
                        const elf64_rela_t &rela,
                        uint64_t *out_biased_val,
                        uint64_t *out_unbiased_val) {
    const uint32_t r_type  = static_cast<uint32_t>(rela.r_info & 0xFFFFFFFFULL);
    const uint32_t sym_idx = static_cast<uint32_t>(rela.r_info >> 32);

    if (machine == kEmX86_64) {
        if (r_type == kRX86_64_Relative) {
            const uint64_t unb = static_cast<uint64_t>(rela.r_addend);
            *out_unbiased_val  = unb;
            *out_biased_val    = g_target.load_bias + unb;
            return true;
        }
        if (r_type == kRX86_64_GlobDat ||
            r_type == kRX86_64_JumpSlot ||
            r_type == kRX86_64_64) {
            elf64_sym_t sym;
            if (read_dynsym_entry(ctx, sym_idx, &sym) &&
                sym.st_shndx != kShnUndef && sym.st_value != 0ULL) {
                const uint64_t unb =
                    normalize_to_rva(sym.st_value) + static_cast<uint64_t>(rela.r_addend);
                *out_unbiased_val = unb;
                *out_biased_val   = g_target.load_bias + unb;
                return true;
            }
        }
    } else if (machine == kEmAarch64) {
        if (r_type == kRAarch64_Relative) {
            const uint64_t unb = static_cast<uint64_t>(rela.r_addend);
            *out_unbiased_val  = unb;
            *out_biased_val    = g_target.load_bias + unb;
            return true;
        }
        if (r_type == kRAarch64_GlobDat ||
            r_type == kRAarch64_JumpSlot ||
            r_type == kRAarch64_Abs64) {
            elf64_sym_t sym;
            if (read_dynsym_entry(ctx, sym_idx, &sym) &&
                sym.st_shndx != kShnUndef && sym.st_value != 0ULL) {
                const uint64_t unb =
                    normalize_to_rva(sym.st_value) + static_cast<uint64_t>(rela.r_addend);
                *out_unbiased_val = unb;
                *out_biased_val   = g_target.load_bias + unb;
                return true;
            }
        }
    }
    return false;
}

uint32_t apply_or_unbias_rela_table(const sofix_work_ctx_t *ctx,
                                    const elf64_ehdr_t *eh,
                                    uint64_t table_rva,
                                    uint64_t table_sz,
                                    uint64_t ent_sz,
                                    uint64_t skip_rva_start,
                                    uint64_t skip_rva_end,
                                    uint8_t *reb_buf,
                                    uint64_t min_rva,
                                    uint64_t aligned_span) {
    if (!ctx || !eh || table_rva == 0ULL || table_sz < sizeof(elf64_rela_t)) {
        return 0U;
    }
    if (ent_sz < sizeof(elf64_rela_t)) {
        ent_sz = sizeof(elf64_rela_t);
    }

    const uint64_t count   = table_sz / ent_sz;
    uint32_t       applied = 0U;

    for (uint64_t i = 0; i < count && i < 65536ULL; ++i) {
        const uint64_t entry_rva = table_rva + i * ent_sz;
        if (skip_rva_end > skip_rva_start &&
            entry_rva >= skip_rva_start && entry_rva < skip_rva_end) {
            continue;
        }

        elf64_rela_t rela;
        if (!vma_to_live_or_raw(entry_rva, &rela, sizeof(rela))) {
            break;
        }

        uint64_t biased_val   = 0ULL;
        uint64_t unbiased_val = 0ULL;
        if (!resolve_rela_value(ctx, eh->e_machine, rela, &biased_val, &unbiased_val)) {
            continue;
        }

        const uint64_t slot_rva = normalize_to_rva(rela.r_offset);

        if (reb_buf == nullptr) {
            // Step A: Write biased VA directly into live sandbox memory
            if (!find_pt_load_for_rva(eh, slot_rva, sizeof(uint64_t))) {
                continue;
            }
            const uint64_t live_slot = g_target.load_bias + slot_rva;
            if (live_slot >= NEXUS_SANDBOX_BASE &&
                live_slot + sizeof(uint64_t) <= NEXUS_SANDBOX_EXT_LIMIT) {
                kmemcpy(reinterpret_cast<void *>(static_cast<uintptr_t>(live_slot)),
                        &biased_val, sizeof(biased_val));
                ++applied;
            }
        } else {
            // Step C: Un-bias relocated slot inside dumped reb_buf for clean ET_DYN output
            if (slot_rva >= min_rva &&
                (slot_rva - min_rva) + sizeof(uint64_t) <= aligned_span) {
                uint8_t *slot_ptr = reb_buf + (slot_rva - min_rva);
                uint64_t cur_val  = 0ULL;
                kmemcpy(&cur_val, slot_ptr, sizeof(cur_val));
                if (g_target.load_bias != 0ULL &&
                    cur_val >= g_target.load_bias &&
                    cur_val < NEXUS_SANDBOX_EXT_LIMIT) {
                    cur_val -= g_target.load_bias;
                } else if (cur_val == 0ULL) {
                    cur_val = unbiased_val;
                }
                kmemcpy(slot_ptr, &cur_val, sizeof(cur_val));
                ++applied;
            }
        }
    }

    return applied;
}

bool is_valid_exec_init_target(const elf64_ehdr_t *eh, uint64_t raw_fn_ptr, uint64_t *out_live_va) {
    if (!eh || raw_fn_ptr == 0ULL || raw_fn_ptr == ~0ULL) {
        return false;
    }

    uint64_t live_va = raw_fn_ptr;
    if (g_target.load_bias != 0ULL && live_va < g_target.load_bias) {
        live_va += g_target.load_bias;
    }
    if (live_va < NEXUS_SANDBOX_BASE || live_va >= NEXUS_SANDBOX_EXT_LIMIT) {
        return false;
    }

    const uint64_t      fn_rva = live_va - g_target.load_bias;
    const elf64_phdr_t *ph     = find_pt_load_for_rva(eh, fn_rva, 1);
    if (!ph || (ph->p_flags & kPfX) == 0U) {
        return false;
    }

    const uint8_t first_byte =
        *reinterpret_cast<const volatile uint8_t *>(static_cast<uintptr_t>(live_va));
    if (first_byte == 0x00U || first_byte == 0xFFU || first_byte == 0xCCU) {
        return false;
    }

    if (out_live_va) {
        *out_live_va = live_va;
    }
    return true;
}

// ABI-clean guarded Ring-0 invocation for freestanding -mno-red-zone -mno-sse constructors:
// passes (argc=0, argv=NULL, envp=NULL) in (rdi, rsi, rdx), aligns RSP to 16 bytes,
// and preserves/restores frame & callee-saved registers.
void invoke_x86_64_init_constructor(uint64_t fn_live_va) {
    uint64_t target = fn_live_va;
    __asm__ volatile(
        "pushq %%rbp\n\t"
        "movq  %%rsp, %%rbp\n\t"
        "andq  $-16, %%rsp\n\t"
        "xorl  %%edi, %%edi\n\t"
        "xorl  %%esi, %%esi\n\t"
        "xorl  %%edx, %%edx\n\t"
        "callq *%%rax\n\t"
        "movq  %%rbp, %%rsp\n\t"
        "popq  %%rbp\n\t"
        : "+a"(target)
        :
        : "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "cc", "memory");
}

void add_shdr_cand(sofix_work_ctx_t *ctx,
                   const char *name,
                   uint32_t sh_type,
                   uint64_t sh_flags,
                   uint64_t rva,
                   uint64_t min_rva,
                   uint64_t size,
                   sh_link_kind_t link_kind,
                   uint32_t sh_info,
                   uint64_t align,
                   uint64_t entsize) {
    if (!ctx || size == 0ULL || rva < min_rva || ctx->cand_count >= kMaxSynthShdrs - 2U) {
        return;
    }
    shdr_cand_t *c  = &ctx->cands[ctx->cand_count++];
    kmemset(c, 0, sizeof(*c));
    copy_str_safe(c->name, sizeof(c->name), name);
    c->sh_type      = sh_type;
    c->sh_flags     = sh_flags;
    c->sh_addr      = rva;
    c->sh_offset    = rva - min_rva;
    c->sh_size      = size;
    c->sh_info      = sh_info;
    c->sh_addralign = align;
    c->sh_entsize   = entsize;
    c->link_kind    = link_kind;
}

uint32_t append_shstrtab_name(sofix_work_ctx_t *ctx, const char *name) {
    if (!ctx || !name || name[0] == '\0') {
        return 0U;
    }
    const size_t nlen = kstrlen(name);
    if (ctx->shstrtab_len + nlen + 1U > sizeof(ctx->shstrtab)) {
        return 0U;
    }
    const uint32_t off = static_cast<uint32_t>(ctx->shstrtab_len);
    kmemcpy(ctx->shstrtab + ctx->shstrtab_len, name, nlen + 1U);
    ctx->shstrtab_len += nlen + 1U;
    return off;
}

size_t synthesize_rebuilt_shdrs(sofix_work_ctx_t *ctx,
                                const elf64_ehdr_t *orig_eh,
                                uint8_t *reb_buf,
                                uint64_t min_rva,
                                uint64_t aligned_span) {
    ctx->cand_count = 0U;

    // 1) Dynamic hash, symbol, string & relocation metadata tables from PT_DYNAMIC
    if (ctx->has_dt_gnu_hash && ctx->dt_gnu_hash_sz > 0ULL &&
        (ctx->dt_gnu_hash_rva - min_rva) + ctx->dt_gnu_hash_sz <= aligned_span) {
        uint64_t gsz = ctx->dt_gnu_hash_sz;
        if (ctx->has_dt_symtab && ctx->dt_symtab_rva > ctx->dt_gnu_hash_rva &&
            ctx->dt_symtab_rva - ctx->dt_gnu_hash_rva >= gsz &&
            (ctx->dt_symtab_rva - ctx->dt_gnu_hash_rva) - gsz < 8ULL) {
            gsz = ctx->dt_symtab_rva - ctx->dt_gnu_hash_rva;
        }
        add_shdr_cand(ctx, ".gnu.hash", kShtGnuHash, kShfAlloc,
                      ctx->dt_gnu_hash_rva, min_rva, gsz,
                      SH_LINK_DYNSYM, 0U, 8ULL, 0ULL);
    }

    if (ctx->has_dt_hash && ctx->dt_hash_sz > 0ULL &&
        (ctx->dt_hash_rva - min_rva) + ctx->dt_hash_sz <= aligned_span) {
        add_shdr_cand(ctx, ".hash", kShtHash, kShfAlloc,
                      ctx->dt_hash_rva, min_rva, ctx->dt_hash_sz,
                      SH_LINK_DYNSYM, 0U, 8ULL, 4ULL);
    }

    if (ctx->has_dt_symtab && ctx->dynsym_total_count > 0U) {
        const uint64_t dsym_sz = (uint64_t)ctx->dynsym_total_count * ctx->dt_syment;
        if ((ctx->dt_symtab_rva - min_rva) + dsym_sz <= aligned_span) {
            const uint32_t info = (ctx->dynsym_first_global < ctx->dynsym_total_count)
                                      ? ctx->dynsym_first_global
                                      : 1U;
            add_shdr_cand(ctx, ".dynsym", kShtDynsym, kShfAlloc,
                          ctx->dt_symtab_rva, min_rva, dsym_sz,
                          SH_LINK_DYNSTR, info, 8ULL, 24ULL);
        }
    }

    if (ctx->has_dt_strtab && ctx->dt_strsz > 0ULL &&
        (ctx->dt_strtab_rva - min_rva) + ctx->dt_strsz <= aligned_span) {
        add_shdr_cand(ctx, ".dynstr", kShtStrtab, kShfAlloc,
                      ctx->dt_strtab_rva, min_rva, ctx->dt_strsz,
                      SH_LINK_NONE, 0U, 1ULL, 0ULL);
    }

    if (ctx->has_dt_rela && ctx->dt_relasz > 0ULL &&
        (ctx->dt_rela_rva - min_rva) + ctx->dt_relasz <= aligned_span) {
        add_shdr_cand(ctx, ".rela.dyn", kShtRela, kShfAlloc,
                      ctx->dt_rela_rva, min_rva, ctx->dt_relasz,
                      SH_LINK_DYNSYM, 0U, 8ULL, 24ULL);
    }

    if (ctx->has_dt_jmprel && ctx->dt_pltrelsz > 0ULL &&
        (!ctx->has_dt_rela || ctx->dt_jmprel_rva != ctx->dt_rela_rva) &&
        (ctx->dt_jmprel_rva - min_rva) + ctx->dt_pltrelsz <= aligned_span) {
        add_shdr_cand(ctx, ".rela.plt", kShtRela, kShfAlloc,
                      ctx->dt_jmprel_rva, min_rva, ctx->dt_pltrelsz,
                      SH_LINK_DYNSYM, 0U, 8ULL, 24ULL);
    }

    // Count dedicated read-only non-exec PT_LOAD segments (excluding offset 0 header segment)
    uint32_t dedicated_ro_loads = 0U;
    for (uint16_t i = 0; i < orig_eh->e_phnum; ++i) {
        const elf64_phdr_t *ph = get_raw_phdr(orig_eh, i);
        if (!ph) break;
        if (ph->p_type == kPtLoad && ph->p_memsz > 0ULL &&
            (ph->p_flags & (kPfX | kPfW)) == 0U && ph->p_vaddr > min_rva) {
            ++dedicated_ro_loads;
        }
    }

    // 2) Walk PT_LOAD segments for .text, .rodata, .eh_frame_hdr/.eh_frame, .init_array, .dynamic, .data
    uint32_t text_cnt   = 0U;
    uint32_t rodata_cnt = 0U;
    uint32_t data_cnt   = 0U;
    bool     emitted_eh = false;
    bool     emitted_ia = false;
    bool     emitted_fa = false;
    bool     emitted_dy = false;

    for (uint16_t i = 0; i < orig_eh->e_phnum; ++i) {
        const elf64_phdr_t *ph = get_raw_phdr(orig_eh, i);
        if (!ph) break;
        if (ph->p_type != kPtLoad || ph->p_memsz == 0ULL) {
            continue;
        }

        const uint64_t seg_start = ph->p_vaddr;
        const uint64_t seg_end   = ph->p_vaddr + ph->p_memsz;

        // Executable PT_LOAD -> .text
        if ((ph->p_flags & kPfX) != 0U) {
            const uint64_t code_start = compute_exec_seg_code_start(ctx, orig_eh, ph);
            uint64_t       code_end   = seg_end;

            // If PT_GNU_EH_FRAME sits at the tail of an executable PT_LOAD after all functions, split cleanly
            bool split_tail_eh = false;
            if (ctx->has_eh_frame_hdr && !emitted_eh &&
                ctx->eh_frame_hdr_rva > code_start &&
                ctx->eh_frame_hdr_rva + ctx->eh_frame_hdr_sz <= seg_end) {
                uint64_t max_fn_end = code_start;
                for (uint32_t s = 1U; s < ctx->dynsym_total_count; ++s) {
                    elf64_sym_t sym;
                    if (!read_dynsym_entry(ctx, s, &sym)) break;
                    if ((sym.st_info & 0x0FU) == kSttFunc && sym.st_shndx != kShnUndef &&
                        sym.st_value >= code_start && sym.st_value < seg_end) {
                        const uint64_t fe = sym.st_value + (sym.st_size ? sym.st_size : 4ULL);
                        if (fe > max_fn_end) max_fn_end = fe;
                    }
                }
                if (ctx->eh_frame_hdr_rva >= max_fn_end) {
                    code_end      = ctx->eh_frame_hdr_rva;
                    split_tail_eh = true;
                }
            }

            char tname[24];
            if (text_cnt == 0U) {
                copy_str_safe(tname, sizeof(tname), ".text");
            } else {
                ksnprintf(tname, sizeof(tname), ".text.%u", (unsigned)text_cnt);
            }
            ++text_cnt;
            add_shdr_cand(ctx, tname, kShtProgbits, kShfAlloc | kShfExecInstr,
                          code_start, min_rva, code_end - code_start,
                          SH_LINK_NONE, 0U, 16ULL, 0ULL);

            if (split_tail_eh) {
                emitted_eh = true;
                add_shdr_cand(ctx, ".eh_frame_hdr", kShtProgbits, kShfAlloc,
                              ctx->eh_frame_hdr_rva, min_rva, ctx->eh_frame_hdr_sz,
                              SH_LINK_NONE, 0U, 4ULL, 0ULL);
                const uint64_t hdr_end  = ctx->eh_frame_hdr_rva + ctx->eh_frame_hdr_sz;
                const uint64_t eh_start = (hdr_end + 7ULL) & ~7ULL;
                if (eh_start < seg_end) {
                    add_shdr_cand(ctx, ".eh_frame", kShtProgbits, kShfAlloc,
                                  eh_start, min_rva, seg_end - eh_start,
                                  SH_LINK_NONE, 0U, 8ULL, 0ULL);
                }
            }
            continue;
        }

        // Read-Only non-exec PT_LOAD -> .rodata (+ .eh_frame_hdr / .eh_frame)
        if ((ph->p_flags & kPfW) == 0U) {
            uint64_t ro_start = seg_start;
            if (seg_start == min_rva) {
                if (dedicated_ro_loads > 0U) {
                    continue;
                }
                // Single read-only PT_LOAD at 0x0: place .rodata after ELF headers & dynamic tables
                const uint64_t ph_end =
                    orig_eh->e_phoff + (uint64_t)orig_eh->e_phnum * (uint64_t)orig_eh->e_phentsize;
                if (min_rva + ph_end > ro_start) ro_start = min_rva + ph_end;
                for (size_t c = 0; c < ctx->cand_count; ++c) {
                    if (ctx->cands[c].sh_addr >= seg_start && ctx->cands[c].sh_addr < seg_end) {
                        const uint64_t ce = ctx->cands[c].sh_addr + ctx->cands[c].sh_size;
                        if (ce > ro_start) ro_start = ce;
                    }
                }
                ro_start = (ro_start + 7ULL) & ~7ULL;
                if (ro_start >= seg_end) {
                    continue;
                }
            }

            if (ctx->has_eh_frame_hdr && !emitted_eh &&
                ctx->eh_frame_hdr_rva >= ro_start &&
                ctx->eh_frame_hdr_rva + ctx->eh_frame_hdr_sz <= seg_end) {
                if (ctx->eh_frame_hdr_rva > ro_start) {
                    char rname[24];
                    if (rodata_cnt == 0U) {
                        copy_str_safe(rname, sizeof(rname), ".rodata");
                    } else {
                        ksnprintf(rname, sizeof(rname), ".rodata.%u", (unsigned)rodata_cnt);
                    }
                    ++rodata_cnt;
                    add_shdr_cand(ctx, rname, kShtProgbits, kShfAlloc,
                                  ro_start, min_rva, ctx->eh_frame_hdr_rva - ro_start,
                                  SH_LINK_NONE, 0U, 16ULL, 0ULL);
                }

                emitted_eh = true;
                add_shdr_cand(ctx, ".eh_frame_hdr", kShtProgbits, kShfAlloc,
                              ctx->eh_frame_hdr_rva, min_rva, ctx->eh_frame_hdr_sz,
                              SH_LINK_NONE, 0U, 4ULL, 0ULL);

                const uint64_t hdr_end  = ctx->eh_frame_hdr_rva + ctx->eh_frame_hdr_sz;
                uint64_t       eh_start = (hdr_end + 7ULL) & ~7ULL;
                if ((ctx->eh_frame_hdr_rva - min_rva) + 8ULL <= aligned_span) {
                    const uint8_t *hdr_p = reb_buf + (ctx->eh_frame_hdr_rva - min_rva);
                    if (hdr_p[0] == 1U && hdr_p[1] == 0x1BU) {
                        int32_t rel32 = 0;
                        kmemcpy(&rel32, hdr_p + 4, sizeof(rel32));
                        const uint64_t cand_eh =
                            (uint64_t)((int64_t)(ctx->eh_frame_hdr_rva + 4ULL) + (int64_t)rel32);
                        if (cand_eh >= hdr_end && cand_eh < seg_end) {
                            eh_start = cand_eh;
                        }
                    }
                }
                if (eh_start < seg_end) {
                    add_shdr_cand(ctx, ".eh_frame", kShtProgbits, kShfAlloc,
                                  eh_start, min_rva, seg_end - eh_start,
                                  SH_LINK_NONE, 0U, 8ULL, 0ULL);
                }
            } else {
                char rname[24];
                if (rodata_cnt == 0U) {
                    copy_str_safe(rname, sizeof(rname), ".rodata");
                } else {
                    ksnprintf(rname, sizeof(rname), ".rodata.%u", (unsigned)rodata_cnt);
                }
                ++rodata_cnt;
                add_shdr_cand(ctx, rname, kShtProgbits, kShfAlloc,
                              ro_start, min_rva, seg_end - ro_start,
                              SH_LINK_NONE, 0U, 16ULL, 0ULL);
            }
            continue;
        }

        // Writable PT_LOAD -> .init_array, .fini_array, .dynamic, .data
        uint64_t data_after = seg_start;
        uint64_t min_meta   = seg_end;

        if (ctx->has_dt_init_array && !emitted_ia && ctx->dt_init_arraysz > 0ULL &&
            ctx->dt_init_array_rva >= seg_start &&
            ctx->dt_init_array_rva + ctx->dt_init_arraysz <= seg_end) {
            emitted_ia = true;
            add_shdr_cand(ctx, ".init_array", kShtInitArray, kShfAlloc | kShfWrite,
                          ctx->dt_init_array_rva, min_rva, ctx->dt_init_arraysz,
                          SH_LINK_NONE, 0U, 8ULL, 8ULL);
            if (ctx->dt_init_array_rva < min_meta) min_meta = ctx->dt_init_array_rva;
            const uint64_t ia_end = ctx->dt_init_array_rva + ctx->dt_init_arraysz;
            if (ia_end > data_after) data_after = ia_end;
        }

        if (ctx->has_dt_fini_array && !emitted_fa && ctx->dt_fini_arraysz > 0ULL &&
            ctx->dt_fini_array_rva >= seg_start &&
            ctx->dt_fini_array_rva + ctx->dt_fini_arraysz <= seg_end) {
            emitted_fa = true;
            add_shdr_cand(ctx, ".fini_array", kShtFiniArray, kShfAlloc | kShfWrite,
                          ctx->dt_fini_array_rva, min_rva, ctx->dt_fini_arraysz,
                          SH_LINK_NONE, 0U, 8ULL, 8ULL);
            if (ctx->dt_fini_array_rva < min_meta) min_meta = ctx->dt_fini_array_rva;
            const uint64_t fa_end = ctx->dt_fini_array_rva + ctx->dt_fini_arraysz;
            if (fa_end > data_after) data_after = fa_end;
        }

        if (ctx->rep.has_pt_dynamic && !emitted_dy && ctx->dyn_ph_memsz > 0ULL &&
            ctx->dyn_ph_rva >= seg_start &&
            ctx->dyn_ph_rva + ctx->dyn_ph_memsz <= seg_end) {
            emitted_dy = true;
            add_shdr_cand(ctx, ".dynamic", kShtDynamic, kShfAlloc | kShfWrite,
                          ctx->dyn_ph_rva, min_rva, ctx->dyn_ph_memsz,
                          SH_LINK_DYNSTR, 0U, 8ULL, 16ULL);
            if (ctx->dyn_ph_rva < min_meta) min_meta = ctx->dyn_ph_rva;
            const uint64_t dy_end = ctx->dyn_ph_rva + ctx->dyn_ph_memsz;
            if (dy_end > data_after) data_after = dy_end;
        }

        if (min_meta > seg_start && min_meta < seg_end) {
            add_shdr_cand(ctx, ".data.rel.ro", kShtProgbits, kShfAlloc | kShfWrite,
                          seg_start, min_rva, min_meta - seg_start,
                          SH_LINK_NONE, 0U, 8ULL, 0ULL);
        }

        if (data_after < seg_end) {
            char dname[24];
            if (data_cnt == 0U) {
                copy_str_safe(dname, sizeof(dname), ".data");
            } else {
                ksnprintf(dname, sizeof(dname), ".data.%u", (unsigned)data_cnt);
            }
            ++data_cnt;
            add_shdr_cand(ctx, dname, kShtProgbits, kShfAlloc | kShfWrite,
                          data_after, min_rva, seg_end - data_after,
                          SH_LINK_NONE, 0U, 8ULL, 0ULL);
        }
    }

    // 3) Insertion-sort synthesized allocatable sections by sh_addr ascending
    for (size_t i = 1; i < ctx->cand_count; ++i) {
        const shdr_cand_t key = ctx->cands[i];
        size_t            j   = i;
        while (j > 0 && key.sh_addr < ctx->cands[j - 1].sh_addr) {
            ctx->cands[j] = ctx->cands[j - 1];
            --j;
        }
        ctx->cands[j] = key;
    }

    // Locate final post-sort section indices of .dynsym and .dynstr (+1 for SHT_NULL at [0])
    uint32_t idx_dynsym = 0U;
    uint32_t idx_dynstr = 0U;
    for (size_t i = 0; i < ctx->cand_count; ++i) {
        if (ctx->cands[i].sh_type == kShtDynsym && idx_dynsym == 0U) {
            idx_dynsym = static_cast<uint32_t>(i + 1U);
        } else if (ctx->cands[i].sh_type == kShtStrtab && idx_dynstr == 0U) {
            idx_dynstr = static_cast<uint32_t>(i + 1U);
        }
    }

    // 4) Build .shstrtab right at reb_buf + aligned_span, then 8-byte-aligned Elf64_Shdr array
    kmemset(ctx->shstrtab, 0, sizeof(ctx->shstrtab));
    ctx->shstrtab[0]  = '\0';
    ctx->shstrtab_len = 1U;

    const size_t   total_shdrs   = 1U + ctx->cand_count + 1U; // [0]=NULL + cands + .shstrtab
    const uint32_t shstrtab_idx  = static_cast<uint32_t>(total_shdrs - 1U);
    uint32_t       cand_name_off[kMaxSynthShdrs];
    kmemset(cand_name_off, 0, sizeof(cand_name_off));

    for (size_t i = 0; i < ctx->cand_count; ++i) {
        cand_name_off[i] = append_shstrtab_name(ctx, ctx->cands[i].name);
    }
    const uint32_t shstr_name_off = append_shstrtab_name(ctx, ".shstrtab");

    const uint64_t shstrtab_file_off = aligned_span;
    kmemcpy(reb_buf + shstrtab_file_off, ctx->shstrtab, ctx->shstrtab_len);

    const uint64_t shdr_table_off =
        (shstrtab_file_off + (uint64_t)ctx->shstrtab_len + 7ULL) & ~7ULL;
    elf64_shdr_t *out_shdrs = reinterpret_cast<elf64_shdr_t *>(reb_buf + shdr_table_off);
    kmemset(out_shdrs, 0, total_shdrs * sizeof(elf64_shdr_t));

    // [1 .. cand_count]: sorted allocatable sections
    for (size_t i = 0; i < ctx->cand_count; ++i) {
        const shdr_cand_t &src = ctx->cands[i];
        elf64_shdr_t      &dst = out_shdrs[i + 1U];
        dst.sh_name            = cand_name_off[i];
        dst.sh_type            = src.sh_type;
        dst.sh_flags           = src.sh_flags;
        dst.sh_addr            = src.sh_addr;
        dst.sh_offset          = src.sh_offset;
        dst.sh_size            = src.sh_size;
        dst.sh_info            = src.sh_info;
        dst.sh_addralign       = src.sh_addralign;
        dst.sh_entsize         = src.sh_entsize;

        if (src.link_kind == SH_LINK_DYNSTR) {
            dst.sh_link = idx_dynstr;
        } else if (src.link_kind == SH_LINK_DYNSYM) {
            dst.sh_link = idx_dynsym;
        } else {
            dst.sh_link = 0U;
        }
    }

    // [shstrtab_idx]: .shstrtab
    elf64_shdr_t &shstr_out = out_shdrs[shstrtab_idx];
    shstr_out.sh_name       = shstr_name_off;
    shstr_out.sh_type       = kShtStrtab;
    shstr_out.sh_flags      = 0ULL;
    shstr_out.sh_addr       = 0ULL;
    shstr_out.sh_offset     = shstrtab_file_off;
    shstr_out.sh_size       = static_cast<uint64_t>(ctx->shstrtab_len);
    shstr_out.sh_link       = 0U;
    shstr_out.sh_info       = 0U;
    shstr_out.sh_addralign  = 1ULL;
    shstr_out.sh_entsize    = 0ULL;

    // Patch Elf64_Ehdr section table metadata inside reb_buf
    elf64_ehdr_t *reb_eh = reinterpret_cast<elf64_ehdr_t *>(reb_buf);
    reb_eh->e_shoff      = shdr_table_off;
    reb_eh->e_shentsize  = static_cast<uint16_t>(sizeof(elf64_shdr_t));
    reb_eh->e_shnum      = static_cast<uint16_t>(total_shdrs);
    reb_eh->e_shstrndx   = static_cast<uint16_t>(shstrtab_idx);

    ctx->rep.rebuilt_shnum = static_cast<uint32_t>(total_shdrs);
    return static_cast<size_t>(shdr_table_off + (uint64_t)total_shdrs * sizeof(elf64_shdr_t));
}

const char *elf_machine_label(uint16_t em) {
    if (em == kEmX86_64)  return "x86_64 (EM_X86_64=62)";
    if (em == kEmAarch64) return "ARM64 (EM_AARCH64=183)";
    if (em == kEmRiscv)   return "RISC-V64 (EM_RISCV=243)";
    return "ELF64";
}

} // namespace

// ============================================================================
// Public C API Implementation (include/so_rebuilder.h)
// ============================================================================

EXTERN_C_BEGIN

bool sofix_populate_dynamic_fallback(sofix_report_t *out_rep) {
    if (out_rep) {
        kmemset(out_rep, 0, sizeof(*out_rep));
    }

    const elf64_ehdr_t *eh = get_raw_ehdr();
    if (!eh) {
        return false;
    }

    // Clear stale last-unpack cache when loading a fresh corrupted image
    if (detect_shdr_corrupted(eh, g_target.raw_size)) {
        g_last_sofix.valid = false;
    }

    sofix_work_ctx_t *ctx =
        static_cast<sofix_work_ctx_t *>(enterprise_zalloc(sizeof(sofix_work_ctx_t)));
    if (!ctx) {
        return false;
    }

    if (!parse_target_dynamic_ctx(ctx)) {
        enterprise_free(ctx);
        return false;
    }

    const bool need_synth_sections =
        (ctx->rep.shdr_corrupted || g_target.section_count == 0);
    if (need_synth_sections) {
        synthesize_fallback_target_sections(ctx, eh);
    }

    if (ctx->rep.has_pt_dynamic) {
        populate_dynsym_into_target_and_scale(ctx, eh);
    }

    if (out_rep) {
        *out_rep = ctx->rep;
    }

    const bool activated = (need_synth_sections || ctx->rep.has_pt_dynamic);
    enterprise_free(ctx);
    return activated;
}

bool sofix_inspect_target(sofix_report_t *out_rep) {
    if (out_rep) {
        kmemset(out_rep, 0, sizeof(*out_rep));
    }

    if (!get_raw_ehdr()) {
        return false;
    }

    sofix_work_ctx_t *ctx =
        static_cast<sofix_work_ctx_t *>(enterprise_zalloc(sizeof(sofix_work_ctx_t)));
    if (!ctx) {
        return false;
    }

    const bool ok = parse_target_dynamic_ctx(ctx);
    if (ok && out_rep) {
        *out_rep = ctx->rep;
    }

    enterprise_free(ctx);
    return ok;
}

void sofix_print_status(void) {
    const elf64_ehdr_t *eh = get_raw_ehdr();
    if (!eh) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[SOFIXER] No active ELF64 target loaded.\n");
        return;
    }

    sofix_work_ctx_t *ctx =
        static_cast<sofix_work_ctx_t *>(enterprise_zalloc(sizeof(sofix_work_ctx_t)));
    if (!ctx) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[SOFIXER] Enterprise arena allocation failed.\n");
        return;
    }

    if (!parse_target_dynamic_ctx(ctx)) {
        enterprise_free(ctx);
        return;
    }

    kprintf_color(COLOR_NEON_CYAN, "\x1b[96m",
                  "\n=== [SOFIXER] ELF64 Shared-Object & PT_DYNAMIC Forensics ===\n");
    kprintf("  Target Binary  : %s (%llu bytes)\n",
            g_target.filepath,
            (unsigned long long)g_target.raw_size);
    kprintf("  ELF Type / Arch: %s | %s | Load Bias: 0x%08llx\n",
            ctx->rep.is_shared_so ? "ET_DYN (.so / PIE)"
                                  : ((eh->e_type == kEtExec) ? "ET_EXEC" : "ET_REL"),
            elf_machine_label(eh->e_machine),
            (unsigned long long)g_target.load_bias);
    kprintf("  DT_SONAME      : %s\n",
            ctx->rep.soname[0] ? ctx->rep.soname : "(none)");

    if (ctx->rep.shdr_corrupted) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "  Shdr Health    : CORRUPTED SHDR (e_shoff=0x%llx, e_shnum=%u, e_shentsize=%u, e_shstrndx=0x%x)\n",
                      (unsigned long long)ctx->rep.orig_e_shoff,
                      (unsigned)ctx->rep.orig_e_shnum,
                      (unsigned)ctx->orig_e_shentsize,
                      (unsigned)ctx->orig_e_shstrndx);
    } else {
        kprintf_color(COLOR_NEON_GREEN, "\x1b[92m",
                      "  Shdr Health    : HEALTHY SHDR (e_shoff=0x%llx, e_shnum=%u, e_shentsize=%u, e_shstrndx=%u)\n",
                      (unsigned long long)ctx->rep.orig_e_shoff,
                      (unsigned)ctx->rep.orig_e_shnum,
                      (unsigned)ctx->orig_e_shentsize,
                      (unsigned)ctx->orig_e_shstrndx);
    }

    kprintf("  PT_LOAD Segs   : %u segment(s) | VMA Span: 0x%llx .. 0x%llx\n",
            (unsigned)ctx->rep.pt_load_count,
            (unsigned long long)ctx->min_load_rva,
            (unsigned long long)ctx->max_load_rva);
    for (uint16_t i = 0; i < eh->e_phnum; ++i) {
        const elf64_phdr_t *ph = get_raw_phdr(eh, i);
        if (!ph) break;
        if (ph->p_type != kPtLoad) continue;
        kprintf("    [LOAD #%02u] rva=0x%06llx -> va=0x%08llx | off=0x%06llx | filesz=0x%05llx memsz=0x%05llx | %c%c%c\n",
                (unsigned)i,
                (unsigned long long)ph->p_vaddr,
                (unsigned long long)(g_target.load_bias + ph->p_vaddr),
                (unsigned long long)ph->p_offset,
                (unsigned long long)ph->p_filesz,
                (unsigned long long)ph->p_memsz,
                (ph->p_flags & kPfR) ? 'R' : '-',
                (ph->p_flags & kPfW) ? 'W' : '-',
                (ph->p_flags & kPfX) ? 'X' : '-');
    }

    if (ctx->rep.has_pt_dynamic) {
        kprintf("  PT_DYNAMIC     : rva=0x%llx (off=0x%llx, sz=0x%llx) | %u active tag(s)\n",
                (unsigned long long)ctx->dyn_ph_rva,
                (unsigned long long)ctx->dyn_ph_off,
                (unsigned long long)ctx->dyn_ph_memsz,
                (unsigned)ctx->rep.dyn_tag_count);
        kprintf("    SYMTAB=0x%llx (%u total, %u defined) | STRTAB=0x%llx (sz=%llu) | GNU_HASH=0x%llx | HASH=0x%llx\n",
                (unsigned long long)ctx->dt_symtab_rva,
                (unsigned)ctx->dynsym_total_count,
                (unsigned)ctx->rep.dynsym_recovered,
                (unsigned long long)ctx->dt_strtab_rva,
                (unsigned long long)ctx->dt_strsz,
                (unsigned long long)ctx->dt_gnu_hash_rva,
                (unsigned long long)ctx->dt_hash_rva);
        kprintf("    RELA=0x%llx (%llu B) | JMPREL=0x%llx (%llu B) | PLTGOT=0x%llx | EH_FRAME_HDR=0x%llx\n",
                (unsigned long long)ctx->dt_rela_rva,
                (unsigned long long)ctx->dt_relasz,
                (unsigned long long)ctx->dt_jmprel_rva,
                (unsigned long long)ctx->dt_pltrelsz,
                (unsigned long long)ctx->dt_pltgot_rva,
                (unsigned long long)ctx->eh_frame_hdr_rva);
    } else {
        kprintf_color(COLOR_NEON_AMBER, "\x1b[93m",
                      "  PT_DYNAMIC     : Not present (statically linked image)\n");
    }

    if (ctx->rep.has_init_unpacker) {
        kprintf_color(COLOR_NEON_AMBER, "\x1b[93m",
                      "  Init Unpackers : DT_INIT=0x%llx | DT_INIT_ARRAY=0x%llx (%u ctor(s)) | Unpacked=%s\n",
                      (unsigned long long)ctx->rep.dt_init_vaddr,
                      (unsigned long long)ctx->rep.dt_init_array_vaddr,
                      (unsigned)ctx->rep.dt_init_array_count,
                      ctx->rep.unpack_executed ? "YES" : "PENDING");
        for (uint32_t k = 0; k < ctx->rep.dt_init_array_count && k < 8U; ++k) {
            uint64_t slot_val = 0ULL;
            if (vma_to_live_or_raw(ctx->dt_init_array_rva + (uint64_t)k * 8ULL,
                                   &slot_val, sizeof(slot_val))) {
                // If unrelocated 0 on disk, check DT_RELA addend targeting this .init_array slot
                if (slot_val == 0ULL && ctx->has_dt_rela) {
                    const uint64_t target_rva = ctx->dt_init_array_rva + (uint64_t)k * 8ULL;
                    const uint64_t n_rela     = ctx->dt_relasz / ctx->dt_relaent;
                    for (uint64_t r = 0; r < n_rela && r < 256ULL; ++r) {
                        elf64_rela_t rela;
                        if (!vma_to_live_or_raw(ctx->dt_rela_rva + r * ctx->dt_relaent,
                                                &rela, sizeof(rela))) {
                            break;
                        }
                        if (normalize_to_rva(rela.r_offset) == target_rva) {
                            slot_val = static_cast<uint64_t>(rela.r_addend);
                            break;
                        }
                    }
                }
                const uint64_t ctor_rva = normalize_to_rva(slot_val);
                kprintf("    [.init_array[%u]] ctor_va=0x%08llx (rva=0x%06llx)\n",
                        (unsigned)k,
                        (unsigned long long)(ctor_rva ? (g_target.load_bias + ctor_rva) : 0ULL),
                        (unsigned long long)ctor_rva);
            }
        }
    } else {
        kprintf("  Init Unpackers : None (no DT_INIT / DT_INIT_ARRAY constructors)\n");
    }

    if (ctx->dynsym_total_count > 1U) {
        kprintf("  .dynsym Exports: %u recovered defined symbol(s):\n",
                (unsigned)ctx->rep.dynsym_recovered);
        uint32_t shown = 0U;
        for (uint32_t s = 1U; s < ctx->dynsym_total_count && shown < 16U; ++s) {
            elf64_sym_t sym;
            if (!read_dynsym_entry(ctx, s, &sym)) break;
            if (sym.st_shndx == kShnUndef || sym.st_value == 0ULL) continue;
            const uint8_t st_type = sym.st_info & 0x0FU;
            if (st_type == kSttSection || st_type == kSttFile) continue;
            if (!read_dynstr_string(ctx, sym.st_name, ctx->sym_name_buf, sizeof(ctx->sym_name_buf))) {
                continue;
            }
            if (ctx->sym_name_buf[0] == '\0' || ctx->sym_name_buf[0] == '$') continue;
            const uint64_t rva = normalize_to_rva(sym.st_value);
            kprintf("    [#%02u] va=0x%08llx (rva=0x%05llx, sz=%3llu) %-4s %s\n",
                    (unsigned)s,
                    (unsigned long long)(g_target.load_bias + rva),
                    (unsigned long long)rva,
                    (unsigned long long)sym.st_size,
                    (st_type == kSttFunc) ? "FUNC" : ((st_type == kSttObject) ? "OBJ" : "SYM"),
                    ctx->sym_name_buf);
            ++shown;
        }
    }

    enterprise_free(ctx);
}

bool sofix_unpack_and_rebuild(const char *out_path, bool auto_reload, sofix_report_t *out_rep) {
    if (out_rep) {
        kmemset(out_rep, 0, sizeof(*out_rep));
    }

    const elf64_ehdr_t *eh = get_raw_ehdr();
    if (!eh) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[SOFIXER] Cannot rebuild: active target is not a valid 64-bit ELF.\n");
        return false;
    }

    sofix_work_ctx_t *ctx =
        static_cast<sofix_work_ctx_t *>(enterprise_zalloc(sizeof(sofix_work_ctx_t)));
    if (!ctx) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[SOFIXER] Out of Enterprise Arena memory allocating work context.\n");
        return false;
    }

    if (!parse_target_dynamic_ctx(ctx) || !ctx->has_pt_load ||
        ctx->max_load_rva <= ctx->min_load_rva ||
        (ctx->max_load_rva - ctx->min_load_rva) > kMaxRebuildVmaSpan) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[SOFIXER] Invalid PT_LOAD VMA span for SoFixer reconstruction.\n");
        enterprise_free(ctx);
        return false;
    }

    // ------------------------------------------------------------------------
    // Step A: Apply Dynamic Base Relocations in Live Sandbox Memory
    // ------------------------------------------------------------------------
    uint32_t relocs_applied = 0U;
    if (ctx->has_dt_rela && ctx->dt_relasz > 0ULL) {
        relocs_applied += apply_or_unbias_rela_table(
            ctx, eh, ctx->dt_rela_rva, ctx->dt_relasz, ctx->dt_relaent,
            0ULL, 0ULL, nullptr, 0ULL, 0ULL);
    }
    if (ctx->has_dt_jmprel && ctx->dt_pltrelsz > 0ULL &&
        (ctx->dt_pltrel == 0ULL || ctx->dt_pltrel == kDtRela)) {
        const uint64_t skip_s = ctx->has_dt_rela ? ctx->dt_rela_rva : 0ULL;
        const uint64_t skip_e = ctx->has_dt_rela ? (ctx->dt_rela_rva + ctx->dt_relasz) : 0ULL;
        relocs_applied += apply_or_unbias_rela_table(
            ctx, eh, ctx->dt_jmprel_rva, ctx->dt_pltrelsz, sizeof(elf64_rela_t),
            skip_s, skip_e, nullptr, 0ULL, 0ULL);
    }
    ctx->rep.relocs_applied = relocs_applied;

    // ------------------------------------------------------------------------
    // Step B: Zero-Hook Constructor Unpacking (DT_INIT & DT_INIT_ARRAY)
    // ------------------------------------------------------------------------
    uint32_t init_executed = 0U;
    if (eh->e_machine == kEmX86_64 && ctx->rep.has_init_unpacker) {
        // Disarm any 0xCC SW breakpoints so self-decrypting .text never XORs 0xCC or traps
        sandbox_clear_all_sw_bps();

        const bool prev_nx    = sandbox_get_nx_enforce();
        const bool prev_ring3 = sandbox_get_ring3_mode();
        if (prev_nx) {
            sandbox_set_nx_enforce(false);
        }
        if (prev_ring3) {
            sandbox_set_ring3_mode(false);
        }

        if (ctx->has_dt_init && ctx->dt_init_rva != 0ULL) {
            uint64_t fn_live = 0ULL;
            if (is_valid_exec_init_target(eh, g_target.load_bias + ctx->dt_init_rva, &fn_live)) {
                invoke_x86_64_init_constructor(fn_live);
                ++init_executed;
            }
        }

        if (ctx->has_dt_init_array && ctx->rep.dt_init_array_count > 0U) {
            const uint32_t max_ctors =
                (ctx->rep.dt_init_array_count < 256U) ? ctx->rep.dt_init_array_count : 256U;
            for (uint32_t i = 0; i < max_ctors; ++i) {
                const uint64_t slot_va =
                    g_target.load_bias + ctx->dt_init_array_rva + (uint64_t)i * 8ULL;
                if (slot_va < NEXUS_SANDBOX_BASE ||
                    slot_va + sizeof(uint64_t) > NEXUS_SANDBOX_EXT_LIMIT) {
                    break;
                }
                uint64_t raw_ptr = 0ULL;
                kmemcpy(&raw_ptr,
                        reinterpret_cast<const void *>(static_cast<uintptr_t>(slot_va)),
                        sizeof(raw_ptr));

                uint64_t fn_live = 0ULL;
                if (is_valid_exec_init_target(eh, raw_ptr, &fn_live)) {
                    invoke_x86_64_init_constructor(fn_live);
                    ++init_executed;
                }
            }
        }

        if (prev_ring3) {
            sandbox_set_ring3_mode(true);
        }
        if (prev_nx) {
            sandbox_set_nx_enforce(true);
        }
    }
    ctx->rep.init_funcs_executed = init_executed;
    ctx->rep.unpack_executed     = (init_executed > 0U);

    // ------------------------------------------------------------------------
    // Step C: VMA-to-File Realignment & Memory-to-ELF Flattening (SoFixer Core)
    // ------------------------------------------------------------------------
    const uint64_t min_rva      = ctx->min_load_rva;
    const uint64_t aligned_span = ((ctx->max_load_rva - min_rva) + 15ULL) & ~15ULL;
    const size_t   alloc_bytes  = static_cast<size_t>(aligned_span) +
                                  kMaxShstrtabBytes +
                                  kMaxSynthShdrs * sizeof(elf64_shdr_t) + 64U;

    uint8_t *reb_buf = static_cast<uint8_t *>(enterprise_zalloc(alloc_bytes));
    if (!reb_buf) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[SOFIXER] Out of Enterprise Arena memory allocating %llu B image buffer.\n",
                      (unsigned long long)alloc_bytes);
        enterprise_free(ctx);
        return false;
    }

    // Flatten each unpacked PT_LOAD segment from live memory into reb_buf + (p_vaddr - min_rva)
    for (uint16_t i = 0; i < eh->e_phnum; ++i) {
        const elf64_phdr_t *ph = get_raw_phdr(eh, i);
        if (!ph) break;
        if (ph->p_type != kPtLoad || ph->p_memsz == 0ULL) {
            continue;
        }
        const uint64_t dst_off = ph->p_vaddr - min_rva;
        if (dst_off + ph->p_memsz > aligned_span) {
            continue;
        }

        const uint64_t live_va = g_target.load_bias + ph->p_vaddr;
        if (g_target.loaded && re_read_vmem(live_va, reb_buf + dst_off, (size_t)ph->p_memsz)) {
            continue;
        }
        if (live_va >= NEXUS_SANDBOX_BASE &&
            live_va + ph->p_memsz <= NEXUS_SANDBOX_EXT_LIMIT) {
            kmemcpy(reb_buf + dst_off,
                    reinterpret_cast<const void *>(static_cast<uintptr_t>(live_va)),
                    (size_t)ph->p_memsz);
        } else if (ph->p_offset < g_target.raw_size) {
            uint64_t csz = ph->p_filesz;
            if (csz > ph->p_memsz) csz = ph->p_memsz;
            if (csz > g_target.raw_size - ph->p_offset) {
                csz = g_target.raw_size - ph->p_offset;
            }
            if (csz > 0ULL) {
                kmemcpy(reb_buf + dst_off, g_target.raw_data + ph->p_offset, (size_t)csz);
            }
        }
    }

    // Ensure ELF64 Ehdr + Phdr table at start of reb_buf is intact
    if (reb_buf[0] != kElfMagic0) {
        const uint64_t hdr_end =
            eh->e_phoff + (uint64_t)eh->e_phnum * (uint64_t)eh->e_phentsize;
        const uint64_t csz = (hdr_end <= g_target.raw_size && hdr_end <= aligned_span)
                                 ? hdr_end
                                 : sizeof(elf64_ehdr_t);
        kmemcpy(reb_buf, g_target.raw_data, (size_t)csz);
    }

    // Realign Program Headers inside reb_buf + e_phoff so p_offset == p_vaddr - min_rva
    const elf64_ehdr_t *reb_eh = reinterpret_cast<const elf64_ehdr_t *>(reb_buf);
    for (uint16_t i = 0; i < reb_eh->e_phnum; ++i) {
        const uint64_t ph_off =
            reb_eh->e_phoff + (uint64_t)i * (uint64_t)reb_eh->e_phentsize;
        if (ph_off + sizeof(elf64_phdr_t) > aligned_span) {
            break;
        }
        elf64_phdr_t *rph = reinterpret_cast<elf64_phdr_t *>(reb_buf + ph_off);
        if (rph->p_type == kPtLoad) {
            if (rph->p_memsz > 0ULL && rph->p_vaddr >= min_rva) {
                rph->p_offset = rph->p_vaddr - min_rva;
                rph->p_filesz = rph->p_memsz;
            }
        } else if (rph->p_memsz > 0ULL &&
                   rph->p_vaddr >= min_rva &&
                   (rph->p_vaddr - min_rva) + rph->p_memsz <= aligned_span) {
            rph->p_offset = rph->p_vaddr - min_rva;
            if (rph->p_filesz < rph->p_memsz) {
                rph->p_filesz = rph->p_memsz;
            }
        }
    }

    // Un-bias relocated DT_INIT_ARRAY / GOT pointers inside reb_buf so output .so is clean ET_DYN
    if (ctx->has_dt_rela && ctx->dt_relasz > 0ULL) {
        (void)apply_or_unbias_rela_table(
            ctx, eh, ctx->dt_rela_rva, ctx->dt_relasz, ctx->dt_relaent,
            0ULL, 0ULL, reb_buf, min_rva, aligned_span);
    }
    if (ctx->has_dt_jmprel && ctx->dt_pltrelsz > 0ULL &&
        (ctx->dt_pltrel == 0ULL || ctx->dt_pltrel == kDtRela)) {
        const uint64_t skip_s = ctx->has_dt_rela ? ctx->dt_rela_rva : 0ULL;
        const uint64_t skip_e = ctx->has_dt_rela ? (ctx->dt_rela_rva + ctx->dt_relasz) : 0ULL;
        (void)apply_or_unbias_rela_table(
            ctx, eh, ctx->dt_jmprel_rva, ctx->dt_pltrelsz, sizeof(elf64_rela_t),
            skip_s, skip_e, reb_buf, min_rva, aligned_span);
    }

    // ------------------------------------------------------------------------
    // Step D: PT_DYNAMIC Differential Section Header Table (Elf64_Shdr) Synthesis
    // ------------------------------------------------------------------------
    const size_t total_rebuilt_sz =
        synthesize_rebuilt_shdrs(ctx, eh, reb_buf, min_rva, aligned_span);
    ctx->rep.rebuilt_file_size = total_rebuilt_sz;

    // ------------------------------------------------------------------------
    // Step E: Save to TarFS + Persistent NXFS Disk & Optional Auto-Reload
    // ------------------------------------------------------------------------
    normalize_rel_path(out_path, ctx->norm_out_path, sizeof(ctx->norm_out_path));
    if (ctx->norm_out_path[0] == '\0' || kstrcmp(ctx->norm_out_path, "disk") == 0) {
        copy_str_safe(ctx->norm_out_path, sizeof(ctx->norm_out_path), "disk/repaired_sofix.so");
    }
    copy_str_safe(ctx->rep.output_path, sizeof(ctx->rep.output_path), ctx->norm_out_path);

    const bool tar_ok = tarfs_write_file(ctx->norm_out_path, reb_buf, total_rebuilt_sz);

    // Extract NXFS volume-relative filename (stripping any leading "disk/")
    const char *nxfs_src = ctx->norm_out_path;
    if (kstrncmp(nxfs_src, "disk/", 5) == 0) {
        nxfs_src += 5;
    }
    copy_str_safe(ctx->nxfs_clean_name, sizeof(ctx->nxfs_clean_name), nxfs_src);

    bool nxfs_ok = false;
    if (ctx->nxfs_clean_name[0] != '\0') {
        ksnprintf(ctx->disk_tar_path, sizeof(ctx->disk_tar_path), "disk/%s", ctx->nxfs_clean_name);
        if (kstrcmp(ctx->disk_tar_path, ctx->norm_out_path) != 0) {
            (void)tarfs_write_file(ctx->disk_tar_path, reb_buf, total_rebuilt_sz);
        }
        if (ata_disk_is_present()) {
            nxfs_ok = nxfs_write_file(ctx->nxfs_clean_name, reb_buf, total_rebuilt_sz);
        }
    }

    if (!tar_ok && !nxfs_ok) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[SOFIXER] Failed writing rebuilt ELF64 image to '%s'.\n",
                      ctx->norm_out_path);
        enterprise_free(reb_buf);
        enterprise_free(ctx);
        return false;
    }

    // Record unpack telemetry for active target
    g_last_sofix.valid = true;
    copy_str_safe(g_last_sofix.filepath, sizeof(g_last_sofix.filepath), g_target.filepath);
    g_last_sofix.unpack_executed     = ctx->rep.unpack_executed;
    g_last_sofix.relocs_applied      = ctx->rep.relocs_applied;
    g_last_sofix.init_funcs_executed = ctx->rep.init_funcs_executed;
    g_last_sofix.rebuilt_shnum       = ctx->rep.rebuilt_shnum;
    g_last_sofix.rebuilt_file_size   = ctx->rep.rebuilt_file_size;
    copy_str_safe(g_last_sofix.output_path, sizeof(g_last_sofix.output_path), ctx->rep.output_path);

    kprintf_color(COLOR_NEON_GREEN, "\x1b[92m",
                  "[SOFIXER] Rebuilt '%s' -> '%s' (%llu bytes%s)\n",
                  ctx->rep.soname[0] ? ctx->rep.soname : g_target.filepath,
                  ctx->rep.output_path,
                  (unsigned long long)ctx->rep.rebuilt_file_size,
                  nxfs_ok ? ", persisted to NXFS disk" : " in TarFS");
    kprintf_color(COLOR_NEON_CYAN, "\x1b[96m",
                  "  Shdr Table : orig e_shoff=0x%llx (e_shnum=%u) -> rebuilt %u Elf64_Shdr sections\n"
                  "  Unpacking  : %u relocation(s) applied | %u DT_INIT/DT_INIT_ARRAY constructor(s) run | %u .dynsym export(s) recovered\n",
                  (unsigned long long)ctx->rep.orig_e_shoff,
                  (unsigned)ctx->rep.orig_e_shnum,
                  (unsigned)ctx->rep.rebuilt_shnum,
                  (unsigned)ctx->rep.relocs_applied,
                  (unsigned)ctx->rep.init_funcs_executed,
                  (unsigned)ctx->rep.dynsym_recovered);

    if (out_rep) {
        *out_rep = ctx->rep;
    }

    char reload_target_path[96];
    copy_str_safe(reload_target_path, sizeof(reload_target_path), ctx->norm_out_path);

    enterprise_free(reb_buf);
    enterprise_free(ctx);

    if (auto_reload) {
        if (!re_load_target(reload_target_path)) {
            kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                          "[SOFIXER] Warning: rebuilt ELF saved, but auto-reload of '%s' failed.\n",
                          reload_target_path);
            return false;
        }
    }

    return true;
}

EXTERN_C_END
