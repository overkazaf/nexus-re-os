#include "unwind_plt.h"
#include "scale_index.h"
#include "re_core.h"
#include "pe_win64.h"
#include "klibc.h"
#include "memory.h"

// ============================================================================
// NEXUS-RE OS v8.0 ENTERPRISE // Stripped Commercial Function & PLT Recovery
// ============================================================================
// Implements:
//   1) ELF64 `.eh_frame` & `PT_GNU_EH_FRAME` (`0x6474E550`) DWARF CFI (CIE+FDE)
//   2) Windows x64 PE32+ `.pdata` (`IMAGE_RUNTIME_FUNCTION_ENTRY`) Unwind Parser
//   3) ELF64 `PT_DYNAMIC` / `.rela.plt` / `.rela.dyn` `@plt` Stub Synthesizer
// Zero floating-point, < 512B Ring-0 stack frames, freestanding C++20.
// ============================================================================

namespace {

// ELF64 Wire Constants & Structures
constexpr uint8_t  kElfMagic0            = 0x7FU;
constexpr uint8_t  kElfClass64           = 2U;
constexpr uint8_t  kElfData2Lsb          = 1U;

constexpr uint16_t kEmX86_64             = 62U;
constexpr uint16_t kEmAarch64            = 183U;
constexpr uint16_t kEmRiscv              = 243U;

constexpr uint32_t kPtLoad               = 1U;
constexpr uint32_t kPtDynamic            = 2U;
constexpr uint32_t kPtGnuEhFrame         = 0x6474E550U;
constexpr uint32_t kPfX                  = 0x1U;

constexpr uint32_t kShtDynamic           = 6U;
constexpr uint64_t kShfAlloc             = 0x2ULL;

constexpr uint8_t  kSttObject            = 1U;
constexpr uint8_t  kSttFunc              = 2U;
constexpr uint8_t  kStbLocal             = 0U;
constexpr uint8_t  kStbGlobal            = 1U;

constexpr uint8_t  kSrcUnwind            = 1U; // .eh_frame / .pdata
constexpr uint8_t  kSrcPlt               = 2U; // @plt / @got

// Dynamic Section Tags
constexpr int64_t  kDtNull               = 0;
constexpr int64_t  kDtPltRelSz           = 2;
constexpr int64_t  kDtStrTab             = 5;
constexpr int64_t  kDtSymTab             = 6;
constexpr int64_t  kDtRela               = 7;
constexpr int64_t  kDtRelaSz             = 8;
constexpr int64_t  kDtRelaEnt            = 9;
constexpr int64_t  kDtStrSz              = 10;
constexpr int64_t  kDtSymEnt             = 11;
constexpr int64_t  kDtRel                = 17;
constexpr int64_t  kDtRelSz              = 18;
constexpr int64_t  kDtRelEnt             = 19;
constexpr int64_t  kDtPltRel             = 20;
constexpr int64_t  kDtJmpRel             = 23;

// Dynamic Relocation Types
constexpr uint32_t kRX86_64GlobDat       = 6U;
constexpr uint32_t kRX86_64JumpSlot      = 7U;
constexpr uint32_t kRAarch64GlobDat      = 1025U;
constexpr uint32_t kRAarch64JumpSlot     = 1026U;
constexpr uint32_t kRRiscvJumpSlot       = 5U;

// DWARF Exception Header Pointer Encodings (`DW_EH_PE_*`)
constexpr uint8_t  kDwEhPeOmit           = 0xFFU;
constexpr uint8_t  kDwEhPeAbsPtr         = 0x00U;
constexpr uint8_t  kDwEhPeUleb128        = 0x01U;
constexpr uint8_t  kDwEhPeUdata2         = 0x02U;
constexpr uint8_t  kDwEhPeUdata4         = 0x03U;
constexpr uint8_t  kDwEhPeUdata8         = 0x04U;
constexpr uint8_t  kDwEhPeSigned         = 0x08U;
constexpr uint8_t  kDwEhPeSleb128        = 0x09U;
constexpr uint8_t  kDwEhPeSdata2         = 0x0AU;
constexpr uint8_t  kDwEhPeSdata4         = 0x0BU;
constexpr uint8_t  kDwEhPeSdata8         = 0x0CU;

constexpr uint8_t  kDwEhPePcRel          = 0x10U;
constexpr uint8_t  kDwEhPeTextRel        = 0x20U;
constexpr uint8_t  kDwEhPeDataRel        = 0x30U;
constexpr uint8_t  kDwEhPeFuncRel        = 0x40U;
constexpr uint8_t  kDwEhPeAligned        = 0x50U;
constexpr uint8_t  kDwEhPeIndirect       = 0x80U;

// PE32+ Exception Directory Constants
constexpr uint16_t kPeDosMagic           = 0x5A4DU;
constexpr uint32_t kPeNtSignature        = 0x00004550U;
constexpr uint16_t kPeOptMagicPe32Plus   = 0x020BU;
constexpr uint32_t kPeDirException       = 3U;
constexpr uint32_t kPeMaxDataDirs        = 16U;
constexpr size_t   kPeOptFixedSize       = 112U;

// Heap-backed working limits
constexpr size_t   kMaxCachedCies        = 256U;
constexpr size_t   kMaxGotRelocs         = 2048U;
constexpr size_t   kMaxEhFrameAlloc      = 4U * 1024U * 1024U; // 4 MiB safety cap
constexpr size_t   kScanChunkBytes       = 32768U;
constexpr size_t   kScanOverlapBytes     = 16U;

struct PACKED elf64_ehdr_wire_t {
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

struct PACKED elf64_phdr_wire_t {
    uint32_t p_type;
    uint32_t p_flags;
    uint64_t p_offset;
    uint64_t p_vaddr;
    uint64_t p_paddr;
    uint64_t p_filesz;
    uint64_t p_memsz;
    uint64_t p_align;
};

struct PACKED elf64_shdr_wire_t {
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

struct PACKED elf64_sym_wire_t {
    uint32_t st_name;
    uint8_t  st_info;
    uint8_t  st_other;
    uint16_t st_shndx;
    uint64_t st_value;
    uint64_t st_size;
};

struct PACKED elf64_dyn_wire_t {
    int64_t  d_tag;
    uint64_t d_val;
};

struct PACKED elf64_rela_wire_t {
    uint64_t r_offset;
    uint64_t r_info;
    int64_t  r_addend;
};

struct PACKED elf64_rel_wire_t {
    uint64_t r_offset;
    uint64_t r_info;
};

struct PACKED pe_dos_hdr_wire_t {
    uint16_t e_magic;
    uint16_t e_pad[29];
    int32_t  e_lfanew;
};

struct PACKED pe_file_hdr_wire_t {
    uint16_t Machine;
    uint16_t NumberOfSections;
    uint32_t TimeDateStamp;
    uint32_t PointerToSymbolTable;
    uint32_t NumberOfSymbols;
    uint16_t SizeOfOptionalHeader;
    uint16_t Characteristics;
};

struct PACKED pe_data_dir_wire_t {
    uint32_t VirtualAddress;
    uint32_t Size;
};

struct PACKED pe_opt_hdr64_wire_t {
    uint16_t           Magic;
    uint8_t            MajorLinkerVersion;
    uint8_t            MinorLinkerVersion;
    uint32_t           SizeOfCode;
    uint32_t           SizeOfInitializedData;
    uint32_t           SizeOfUninitializedData;
    uint32_t           AddressOfEntryPoint;
    uint32_t           BaseOfCode;
    uint64_t           ImageBase;
    uint32_t           SectionAlignment;
    uint32_t           FileAlignment;
    uint16_t           MajorOperatingSystemVersion;
    uint16_t           MinorOperatingSystemVersion;
    uint16_t           MajorImageVersion;
    uint16_t           MinorImageVersion;
    uint16_t           MajorSubsystemVersion;
    uint16_t           MinorSubsystemVersion;
    uint32_t           Win32VersionValue;
    uint32_t           SizeOfImage;
    uint32_t           SizeOfHeaders;
    uint32_t           CheckSum;
    uint16_t           Subsystem;
    uint16_t           DllCharacteristics;
    uint64_t           SizeOfStackReserve;
    uint64_t           SizeOfStackCommit;
    uint64_t           SizeOfHeapReserve;
    uint64_t           SizeOfHeapCommit;
    uint32_t           LoaderFlags;
    uint32_t           NumberOfRvaAndSizes;
    pe_data_dir_wire_t DataDirectory[kPeMaxDataDirs];
};

struct PACKED pe_runtime_func_wire_t {
    uint32_t begin_rva;
    uint32_t end_rva;
    uint32_t unwind_info_rva;
};

struct cie_entry_t {
    uint64_t cie_offset;
    uint8_t  fde_ptr_enc;
    uint8_t  lsda_enc;
    bool     has_z_aug;
    bool     valid;
};

struct got_reloc_entry_t {
    uint64_t got_vaddr;
    char     sym_name[48];
    bool     matched;
};

unwind_report_t g_last_report;
bool            g_has_last_report  = false;
const uint8_t  *g_last_target_raw  = nullptr;

void copy_str_safe(char *dst, size_t cap, const char *src) {
    if (!dst || cap == 0) {
        return;
    }
    size_t i = 0;
    if (src) {
        while (i + 1 < cap && src[i] != '\0') {
            dst[i] = src[i];
            i++;
        }
    }
    dst[i] = '\0';
}

bool ends_with_plt(const char *name) {
    if (!name) {
        return false;
    }
    const size_t n = kstrlen(name);
    if (n < 5U) {
        return false;
    }
    return kstrcmp(name + (n - 4U), "@plt") == 0;
}

bool is_synthetic_sub_name(const char *name) {
    return name && kstrncmp(name, "sub_", 4) == 0;
}

const elf64_ehdr_wire_t *get_valid_elf64_ehdr() {
    if (!g_target.loaded || !g_target.is_elf64 || !g_target.raw_data ||
        g_target.raw_size < sizeof(elf64_ehdr_wire_t)) {
        return nullptr;
    }
    const elf64_ehdr_wire_t *eh = (const elf64_ehdr_wire_t *)g_target.raw_data;
    if (eh->e_ident[0] != kElfMagic0 || eh->e_ident[1] != 'E' ||
        eh->e_ident[2] != 'L' || eh->e_ident[3] != 'F' ||
        eh->e_ident[4] != kElfClass64 || eh->e_ident[5] != kElfData2Lsb) {
        return nullptr;
    }
    return eh;
}

const elf64_phdr_wire_t *get_raw_phdr(const elf64_ehdr_wire_t *eh, uint16_t idx) {
    if (!eh || idx >= eh->e_phnum || eh->e_phentsize < sizeof(elf64_phdr_wire_t)) {
        return nullptr;
    }
    const uint64_t off = eh->e_phoff + (uint64_t)idx * (uint64_t)eh->e_phentsize;
    if (off > g_target.raw_size || g_target.raw_size - off < sizeof(elf64_phdr_wire_t)) {
        return nullptr;
    }
    return (const elf64_phdr_wire_t *)(g_target.raw_data + off);
}

const elf64_shdr_wire_t *get_raw_shdr(const elf64_ehdr_wire_t *eh, uint16_t idx) {
    if (!eh || idx >= eh->e_shnum || eh->e_shentsize < sizeof(elf64_shdr_wire_t)) {
        return nullptr;
    }
    const uint64_t off = eh->e_shoff + (uint64_t)idx * (uint64_t)eh->e_shentsize;
    if (off > g_target.raw_size || g_target.raw_size - off < sizeof(elf64_shdr_wire_t)) {
        return nullptr;
    }
    return (const elf64_shdr_wire_t *)(g_target.raw_data + off);
}

uint64_t dyn_vma_to_vaddr(uint64_t d_val) {
    if (d_val == 0) {
        return 0;
    }
    return (d_val < g_target.load_bias) ? (d_val + g_target.load_bias) : d_val;
}

uint64_t find_text_base_vaddr() {
    for (int i = 0; i < g_target.section_count; i++) {
        if (kstrcmp(g_target.sections[i].name, ".text") == 0 && g_target.sections[i].vaddr != 0) {
            return g_target.sections[i].vaddr;
        }
    }
    for (int i = 0; i < g_target.segment_count; i++) {
        if (g_target.segments[i].p_type == kPtLoad && (g_target.segments[i].p_flags & kPfX) != 0) {
            return g_target.segments[i].vaddr;
        }
    }
    return g_target.base_vaddr;
}

// ============================================================================
// DWARF LEB128 & `DW_EH_PE_*` Exception Pointer Decoder
// ============================================================================

bool read_uleb128(const uint8_t *buf, size_t len, size_t *pos, uint64_t *out_val) {
    uint64_t result = 0;
    uint32_t shift  = 0;
    size_t   p      = *pos;

    while (p < len) {
        const uint8_t byte = buf[p++];
        if (shift < 64U) {
            result |= (uint64_t)(byte & 0x7FU) << shift;
        }
        if ((byte & 0x80U) == 0) {
            *pos     = p;
            *out_val = result;
            return true;
        }
        shift += 7U;
        if (shift >= 70U) {
            return false;
        }
    }
    return false;
}

bool read_sleb128(const uint8_t *buf, size_t len, size_t *pos, int64_t *out_val) {
    uint64_t result = 0;
    uint32_t shift  = 0;
    size_t   p      = *pos;

    while (p < len) {
        const uint8_t byte = buf[p++];
        if (shift < 64U) {
            result |= (uint64_t)(byte & 0x7FU) << shift;
        }
        shift += 7U;
        if ((byte & 0x80U) == 0) {
            if (shift < 64U && (byte & 0x40U) != 0) {
                result |= (~0ULL << shift);
            }
            *pos     = p;
            *out_val = (int64_t)result;
            return true;
        }
        if (shift >= 70U) {
            return false;
        }
    }
    return false;
}

bool decode_eh_pointer(const uint8_t *buf,
                       size_t         len,
                       size_t        *pos,
                       uint8_t        enc,
                       uint64_t       buf_base_vaddr,
                       uint64_t       datarel_base,
                       uint64_t       textrel_base,
                       bool           is_range,
                       bool           deref_indirect,
                       uint64_t      *out_val) {
    if (!buf || !pos || !out_val) {
        return false;
    }
    if (enc == kDwEhPeOmit) {
        *out_val = 0;
        return true;
    }

    size_t         p           = *pos;
    const uint8_t  app         = is_range ? 0U : (uint8_t)(enc & 0x70U);
    uint8_t        fmt         = (uint8_t)(enc & 0x0FU);
    uint64_t       field_vaddr = buf_base_vaddr + (uint64_t)p;

    if (app == kDwEhPeAligned) {
        const uint64_t aligned_vaddr = (field_vaddr + 7ULL) & ~7ULL;
        const uint64_t pad           = aligned_vaddr - field_vaddr;
        if (pad > len - p) {
            return false;
        }
        p += (size_t)pad;
        field_vaddr = aligned_vaddr;
        fmt         = kDwEhPeAbsPtr;
    }

    uint64_t raw_val = 0;
    switch (fmt) {
        case kDwEhPeAbsPtr:
        case kDwEhPeUdata8: {
            if (p + 8U > len) return false;
            kmemcpy(&raw_val, buf + p, 8U);
            p += 8U;
            break;
        }
        case kDwEhPeUleb128: {
            if (!read_uleb128(buf, len, &p, &raw_val)) return false;
            break;
        }
        case kDwEhPeUdata2: {
            if (p + 2U > len) return false;
            uint16_t v16 = 0;
            kmemcpy(&v16, buf + p, 2U);
            raw_val = (uint64_t)v16;
            p += 2U;
            break;
        }
        case kDwEhPeUdata4: {
            if (p + 4U > len) return false;
            uint32_t v32 = 0;
            kmemcpy(&v32, buf + p, 4U);
            raw_val = (uint64_t)v32;
            p += 4U;
            break;
        }
        case kDwEhPeSigned:
        case kDwEhPeSdata8: {
            if (p + 8U > len) return false;
            int64_t s64 = 0;
            kmemcpy(&s64, buf + p, 8U);
            raw_val = (uint64_t)s64;
            p += 8U;
            break;
        }
        case kDwEhPeSleb128: {
            if (is_range) {
                if (!read_uleb128(buf, len, &p, &raw_val)) return false;
            } else {
                int64_t s64 = 0;
                if (!read_sleb128(buf, len, &p, &s64)) return false;
                raw_val = (uint64_t)s64;
            }
            break;
        }
        case kDwEhPeSdata2: {
            if (p + 2U > len) return false;
            if (is_range) {
                uint16_t u16 = 0;
                kmemcpy(&u16, buf + p, 2U);
                raw_val = (uint64_t)u16;
            } else {
                int16_t s16 = 0;
                kmemcpy(&s16, buf + p, 2U);
                raw_val = (uint64_t)(int64_t)s16;
            }
            p += 2U;
            break;
        }
        case kDwEhPeSdata4: {
            if (p + 4U > len) return false;
            if (is_range) {
                uint32_t u32 = 0;
                kmemcpy(&u32, buf + p, 4U);
                raw_val = (uint64_t)u32;
            } else {
                int32_t s32 = 0;
                kmemcpy(&s32, buf + p, 4U);
                raw_val = (uint64_t)(int64_t)s32;
            }
            p += 4U;
            break;
        }
        default:
            return false;
    }

    *pos = p;

    if (is_range) {
        *out_val = raw_val;
        return true;
    }

    if (raw_val == 0 && app == 0U) {
        *out_val = 0;
        return true;
    }

    uint64_t result = raw_val;
    switch (app) {
        case 0x00U:
        case kDwEhPeAligned:
            if (result != 0 && g_target.load_bias != 0 && result < g_target.load_bias) {
                result += g_target.load_bias;
            }
            break;
        case kDwEhPePcRel:
            result += field_vaddr;
            break;
        case kDwEhPeTextRel:
            result += textrel_base;
            break;
        case kDwEhPeDataRel:
            result += datarel_base;
            break;
        case kDwEhPeFuncRel:
            break;
        default:
            return false;
    }

    if (!is_range && (enc & kDwEhPeIndirect) != 0 && deref_indirect && result != 0) {
        uint64_t indirect_val = 0;
        if (re_read_vmem(result, &indirect_val, sizeof(indirect_val))) {
            if (indirect_val != 0 && g_target.load_bias != 0 && indirect_val < g_target.load_bias) {
                indirect_val += g_target.load_bias;
            }
            result = indirect_val;
        }
    }

    *out_val = result;
    return true;
}

// ============================================================================
// Unified Symbol / Function Registration & Table Sorting Helpers
// ============================================================================

void update_vaddr_bounds(unwind_report_t *rep, uint64_t start_vaddr, uint64_t end_vaddr) {
    if (!rep || start_vaddr == 0 || end_vaddr <= start_vaddr) {
        return;
    }
    if (rep->min_func_vaddr == 0 || start_vaddr < rep->min_func_vaddr) {
        rep->min_func_vaddr = start_vaddr;
    }
    if (end_vaddr > rep->max_func_vaddr) {
        rep->max_func_vaddr = end_vaddr;
    }
}

bool lookup_existing_symbol_exact(uint64_t vaddr, char *out_name, size_t max_len) {
    if (!out_name || max_len == 0) {
        return false;
    }
    out_name[0] = '\0';

    // 1. Check scale_index exact O(log N) match
    if (scale_index_is_ready() && scale_symbol_count() > 0) {
        uint64_t delta = ~0ULL;
        if (scale_symbol_at_ologn(vaddr, out_name, max_len, &delta) &&
            delta == 0 && out_name[0] != '\0') {
            return true;
        }
        out_name[0] = '\0';
    }

    // 2. Check legacy g_target.symbols
    for (int i = 0; i < g_target.symbol_count; i++) {
        if (g_target.symbols[i].vaddr == vaddr && g_target.symbols[i].name[0] != '\0') {
            copy_str_safe(out_name, max_len, g_target.symbols[i].name);
            return true;
        }
    }

    // 3. Preserve non-synthetic entry/function names already present in g_target.functions
    for (int i = 0; i < g_target.function_count; i++) {
        if (g_target.functions[i].start_addr == vaddr &&
            g_target.functions[i].name[0] != '\0' &&
            !is_synthetic_sub_name(g_target.functions[i].name)) {
            copy_str_safe(out_name, max_len, g_target.functions[i].name);
            return true;
        }
    }

    return false;
}

void upsert_legacy_symbol(const char *name,
                          uint64_t    vaddr,
                          uint64_t    size,
                          uint8_t     type,
                          uint8_t     bind,
                          bool        prefer_new_name) {
    if (!name || name[0] == '\0' || vaddr == 0) {
        return;
    }

    for (int i = 0; i < g_target.symbol_count; i++) {
        if (g_target.symbols[i].vaddr == vaddr) {
            if (prefer_new_name || g_target.symbols[i].name[0] == '\0' ||
                (is_synthetic_sub_name(g_target.symbols[i].name) && !is_synthetic_sub_name(name))) {
                copy_str_safe(g_target.symbols[i].name, sizeof(g_target.symbols[i].name), name);
                g_target.symbols[i].size = size;
                g_target.symbols[i].type = type;
                g_target.symbols[i].bind = bind;
            } else if (g_target.symbols[i].size == 0 && size > 0) {
                g_target.symbols[i].size = size;
                if (type == kSttFunc) {
                    g_target.symbols[i].type = kSttFunc;
                }
            }
            return;
        }
    }

    if (g_target.symbol_count < RE_MAX_SYMBOLS) {
        re_symbol_t *sym = &g_target.symbols[g_target.symbol_count++];
        copy_str_safe(sym->name, sizeof(sym->name), name);
        sym->vaddr = vaddr;
        sym->size  = size;
        sym->type  = type;
        sym->bind  = bind;
    }
}

void upsert_legacy_function(const char *name,
                            uint64_t    start_addr,
                            uint64_t    end_addr,
                            uint32_t    insn_count,
                            uint32_t    block_count,
                            bool        prefer_new_name) {
    if (!name || name[0] == '\0' || start_addr == 0 || end_addr <= start_addr) {
        return;
    }

    for (int i = 0; i < g_target.function_count; i++) {
        if (g_target.functions[i].start_addr == start_addr) {
            if (prefer_new_name || g_target.functions[i].name[0] == '\0' ||
                (is_synthetic_sub_name(g_target.functions[i].name) && !is_synthetic_sub_name(name))) {
                copy_str_safe(g_target.functions[i].name, sizeof(g_target.functions[i].name), name);
            }
            g_target.functions[i].end_addr = end_addr;
            if (g_target.functions[i].insn_count == 0) {
                g_target.functions[i].insn_count = insn_count;
            }
            if (g_target.functions[i].block_count == 0) {
                g_target.functions[i].block_count = block_count;
            }
            return;
        }
    }

    if (g_target.function_count < RE_MAX_FUNCTIONS) {
        re_function_t *fn = &g_target.functions[g_target.function_count++];
        copy_str_safe(fn->name, sizeof(fn->name), name);
        fn->start_addr  = start_addr;
        fn->end_addr    = end_addr;
        fn->insn_count  = insn_count;
        fn->block_count = block_count;
    }
}

void register_unwind_function(uint64_t pc_begin, uint64_t pc_range, unwind_report_t *rep, bool is_pdata) {
    if (pc_range == 0 || pc_begin < g_target.base_vaddr || pc_begin >= g_target.end_vaddr) {
        return;
    }
    if (pc_range > g_target.end_vaddr - pc_begin) {
        pc_range = g_target.end_vaddr - pc_begin;
    }
    const uint64_t pc_end = pc_begin + pc_range;

    char fn_name[56];
    const bool had_existing = lookup_existing_symbol_exact(pc_begin, fn_name, sizeof(fn_name));

    // If @plt synthesis already placed an exact @plt stub at pc_begin, preserve its 16B stub entry
    // rather than clobbering it with a linker section-wide .plt.got/.plt.sec umbrella FDE.
    if (had_existing && ends_with_plt(fn_name)) {
        update_vaddr_bounds(rep, pc_begin, pc_end);
        return;
    }

    if (!had_existing) {
        ksnprintf(fn_name, sizeof(fn_name), "sub_%llx", (unsigned long long)pc_begin);
    }

    const uint32_t est_insns = (pc_range >= 4ULL) ? (uint32_t)(pc_range / 4ULL) : 1U;

    scale_add_function(fn_name, pc_begin, pc_end, est_insns, 1U);
    scale_add_symbol(fn_name, pc_begin, pc_range, kSttFunc, kStbLocal, kSrcUnwind);

    upsert_legacy_function(fn_name, pc_begin, pc_end, est_insns, 1U, false);
    upsert_legacy_symbol(fn_name, pc_begin, pc_range, kSttFunc, kStbLocal, false);

    update_vaddr_bounds(rep, pc_begin, pc_end);
    if (is_pdata) {
        rep->pdata_funcs_recovered++;
    } else {
        rep->eh_funcs_recovered++;
    }
}

void register_plt_stub(const char *raw_sym_name,
                       uint64_t    stub_vaddr,
                       uint64_t    stub_size,
                       unwind_report_t *rep) {
    if (!raw_sym_name || raw_sym_name[0] == '\0' || stub_vaddr == 0 || stub_size == 0) {
        return;
    }

    char plt_name[56];
    ksnprintf(plt_name, sizeof(plt_name), "%s@plt", raw_sym_name);

    const uint32_t est_insns = (stub_size >= 4ULL) ? (uint32_t)(stub_size / 4ULL) : 2U;

    scale_add_symbol(plt_name, stub_vaddr, stub_size, kSttFunc, kStbGlobal, kSrcPlt);
    scale_add_function(plt_name, stub_vaddr, stub_vaddr + stub_size, est_insns, 1U);

    upsert_legacy_symbol(plt_name, stub_vaddr, stub_size, kSttFunc, kStbGlobal, true);
    upsert_legacy_function(plt_name, stub_vaddr, stub_vaddr + stub_size, est_insns, 1U, true);

    update_vaddr_bounds(rep, stub_vaddr, stub_vaddr + stub_size);
    rep->plt_stubs_recovered++;
}

bool legacy_sym_less(const re_symbol_t &a, const re_symbol_t &b) {
    if (a.vaddr != b.vaddr) {
        return a.vaddr < b.vaddr;
    }
    const int pa = (a.type == kSttFunc) ? 0 : ((a.type == kSttObject) ? 1 : 2);
    const int pb = (b.type == kSttFunc) ? 0 : ((b.type == kSttObject) ? 1 : 2);
    return pa < pb;
}

void sort_legacy_tables() {
    for (int i = 1; i < g_target.symbol_count; i++) {
        const re_symbol_t key = g_target.symbols[i];
        int j = i - 1;
        while (j >= 0 && legacy_sym_less(key, g_target.symbols[j])) {
            g_target.symbols[j + 1] = g_target.symbols[j];
            j--;
        }
        g_target.symbols[j + 1] = key;
    }

    for (int i = 1; i < g_target.function_count; i++) {
        const re_function_t key = g_target.functions[i];
        int j = i - 1;
        while (j >= 0 && g_target.functions[j].start_addr > key.start_addr) {
            g_target.functions[j + 1] = g_target.functions[j];
            j--;
        }
        g_target.functions[j + 1] = key;
    }
}

// ============================================================================
// 1. Dynamic `@plt` Import Stub Synthesizer (`.rela.plt` / `.rela.dyn` / `PT_DYNAMIC`)
// ============================================================================

bool is_plt_got_reloc_type(uint32_t r_type) {
    return r_type == kRX86_64JumpSlot  ||
           r_type == kRX86_64GlobDat   ||
           r_type == kRAarch64JumpSlot ||
           r_type == kRAarch64GlobDat  ||
           r_type == kRRiscvJumpSlot;
}

bool read_dynstr_name(uint64_t strtab_vaddr, uint64_t strtab_sz, uint32_t st_name,
                      char *out_buf, size_t out_cap) {
    if (!out_buf || out_cap == 0) {
        return false;
    }
    out_buf[0] = '\0';
    if (strtab_vaddr == 0 || (uint64_t)st_name >= strtab_sz) {
        return false;
    }

    const uint64_t rem   = strtab_sz - (uint64_t)st_name;
    const size_t   to_rd = (rem < (uint64_t)(out_cap - 1U)) ? (size_t)rem : (out_cap - 1U);
    if (to_rd == 0) {
        return false;
    }

    if (!re_read_vmem(strtab_vaddr + (uint64_t)st_name, out_buf, to_rd)) {
        // Fallback byte-by-byte in case tail approaches segment end
        size_t k = 0;
        while (k < to_rd) {
            char ch = '\0';
            if (!re_read_vmem(strtab_vaddr + (uint64_t)st_name + (uint64_t)k, &ch, 1U)) {
                break;
            }
            out_buf[k++] = ch;
            if (ch == '\0') {
                return out_buf[0] != '\0';
            }
        }
        out_buf[k] = '\0';
        return out_buf[0] != '\0';
    }

    out_buf[to_rd] = '\0';
    for (size_t i = 0; i < to_rd; i++) {
        if (out_buf[i] == '\0') {
            break;
        }
        if ((uint8_t)out_buf[i] < 0x20U || (uint8_t)out_buf[i] > 0x7EU) {
            out_buf[0] = '\0';
            return false;
        }
    }
    return out_buf[0] != '\0';
}

void collect_got_reloc_table(uint64_t           rel_vaddr,
                             uint64_t           rel_sz,
                             uint64_t           ent_sz,
                             bool               is_rela,
                             uint64_t           symtab_vaddr,
                             uint64_t           syment_sz,
                             uint64_t           strtab_vaddr,
                             uint64_t           strtab_sz,
                             got_reloc_entry_t *table,
                             size_t            *io_count) {
    if (rel_vaddr == 0 || rel_sz == 0 || ent_sz == 0 || !table || !io_count) {
        return;
    }

    const uint64_t num_ents = rel_sz / ent_sz;
    const uint64_t max_ents = (num_ents > 16384ULL) ? 16384ULL : num_ents;

    for (uint64_t i = 0; i < max_ents && *io_count < kMaxGotRelocs; i++) {
        uint64_t r_offset = 0;
        uint64_t r_info   = 0;

        if (is_rela) {
            elf64_rela_wire_t rela;
            if (!re_read_vmem(rel_vaddr + i * ent_sz, &rela, sizeof(rela))) {
                break;
            }
            r_offset = rela.r_offset;
            r_info   = rela.r_info;
        } else {
            elf64_rel_wire_t rel;
            if (!re_read_vmem(rel_vaddr + i * ent_sz, &rel, sizeof(rel))) {
                break;
            }
            r_offset = rel.r_offset;
            r_info   = rel.r_info;
        }

        const uint32_t r_type = (uint32_t)(r_info & 0xFFFFFFFFULL);
        const uint32_t r_sym  = (uint32_t)(r_info >> 32);
        if (r_sym == 0 || r_offset == 0 || !is_plt_got_reloc_type(r_type)) {
            continue;
        }

        const uint64_t got_vaddr = dyn_vma_to_vaddr(r_offset);

        // Deduplicate GOT target slot
        bool exists = false;
        for (size_t k = 0; k < *io_count; k++) {
            if (table[k].got_vaddr == got_vaddr) {
                exists = true;
                break;
            }
        }
        if (exists) {
            continue;
        }

        elf64_sym_wire_t esym;
        if (!re_read_vmem(symtab_vaddr + (uint64_t)r_sym * syment_sz, &esym, sizeof(esym))) {
            continue;
        }

        char sym_name[48];
        if (!read_dynstr_name(strtab_vaddr, strtab_sz, esym.st_name, sym_name, sizeof(sym_name))) {
            continue;
        }

        got_reloc_entry_t *dst = &table[(*io_count)++];
        dst->got_vaddr = got_vaddr;
        copy_str_safe(dst->sym_name, sizeof(dst->sym_name), sym_name);
        dst->matched   = false;
    }
}

size_t count_unmatched_got(const got_reloc_entry_t *table, size_t count) {
    size_t rem = 0;
    for (size_t i = 0; i < count; i++) {
        if (!table[i].matched) {
            rem++;
        }
    }
    return rem;
}

void scan_exec_range_for_plt(uint64_t           range_vaddr,
                             uint64_t           range_size,
                             uint16_t           elf_machine,
                             uint8_t           *chunk_buf,
                             got_reloc_entry_t *table,
                             size_t             got_count,
                             unwind_report_t   *rep) {
    if (range_size < 6ULL || !chunk_buf || !table || got_count == 0 ||
        count_unmatched_got(table, got_count) == 0) {
        return;
    }

    uint64_t cursor = 0;
    while (cursor < range_size && count_unmatched_got(table, got_count) > 0) {
        const uint64_t rem      = range_size - cursor;
        const size_t   read_len = (rem > (uint64_t)kScanChunkBytes) ? kScanChunkBytes : (size_t)rem;
        const uint64_t cur_base = range_vaddr + cursor;

        if (!re_read_vmem(cur_base, chunk_buf, read_len)) {
            break;
        }

        if (elf_machine == kEmX86_64) {
            for (size_t off = 0; off + 6U <= read_len; off++) {
                if (chunk_buf[off] != 0xFFU || chunk_buf[off + 1U] != 0x25U) {
                    continue;
                }
                int32_t disp32 = 0;
                kmemcpy(&disp32, chunk_buf + off + 2U, 4U);

                const uint64_t insn_vaddr = cur_base + (uint64_t)off;
                const uint64_t target_got =
                    (uint64_t)((int64_t)(insn_vaddr + 6ULL) + (int64_t)disp32);

                for (size_t g = 0; g < got_count; g++) {
                    if (table[g].matched || table[g].got_vaddr != target_got) {
                        continue;
                    }

                    uint64_t stub_vaddr = insn_vaddr;
                    uint64_t stub_size  = 8ULL;

                    uint8_t prev5[5] = {0, 0, 0, 0, 0};
                    if (insn_vaddr >= range_vaddr + 4ULL &&
                        re_read_vmem(insn_vaddr - 4ULL, prev5, 4U) &&
                        prev5[0] == 0xF3U && prev5[1] == 0x0FU &&
                        prev5[2] == 0x1EU && prev5[3] == 0xFAU) {
                        // CET IBT `endbr64; jmp qword ptr [rip + disp32]`
                        stub_vaddr = insn_vaddr - 4ULL;
                        stub_size  = 16ULL;
                    } else if (insn_vaddr >= range_vaddr + 5ULL &&
                               re_read_vmem(insn_vaddr - 5ULL, prev5, 5U) &&
                               prev5[0] == 0xF3U && prev5[1] == 0x0FU &&
                               prev5[2] == 0x1EU && prev5[3] == 0xFAU &&
                               prev5[4] == 0xF2U) {
                        // CET + MPX `endbr64; bnd jmp qword ptr [rip + disp32]`
                        stub_vaddr = insn_vaddr - 5ULL;
                        stub_size  = 16ULL;
                    } else {
                        uint8_t next_op = 0;
                        if (re_read_vmem(insn_vaddr + 6ULL, &next_op, 1U) && next_op == 0x68U) {
                            // Classic 16-byte lazy PLT: `jmp *[rip+disp32]; push idx; jmp plt0`
                            stub_size = 16ULL;
                        }
                    }

                    table[g].matched = true;
                    register_plt_stub(table[g].sym_name, stub_vaddr, stub_size, rep);
                    break;
                }
            }
        } else if (elf_machine == kEmAarch64) {
            const size_t align_pad = (size_t)((4ULL - (cur_base & 3ULL)) & 3ULL);
            for (size_t off = align_pad; off + 8U <= read_len; off += 4U) {
                uint32_t w0 = 0;
                uint32_t w1 = 0;
                kmemcpy(&w0, chunk_buf + off, 4U);
                kmemcpy(&w1, chunk_buf + off + 4U, 4U);

                // Match `ADRP x16, page` followed by `LDR x17, [x16, #uimm12*8]`
                if ((w0 & 0x9F00001FU) != 0x90000010U ||
                    (w1 & 0xFFC003FFU) != 0xF9400211U) {
                    continue;
                }

                const uint64_t pc     = cur_base + (uint64_t)off;
                const uint32_t immlo  = (w0 >> 29) & 0x3U;
                const uint32_t immhi  = (w0 >> 5) & 0x7FFFFU;
                const uint32_t imm21  = (immhi << 2) | immlo;
                const int64_t  simm21 = (imm21 & (1U << 20))
                                            ? (int64_t)((uint64_t)imm21 | ~((1ULL << 21) - 1ULL))
                                            : (int64_t)imm21;
                const uint64_t imm_page   = (uint64_t)(simm21 * 4096LL);
                const uint64_t uimm12     = (uint64_t)((w1 >> 10) & 0xFFFU);
                const uint64_t target_got = ((pc & ~0xFFFULL) + imm_page) + (uimm12 * 8ULL);

                for (size_t g = 0; g < got_count; g++) {
                    if (table[g].matched || table[g].got_vaddr != target_got) {
                        continue;
                    }

                    uint64_t stub_vaddr = pc;
                    uint32_t prev_w     = 0;
                    if (pc >= range_vaddr + 4ULL &&
                        re_read_vmem(pc - 4ULL, &prev_w, 4U) &&
                        prev_w == 0xD503245FU) {
                        // AArch64 BTI-enabled PLT stub (`bti c` before `adrp x16`)
                        stub_vaddr = pc - 4ULL;
                    }

                    table[g].matched = true;
                    register_plt_stub(table[g].sym_name, stub_vaddr, 16ULL, rep);
                    break;
                }
            }
        } else if (elf_machine == kEmRiscv) {
            const size_t align_pad = (size_t)((4ULL - (cur_base & 3ULL)) & 3ULL);
            for (size_t off = align_pad; off + 8U <= read_len; off += 4U) {
                uint32_t w0 = 0;
                uint32_t w1 = 0;
                kmemcpy(&w0, chunk_buf + off, 4U);
                kmemcpy(&w1, chunk_buf + off + 4U, 4U);

                // Match RV64 PLT stub: `auipc t3, imm20` + `ld t3, imm12(t3)` (t3 = x28)
                if ((w0 & 0xFFFU) != 0xE17U || (w1 & 0xFFFFFU) != 0xE3E03U) {
                    continue;
                }

                const uint64_t pc     = cur_base + (uint64_t)off;
                const int64_t  hi20   = (int64_t)(int32_t)(w0 & 0xFFFFF000U);
                const int64_t  lo12   = (int64_t)((int32_t)w1 >> 20);
                const uint64_t target_got = (uint64_t)((int64_t)pc + hi20 + lo12);

                for (size_t g = 0; g < got_count; g++) {
                    if (table[g].matched || table[g].got_vaddr != target_got) {
                        continue;
                    }
                    table[g].matched = true;
                    register_plt_stub(table[g].sym_name, pc, 16ULL, rep);
                    break;
                }
            }
        }

        if (read_len < kScanChunkBytes || cursor + read_len >= range_size) {
            break;
        }
        cursor += (uint64_t)(kScanChunkBytes - kScanOverlapBytes);
    }
}

void recover_elf64_plt_stubs(unwind_report_t *rep) {
    const elf64_ehdr_wire_t *eh = get_valid_elf64_ehdr();
    if (!eh) {
        return;
    }

    uint64_t dyn_vaddr = 0;
    uint64_t dyn_size  = 0;

    for (uint16_t i = 0; i < eh->e_phnum; i++) {
        const elf64_phdr_wire_t *ph = get_raw_phdr(eh, i);
        if (!ph) {
            break;
        }
        if (ph->p_type == kPtDynamic) {
            const uint64_t span = (ph->p_memsz > ph->p_filesz) ? ph->p_memsz : ph->p_filesz;
            if (span >= sizeof(elf64_dyn_wire_t)) {
                dyn_vaddr = ph->p_vaddr + g_target.load_bias;
                dyn_size  = span;
                break;
            }
        }
    }

    if (dyn_vaddr == 0) {
        for (int i = 0; i < g_target.section_count; i++) {
            const re_section_t &sec = g_target.sections[i];
            if ((sec.sh_type == kShtDynamic || kstrcmp(sec.name, ".dynamic") == 0) &&
                sec.vaddr != 0 && sec.size >= sizeof(elf64_dyn_wire_t)) {
                dyn_vaddr = sec.vaddr;
                dyn_size  = sec.size;
                break;
            }
        }
    }

    if (dyn_vaddr == 0 || dyn_size < sizeof(elf64_dyn_wire_t)) {
        return;
    }

    uint64_t dt_symtab   = 0;
    uint64_t dt_syment   = sizeof(elf64_sym_wire_t);
    uint64_t dt_strtab   = 0;
    uint64_t dt_strsz    = 0;
    uint64_t dt_jmprel   = 0;
    uint64_t dt_pltrelsz = 0;
    int64_t  dt_pltrel   = kDtRela;
    uint64_t dt_rela     = 0;
    uint64_t dt_relasz   = 0;
    uint64_t dt_relaent  = sizeof(elf64_rela_wire_t);
    uint64_t dt_rel      = 0;
    uint64_t dt_relsz    = 0;
    uint64_t dt_relent   = sizeof(elf64_rel_wire_t);

    const uint64_t max_tags = (dyn_size / sizeof(elf64_dyn_wire_t) > 512ULL)
                                  ? 512ULL
                                  : (dyn_size / sizeof(elf64_dyn_wire_t));

    for (uint64_t i = 0; i < max_tags; i++) {
        elf64_dyn_wire_t dyn;
        if (!re_read_vmem(dyn_vaddr + i * sizeof(elf64_dyn_wire_t), &dyn, sizeof(dyn))) {
            break;
        }
        if (dyn.d_tag == kDtNull) {
            break;
        }
        switch (dyn.d_tag) {
            case kDtSymTab:   dt_symtab   = dyn_vma_to_vaddr(dyn.d_val); break;
            case kDtSymEnt:   if (dyn.d_val >= sizeof(elf64_sym_wire_t)) dt_syment = dyn.d_val; break;
            case kDtStrTab:   dt_strtab   = dyn_vma_to_vaddr(dyn.d_val); break;
            case kDtStrSz:    dt_strsz    = dyn.d_val; break;
            case kDtJmpRel:   dt_jmprel   = dyn_vma_to_vaddr(dyn.d_val); break;
            case kDtPltRelSz: dt_pltrelsz = dyn.d_val; break;
            case kDtPltRel:   dt_pltrel   = (int64_t)dyn.d_val; break;
            case kDtRela:     dt_rela     = dyn_vma_to_vaddr(dyn.d_val); break;
            case kDtRelaSz:   dt_relasz   = dyn.d_val; break;
            case kDtRelaEnt:  if (dyn.d_val >= sizeof(elf64_rela_wire_t)) dt_relaent = dyn.d_val; break;
            case kDtRel:      dt_rel      = dyn_vma_to_vaddr(dyn.d_val); break;
            case kDtRelSz:    dt_relsz    = dyn.d_val; break;
            case kDtRelEnt:   if (dyn.d_val >= sizeof(elf64_rel_wire_t)) dt_relent = dyn.d_val; break;
            default:          break;
        }
    }

    if (dt_symtab == 0 || dt_strtab == 0 || dt_strsz == 0) {
        return;
    }
    if (dt_strsz > 4ULL * 1024ULL * 1024ULL) {
        dt_strsz = 4ULL * 1024ULL * 1024ULL;
    }

    got_reloc_entry_t *got_table =
        (got_reloc_entry_t *)enterprise_zalloc(kMaxGotRelocs * sizeof(got_reloc_entry_t));
    if (!got_table) {
        return;
    }

    size_t got_count = 0;

    if (dt_jmprel != 0 && dt_pltrelsz != 0) {
        const bool     jmp_is_rela = (dt_pltrel != kDtRel);
        const uint64_t jmp_entsz   = jmp_is_rela ? dt_relaent : dt_relent;
        collect_got_reloc_table(dt_jmprel, dt_pltrelsz, jmp_entsz, jmp_is_rela,
                                dt_symtab, dt_syment, dt_strtab, dt_strsz,
                                got_table, &got_count);
    }
    if (dt_rela != 0 && dt_relasz != 0) {
        collect_got_reloc_table(dt_rela, dt_relasz, dt_relaent, true,
                                dt_symtab, dt_syment, dt_strtab, dt_strsz,
                                got_table, &got_count);
    }
    if (dt_rel != 0 && dt_relsz != 0) {
        collect_got_reloc_table(dt_rel, dt_relsz, dt_relent, false,
                                dt_symtab, dt_syment, dt_strtab, dt_strsz,
                                got_table, &got_count);
    }

    if (got_count == 0) {
        enterprise_free(got_table);
        return;
    }

    rep->has_plt_relocs = true;

    // Register <sym_name>@got entries into scale_index for GOT data-reference resolution
    for (size_t i = 0; i < got_count; i++) {
        char got_name[56];
        ksnprintf(got_name, sizeof(got_name), "%s@got", got_table[i].sym_name);
        scale_add_symbol(got_name, got_table[i].got_vaddr, 8ULL, kSttObject, kStbGlobal, kSrcPlt);
    }

    uint8_t *scan_buf = (uint8_t *)enterprise_alloc(kScanChunkBytes);
    if (!scan_buf) {
        enterprise_free(got_table);
        return;
    }

    // Pass 1: Prioritize dedicated PLT sections (.plt.sec, .plt.got, .plt) if section headers exist
    for (int i = 0; i < g_target.section_count; i++) {
        const re_section_t &sec = g_target.sections[i];
        if (sec.vaddr == 0 || sec.size < 6ULL) {
            continue;
        }
        if (kstrcmp(sec.name, ".plt") == 0 ||
            kstrcmp(sec.name, ".plt.got") == 0 ||
            kstrcmp(sec.name, ".plt.sec") == 0) {
            scan_exec_range_for_plt(sec.vaddr, sec.size, g_target.elf_machine,
                                    scan_buf, got_table, got_count, rep);
        }
    }

    // Pass 2: Scan executable PT_LOAD segments (crucial when section headers are stripped/corrupted)
    if (count_unmatched_got(got_table, got_count) > 0) {
        bool scanned_phdrs = false;
        for (uint16_t i = 0; i < eh->e_phnum; i++) {
            const elf64_phdr_wire_t *ph = get_raw_phdr(eh, i);
            if (!ph) {
                break;
            }
            if (ph->p_type == kPtLoad && (ph->p_flags & kPfX) != 0) {
                const uint64_t seg_vaddr = ph->p_vaddr + g_target.load_bias;
                const uint64_t seg_span  = (ph->p_filesz > 0) ? ph->p_filesz : ph->p_memsz;
                if (seg_span >= 6ULL) {
                    scanned_phdrs = true;
                    scan_exec_range_for_plt(seg_vaddr, seg_span, g_target.elf_machine,
                                            scan_buf, got_table, got_count, rep);
                }
            }
        }

        if (!scanned_phdrs) {
            for (int i = 0; i < g_target.segment_count; i++) {
                const re_segment_t &seg = g_target.segments[i];
                if (seg.p_type == kPtLoad && (seg.p_flags & kPfX) != 0 && seg.memsz >= 6ULL) {
                    scan_exec_range_for_plt(seg.vaddr, seg.memsz, g_target.elf_machine,
                                            scan_buf, got_table, got_count, rep);
                }
            }
        }
    }

    enterprise_free(scan_buf);
    enterprise_free(got_table);

    if (rep->plt_stubs_recovered > 0) {
        scale_finalize_sort();
    }
}

// ============================================================================
// 2. ELF64 `.eh_frame` & `PT_GNU_EH_FRAME` (`0x6474E550`) DWARF CFI Parser
// ============================================================================

uint64_t find_pt_load_end_for_vaddr(const elf64_ehdr_wire_t *eh, uint64_t vaddr) {
    if (eh) {
        for (uint16_t i = 0; i < eh->e_phnum; i++) {
            const elf64_phdr_wire_t *ph = get_raw_phdr(eh, i);
            if (!ph) {
                break;
            }
            if (ph->p_type == kPtLoad && ph->p_memsz > 0) {
                const uint64_t seg_v = ph->p_vaddr + g_target.load_bias;
                const uint64_t bound = (ph->p_filesz > 0 && vaddr < seg_v + ph->p_filesz)
                                           ? ph->p_filesz
                                           : ph->p_memsz;
                if (vaddr >= seg_v && vaddr < seg_v + bound) {
                    return seg_v + bound;
                }
            }
        }
    }

    for (int i = 0; i < g_target.segment_count; i++) {
        const re_segment_t &seg = g_target.segments[i];
        if (seg.p_type == kPtLoad && seg.memsz > 0) {
            const uint64_t bound = (seg.filesz > 0 && vaddr < seg.vaddr + seg.filesz)
                                       ? seg.filesz
                                       : seg.memsz;
            if (vaddr >= seg.vaddr && vaddr < seg.vaddr + bound) {
                return seg.vaddr + bound;
            }
        }
    }
    return 0;
}

bool locate_elf64_eh_frame(uint64_t *out_eh_vaddr,
                           uint64_t *out_eh_size,
                           uint64_t *out_hdr_vaddr,
                           bool     *out_exact_section) {
    const elf64_ehdr_wire_t *eh = get_valid_elf64_ehdr();
    if (!eh) {
        return false;
    }

    uint64_t hdr_vaddr = 0;
    uint64_t hdr_size  = 0;

    // Locate .eh_frame_hdr via PT_GNU_EH_FRAME or named section (needed for DW_EH_PE_datarel & fallback)
    for (uint16_t i = 0; i < eh->e_phnum; i++) {
        const elf64_phdr_wire_t *ph = get_raw_phdr(eh, i);
        if (!ph) {
            break;
        }
        if (ph->p_type == kPtGnuEhFrame) {
            const uint64_t span = (ph->p_filesz > 0) ? ph->p_filesz : ph->p_memsz;
            if (span >= 8ULL) {
                hdr_vaddr = ph->p_vaddr + g_target.load_bias;
                hdr_size  = span;
                break;
            }
        }
    }

    if (hdr_vaddr == 0) {
        for (int i = 0; i < g_target.section_count; i++) {
            if (kstrcmp(g_target.sections[i].name, ".eh_frame_hdr") == 0 &&
                g_target.sections[i].vaddr != 0 && g_target.sections[i].size >= 8ULL) {
                hdr_vaddr = g_target.sections[i].vaddr;
                hdr_size  = g_target.sections[i].size;
                break;
            }
        }
    }

    if (out_hdr_vaddr) {
        *out_hdr_vaddr = hdr_vaddr;
    }

    // 1. Named ".eh_frame" section in g_target.sections
    for (int i = 0; i < g_target.section_count; i++) {
        const re_section_t &sec = g_target.sections[i];
        if (kstrcmp(sec.name, ".eh_frame") == 0 && sec.vaddr != 0 && sec.size >= 8ULL) {
            *out_eh_vaddr      = sec.vaddr;
            *out_eh_size       = sec.size;
            *out_exact_section = true;
            return true;
        }
    }

    // 2. Check raw ELF section headers in case target had > RE_MAX_SECTIONS (32) sections
    if (eh->e_shstrndx < eh->e_shnum) {
        const elf64_shdr_wire_t *shstr = get_raw_shdr(eh, eh->e_shstrndx);
        if (shstr && shstr->sh_offset <= g_target.raw_size &&
            shstr->sh_size <= g_target.raw_size - shstr->sh_offset) {
            const char  *strtab = (const char *)(g_target.raw_data + shstr->sh_offset);
            const size_t strsz  = (size_t)shstr->sh_size;

            for (uint16_t i = 0; i < eh->e_shnum; i++) {
                const elf64_shdr_wire_t *sh = get_raw_shdr(eh, i);
                if (!sh || sh->sh_name >= strsz || sh->sh_size < 8ULL) {
                    continue;
                }
                if (strsz - sh->sh_name >= 10U &&
                    kstrncmp(strtab + sh->sh_name, ".eh_frame", 10U) == 0 &&
                    strtab[sh->sh_name + 9U] == '\0') {
                    const uint64_t v = (sh->sh_flags & kShfAlloc)
                                           ? (sh->sh_addr + g_target.load_bias)
                                           : sh->sh_addr;
                    if (v != 0) {
                        *out_eh_vaddr      = v;
                        *out_eh_size       = sh->sh_size;
                        *out_exact_section = true;
                        return true;
                    }
                }
            }
        }
    }

    // 3. Stripped / Sectionless / Corrupted-Shdr fallback via PT_GNU_EH_FRAME (.eh_frame_hdr)
    if (hdr_vaddr != 0 && hdr_size >= 8ULL) {
        uint8_t hdr_buf[32];
        const size_t rd_sz = (hdr_size < sizeof(hdr_buf)) ? (size_t)hdr_size : sizeof(hdr_buf);
        if (re_read_vmem(hdr_vaddr, hdr_buf, rd_sz)) {
            const uint8_t version          = hdr_buf[0];
            const uint8_t eh_frame_ptr_enc = hdr_buf[1];

            if (version == 1U && eh_frame_ptr_enc != kDwEhPeOmit) {
                size_t   pos          = 4U;
                uint64_t eh_frame_ptr = 0;
                const uint64_t text_base = find_text_base_vaddr();

                if (decode_eh_pointer(hdr_buf, rd_sz, &pos, eh_frame_ptr_enc,
                                      hdr_vaddr, hdr_vaddr, text_base,
                                      false, true, &eh_frame_ptr) &&
                    eh_frame_ptr != 0) {
                    const uint64_t seg_end = find_pt_load_end_for_vaddr(eh, eh_frame_ptr);
                    if (seg_end > eh_frame_ptr && (seg_end - eh_frame_ptr) >= 8ULL) {
                        *out_eh_vaddr      = eh_frame_ptr;
                        *out_eh_size       = seg_end - eh_frame_ptr;
                        *out_exact_section = false;
                        return true;
                    }
                }
            }
        }
    }

    return false;
}

const cie_entry_t *find_cached_cie(const cie_entry_t *cies, size_t cie_slots_used, uint64_t cie_off) {
    for (size_t k = cie_slots_used; k > 0; k--) {
        if (cies[k - 1U].valid && cies[k - 1U].cie_offset == cie_off) {
            return &cies[k - 1U];
        }
    }
    return nullptr;
}

void recover_elf64_eh_frame(unwind_report_t *rep) {
    uint64_t eh_vaddr      = 0;
    uint64_t eh_size       = 0;
    uint64_t hdr_vaddr     = 0;
    bool     exact_section = false;

    if (!locate_elf64_eh_frame(&eh_vaddr, &eh_size, &hdr_vaddr, &exact_section)) {
        return;
    }

    if (eh_size > kMaxEhFrameAlloc) {
        eh_size = kMaxEhFrameAlloc;
    }

    uint8_t *eh_buf = (uint8_t *)enterprise_alloc((size_t)eh_size);
    if (!eh_buf) {
        return;
    }

    if (!re_read_vmem(eh_vaddr, eh_buf, (size_t)eh_size)) {
        enterprise_free(eh_buf);
        return;
    }

    cie_entry_t *cies = (cie_entry_t *)enterprise_zalloc(kMaxCachedCies * sizeof(cie_entry_t));
    if (!cies) {
        enterprise_free(eh_buf);
        return;
    }

    rep->has_eh_frame   = true;
    rep->eh_frame_vaddr = eh_vaddr;
    rep->eh_frame_size  = eh_size;

    const uint64_t text_base    = find_text_base_vaddr();
    const uint64_t datarel_base = (hdr_vaddr != 0) ? hdr_vaddr : eh_vaddr;
    const size_t   total_len    = (size_t)eh_size;

    size_t cie_used   = 0;
    size_t pos        = 0;
    size_t parsed_end = 0;

    while (pos + 4U <= total_len) {
        const size_t rec_start = pos;
        uint32_t     len32     = 0;
        kmemcpy(&len32, eh_buf + pos, 4U);
        pos += 4U;

        if (len32 == 0U) {
            parsed_end = pos;
            break;
        }

        uint64_t rec_len = (uint64_t)len32;
        if (len32 == 0xFFFFFFFFU) {
            if (pos + 8U > total_len) {
                break;
            }
            kmemcpy(&rec_len, eh_buf + pos, 8U);
            pos += 8U;
        }

        if (rec_len < 4ULL || rec_len > (uint64_t)(total_len - pos)) {
            break;
        }

        const size_t record_end = pos + (size_t)rec_len;
        const size_t cie_id_pos = pos;
        uint32_t     cie_id     = 0;
        kmemcpy(&cie_id, eh_buf + pos, 4U);
        pos += 4U;

        if (cie_id == 0U) {
            // Common Information Entry (CIE)
            if (pos >= record_end) {
                break;
            }
            const uint8_t version = eh_buf[pos++];
            if (version != 1U && version != 3U && version != 4U) {
                if (!exact_section) break;
                pos = record_end;
                continue;
            }

            char   aug[16];
            size_t aug_len  = 0;
            bool   aug_term = false;
            bool   aug_ok   = true;

            while (pos < record_end) {
                const uint8_t ch = eh_buf[pos++];
                if (ch == 0U) {
                    aug_term = true;
                    break;
                }
                if (ch < 0x20U || ch > 0x7EU || aug_len + 1U >= sizeof(aug)) {
                    aug_ok = false;
                    break;
                }
                aug[aug_len++] = (char)ch;
            }
            aug[aug_len] = '\0';

            if (!aug_term || !aug_ok) {
                if (!exact_section) break;
                pos = record_end;
                continue;
            }

            // Legacy GCC 2.x "eh" augmentation carries an 8-byte pointer before alignment factors
            if (kstrcmp(aug, "eh") == 0) {
                if (pos + 8U > record_end) {
                    if (!exact_section) break;
                    pos = record_end;
                    continue;
                }
                pos += 8U;
            }

            // DWARF v4 CIE header includes address_size + segment_selector_size
            if (version == 4U) {
                if (pos + 2U > record_end) {
                    if (!exact_section) break;
                    pos = record_end;
                    continue;
                }
                pos += 2U;
            }

            uint64_t code_align = 0;
            int64_t  data_align = 0;
            uint64_t ra_reg     = 0;

            if (!read_uleb128(eh_buf, record_end, &pos, &code_align) ||
                !read_sleb128(eh_buf, record_end, &pos, &data_align)) {
                if (!exact_section) break;
                pos = record_end;
                continue;
            }

            if (version == 1U) {
                if (pos >= record_end) {
                    if (!exact_section) break;
                    pos = record_end;
                    continue;
                }
                ra_reg = (uint64_t)eh_buf[pos++];
            } else {
                if (!read_uleb128(eh_buf, record_end, &pos, &ra_reg)) {
                    if (!exact_section) break;
                    pos = record_end;
                    continue;
                }
            }
            (void)ra_reg;

            uint8_t fde_ptr_enc = kDwEhPeAbsPtr;
            uint8_t lsda_enc    = kDwEhPeOmit;
            bool    has_z       = (aug[0] == 'z');
            bool    cie_ok      = true;

            if (has_z) {
                uint64_t z_len = 0;
                if (!read_uleb128(eh_buf, record_end, &pos, &z_len) ||
                    z_len > (uint64_t)(record_end - pos)) {
                    cie_ok = false;
                } else {
                    const size_t aug_end = pos + (size_t)z_len;
                    for (size_t ai = 1U; ai < aug_len && pos < aug_end; ai++) {
                        const char ac = aug[ai];
                        if (ac == 'R') {
                            fde_ptr_enc = eh_buf[pos++];
                        } else if (ac == 'L') {
                            lsda_enc = eh_buf[pos++];
                        } else if (ac == 'P') {
                            const uint8_t p_enc = eh_buf[pos++];
                            uint64_t      p_ptr = 0;
                            if (!decode_eh_pointer(eh_buf, aug_end, &pos, p_enc,
                                                   eh_vaddr, datarel_base, text_base,
                                                   false, false, &p_ptr)) {
                                cie_ok = false;
                                break;
                            }
                        } else if (ac == 'S' || ac == 'B' || ac == 'G') {
                            // Signal frame ('S'), AArch64 PAC B-key ('B'), or MTE ('G'): 0 bytes
                        } else {
                            pos = aug_end;
                            break;
                        }
                    }
                    pos = aug_end;
                }
            }

            if (!cie_ok) {
                if (!exact_section) break;
                pos = record_end;
                continue;
            }

            const size_t slot = (cie_used < kMaxCachedCies)
                                    ? cie_used++
                                    : (rep->cie_count % kMaxCachedCies);
            cies[slot].cie_offset  = (uint64_t)rec_start;
            cies[slot].fde_ptr_enc = fde_ptr_enc;
            cies[slot].lsda_enc    = lsda_enc;
            cies[slot].has_z_aug   = has_z;
            cies[slot].valid       = true;

            rep->cie_count++;
            parsed_end = record_end;
            pos        = record_end;
        } else {
            // Frame Description Entry (FDE): cie_pos = cie_id_pos - cie_id
            if ((uint64_t)cie_id > (uint64_t)cie_id_pos) {
                if (!exact_section) break;
                pos = record_end;
                continue;
            }

            const uint64_t     cie_off = (uint64_t)cie_id_pos - (uint64_t)cie_id;
            const cie_entry_t *cie     = find_cached_cie(cies, cie_used, cie_off);
            if (!cie) {
                if (!exact_section) break;
                pos = record_end;
                continue;
            }

            uint64_t pc_begin = 0;
            uint64_t pc_range = 0;

            if (!decode_eh_pointer(eh_buf, record_end, &pos, cie->fde_ptr_enc,
                                   eh_vaddr, datarel_base, text_base,
                                   false, true, &pc_begin) ||
                !decode_eh_pointer(eh_buf, record_end, &pos,
                                   (uint8_t)(cie->fde_ptr_enc & 0x0FU),
                                   eh_vaddr, datarel_base, text_base,
                                   true, false, &pc_range)) {
                if (!exact_section) break;
                pos = record_end;
                continue;
            }

            rep->fde_total++;
            parsed_end = record_end;

            if (pc_range > 0 &&
                pc_begin >= g_target.base_vaddr &&
                pc_begin < g_target.end_vaddr) {
                register_unwind_function(pc_begin, pc_range, rep, false);
            }

            pos = record_end;
        }
    }

    if (!exact_section && parsed_end > 0) {
        rep->eh_frame_size = (uint64_t)parsed_end;
    }

    enterprise_free(cies);
    enterprise_free(eh_buf);
}

// ============================================================================
// 3. Windows x64 PE32+ `.pdata` Exception Directory Unwind Parser
// ============================================================================

bool locate_pe64_pdata(uint64_t *out_vaddr, uint64_t *out_size) {
    if (!g_target.loaded || !g_target.is_pe64) {
        return false;
    }

    // 1. Check PE32+ OptionalHeader DataDirectory[3] (IMAGE_DIRECTORY_ENTRY_EXCEPTION)
    if (g_target.raw_data && g_target.raw_size >= 0x100U) {
        const pe_dos_hdr_wire_t *dos = (const pe_dos_hdr_wire_t *)g_target.raw_data;
        if (dos->e_magic == kPeDosMagic && dos->e_lfanew >= 4) {
            const uint64_t pe_off = (uint64_t)(uint32_t)dos->e_lfanew;
            if (pe_off + 4ULL + sizeof(pe_file_hdr_wire_t) + kPeOptFixedSize <=
                (uint64_t)g_target.raw_size) {
                uint32_t nt_sig = 0;
                kmemcpy(&nt_sig, g_target.raw_data + pe_off, 4U);
                const pe_file_hdr_wire_t *fh =
                    (const pe_file_hdr_wire_t *)(g_target.raw_data + pe_off + 4ULL);

                if (nt_sig == kPeNtSignature &&
                    fh->SizeOfOptionalHeader >=
                        kPeOptFixedSize + (kPeDirException + 1U) * sizeof(pe_data_dir_wire_t) &&
                    pe_off + 4ULL + sizeof(pe_file_hdr_wire_t) + (uint64_t)fh->SizeOfOptionalHeader <=
                        (uint64_t)g_target.raw_size) {
                    const pe_opt_hdr64_wire_t *opt =
                        (const pe_opt_hdr64_wire_t *)(g_target.raw_data + pe_off + 4ULL +
                                                      sizeof(pe_file_hdr_wire_t));
                    if (opt->Magic == kPeOptMagicPe32Plus &&
                        opt->NumberOfRvaAndSizes > kPeDirException) {
                        const uint32_t rva = opt->DataDirectory[kPeDirException].VirtualAddress;
                        const uint32_t sz  = opt->DataDirectory[kPeDirException].Size;
                        if (rva != 0U && sz >= sizeof(pe_runtime_func_wire_t)) {
                            const uint64_t v = g_target.base_vaddr + (uint64_t)rva;
                            if (v >= g_target.base_vaddr && v < g_target.end_vaddr) {
                                const uint64_t max_sz = g_target.end_vaddr - v;
                                *out_vaddr = v;
                                *out_size  = ((uint64_t)sz <= max_sz) ? (uint64_t)sz : max_sz;
                                return true;
                            }
                        }
                    }
                }
            }
        }
    }

    // 2. Fallback to named ".pdata" section in g_target.sections
    for (int i = 0; i < g_target.section_count; i++) {
        const re_section_t &sec = g_target.sections[i];
        if (kstrcmp(sec.name, ".pdata") == 0 &&
            sec.vaddr >= g_target.base_vaddr &&
            sec.size >= sizeof(pe_runtime_func_wire_t)) {
            *out_vaddr = sec.vaddr;
            *out_size  = sec.size;
            return true;
        }
    }

    return false;
}

void recover_pe64_pdata(unwind_report_t *rep) {
    uint64_t pdata_vaddr = 0;
    uint64_t pdata_size  = 0;
    if (!locate_pe64_pdata(&pdata_vaddr, &pdata_size)) {
        return;
    }

    rep->has_pe_pdata = true;

    const uint64_t num_entries = pdata_size / sizeof(pe_runtime_func_wire_t);
    const uint64_t max_entries = (num_entries > (uint64_t)SCALE_MAX_FUNCTIONS)
                                     ? (uint64_t)SCALE_MAX_FUNCTIONS
                                     : num_entries;
    const uint64_t image_span  = (g_target.end_vaddr > g_target.base_vaddr)
                                     ? (g_target.end_vaddr - g_target.base_vaddr)
                                     : 0ULL;

    for (uint64_t i = 0; i < max_entries; i++) {
        pe_runtime_func_wire_t entry;
        if (!re_read_vmem(pdata_vaddr + i * sizeof(pe_runtime_func_wire_t),
                          &entry, sizeof(entry))) {
            break;
        }

        if (entry.begin_rva == 0U && entry.end_rva == 0U && entry.unwind_info_rva == 0U) {
            continue;
        }
        if (entry.begin_rva == 0U || entry.end_rva <= entry.begin_rva) {
            continue;
        }
        if ((uint64_t)entry.end_rva > image_span) {
            continue;
        }

        const uint64_t pc_begin = g_target.base_vaddr + (uint64_t)entry.begin_rva;
        const uint64_t pc_range = (uint64_t)(entry.end_rva - entry.begin_rva);
        register_unwind_function(pc_begin, pc_range, rep, true);
    }
}

} // namespace

// ============================================================================
// Public Unwind & PLT Recovery API
// ============================================================================

EXTERN_C_BEGIN

int unwind_recover_all(unwind_report_t *out_report) {
    unwind_report_t rep;
    kmemset(&rep, 0, sizeof(rep));

    if (!g_target.loaded) {
        g_last_report     = rep;
        g_has_last_report = false;
        g_last_target_raw = nullptr;
        if (out_report) {
            *out_report = rep;
        }
        return 0;
    }

    if (!scale_index_is_ready()) {
        scale_index_init();
    } else if (scale_symbol_count() > 0) {
        scale_finalize_sort();
    }

    if (g_target.is_elf64) {
        // Run dynamic @plt stub synthesis first so @plt names take priority over
        // linker-generated .plt/.plt.got FDEs and fit inside legacy g_target.symbols!
        recover_elf64_plt_stubs(&rep);
        recover_elf64_eh_frame(&rep);
    } else if (g_target.is_pe64) {
        recover_pe64_pdata(&rep);
    }

    sort_legacy_tables();
    scale_finalize_sort();

    g_last_report     = rep;
    g_has_last_report = true;
    g_last_target_raw = g_target.raw_data;

    if (out_report) {
        *out_report = rep;
    }

    return (int)(rep.eh_funcs_recovered + rep.pdata_funcs_recovered + rep.plt_stubs_recovered);
}

void unwind_get_last_report(unwind_report_t *out_report) {
    if (!out_report) {
        return;
    }
    if (!g_target.loaded) {
        kmemset(out_report, 0, sizeof(*out_report));
        return;
    }
    *out_report = g_last_report;
}

void unwind_print_report(void) {
    if (!g_target.loaded) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[UNWIND] No target binary currently loaded.\n");
        return;
    }

    if (!g_has_last_report || g_last_target_raw != g_target.raw_data) {
        unwind_recover_all(nullptr);
    }

    const unwind_report_t &r = g_last_report;

    kprintf_color(COLOR_NEON_CYAN, "\x1b[96m",
                  "\n  ====================[ UNWIND & @PLT FUNCTION RECOVERY ]=====================\n");
    kprintf_color(COLOR_FG_PRIMARY, "\x1b[37m",
                  "  Target Binary      : %s (%s)\n",
                  g_target.filepath,
                  g_target.is_pe64 ? "Win64 PE32+" : (g_target.is_elf64 ? "ELF64" : "RAW"));

    if (r.has_eh_frame) {
        kprintf_color(COLOR_NEON_GREEN, "\x1b[92m",
                      "  ELF64 .eh_frame    : 0x%08llx (%llu bytes) | CIEs: %u | FDEs: %u | Recovered: %u\n",
                      (unsigned long long)r.eh_frame_vaddr,
                      (unsigned long long)r.eh_frame_size,
                      r.cie_count,
                      r.fde_total,
                      r.eh_funcs_recovered);
    } else if (g_target.is_elf64) {
        kprintf_color(COLOR_FG_DIM, "\x1b[90m",
                      "  ELF64 .eh_frame    : <not present>\n");
    }

    if (r.has_pe_pdata) {
        kprintf_color(COLOR_NEON_GREEN, "\x1b[92m",
                      "  PE32+ .pdata Table : ACTIVE | RUNTIME_FUNCTION Unwind Entries Recovered: %u\n",
                      r.pdata_funcs_recovered);
    } else if (g_target.is_pe64) {
        kprintf_color(COLOR_FG_DIM, "\x1b[90m",
                      "  PE32+ .pdata Table : <not present>\n");
    }

    if (g_target.is_elf64) {
        kprintf_color(r.plt_stubs_recovered > 0 ? COLOR_NEON_MAGENTA : COLOR_FG_DIM,
                      r.plt_stubs_recovered > 0 ? "\x1b[95m" : "\x1b[90m",
                      "  Dynamic @plt Stubs : %u synthesized (%s)\n",
                      r.plt_stubs_recovered,
                      r.has_plt_relocs ? "PT_DYNAMIC / .rela.plt / .rela.dyn" : "no GOT relocs");
    }

    if (r.min_func_vaddr != 0 && r.max_func_vaddr >= r.min_func_vaddr) {
        kprintf_color(COLOR_NEON_AMBER, "\x1b[93m",
                      "  Recovered Span     : [0x%08llx .. 0x%08llx] | Scale Index: %u funcs, %u syms\n",
                      (unsigned long long)r.min_func_vaddr,
                      (unsigned long long)r.max_func_vaddr,
                      scale_function_count(),
                      scale_symbol_count());
    } else {
        kprintf_color(COLOR_FG_DIM, "\x1b[90m",
                      "  Recovered Span     : [none] | Scale Index: %u funcs, %u syms\n",
                      scale_function_count(),
                      scale_symbol_count());
    }

    // Print synthesized @plt import stubs if present
    const uint32_t total_syms = scale_symbol_count();
    uint32_t       plt_shown  = 0;
    for (uint32_t i = 0; i < total_syms && plt_shown < 16U; i++) {
        const scale_sym_entry_t *sym = scale_get_symbol(i);
        if (!sym || sym->source != kSrcPlt || sym->type != kSttFunc) {
            continue;
        }
        if (plt_shown == 0U) {
            kprintf_color(COLOR_FG_DIM, "\x1b[90m",
                          "  -----------------------[ Synthesized @plt Thunks ]--------------------------\n");
        }
        kprintf_color(COLOR_NEON_MAGENTA, "\x1b[95m",
                      "    [PLT #%02u] 0x%08llx (%2lluB) -> %s\n",
                      plt_shown,
                      (unsigned long long)sym->vaddr,
                      (unsigned long long)sym->size,
                      sym->name);
        plt_shown++;
    }

    // Print sample recovered functions from scale_index
    const uint32_t total_fns = scale_function_count();
    if (total_fns > 0U) {
        kprintf_color(COLOR_FG_DIM, "\x1b[90m",
                      "  ----------------------[ Sample Recovered Functions ]------------------------\n");
        const uint32_t head_limit = (total_fns > 10U) ? 8U : total_fns;
        for (uint32_t i = 0; i < head_limit; i++) {
            const scale_func_entry_t *fn = scale_get_function(i);
            if (!fn) {
                continue;
            }
            const uint64_t sz = (fn->end_addr > fn->start_addr) ? (fn->end_addr - fn->start_addr) : 0ULL;
            kprintf_color(COLOR_FG_PRIMARY, "\x1b[37m",
                          "    [#%04u] [0x%08llx .. 0x%08llx) (%4lluB)  %s\n",
                          i,
                          (unsigned long long)fn->start_addr,
                          (unsigned long long)fn->end_addr,
                          (unsigned long long)sz,
                          fn->name);
        }
        if (total_fns > head_limit) {
            if (total_fns > head_limit + 3U) {
                kprintf_color(COLOR_FG_DIM, "\x1b[90m",
                              "    ... (%u intermediate functions omitted) ...\n",
                              total_fns - head_limit - 3U);
            }
            const uint32_t tail_start = (total_fns > head_limit + 3U) ? (total_fns - 3U) : head_limit;
            for (uint32_t i = tail_start; i < total_fns; i++) {
                const scale_func_entry_t *fn = scale_get_function(i);
                if (!fn) {
                    continue;
                }
                const uint64_t sz = (fn->end_addr > fn->start_addr) ? (fn->end_addr - fn->start_addr) : 0ULL;
                kprintf_color(COLOR_FG_PRIMARY, "\x1b[37m",
                              "    [#%04u] [0x%08llx .. 0x%08llx) (%4lluB)  %s\n",
                              i,
                              (unsigned long long)fn->start_addr,
                              (unsigned long long)fn->end_addr,
                              (unsigned long long)sz,
                              fn->name);
            }
        }
    }

    kprintf_color(COLOR_NEON_CYAN, "\x1b[96m",
                  "  ============================================================================\n");
}

EXTERN_C_END
