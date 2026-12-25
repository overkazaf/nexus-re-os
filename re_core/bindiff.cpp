#include "bindiff.h"
#include "re_core.h"
#include "pe_win64.h"
#include "cross_arch.h"
#include "tarfs.h"
#include "ata_disk.h"
#include "memory.h"
#include "klibc.h"

// ============================================================================
// NEXUS-RE OS v5.0 TITAN // Structural CFG & Instruction-Level Binary Diffing
// Pure integer Ring-0 implementation (-mno-sse, zero FPU, heap-backed tables)
// ============================================================================

namespace {

// Capacity & scoring constants
constexpr int      DIFF_MAX_SECTIONS    = 24;
constexpr int      DIFF_MAX_SEGMENTS    = 16;
constexpr int      DIFF_MAX_FUNCS       = 64;
constexpr int      DIFF_MAX_MNEM_TOKENS = 64;
constexpr int      DIFF_MAX_FUNC_INSNS  = 256;
constexpr int      DIFF_MAX_PE_IMPORTS  = 64;
constexpr int      DIFF_MAX_HUNKS       = 16;
constexpr uint32_t DIFF_SIM_THRESHOLD   = 550U; // 55.0% structural similarity floor

// Section flag bits (internal normalized flags)
constexpr uint32_t DSEC_WRITE  = 0x1U;
constexpr uint32_t DSEC_ALLOC  = 0x2U;
constexpr uint32_t DSEC_EXEC   = 0x4U;
constexpr uint32_t DSEC_NOBITS = 0x8U;

// Function match classification
enum diff_match_status_t : uint8_t {
    DIFF_STATUS_UNMATCHED = 0,
    DIFF_STATUS_IDENTICAL = 1,
    DIFF_STATUS_MODIFIED  = 2,
    DIFF_STATUS_REMOVED   = 3,
    DIFF_STATUS_ADDED     = 4
};

// ============================================================================
// Standalone ELF64 & Win64 PE32+ Wire Headers
// ============================================================================

constexpr uint8_t  BD_ELF_MAG0      = 0x7FU;
constexpr uint8_t  BD_ELF_MAG1      = 'E';
constexpr uint8_t  BD_ELF_MAG2      = 'L';
constexpr uint8_t  BD_ELF_MAG3      = 'F';
constexpr uint8_t  BD_ELFCLASS64    = 2U;
constexpr uint8_t  BD_ELFDATA2LSB   = 1U;

constexpr uint16_t BD_ET_REL        = 1U;
constexpr uint16_t BD_ET_DYN        = 3U;

constexpr uint32_t BD_PT_LOAD       = 1U;
constexpr uint32_t BD_PF_X          = 0x1U;

constexpr uint32_t BD_SHT_NULL      = 0U;
constexpr uint32_t BD_SHT_SYMTAB    = 2U;
constexpr uint32_t BD_SHT_NOBITS    = 8U;
constexpr uint32_t BD_SHT_DYNSYM    = 11U;

constexpr uint64_t BD_SHF_WRITE     = 0x1ULL;
constexpr uint64_t BD_SHF_ALLOC     = 0x2ULL;
constexpr uint64_t BD_SHF_EXECINSTR = 0x4ULL;

constexpr uint16_t BD_SHN_UNDEF     = 0U;
constexpr uint16_t BD_SHN_ABS       = 0xFFF1U;

constexpr uint8_t  BD_STT_NOTYPE    = 0U;
constexpr uint8_t  BD_STT_FUNC      = 2U;
constexpr uint8_t  BD_STT_SECTION   = 3U;
constexpr uint8_t  BD_STT_FILE      = 4U;

struct PACKED bd_elf64_ehdr_t {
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

struct PACKED bd_elf64_phdr_t {
    uint32_t p_type;
    uint32_t p_flags;
    uint64_t p_offset;
    uint64_t p_vaddr;
    uint64_t p_paddr;
    uint64_t p_filesz;
    uint64_t p_memsz;
    uint64_t p_align;
};

struct PACKED bd_elf64_shdr_t {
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

struct PACKED bd_elf64_sym_t {
    uint32_t st_name;
    uint8_t  st_info;
    uint8_t  st_other;
    uint16_t st_shndx;
    uint64_t st_value;
    uint64_t st_size;
};

constexpr uint16_t BD_PE_DOS_MAGIC          = 0x5A4DU;     // "MZ"
constexpr uint32_t BD_PE_NT_SIGNATURE       = 0x00004550U; // "PE\0\0"
constexpr uint16_t BD_PE_MACHINE_AMD64      = 0x8664U;
constexpr uint16_t BD_PE_OPT_MAGIC_PE32PLUS = 0x020BU;
constexpr uint16_t BD_PE_FILE_DLL           = 0x2000U;
constexpr size_t   BD_PE_OPT_FIXED_SIZE     = 112U;
constexpr uint32_t BD_PE_MAX_DIRS           = 16U;
constexpr uint32_t BD_PE_DIR_EXPORT         = 0U;
constexpr uint32_t BD_PE_DIR_IMPORT         = 1U;
constexpr uint64_t BD_PE_ORDINAL_FLAG64     = (1ULL << 63);

constexpr uint32_t BD_PE_SCN_UNINIT_DATA    = 0x00000080U;
constexpr uint32_t BD_PE_SCN_MEM_DISCARD    = 0x02000000U;
constexpr uint32_t BD_PE_SCN_MEM_EXECUTE    = 0x20000000U;
constexpr uint32_t BD_PE_SCN_MEM_READ       = 0x40000000U;
constexpr uint32_t BD_PE_SCN_MEM_WRITE      = 0x80000000U;

constexpr uint8_t  BD_COFF_CLASS_EXTERNAL   = 2U;
constexpr uint8_t  BD_COFF_CLASS_STATIC     = 3U;
constexpr uint16_t BD_COFF_DTYPE_FUNCTION   = 2U;

struct PACKED bd_pe_dos_hdr_t {
    uint16_t e_magic;
    uint16_t e_pad[29];
    int32_t  e_lfanew;
};

struct PACKED bd_pe_file_hdr_t {
    uint16_t Machine;
    uint16_t NumberOfSections;
    uint32_t TimeDateStamp;
    uint32_t PointerToSymbolTable;
    uint32_t NumberOfSymbols;
    uint16_t SizeOfOptionalHeader;
    uint16_t Characteristics;
};

struct PACKED bd_pe_data_dir_t {
    uint32_t VirtualAddress;
    uint32_t Size;
};

struct PACKED bd_pe_opt_hdr64_t {
    uint16_t         Magic;
    uint8_t          MajorLinkerVersion;
    uint8_t          MinorLinkerVersion;
    uint32_t         SizeOfCode;
    uint32_t         SizeOfInitializedData;
    uint32_t         SizeOfUninitializedData;
    uint32_t         AddressOfEntryPoint;
    uint32_t         BaseOfCode;
    uint64_t         ImageBase;
    uint32_t         SectionAlignment;
    uint32_t         FileAlignment;
    uint16_t         MajorOperatingSystemVersion;
    uint16_t         MinorOperatingSystemVersion;
    uint16_t         MajorImageVersion;
    uint16_t         MinorImageVersion;
    uint16_t         MajorSubsystemVersion;
    uint16_t         MinorSubsystemVersion;
    uint32_t         Win32VersionValue;
    uint32_t         SizeOfImage;
    uint32_t         SizeOfHeaders;
    uint32_t         CheckSum;
    uint16_t         Subsystem;
    uint16_t         DllCharacteristics;
    uint64_t         SizeOfStackReserve;
    uint64_t         SizeOfStackCommit;
    uint64_t         SizeOfHeapReserve;
    uint64_t         SizeOfHeapCommit;
    uint32_t         LoaderFlags;
    uint32_t         NumberOfRvaAndSizes;
    bd_pe_data_dir_t DataDirectory[BD_PE_MAX_DIRS];
};

struct PACKED bd_pe_sec_hdr_t {
    uint8_t  Name[8];
    uint32_t VirtualSize;
    uint32_t VirtualAddress;
    uint32_t SizeOfRawData;
    uint32_t PointerToRawData;
    uint32_t PointerToRelocations;
    uint32_t PointerToLinenumbers;
    uint16_t NumberOfRelocations;
    uint16_t NumberOfLinenumbers;
    uint32_t Characteristics;
};

struct PACKED bd_pe_import_desc_t {
    uint32_t OriginalFirstThunk;
    uint32_t TimeDateStamp;
    uint32_t ForwarderChain;
    uint32_t Name;
    uint32_t FirstThunk;
};

struct PACKED bd_pe_export_dir_t {
    uint32_t Characteristics;
    uint32_t TimeDateStamp;
    uint16_t MajorVersion;
    uint16_t MinorVersion;
    uint32_t Name;
    uint32_t Base;
    uint32_t NumberOfFunctions;
    uint32_t NumberOfNames;
    uint32_t AddressOfFunctions;
    uint32_t AddressOfNames;
    uint32_t AddressOfNameOrdinals;
};

struct PACKED bd_coff_sym_t {
    union {
        char ShortName[8];
        struct {
            uint32_t Zeroes;
            uint32_t Offset;
        } LongName;
    } N;
    uint32_t Value;
    int16_t  SectionNumber;
    uint16_t Type;
    uint8_t  StorageClass;
    uint8_t  NumberOfAuxSymbols;
};

// ============================================================================
// Heap-Allocated Binary Feature & Workspace Descriptors
// ============================================================================

struct diff_section_t {
    char     name[32];
    uint64_t vaddr;
    uint64_t rva;
    uint64_t file_off;
    uint64_t size;
    uint64_t raw_avail;
    uint32_t flags;
    uint32_t entropy_hundredths;
    uint32_t crc32;
};

struct diff_segment_t {
    uint64_t vaddr;
    uint64_t file_off;
    uint64_t filesz;
    uint64_t memsz;
    uint32_t flags; // bit 0: X
};

struct cfg_topology_sig_t {
    uint16_t insn_count;
    uint16_t branch_count;
    uint16_t cond_branch_count;
    uint16_t call_count;
    uint16_t ret_count;
};

struct diff_func_t {
    char               name[48];
    bool               has_real_symbol;
    uint64_t           vaddr;
    uint64_t           rva;
    uint64_t           sym_size_hint;
    uint32_t           size;
    uint32_t           exact_byte_crc32;
    uint32_t           mnemonic_seq_hash;
    cfg_topology_sig_t cfg;
    uint16_t           mnem_token_count;
    uint16_t           mnem_tokens[DIFF_MAX_MNEM_TOKENS];
};

struct diff_pe_iat_slot_t {
    uint64_t iat_vaddr;
    char     func_name[40];
};

struct diff_image_t {
    char               label[96];
    const uint8_t     *raw_data;
    uint8_t           *owned_buf;
    size_t             raw_size;
    bool               is_live;
    bool               is_elf64;
    bool               is_pe64;
    bool               is_stripped;
    uint16_t           e_machine;
    uint64_t           base_vaddr;
    uint64_t           end_vaddr;
    uint64_t           load_bias;
    uint64_t           entry_vaddr;
    uint32_t           overall_entropy_hundredths;

    int                sec_count;
    diff_section_t     sections[DIFF_MAX_SECTIONS];

    int                seg_count;
    diff_segment_t     segments[DIFF_MAX_SEGMENTS];

    int                func_count;
    diff_func_t        funcs[DIFF_MAX_FUNCS];

    uint64_t           shndx_vaddr[64];
    int                pe_import_count;
    diff_pe_iat_slot_t pe_imports[DIFF_MAX_PE_IMPORTS];
};

struct diff_decoded_insn_t {
    uint32_t rel_off;
    uint64_t vaddr;
    uint8_t  len;
    uint8_t  bytes[15];
    char     mnemonic[16];
    char     operands[48];
};

struct diff_func_row_t {
    diff_match_status_t status;
    int16_t             idx_a;
    int16_t             idx_b;
    uint32_t            sim_permille;
    uint64_t            sort_key;
};

struct diff_workspace_t {
    diff_image_t        img_a;
    diff_image_t        img_b;

    int16_t             match_a_to_b[DIFF_MAX_FUNCS];
    int16_t             match_b_to_a[DIFF_MAX_FUNCS];
    diff_match_status_t status_a[DIFF_MAX_FUNCS];
    uint32_t            sim_a[DIFF_MAX_FUNCS];

    int16_t             sec_a_to_b[DIFF_MAX_SECTIONS];
    int16_t             sec_b_to_a[DIFF_MAX_SECTIONS];

    int                 row_count;
    diff_func_row_t     rows[DIFF_MAX_FUNCS * 2];

    diff_decoded_insn_t insns_a[DIFF_MAX_FUNC_INSNS];
    diff_decoded_insn_t insns_b[DIFF_MAX_FUNC_INSNS];

    char                norm_path_a[96];
    char                norm_path_b[96];
    char                norm_target[96];
};

// ============================================================================
// String, Path & Hashing Helpers
// ============================================================================

void copy_str_safe(char *dst, size_t cap, const char *src) {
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

void copy_strtab_safe(char *dst, size_t cap, const char *tab, size_t tab_sz, uint32_t off) {
    if (!dst || cap == 0) return;
    dst[0] = '\0';
    if (!tab || (size_t)off >= tab_sz) return;
    const size_t avail = tab_sz - (size_t)off;
    size_t i = 0;
    while (i + 1 < cap && i < avail && tab[off + i] != '\0') {
        dst[i] = tab[off + i];
        ++i;
    }
    dst[i] = '\0';
}

void normalize_vfs_path(const char *raw, char *out, size_t cap) {
    if (!out || cap == 0) return;
    out[0] = '\0';
    if (!raw) return;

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

    size_t i = 0;
    while (i + 1 < cap && p[i] != '\0') {
        out[i] = p[i];
        ++i;
    }
    while (i > 0 && out[i - 1] == '/') {
        --i;
    }
    out[i] = '\0';
}

uint32_t fnv1a_step_str(uint32_t h, const char *s) {
    if (!s) return h;
    for (size_t i = 0; s[i] != '\0'; ++i) {
        const uint8_t ch = (uint8_t)ktolower(s[i]);
        h ^= (uint32_t)ch;
        h *= 16777619U;
    }
    h ^= (uint32_t)'|';
    h *= 16777619U;
    return h;
}

uint16_t mnem_token16(const char *mnem) {
    uint32_t h = fnv1a_step_str(2166136261U, mnem);
    uint16_t fold = (uint16_t)((h >> 16) ^ (h & 0xFFFFU));
    return (fold == 0U) ? 1U : fold;
}

void format_image_isa(const diff_image_t *img, char *out, size_t cap) {
    if (!img || !out || cap == 0) return;
    if (img->is_pe64) {
        ksnprintf(out, cap, "PE32+ (%s)", cross_arch_name(img->e_machine, true));
    } else if (img->is_elf64) {
        ksnprintf(out, cap, "ELF64 (%s)", cross_arch_name(img->e_machine, false));
    } else {
        copy_str_safe(out, cap, "UNKNOWN");
    }
}

// ============================================================================
// Dual-Source Binary Loading (TarFS, NXFS /disk, & Live Patched g_target)
// ============================================================================

bool resolve_vfs_or_disk_image(const char *req_path, diff_image_t *out_img) {
    if (!req_path || !req_path[0] || !out_img) return false;

    char norm[96];
    normalize_vfs_path(req_path, norm, sizeof(norm));
    if (!norm[0]) return false;

    // 1. Direct TarFS lookup (covers initrd "samples/..." AND mirrored "disk/..." files)
    const tarfs_entry_t *ent = tarfs_find(norm);
    if (!ent) {
        ent = tarfs_find(req_path);
    }
    if (ent && ent->data && ent->size > 0) {
        copy_str_safe(out_img->label, sizeof(out_img->label), ent->name);
        out_img->raw_data  = ent->data;
        out_img->owned_buf = nullptr;
        out_img->raw_size  = ent->size;
        return true;
    }

    // 2. If explicitly under "disk/...", read directly from persistent ATA NXFS volume
    if (kstrncmp(norm, "disk/", 5) == 0) {
        uint8_t *disk_buf = nullptr;
        size_t   disk_sz  = 0;
        if (nxfs_read_file(norm, &disk_buf, &disk_sz) && disk_buf && disk_sz > 0) {
            copy_str_safe(out_img->label, sizeof(out_img->label), norm);
            out_img->raw_data  = disk_buf;
            out_img->owned_buf = disk_buf;
            out_img->raw_size  = disk_sz;
            return true;
        }
        if (disk_buf) kfree(disk_buf);
    }

    // 3. Convenient shorthand resolution: "samples/<name>", "samples/<name>.exe", "disk/<name>"
    char cand[96];
    if (kstrchr(norm, '/') == nullptr) {
        ksnprintf(cand, sizeof(cand), "samples/%s", norm);
        ent = tarfs_find(cand);
        if (ent && ent->data && ent->size > 0) {
            copy_str_safe(out_img->label, sizeof(out_img->label), ent->name);
            out_img->raw_data  = ent->data;
            out_img->owned_buf = nullptr;
            out_img->raw_size  = ent->size;
            return true;
        }

        ksnprintf(cand, sizeof(cand), "disk/%s", norm);
        ent = tarfs_find(cand);
        if (ent && ent->data && ent->size > 0) {
            copy_str_safe(out_img->label, sizeof(out_img->label), ent->name);
            out_img->raw_data  = ent->data;
            out_img->owned_buf = nullptr;
            out_img->raw_size  = ent->size;
            return true;
        }
    }

    if (kstrchr(norm, '.') == nullptr) {
        if (kstrchr(norm, '/') == nullptr) {
            ksnprintf(cand, sizeof(cand), "samples/%s.exe", norm);
        } else {
            ksnprintf(cand, sizeof(cand), "%s.exe", norm);
        }
        ent = tarfs_find(cand);
        if (ent && ent->data && ent->size > 0) {
            copy_str_safe(out_img->label, sizeof(out_img->label), ent->name);
            out_img->raw_data  = ent->data;
            out_img->owned_buf = nullptr;
            out_img->raw_size  = ent->size;
            return true;
        }

        if (kstrchr(norm, '/') == nullptr) {
            ksnprintf(cand, sizeof(cand), "samples/%s.elf", norm);
        } else {
            ksnprintf(cand, sizeof(cand), "%s.elf", norm);
        }
        ent = tarfs_find(cand);
        if (ent && ent->data && ent->size > 0) {
            copy_str_safe(out_img->label, sizeof(out_img->label), ent->name);
            out_img->raw_data  = ent->data;
            out_img->owned_buf = nullptr;
            out_img->raw_size  = ent->size;
            return true;
        }
    }

    // 4. Final fallback: direct NXFS read on persistent ATA disk
    {
        uint8_t *disk_buf = nullptr;
        size_t   disk_sz  = 0;
        if (nxfs_read_file(norm, &disk_buf, &disk_sz) && disk_buf && disk_sz > 0) {
            ksnprintf(out_img->label, sizeof(out_img->label), "disk/%s", norm);
            out_img->raw_data  = disk_buf;
            out_img->owned_buf = disk_buf;
            out_img->raw_size  = disk_sz;
            return true;
        }
        if (disk_buf) kfree(disk_buf);
    }

    return false;
}

bool target_vaddr_to_raw_offset(uint64_t vaddr, size_t *out_off) {
    if (!g_target.loaded || !g_target.raw_data) return false;
    if (g_target.is_pe64) {
        return pe64_vaddr_to_file_offset(vaddr, out_off);
    }
    for (int i = 0; i < g_target.segment_count; ++i) {
        const re_segment_t &seg = g_target.segments[i];
        if (seg.p_type == BD_PT_LOAD && seg.filesz > 0 &&
            vaddr >= seg.vaddr && (vaddr - seg.vaddr) < seg.filesz) {
            const uint64_t foff = seg.file_offset + (vaddr - seg.vaddr);
            if (foff < (uint64_t)g_target.raw_size) {
                if (out_off) *out_off = (size_t)foff;
                return true;
            }
        }
    }
    for (int i = 0; i < g_target.section_count; ++i) {
        const re_section_t &sec = g_target.sections[i];
        if ((sec.sh_flags & BD_SHF_ALLOC) != 0 && sec.sh_type != BD_SHT_NOBITS &&
            vaddr >= sec.vaddr && (vaddr - sec.vaddr) < sec.size) {
            const uint64_t foff = sec.file_offset + (vaddr - sec.vaddr);
            if (foff < (uint64_t)g_target.raw_size) {
                if (out_off) *out_off = (size_t)foff;
                return true;
            }
        }
    }
    return false;
}

bool build_live_target_image(diff_image_t *out_img) {
    if (!g_target.loaded || !g_target.raw_data || g_target.raw_size == 0 || !out_img) {
        return false;
    }

    uint8_t *live_buf = (uint8_t *)kmalloc(g_target.raw_size);
    if (!live_buf) {
        return false;
    }

    // Start from g_target.raw_data (which already reflects all re_write_vmem patches)
    kmemcpy(live_buf, g_target.raw_data, g_target.raw_size);

    // For ELF64 targets, also sync executable code sections from re_read_vmem() so any
    // live sandbox code writes are captured while software INT3 (0xCC) traps are stripped.
    // (PE64 uses g_target.raw_data directly to avoid base-relocation / IAT thunk false diffs.)
    if (g_target.is_elf64 && !g_target.is_pe64) {
        for (int i = 0; i < g_target.section_count; ++i) {
            const re_section_t &sec = g_target.sections[i];
            if ((sec.sh_flags & BD_SHF_EXECINSTR) == 0 || sec.sh_type == BD_SHT_NOBITS) {
                continue;
            }
            if (sec.size == 0 || sec.file_offset > g_target.raw_size ||
                sec.size > g_target.raw_size - sec.file_offset) {
                continue;
            }
            (void)re_read_vmem(sec.vaddr, live_buf + sec.file_offset, (size_t)sec.size);
        }
    }

    ksnprintf(out_img->label, sizeof(out_img->label), "LIVE (%s)",
              g_target.filepath[0] ? g_target.filepath : "in-memory");
    out_img->raw_data  = live_buf;
    out_img->owned_buf = live_buf;
    out_img->raw_size  = g_target.raw_size;
    out_img->is_live   = true;
    return true;
}

// If `bindiff` was invoked with omitted path_a and the TarFS entry was previously overwritten
// in-place by `save`, reconstruct the pristine pre-patch image using g_target.patches[].
void maybe_restore_pristine_from_patch_log(bool path_a_was_implicit, diff_image_t *img_a) {
    if (!path_a_was_implicit || !img_a || !g_target.loaded || g_target.patch_count <= 0) {
        return;
    }
    if (img_a->raw_size != g_target.raw_size || !img_a->raw_data || !g_target.raw_data) {
        return;
    }
    if (kmemcmp(img_a->raw_data, g_target.raw_data, img_a->raw_size) != 0) {
        return;
    }

    uint8_t *pristine = (uint8_t *)kmalloc(img_a->raw_size);
    if (!pristine) return;
    kmemcpy(pristine, img_a->raw_data, img_a->raw_size);

    bool reverted_any = false;
    for (int p = 0; p < g_target.patch_count; ++p) {
        size_t foff = 0;
        if (target_vaddr_to_raw_offset(g_target.patches[p].vaddr, &foff) && foff < img_a->raw_size) {
            pristine[foff] = g_target.patches[p].orig_byte;
            reverted_any   = true;
        }
    }

    if (reverted_any) {
        if (img_a->owned_buf) {
            kfree(img_a->owned_buf);
        }
        img_a->raw_data  = pristine;
        img_a->owned_buf = pristine;
    } else {
        kfree(pristine);
    }
}

// ============================================================================
// Standalone Image Memory Addressing & Multi-Arch Instruction Decoder
// ============================================================================

const uint8_t *image_vaddr_ptr(const diff_image_t *img, uint64_t vaddr, size_t *out_avail) {
    if (out_avail) *out_avail = 0;
    if (!img || !img->raw_data || img->raw_size == 0) return nullptr;

    // 1. Search mapped allocatable sections with backing file bytes
    for (int i = 0; i < img->sec_count; ++i) {
        const diff_section_t &sec = img->sections[i];
        if ((sec.flags & DSEC_ALLOC) == 0 || (sec.flags & DSEC_NOBITS) != 0) continue;
        if (sec.raw_avail == 0) continue;
        if (vaddr >= sec.vaddr && (vaddr - sec.vaddr) < sec.raw_avail) {
            const uint64_t delta = vaddr - sec.vaddr;
            const uint64_t foff  = sec.file_off + delta;
            if (foff < (uint64_t)img->raw_size) {
                const size_t sec_rem  = (size_t)(sec.raw_avail - delta);
                const size_t file_rem = img->raw_size - (size_t)foff;
                if (out_avail) *out_avail = (sec_rem < file_rem) ? sec_rem : file_rem;
                return img->raw_data + (size_t)foff;
            }
        }
    }

    // 2. Fallback to PT_LOAD / PE mapped segments (handles sectionless ELF64 binaries)
    for (int i = 0; i < img->seg_count; ++i) {
        const diff_segment_t &seg = img->segments[i];
        if (seg.filesz == 0) continue;
        if (vaddr >= seg.vaddr && (vaddr - seg.vaddr) < seg.filesz) {
            const uint64_t delta = vaddr - seg.vaddr;
            const uint64_t foff  = seg.file_off + delta;
            if (foff < (uint64_t)img->raw_size) {
                const size_t seg_rem  = (size_t)(seg.filesz - delta);
                const size_t file_rem = img->raw_size - (size_t)foff;
                if (out_avail) *out_avail = (seg_rem < file_rem) ? seg_rem : file_rem;
                return img->raw_data + (size_t)foff;
            }
        }
    }

    return nullptr;
}

bool image_exec_bounds(const diff_image_t *img, uint64_t vaddr,
                       uint64_t *out_start, uint64_t *out_end) {
    if (!img) return false;

    bool has_exec_sec = false;
    for (int i = 0; i < img->sec_count; ++i) {
        const diff_section_t &sec = img->sections[i];
        if ((sec.flags & DSEC_EXEC) != 0 && sec.raw_avail > 0) {
            has_exec_sec = true;
            if (vaddr >= sec.vaddr && vaddr < sec.vaddr + sec.raw_avail) {
                if (out_start) *out_start = sec.vaddr;
                if (out_end)   *out_end   = sec.vaddr + sec.raw_avail;
                return true;
            }
        }
    }

    if (!has_exec_sec) {
        for (int i = 0; i < img->seg_count; ++i) {
            const diff_segment_t &seg = img->segments[i];
            if ((seg.flags & BD_PF_X) != 0 && seg.filesz > 0) {
                if (vaddr >= seg.vaddr && vaddr < seg.vaddr + seg.filesz) {
                    if (out_start) *out_start = seg.vaddr;
                    if (out_end)   *out_end   = seg.vaddr + seg.filesz;
                    return true;
                }
            }
        }
    }

    return false;
}

int disasm_image_insn(const diff_image_t *img, const uint8_t *buf, size_t avail,
                      uint64_t vaddr, nexus_insn_t *out_insn) {
    if (!img || !buf || avail == 0) {
        if (out_insn) kmemset(out_insn, 0, sizeof(*out_insn));
        return 0;
    }

    if (!img->is_pe64) {
        if (img->e_machine == NEXUS_EM_AARCH64) {
            return cross_disasm_arm64(buf, avail, vaddr, out_insn);
        }
        if (img->e_machine == NEXUS_EM_RISCV) {
            return cross_disasm_riscv64(buf, avail, vaddr, out_insn);
        }
    }

    // re_disasm_buffer checks g_target.elf_machine when g_target.loaded && !g_target.is_pe64;
    // temporarily pin elf_machine to NEXUS_EM_X86_64 (62) so x86_64 / PE32+ always decodes as x86_64.
    const uint16_t saved_machine = g_target.elf_machine;
    g_target.elf_machine         = NEXUS_EM_X86_64;
    const int len                = re_disasm_buffer(buf, avail, vaddr, out_insn);
    g_target.elf_machine         = saved_machine;
    return len;
}

// ============================================================================
// Function Registration, Prologue Discovery, Span & Structural Fingerprints
// ============================================================================

void register_image_func(diff_image_t *img, uint64_t vaddr, const char *name,
                         bool is_real_sym, uint64_t sym_size_hint) {
    if (!img || vaddr == 0) return;
    if (!image_exec_bounds(img, vaddr, nullptr, nullptr)) return;

    for (int i = 0; i < img->func_count; ++i) {
        diff_func_t &fn = img->funcs[i];
        if (fn.vaddr == vaddr) {
            if (is_real_sym && name && name[0] != '\0' && !fn.has_real_symbol) {
                copy_str_safe(fn.name, sizeof(fn.name), name);
                fn.has_real_symbol = true;
            }
            if (fn.sym_size_hint == 0 && sym_size_hint > 0) {
                fn.sym_size_hint = sym_size_hint;
            }
            return;
        }
    }

    if (img->func_count >= DIFF_MAX_FUNCS) return;

    diff_func_t &fn = img->funcs[img->func_count++];
    kmemset(&fn, 0, sizeof(fn));
    fn.vaddr         = vaddr;
    fn.rva           = (vaddr >= img->base_vaddr) ? (vaddr - img->base_vaddr) : vaddr;
    fn.sym_size_hint = sym_size_hint;

    if (name && name[0] != '\0') {
        copy_str_safe(fn.name, sizeof(fn.name), name);
        fn.has_real_symbol = is_real_sym;
    } else {
        ksnprintf(fn.name, sizeof(fn.name), "sub_%llx", (unsigned long long)vaddr);
        fn.has_real_symbol = false;
    }
}

void sort_image_funcs(diff_image_t *img) {
    if (!img) return;
    for (int i = 1; i < img->func_count; ++i) {
        diff_func_t key = img->funcs[i];
        int         j   = i - 1;
        while (j >= 0 && img->funcs[j].vaddr > key.vaddr) {
            img->funcs[j + 1] = img->funcs[j];
            --j;
        }
        img->funcs[j + 1] = key;
    }
}

bool detect_arch_prologue(const diff_image_t *img, const uint8_t *p, size_t avail) {
    if (!img || !p || avail < 4) return false;

    if (!img->is_pe64 && img->e_machine == NEXUS_EM_AARCH64) {
        const uint32_t w = (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
                           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
        // stp x29, x30, [sp, #-imm]! or paciasp (0xD503233F) or sub sp, sp, #imm
        if ((w & 0xFFC07FFFU) == 0xA9807BFDU || w == 0xD503233FU) {
            return true;
        }
        return false;
    }

    if (!img->is_pe64 && img->e_machine == NEXUS_EM_RISCV) {
        const uint16_t hw = (uint16_t)p[0] | ((uint16_t)p[1] << 8);
        // c.addi16sp sp, -nzimm or c.addi sp, -nzimm (RVC)
        if ((hw & 0xEF83U) == 0x7101U || (hw & 0xEF83U) == 0x1101U) {
            return true;
        }
        const uint32_t w = (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
                           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
        // addi sp, sp, -imm (negative imm12 has bit 31 == 1, rs1=x2, rd=x2, funct3=0)
        if ((w & 0x800FFFFFU) == 0x80010113U) {
            return true;
        }
        return false;
    }

    // x86_64 / Win64 PE32+ prologues:
    // 1) endbr64 (F3 0F 1E FA) followed by frame setup (push rbp/rbx/r12..r15 or sub rsp, imm)
    if (p[0] == 0xF3U && p[1] == 0x0FU && p[2] == 0x1EU && p[3] == 0xFAU) {
        if (avail >= 5) {
            if (p[4] == 0x55U || p[4] == 0x53U) return true;
            if (avail >= 6 && p[4] == 0x41U && p[5] >= 0x54U && p[5] <= 0x57U) return true;
            if (avail >= 7 && p[4] == 0x48U && (p[5] == 0x83U || p[5] == 0x81U) && p[6] == 0xECU) {
                return true;
            }
            if (avail >= 7 && p[4] == 0x48U && p[5] == 0x89U) return true;
        }
        return img->is_stripped;
    }
    // 2) push rbp; mov rbp, rsp (55 48 89 E5) or Win64 sub rsp, imm8 (48 83 EC xx)
    if (p[0] == 0x55U && p[1] == 0x48U && p[2] == 0x89U && p[3] == 0xE5U) {
        return true;
    }
    if (img->is_pe64 && p[0] == 0x48U && p[1] == 0x83U && p[2] == 0xECU) {
        return true;
    }
    return false;
}

void sweep_exec_range_for_functions(diff_image_t *img, uint64_t start_vaddr, uint64_t end_vaddr) {
    if (!img || start_vaddr >= end_vaddr) return;

    uint64_t pc            = start_vaddr;
    bool     at_func_bound = true;

    while (pc < end_vaddr) {
        size_t         avail = 0;
        const uint8_t *ptr   = image_vaddr_ptr(img, pc, &avail);
        if (!ptr || avail == 0) {
            ++pc;
            continue;
        }
        if (pc + avail > end_vaddr) {
            avail = (size_t)(end_vaddr - pc);
        }

        // Prologue scan at start of section or immediately following ret/padding/ud2/int3
        if ((img->is_stripped || at_func_bound) && detect_arch_prologue(img, ptr, avail)) {
            if (at_func_bound) {
                register_image_func(img, pc, nullptr, false, 0);
            }
        }

        nexus_insn_t insn;
        int len = disasm_image_insn(img, ptr, avail, pc, &insn);
        if (len <= 0) {
            ++pc;
            at_func_bound = false;
            continue;
        }

        if (insn.is_call && insn.has_target) {
            if (image_exec_bounds(img, insn.target_addr, nullptr, nullptr)) {
                register_image_func(img, insn.target_addr, nullptr, false, 0);
            }
        }

        const bool is_pad_or_term =
            insn.is_ret ||
            kstrcmp(insn.mnemonic, "int3") == 0 ||
            kstrcmp(insn.mnemonic, "ud2") == 0 ||
            kstrcmp(insn.mnemonic, "hlt") == 0 ||
            (at_func_bound && (kstrcmp(insn.mnemonic, "nop") == 0 || ptr[0] == 0x00U));

        at_func_bound = is_pad_or_term;
        pc += (uint64_t)len;
    }
}

void finalize_functions_and_fingerprints(diff_image_t *img) {
    if (!img) return;

    // Sweep executable sections (or executable segments if sectionless)
    bool swept_sec = false;
    for (int i = 0; i < img->sec_count; ++i) {
        const diff_section_t &sec = img->sections[i];
        if ((sec.flags & DSEC_EXEC) != 0 && sec.raw_avail > 0) {
            swept_sec = true;
            sweep_exec_range_for_functions(img, sec.vaddr, sec.vaddr + sec.raw_avail);
        }
    }
    if (!swept_sec) {
        for (int i = 0; i < img->seg_count; ++i) {
            const diff_segment_t &seg = img->segments[i];
            if ((seg.flags & BD_PF_X) != 0 && seg.filesz > 0) {
                sweep_exec_range_for_functions(img, seg.vaddr, seg.vaddr + seg.filesz);
            }
        }
    }

    sort_image_funcs(img);

    // Determine exact function byte span & compute 3 structural fingerprints per function
    for (int i = 0; i < img->func_count; ++i) {
        diff_func_t &fn = img->funcs[i];

        uint64_t exec_start = 0;
        uint64_t exec_end   = 0;
        if (!image_exec_bounds(img, fn.vaddr, &exec_start, &exec_end)) {
            fn.size = 0;
            continue;
        }

        uint64_t hard_limit = exec_end;
        if (i + 1 < img->func_count && img->funcs[i + 1].vaddr < hard_limit) {
            hard_limit = img->funcs[i + 1].vaddr;
        }

        uint64_t limit       = hard_limit;
        bool     exact_bound = false;
        if (fn.sym_size_hint > 0 && fn.vaddr + fn.sym_size_hint <= hard_limit) {
            limit       = fn.vaddr + fn.sym_size_hint;
            exact_bound = true;
        }

        uint64_t pc                = fn.vaddr;
        uint64_t last_end          = fn.vaddr;
        uint64_t max_branch_within = fn.vaddr;
        uint32_t fnv_hash          = 2166136261U;

        kmemset(&fn.cfg, 0, sizeof(fn.cfg));
        fn.mnem_token_count = 0;

        while (pc < limit && fn.cfg.insn_count < 4096U) {
            size_t         avail = 0;
            const uint8_t *ptr   = image_vaddr_ptr(img, pc, &avail);
            if (!ptr || avail == 0) break;
            if (pc + avail > limit) {
                avail = (size_t)(limit - pc);
            }

            nexus_insn_t insn;
            int len = disasm_image_insn(img, ptr, avail, pc, &insn);
            if (len <= 0 || pc + (uint64_t)len > limit) break;

            fn.cfg.insn_count++;
            if (insn.is_branch)      fn.cfg.branch_count++;
            if (insn.is_cond_branch) fn.cfg.cond_branch_count++;
            if (insn.is_call)        fn.cfg.call_count++;
            if (insn.is_ret)         fn.cfg.ret_count++;

            fnv_hash = fnv1a_step_str(fnv_hash, insn.mnemonic);
            if (fn.mnem_token_count < DIFF_MAX_MNEM_TOKENS) {
                fn.mnem_tokens[fn.mnem_token_count++] = mnem_token16(insn.mnemonic);
            }

            last_end = pc + (uint64_t)len;

            if (insn.is_branch && insn.has_target) {
                if (insn.target_addr > fn.vaddr && insn.target_addr < limit) {
                    if (insn.target_addr > max_branch_within) {
                        max_branch_within = insn.target_addr;
                    }
                }
            }

            if (!exact_bound) {
                bool terminal = insn.is_ret ||
                                kstrcmp(insn.mnemonic, "ud2") == 0 ||
                                kstrcmp(insn.mnemonic, "hlt") == 0;
                if (!terminal && insn.is_branch && !insn.is_cond_branch) {
                    if (!insn.has_target || insn.target_addr < fn.vaddr || insn.target_addr >= limit) {
                        terminal = true;
                    }
                }
                if (terminal && pc >= max_branch_within) {
                    break;
                }
            }

            pc += (uint64_t)len;
        }

        if (last_end <= fn.vaddr) {
            last_end = (fn.vaddr + 1ULL <= hard_limit) ? (fn.vaddr + 1ULL) : fn.vaddr;
        }

        fn.size              = (uint32_t)(last_end - fn.vaddr);
        fn.mnemonic_seq_hash = fnv_hash;

        size_t         fn_avail = 0;
        const uint8_t *fn_bytes = image_vaddr_ptr(img, fn.vaddr, &fn_avail);
        if (fn_bytes && fn_avail > 0) {
            const size_t crc_len = ((size_t)fn.size <= fn_avail) ? (size_t)fn.size : fn_avail;
            fn.size              = (uint32_t)crc_len;
            fn.exact_byte_crc32  = kcrc32(fn_bytes, crc_len);
        } else {
            fn.exact_byte_crc32 = 0U;
        }
    }
}

// ============================================================================
// Standalone ELF64 Feature Extractor (x86_64, ARM64, RISC-V64)
// ============================================================================

const bd_elf64_shdr_t *elf_get_shdr(const uint8_t *raw, size_t raw_sz,
                                    const bd_elf64_ehdr_t *eh, uint16_t idx) {
    if (!eh || idx >= eh->e_shnum || eh->e_shentsize < sizeof(bd_elf64_shdr_t)) return nullptr;
    const uint64_t off = eh->e_shoff + (uint64_t)idx * (uint64_t)eh->e_shentsize;
    if (off > raw_sz || raw_sz - off < sizeof(bd_elf64_shdr_t)) return nullptr;
    return (const bd_elf64_shdr_t *)(raw + off);
}

const bd_elf64_phdr_t *elf_get_phdr(const uint8_t *raw, size_t raw_sz,
                                    const bd_elf64_ehdr_t *eh, uint16_t idx) {
    if (!eh || idx >= eh->e_phnum || eh->e_phentsize < sizeof(bd_elf64_phdr_t)) return nullptr;
    const uint64_t off = eh->e_phoff + (uint64_t)idx * (uint64_t)eh->e_phentsize;
    if (off > raw_sz || raw_sz - off < sizeof(bd_elf64_phdr_t)) return nullptr;
    return (const bd_elf64_phdr_t *)(raw + off);
}

bool extract_elf64_features(diff_image_t *img) {
    if (!img || !img->raw_data || img->raw_size < sizeof(bd_elf64_ehdr_t)) return false;

    const uint8_t         *raw = img->raw_data;
    const size_t           sz  = img->raw_size;
    const bd_elf64_ehdr_t *eh  = (const bd_elf64_ehdr_t *)raw;

    if (eh->e_ident[0] != BD_ELF_MAG0 || eh->e_ident[1] != BD_ELF_MAG1 ||
        eh->e_ident[2] != BD_ELF_MAG2 || eh->e_ident[3] != BD_ELF_MAG3 ||
        eh->e_ident[4] != BD_ELFCLASS64 || eh->e_ident[5] != BD_ELFDATA2LSB) {
        return false;
    }
    if (eh->e_machine != NEXUS_EM_X86_64 &&
        eh->e_machine != NEXUS_EM_AARCH64 &&
        eh->e_machine != NEXUS_EM_RISCV) {
        return false;
    }

    img->is_elf64  = true;
    img->is_pe64   = false;
    img->e_machine = eh->e_machine;

    // 1. Inspect PT_LOAD program headers & mirror elf_analyzer.cpp load_bias convention
    bool     has_pt_load   = false;
    uint64_t lowest_load_v = ~0ULL;
    for (uint16_t i = 0; i < eh->e_phnum; ++i) {
        const bd_elf64_phdr_t *ph = elf_get_phdr(raw, sz, eh, i);
        if (!ph) break;
        if (ph->p_type == BD_PT_LOAD && ph->p_memsz > 0) {
            if (!has_pt_load || ph->p_vaddr < lowest_load_v) {
                lowest_load_v = ph->p_vaddr;
                has_pt_load   = true;
            }
        }
    }

    uint64_t load_bias = 0ULL;
    if (eh->e_type == BD_ET_DYN || eh->e_type == BD_ET_REL ||
        !has_pt_load || lowest_load_v < 0x00400000ULL) {
        load_bias = NEXUS_SANDBOX_BASE;
    }
    img->load_bias = load_bias;

    uint64_t min_vaddr = ~0ULL;
    uint64_t max_vaddr = 0ULL;
    for (uint16_t i = 0; i < eh->e_phnum; ++i) {
        const bd_elf64_phdr_t *ph = elf_get_phdr(raw, sz, eh, i);
        if (!ph) break;
        if (ph->p_type != BD_PT_LOAD || ph->p_memsz == 0) continue;

        const uint64_t seg_v = ph->p_vaddr + load_bias;
        uint64_t       fsz   = (ph->p_filesz < ph->p_memsz) ? ph->p_filesz : ph->p_memsz;
        if (ph->p_offset >= sz) {
            fsz = 0;
        } else if (fsz > sz - ph->p_offset) {
            fsz = sz - ph->p_offset;
        }

        if (seg_v < min_vaddr) min_vaddr = seg_v;
        if (seg_v + ph->p_memsz > max_vaddr) max_vaddr = seg_v + ph->p_memsz;

        if (img->seg_count < DIFF_MAX_SEGMENTS) {
            diff_segment_t &ds = img->segments[img->seg_count++];
            ds.vaddr           = seg_v;
            ds.file_off        = ph->p_offset;
            ds.filesz          = fsz;
            ds.memsz           = ph->p_memsz;
            ds.flags           = ph->p_flags;
        }
    }

    // 2. Parse Section Headers, CRC32 & Shannon Entropy
    const char *shstrtab    = nullptr;
    size_t      shstrtab_sz = 0;
    if (eh->e_shstrndx < eh->e_shnum) {
        const bd_elf64_shdr_t *shstr = elf_get_shdr(raw, sz, eh, eh->e_shstrndx);
        if (shstr && shstr->sh_offset <= sz && shstr->sh_size <= sz - shstr->sh_offset) {
            shstrtab    = (const char *)(raw + shstr->sh_offset);
            shstrtab_sz = (size_t)shstr->sh_size;
        }
    }

    kmemset(img->shndx_vaddr, 0, sizeof(img->shndx_vaddr));

    for (uint16_t i = 0; i < eh->e_shnum; ++i) {
        const bd_elf64_shdr_t *sh = elf_get_shdr(raw, sz, eh, i);
        if (!sh) break;
        if (i == 0 && sh->sh_type == BD_SHT_NULL && sh->sh_size == 0) continue;

        uint64_t sec_vaddr = sh->sh_addr;
        if ((sh->sh_flags & BD_SHF_ALLOC) != 0) {
            if (eh->e_type == BD_ET_REL && !has_pt_load) {
                sec_vaddr = load_bias + sh->sh_offset;
            } else {
                sec_vaddr = sh->sh_addr + load_bias;
            }
            if (!has_pt_load && sh->sh_size > 0) {
                if (sec_vaddr < min_vaddr) min_vaddr = sec_vaddr;
                if (sec_vaddr + sh->sh_size > max_vaddr) max_vaddr = sec_vaddr + sh->sh_size;
            }
        }
        if (i < 64U) {
            img->shndx_vaddr[i] = sec_vaddr;
        }

        if (img->sec_count < DIFF_MAX_SECTIONS) {
            diff_section_t &ds = img->sections[img->sec_count++];
            copy_strtab_safe(ds.name, sizeof(ds.name), shstrtab, shstrtab_sz, sh->sh_name);
            if (ds.name[0] == '\0') {
                ksnprintf(ds.name, sizeof(ds.name), "sec_%u", (unsigned)i);
            }
            ds.vaddr    = sec_vaddr;
            ds.file_off = sh->sh_offset;
            ds.size     = sh->sh_size;
            ds.flags    = 0U;
            if (sh->sh_flags & BD_SHF_WRITE)     ds.flags |= DSEC_WRITE;
            if (sh->sh_flags & BD_SHF_ALLOC)     ds.flags |= DSEC_ALLOC;
            if (sh->sh_flags & BD_SHF_EXECINSTR) ds.flags |= DSEC_EXEC;
            if (sh->sh_type == BD_SHT_NOBITS)    ds.flags |= DSEC_NOBITS;

            if (sh->sh_type != BD_SHT_NOBITS && sh->sh_size > 0 &&
                sh->sh_offset <= sz && sh->sh_size <= sz - sh->sh_offset) {
                ds.raw_avail          = sh->sh_size;
                ds.entropy_hundredths = re_calc_entropy_hundredths(raw + sh->sh_offset, (size_t)sh->sh_size);
                ds.crc32              = kcrc32(raw + sh->sh_offset, (size_t)sh->sh_size);
            } else {
                ds.raw_avail          = 0;
                ds.entropy_hundredths = 0;
                ds.crc32              = 0;
            }
        }
    }

    if (min_vaddr == ~0ULL) {
        min_vaddr = load_bias;
        max_vaddr = load_bias + sz;
    }
    img->base_vaddr = min_vaddr;
    img->end_vaddr  = max_vaddr;

    for (int i = 0; i < img->sec_count; ++i) {
        img->sections[i].rva = (img->sections[i].vaddr >= img->base_vaddr)
                                   ? (img->sections[i].vaddr - img->base_vaddr)
                                   : img->sections[i].vaddr;
    }

    if (eh->e_type == BD_ET_REL && eh->e_entry == 0) {
        img->entry_vaddr = min_vaddr;
        for (int i = 0; i < img->sec_count; ++i) {
            if ((img->sections[i].flags & DSEC_EXEC) != 0) {
                img->entry_vaddr = img->sections[i].vaddr;
                break;
            }
        }
    } else {
        img->entry_vaddr = eh->e_entry + load_bias;
    }

    // 3. Extract Function Symbols from .symtab & .dynsym (ignoring ARM64/RV64 $x/$d markers)
    bool has_symtab = false;
    for (uint16_t i = 0; i < eh->e_shnum; ++i) {
        const bd_elf64_shdr_t *sh = elf_get_shdr(raw, sz, eh, i);
        if (!sh) break;
        if (sh->sh_type != BD_SHT_SYMTAB && sh->sh_type != BD_SHT_DYNSYM) continue;
        if (sh->sh_type == BD_SHT_SYMTAB && sh->sh_size > 0) {
            has_symtab = true;
        }
        if (sh->sh_offset > sz || sh->sh_size > sz - sh->sh_offset) continue;
        if (sh->sh_link >= eh->e_shnum) continue;

        const bd_elf64_shdr_t *str_sh = elf_get_shdr(raw, sz, eh, (uint16_t)sh->sh_link);
        if (!str_sh || str_sh->sh_offset > sz || str_sh->sh_size > sz - str_sh->sh_offset) continue;

        const char    *strtab    = (const char *)(raw + str_sh->sh_offset);
        const size_t   strtab_sz = (size_t)str_sh->sh_size;
        const uint64_t entsz     = (sh->sh_entsize >= sizeof(bd_elf64_sym_t))
                                       ? sh->sh_entsize
                                       : (uint64_t)sizeof(bd_elf64_sym_t);
        const uint64_t nsyms     = sh->sh_size / entsz;

        for (uint64_t k = 1; k < nsyms; ++k) {
            const bd_elf64_sym_t *es = (const bd_elf64_sym_t *)(raw + sh->sh_offset + k * entsz);
            const uint8_t st_type    = es->st_info & 0x0FU;
            if (st_type == BD_STT_SECTION || st_type == BD_STT_FILE) continue;
            if (st_type != BD_STT_FUNC && st_type != BD_STT_NOTYPE) continue;
            if (es->st_shndx == BD_SHN_UNDEF) continue;

            char sname[48];
            copy_strtab_safe(sname, sizeof(sname), strtab, strtab_sz, es->st_name);
            if (sname[0] == '\0' || sname[0] == '$' || sname[0] == '.') continue;

            uint64_t svaddr = es->st_value;
            if (eh->e_type == BD_ET_REL && es->st_shndx < 64U && img->shndx_vaddr[es->st_shndx] != 0) {
                svaddr = img->shndx_vaddr[es->st_shndx] + es->st_value;
            } else if (es->st_shndx != BD_SHN_ABS) {
                svaddr = es->st_value + load_bias;
            }
            if (svaddr == 0) continue;

            register_image_func(img, svaddr, sname, true, es->st_size);
        }
    }

    img->is_stripped = !has_symtab;

    // Seed entry point if inside executable range (if no symbol already claimed it, label _start)
    if (image_exec_bounds(img, img->entry_vaddr, nullptr, nullptr)) {
        register_image_func(img, img->entry_vaddr, "_start", true, 0);
    }

    img->overall_entropy_hundredths = re_calc_entropy_hundredths(raw, sz);
    finalize_functions_and_fingerprints(img);
    return true;
}

// ============================================================================
// Standalone Windows x64 PE32+ (.exe / .dll) Feature Extractor
// ============================================================================

bool is_pe_mingw_noise(const char *name) {
    if (!name || name[0] == '\0' || name[0] == '.') return true;
    if (kstrncmp(name, "___", 3) == 0) return true;
    if (kstrncmp(name, "__IAT_", 6) == 0) return true;
    if (kstrncmp(name, "__RUNTIME_PSEUDO_RELOC", 22) == 0) return true;
    if (kstrncmp(name, "__rt_psrelocs", 13) == 0) return true;
    if (kstrncmp(name, "__lib64_", 8) == 0) return true;
    if (kstrncmp(name, "_head_lib", 9) == 0) return true;
    if (kstrcmp(name, "__CTOR_LIST__") == 0 || kstrcmp(name, "__DTOR_LIST__") == 0) return true;
    if (kstrcmp(name, "__data_start__") == 0 || kstrcmp(name, "__data_end__") == 0) return true;
    if (kstrcmp(name, "__bss_start__") == 0 || kstrcmp(name, "__bss_end__") == 0) return true;
    if (kstrcmp(name, "__end__") == 0 || kstrcmp(name, "_pei386_runtime_relocator") == 0) return true;
    if (kstrcmp(name, "hname") == 0 || kstrcmp(name, "fthunk") == 0) return true;
    return false;
}

const uint8_t *pe_rva_ptr(const diff_image_t *img, uint32_t rva, size_t *out_avail) {
    if (!img || rva == 0) {
        if (out_avail) *out_avail = 0;
        return nullptr;
    }
    return image_vaddr_ptr(img, img->base_vaddr + (uint64_t)rva, out_avail);
}

size_t pe_read_rva_cstr(const diff_image_t *img, uint32_t rva, char *out, size_t cap) {
    if (!out || cap == 0) return 0;
    out[0] = '\0';
    size_t         avail = 0;
    const uint8_t *ptr   = pe_rva_ptr(img, rva, &avail);
    if (!ptr || avail == 0) return 0;
    size_t i = 0;
    while (i + 1 < cap && i < avail && ptr[i] != 0U) {
        out[i] = (char)ptr[i];
        ++i;
    }
    out[i] = '\0';
    return i;
}

bool pe_get_dir(const bd_pe_file_hdr_t *fh, const bd_pe_opt_hdr64_t *opt,
                uint32_t idx, uint32_t *out_rva, uint32_t *out_sz) {
    if (!fh || !opt || idx >= BD_PE_MAX_DIRS || idx >= opt->NumberOfRvaAndSizes) return false;
    if (BD_PE_OPT_FIXED_SIZE + (size_t)(idx + 1U) * sizeof(bd_pe_data_dir_t) >
        (size_t)fh->SizeOfOptionalHeader) {
        return false;
    }
    const uint32_t rva = opt->DataDirectory[idx].VirtualAddress;
    if (rva == 0) return false;
    if (out_rva) *out_rva = rva;
    if (out_sz)  *out_sz  = opt->DataDirectory[idx].Size;
    return true;
}

bool extract_pe64_features(diff_image_t *img) {
    if (!img || !img->raw_data || !pe64_detect_magic(img->raw_data, img->raw_size)) {
        return false;
    }

    const uint8_t          *raw    = img->raw_data;
    const size_t            sz     = img->raw_size;
    const bd_pe_dos_hdr_t  *dos    = (const bd_pe_dos_hdr_t *)raw;
    const uint64_t          pe_off = (uint64_t)(uint32_t)dos->e_lfanew;
    const bd_pe_file_hdr_t *fh     = (const bd_pe_file_hdr_t *)(raw + pe_off + 4ULL);
    const bd_pe_opt_hdr64_t *opt   =
        (const bd_pe_opt_hdr64_t *)(raw + pe_off + 4ULL + sizeof(bd_pe_file_hdr_t));

    const uint64_t sec_off =
        pe_off + 4ULL + sizeof(bd_pe_file_hdr_t) + (uint64_t)fh->SizeOfOptionalHeader;
    if (sec_off + (uint64_t)fh->NumberOfSections * sizeof(bd_pe_sec_hdr_t) > (uint64_t)sz) {
        return false;
    }
    if (opt->SizeOfImage == 0) return false;

    const bd_pe_sec_hdr_t *secs        = (const bd_pe_sec_hdr_t *)(raw + sec_off);
    const uint64_t         mapped_base = NEXUS_SANDBOX_BASE;

    img->is_pe64     = true;
    img->is_elf64    = false;
    img->e_machine   = BD_PE_MACHINE_AMD64;
    img->load_bias   = mapped_base;
    img->base_vaddr  = mapped_base;
    img->end_vaddr   = mapped_base + (uint64_t)opt->SizeOfImage;
    img->entry_vaddr = mapped_base + (uint64_t)opt->AddressOfEntryPoint;

    // Optional COFF symbol & string tables (also resolves "/<off>" long section names)
    const uint64_t coff_off = (uint64_t)fh->PointerToSymbolTable;
    const uint32_t coff_cnt = fh->NumberOfSymbols;
    const bool     has_coff = (coff_off > 0 && coff_cnt > 0 &&
                               coff_off + (uint64_t)coff_cnt * sizeof(bd_coff_sym_t) <= (uint64_t)sz);
    const char    *coff_str    = nullptr;
    size_t         coff_str_sz = 0;
    if (has_coff) {
        const uint64_t soff = coff_off + (uint64_t)coff_cnt * sizeof(bd_coff_sym_t);
        if (soff + 4ULL <= (uint64_t)sz) {
            const uint32_t decl_sz = *(const uint32_t *)(raw + soff);
            if (decl_sz >= 4U) {
                const uint64_t max_rem = (uint64_t)sz - soff;
                coff_str    = (const char *)(raw + soff);
                coff_str_sz = ((uint64_t)decl_sz <= max_rem) ? (size_t)decl_sz : (size_t)max_rem;
            }
        }
    }

    // 1. Parse PE Sections
    for (uint16_t i = 0; i < fh->NumberOfSections; ++i) {
        const bd_pe_sec_hdr_t &sh    = secs[i];
        const uint64_t         v_rva = (uint64_t)sh.VirtualAddress;

        char sname[32];
        kmemset(sname, 0, sizeof(sname));
        for (int c = 0; c < 8 && sh.Name[c] != '\0'; ++c) {
            sname[c] = (char)sh.Name[c];
        }
        if (sname[0] == '/' && kisdigit(sname[1]) && coff_str && coff_str_sz > 4U) {
            const uint64_t loff = kstrtoull(sname + 1, nullptr, 10);
            if (loff >= 4ULL && loff < (uint64_t)coff_str_sz) {
                copy_strtab_safe(sname, sizeof(sname), coff_str, coff_str_sz, (uint32_t)loff);
            }
        }
        if (sname[0] == '\0') {
            ksnprintf(sname, sizeof(sname), "pe_sec_%u", (unsigned)i);
        }

        uint64_t sec_sz = (sh.VirtualSize > sh.SizeOfRawData)
                              ? (uint64_t)sh.VirtualSize
                              : (uint64_t)sh.SizeOfRawData;
        if (v_rva < (uint64_t)opt->SizeOfImage) {
            const uint64_t max_in = (uint64_t)opt->SizeOfImage - v_rva;
            if (sec_sz > max_in) sec_sz = max_in;
        } else {
            sec_sz = 0;
        }

        uint64_t raw_avail = 0;
        if (sh.SizeOfRawData > 0 && sh.PointerToRawData > 0 && (uint64_t)sh.PointerToRawData < (uint64_t)sz) {
            raw_avail = (uint64_t)sz - (uint64_t)sh.PointerToRawData;
            if (raw_avail > (uint64_t)sh.SizeOfRawData) {
                raw_avail = (uint64_t)sh.SizeOfRawData;
            }
        }

        uint32_t flags = 0U;
        if (sh.Characteristics & BD_PE_SCN_MEM_WRITE)   flags |= DSEC_WRITE;
        if (sh.Characteristics & BD_PE_SCN_MEM_READ)    flags |= DSEC_ALLOC;
        if (sh.Characteristics & BD_PE_SCN_MEM_EXECUTE) flags |= DSEC_EXEC;
        if (flags != 0U && (sh.Characteristics & BD_PE_SCN_MEM_DISCARD) == 0) {
            flags |= DSEC_ALLOC;
        }
        if (sh.SizeOfRawData == 0 && (sh.Characteristics & BD_PE_SCN_UNINIT_DATA) != 0) {
            flags |= DSEC_NOBITS;
        }

        if (img->sec_count < DIFF_MAX_SECTIONS) {
            diff_section_t &ds    = img->sections[img->sec_count++];
            copy_str_safe(ds.name, sizeof(ds.name), sname);
            ds.vaddr              = mapped_base + v_rva;
            ds.rva                = v_rva;
            ds.file_off           = sh.PointerToRawData;
            ds.size               = sec_sz;
            ds.raw_avail          = raw_avail;
            ds.flags              = flags;
            ds.entropy_hundredths = (raw_avail > 0)
                                        ? re_calc_entropy_hundredths(raw + sh.PointerToRawData, (size_t)raw_avail)
                                        : 0U;
            ds.crc32              = (raw_avail > 0)
                                        ? kcrc32(raw + sh.PointerToRawData, (size_t)raw_avail)
                                        : 0U;
        }

        if (sec_sz > 0 && img->seg_count < DIFF_MAX_SEGMENTS) {
            diff_segment_t &dg = img->segments[img->seg_count++];
            dg.vaddr           = mapped_base + v_rva;
            dg.file_off        = sh.PointerToRawData;
            dg.filesz          = (raw_avail < sec_sz) ? raw_avail : sec_sz;
            dg.memsz           = sec_sz;
            dg.flags           = (sh.Characteristics & BD_PE_SCN_MEM_EXECUTE) ? BD_PF_X : 0U;
        }
    }

    // 2. Parse PE Import Directory (to resolve `jmp qword ptr [rip+disp32]` trampolines in .text)
    uint32_t imp_rva = 0, imp_sz = 0;
    if (pe_get_dir(fh, opt, BD_PE_DIR_IMPORT, &imp_rva, &imp_sz)) {
        size_t         imp_avail = 0;
        const uint8_t *imp_base  = pe_rva_ptr(img, imp_rva, &imp_avail);
        if (imp_base && imp_avail >= sizeof(bd_pe_import_desc_t)) {
            size_t limit = imp_avail;
            if (imp_sz >= sizeof(bd_pe_import_desc_t) && (size_t)imp_sz < limit) {
                limit = (size_t)imp_sz;
            }
            size_t off = 0;
            while (off + sizeof(bd_pe_import_desc_t) <= limit &&
                   img->pe_import_count < DIFF_MAX_PE_IMPORTS) {
                const bd_pe_import_desc_t *desc = (const bd_pe_import_desc_t *)(imp_base + off);
                if (desc->FirstThunk == 0 && desc->OriginalFirstThunk == 0 && desc->Name == 0) break;
                if (desc->FirstThunk != 0) {
                    const uint32_t ilt_rva = (desc->OriginalFirstThunk != 0)
                                                 ? desc->OriginalFirstThunk
                                                 : desc->FirstThunk;
                    const uint32_t iat_rva = desc->FirstThunk;
                    uint32_t slot = 0;
                    while (img->pe_import_count < DIFF_MAX_PE_IMPORTS) {
                        size_t         slot_avail = 0;
                        const uint8_t *slot_ptr   = pe_rva_ptr(img, ilt_rva + slot * 8U, &slot_avail);
                        if (!slot_ptr || slot_avail < 8U) break;
                        const uint64_t thunk = *(const uint64_t *)slot_ptr;
                        if (thunk == 0ULL) break;

                        diff_pe_iat_slot_t &islot = img->pe_imports[img->pe_import_count++];
                        islot.iat_vaddr           = mapped_base + (uint64_t)iat_rva + (uint64_t)slot * 8ULL;
                        if ((thunk & BD_PE_ORDINAL_FLAG64) != 0) {
                            ksnprintf(islot.func_name, sizeof(islot.func_name),
                                      "ord_%u", (unsigned)(thunk & 0xFFFFULL));
                        } else {
                            const uint32_t ibn_rva = (uint32_t)(thunk & 0x7FFFFFFFULL);
                            if (pe_read_rva_cstr(img, ibn_rva + 2U,
                                                 islot.func_name, sizeof(islot.func_name)) == 0) {
                                ksnprintf(islot.func_name, sizeof(islot.func_name),
                                          "import_%d", img->pe_import_count - 1);
                            }
                        }
                        ++slot;
                    }
                }
                off += sizeof(bd_pe_import_desc_t);
            }
        }
    }

    // 3. Parse PE Export Directory
    uint32_t exp_rva = 0, exp_sz = 0;
    if (pe_get_dir(fh, opt, BD_PE_DIR_EXPORT, &exp_rva, &exp_sz)) {
        size_t         exp_avail = 0;
        const uint8_t *exp_ptr   = pe_rva_ptr(img, exp_rva, &exp_avail);
        if (exp_ptr && exp_avail >= sizeof(bd_pe_export_dir_t)) {
            const bd_pe_export_dir_t *exp = (const bd_pe_export_dir_t *)exp_ptr;
            const uint32_t nnames = (exp->NumberOfNames < 256U) ? exp->NumberOfNames : 256U;
            const uint32_t nfuncs = exp->NumberOfFunctions;

            size_t na = 0, oa = 0, fa = 0;
            const uint32_t *names_tbl = (const uint32_t *)pe_rva_ptr(img, exp->AddressOfNames, &na);
            const uint16_t *ords_tbl  = (const uint16_t *)pe_rva_ptr(img, exp->AddressOfNameOrdinals, &oa);
            const uint32_t *funcs_tbl = (const uint32_t *)pe_rva_ptr(img, exp->AddressOfFunctions, &fa);

            if (names_tbl && ords_tbl && funcs_tbl &&
                na >= (size_t)nnames * 4U && oa >= (size_t)nnames * 2U) {
                for (uint32_t k = 0; k < nnames; ++k) {
                    const uint16_t ord = ords_tbl[k];
                    if (ord >= nfuncs || ((size_t)(ord + 1U) * 4U) > fa) continue;
                    const uint32_t fn_rva = funcs_tbl[ord];
                    if (fn_rva == 0 || fn_rva >= opt->SizeOfImage) continue;
                    if (exp_sz > 0 && fn_rva >= exp_rva && fn_rva < exp_rva + exp_sz) continue;

                    char ename[48];
                    if (pe_read_rva_cstr(img, names_tbl[k], ename, sizeof(ename)) > 0) {
                        register_image_func(img, mapped_base + (uint64_t)fn_rva, ename, true, 0);
                    }
                }
            }
        }
    }

    // 4. Parse COFF Symbol Table
    bool any_user_coff = false;
    if (has_coff) {
        const bd_coff_sym_t *csyms = (const bd_coff_sym_t *)(raw + coff_off);
        for (uint32_t i = 0; i < coff_cnt; ++i) {
            const bd_coff_sym_t &cs  = csyms[i];
            const uint8_t        aux = cs.NumberOfAuxSymbols;

            if (cs.SectionNumber > 0 && (uint16_t)cs.SectionNumber <= fh->NumberOfSections &&
                (cs.StorageClass == BD_COFF_CLASS_EXTERNAL || cs.StorageClass == BD_COFF_CLASS_STATIC)) {
                char sname[48];
                sname[0] = '\0';
                if (cs.N.LongName.Zeroes == 0U) {
                    if (coff_str && cs.N.LongName.Offset >= 4U) {
                        copy_strtab_safe(sname, sizeof(sname), coff_str, coff_str_sz, cs.N.LongName.Offset);
                    }
                } else {
                    size_t k = 0;
                    while (k < 8U && cs.N.ShortName[k] != '\0') {
                        sname[k] = cs.N.ShortName[k];
                        ++k;
                    }
                    sname[k] = '\0';
                }

                if (!is_pe_mingw_noise(sname)) {
                    const bd_pe_sec_hdr_t &sh = secs[cs.SectionNumber - 1];
                    const uint64_t sym_rva    = (uint64_t)sh.VirtualAddress + (uint64_t)cs.Value;
                    const bool is_fn = (((cs.Type >> 4) & 0x3U) == BD_COFF_DTYPE_FUNCTION) ||
                                       ((sh.Characteristics & BD_PE_SCN_MEM_EXECUTE) != 0);
                    if (is_fn && sym_rva < (uint64_t)opt->SizeOfImage) {
                        register_image_func(img, mapped_base + sym_rva, sname, true, 0);
                        any_user_coff = true;
                    }
                }
            }
            i += (uint32_t)aux;
        }
    }

    // 5. Auto-label .text `FF 25 disp32` (`jmp qword ptr [rip + disp32]`) import trampolines
    for (int s = 0; s < img->sec_count; ++s) {
        const diff_section_t &sec = img->sections[s];
        if ((sec.flags & DSEC_EXEC) == 0 || sec.raw_avail < 6ULL) continue;
        size_t         cavail = 0;
        const uint8_t *code   = image_vaddr_ptr(img, sec.vaddr, &cavail);
        if (!code || cavail < 6U) continue;
        const size_t lim = cavail - 6U;
        for (size_t off = 0; off <= lim; ++off) {
            if (code[off] == 0xFFU && code[off + 1] == 0x25U) {
                const int32_t disp32 = (int32_t)((uint32_t)code[off + 2] |
                                                 ((uint32_t)code[off + 3] << 8) |
                                                 ((uint32_t)code[off + 4] << 16) |
                                                 ((uint32_t)code[off + 5] << 24));
                const uint64_t stub_v = sec.vaddr + (uint64_t)off;
                const uint64_t tgt    = (uint64_t)((int64_t)(stub_v + 6ULL) + (int64_t)disp32);
                for (int m = 0; m < img->pe_import_count; ++m) {
                    if (img->pe_imports[m].iat_vaddr == tgt) {
                        register_image_func(img, stub_v, img->pe_imports[m].func_name, true, 6ULL);
                        break;
                    }
                }
            }
        }
    }

    // 6. Seed PE entry point
    if (opt->AddressOfEntryPoint != 0 && image_exec_bounds(img, img->entry_vaddr, nullptr, nullptr)) {
        const char *ep_name = (fh->Characteristics & BD_PE_FILE_DLL)
                                  ? "DllMainCRTStartup"
                                  : "WinMainCRTStartup";
        register_image_func(img, img->entry_vaddr, ep_name, true, 0);
    }

    img->is_stripped                = !any_user_coff;
    img->overall_entropy_hundredths = re_calc_entropy_hundredths(raw, sz);
    finalize_functions_and_fingerprints(img);
    return true;
}

bool extract_image_features(diff_image_t *img) {
    if (!img || !img->raw_data || img->raw_size < 64U) return false;
    if (pe64_detect_magic(img->raw_data, img->raw_size)) {
        return extract_pe64_features(img);
    }
    return extract_elf64_features(img);
}

// ============================================================================
// 3-Pass Diaphora-Style Structural Function Matcher & Byte Delta Calculator
// ============================================================================

uint32_t dice_closeness_permille(uint32_t a, uint32_t b) {
    if (a == 0U && b == 0U) return 1000U;
    const uint32_t mn = (a < b) ? a : b;
    return (uint32_t)(((uint64_t)(2U * mn) * 1000ULL) / (uint64_t)(a + b));
}

bool funcs_are_byte_identical(const diff_image_t *img_a, const diff_func_t &fa,
                              const diff_image_t *img_b, const diff_func_t &fb) {
    if (fa.size != fb.size || fa.exact_byte_crc32 != fb.exact_byte_crc32) {
        return false;
    }
    if (fa.size == 0U) return true;
    size_t         av_a = 0, av_b = 0;
    const uint8_t *pa   = image_vaddr_ptr(img_a, fa.vaddr, &av_a);
    const uint8_t *pb   = image_vaddr_ptr(img_b, fb.vaddr, &av_b);
    if (!pa || !pb || av_a < fa.size || av_b < fb.size) return false;
    return kmemcmp(pa, pb, fa.size) == 0;
}

void compute_byte_overlap(const uint8_t *ba, size_t sa,
                          const uint8_t *bb, size_t sb,
                          size_t *out_matched, size_t *out_changed) {
    const size_t max_sz = (sa > sb) ? sa : sb;
    const size_t min_sz = (sa < sb) ? sa : sb;
    if (!ba || !bb || min_sz == 0) {
        if (out_matched) *out_matched = 0;
        if (out_changed) *out_changed = max_sz;
        return;
    }

    size_t prefix = 0;
    while (prefix < min_sz && ba[prefix] == bb[prefix]) {
        ++prefix;
    }

    size_t suffix = 0;
    const size_t max_suf = min_sz - prefix;
    while (suffix < max_suf && ba[sa - 1U - suffix] == bb[sb - 1U - suffix]) {
        ++suffix;
    }

    size_t pos_eq = 0;
    for (size_t i = 0; i < min_sz; ++i) {
        if (ba[i] == bb[i]) ++pos_eq;
    }

    const size_t ps_sum  = prefix + suffix;
    const size_t matched = (pos_eq > ps_sum) ? pos_eq : ps_sum;
    if (out_matched) *out_matched = matched;
    if (out_changed) *out_changed = (max_sz >= matched) ? (max_sz - matched) : 0U;
}

uint32_t compute_mnem_similarity_permille(const diff_func_t &fa, const diff_func_t &fb) {
    if (fa.cfg.insn_count == 0U && fb.cfg.insn_count == 0U) return 1000U;
    if (fa.cfg.insn_count == 0U || fb.cfg.insn_count == 0U) return 0U;

    // Relocated identical instruction stream -> 100.0% mnemonic match
    if (fa.mnemonic_seq_hash == fb.mnemonic_seq_hash && fa.cfg.insn_count == fb.cfg.insn_count) {
        return 1000U;
    }

    const uint16_t na     = fa.mnem_token_count;
    const uint16_t nb     = fb.mnem_token_count;
    const uint16_t max_n  = (na > nb) ? na : nb;
    const uint16_t min_n  = (na < nb) ? na : nb;
    if (max_n == 0U) return 0U;

    uint16_t prefix = 0;
    while (prefix < min_n && fa.mnem_tokens[prefix] == fb.mnem_tokens[prefix]) {
        ++prefix;
    }

    uint16_t suffix = 0;
    const uint16_t max_suf = (uint16_t)(min_n - prefix);
    while (suffix < max_suf &&
           fa.mnem_tokens[na - 1U - suffix] == fb.mnem_tokens[nb - 1U - suffix]) {
        ++suffix;
    }

    uint16_t pos_eq = 0;
    for (uint16_t i = 0; i < min_n; ++i) {
        if (fa.mnem_tokens[i] == fb.mnem_tokens[i]) ++pos_eq;
    }

    const uint16_t ps_sum  = (uint16_t)(prefix + suffix);
    const uint16_t matched = (pos_eq > ps_sum) ? pos_eq : ps_sum;
    return (uint32_t)(((uint64_t)matched * 1000ULL) / (uint64_t)max_n);
}

uint32_t compute_structural_similarity(const diff_image_t *img_a, const diff_func_t &fa,
                                       const diff_image_t *img_b, const diff_func_t &fb) {
    if (funcs_are_byte_identical(img_a, fa, img_b, fb)) {
        return 1000U;
    }

    size_t         av_a = 0, av_b = 0;
    const uint8_t *pa   = image_vaddr_ptr(img_a, fa.vaddr, &av_a);
    const uint8_t *pb   = image_vaddr_ptr(img_b, fb.vaddr, &av_b);
    const size_t   sa   = (pa && fa.size <= av_a) ? (size_t)fa.size : av_a;
    const size_t   sb   = (pb && fb.size <= av_b) ? (size_t)fb.size : av_b;
    const size_t   mx   = (sa > sb) ? sa : sb;

    size_t matched_bytes = 0;
    compute_byte_overlap(pa, sa, pb, sb, &matched_bytes, nullptr);
    const uint32_t byte_sim = (mx > 0U)
                                  ? (uint32_t)(((uint64_t)matched_bytes * 1000ULL) / (uint64_t)mx)
                                  : 0U;

    const uint32_t mnem_sim = compute_mnem_similarity_permille(fa, fb);

    const uint32_t s_insn = dice_closeness_permille(fa.cfg.insn_count, fb.cfg.insn_count);
    const uint32_t s_br   = dice_closeness_permille(fa.cfg.branch_count, fb.cfg.branch_count);
    const uint32_t s_cbr  = dice_closeness_permille(fa.cfg.cond_branch_count, fb.cfg.cond_branch_count);
    const uint32_t s_call = dice_closeness_permille(fa.cfg.call_count, fb.cfg.call_count);
    const uint32_t s_ret  = dice_closeness_permille(fa.cfg.ret_count, fb.cfg.ret_count);
    const uint32_t cfg_sim =
        (35U * s_insn + 20U * s_br + 20U * s_cbr + 15U * s_call + 10U * s_ret) / 100U;

    uint32_t combined = (40U * byte_sim + 30U * mnem_sim + 30U * cfg_sim) / 100U;
    if (byte_sim > combined) {
        combined = (combined + byte_sim) / 2U;
    }
    if (combined >= 1000U) {
        combined = 999U; // Reserve 1000 (100.0%) strictly for byte-for-byte IDENTICAL
    }
    return combined;
}

__attribute__((noinline))
void run_diaphora_matching(diff_workspace_t *ws, bindiff_summary_t *sum) {
    const diff_image_t *ia = &ws->img_a;
    const diff_image_t *ib = &ws->img_b;

    for (int i = 0; i < DIFF_MAX_FUNCS; ++i) {
        ws->match_a_to_b[i] = -1;
        ws->match_b_to_a[i] = -1;
        ws->status_a[i]     = DIFF_STATUS_UNMATCHED;
        ws->sim_a[i]        = 0U;
    }

    // ------------------------------------------------------------------------
    // PASS 1: Exact Byte CRC32 Match (100.0% IDENTICAL)
    //   1a) Exact symbol name + exact byte CRC32
    //   1b) Same RVA (or same ordinal index) + exact byte CRC32 (no conflicting names)
    //   1c) Shifted/relocated identical function bytes (>= 8 bytes, unambiguous)
    // ------------------------------------------------------------------------
    for (int a = 0; a < ia->func_count; ++a) {
        const diff_func_t &fa = ia->funcs[a];
        if (!fa.has_real_symbol) continue;
        for (int b = 0; b < ib->func_count; ++b) {
            if (ws->match_b_to_a[b] >= 0) continue;
            const diff_func_t &fb = ib->funcs[b];
            if (fb.has_real_symbol && kstrcmp(fa.name, fb.name) == 0 &&
                funcs_are_byte_identical(ia, fa, ib, fb)) {
                ws->match_a_to_b[a] = (int16_t)b;
                ws->match_b_to_a[b] = (int16_t)a;
                ws->status_a[a]     = DIFF_STATUS_IDENTICAL;
                ws->sim_a[a]        = 1000U;
                break;
            }
        }
    }

    for (int a = 0; a < ia->func_count; ++a) {
        if (ws->match_a_to_b[a] >= 0) continue;
        const diff_func_t &fa = ia->funcs[a];

        int best_b = -1;
        for (int b = 0; b < ib->func_count; ++b) {
            if (ws->match_b_to_a[b] >= 0) continue;
            const diff_func_t &fb = ib->funcs[b];
            if (fa.has_real_symbol && fb.has_real_symbol && kstrcmp(fa.name, fb.name) != 0) {
                continue;
            }
            if (!funcs_are_byte_identical(ia, fa, ib, fb)) continue;
            if (fa.rva == fb.rva) {
                best_b = b;
                break;
            }
            if (a == b && best_b < 0) {
                best_b = b;
            }
        }

        if (best_b >= 0) {
            ws->match_a_to_b[a]      = (int16_t)best_b;
            ws->match_b_to_a[best_b] = (int16_t)a;
            ws->status_a[a]          = DIFF_STATUS_IDENTICAL;
            ws->sim_a[a]             = 1000U;
        }
    }

    for (int a = 0; a < ia->func_count; ++a) {
        if (ws->match_a_to_b[a] >= 0) continue;
        const diff_func_t &fa = ia->funcs[a];
        if (fa.size < 8U) continue;
        for (int b = 0; b < ib->func_count; ++b) {
            if (ws->match_b_to_a[b] >= 0) continue;
            const diff_func_t &fb = ib->funcs[b];
            if (fa.has_real_symbol && fb.has_real_symbol && kstrcmp(fa.name, fb.name) != 0) {
                continue;
            }
            if (funcs_are_byte_identical(ia, fa, ib, fb)) {
                ws->match_a_to_b[a] = (int16_t)b;
                ws->match_b_to_a[b] = (int16_t)a;
                ws->status_a[a]     = DIFF_STATUS_IDENTICAL;
                ws->sim_a[a]        = 1000U;
                break;
            }
        }
    }

    // ------------------------------------------------------------------------
    // PASS 2: Symbol Name OR Structural CFG Similarity Match (MODIFIED / PATCHED)
    //   2a) Match remaining functions sharing identical symbol names
    //   2b) Greedy highest-score structural CFG + mnemonic + prefix/suffix match (>= 550)
    // ------------------------------------------------------------------------
    for (int a = 0; a < ia->func_count; ++a) {
        if (ws->match_a_to_b[a] >= 0) continue;
        const diff_func_t &fa = ia->funcs[a];
        if (!fa.has_real_symbol) continue;

        for (int b = 0; b < ib->func_count; ++b) {
            if (ws->match_b_to_a[b] >= 0) continue;
            const diff_func_t &fb = ib->funcs[b];
            if (fb.has_real_symbol && kstrcmp(fa.name, fb.name) == 0) {
                const uint32_t sim  = compute_structural_similarity(ia, fa, ib, fb);
                ws->match_a_to_b[a] = (int16_t)b;
                ws->match_b_to_a[b] = (int16_t)a;
                ws->status_a[a]     = (sim == 1000U) ? DIFF_STATUS_IDENTICAL : DIFF_STATUS_MODIFIED;
                ws->sim_a[a]        = sim;
                break;
            }
        }
    }

    for (;;) {
        int      best_a    = -1;
        int      best_b    = -1;
        uint32_t best_sim  = 0U;
        uint32_t best_rank = 0U;

        for (int a = 0; a < ia->func_count; ++a) {
            if (ws->match_a_to_b[a] >= 0) continue;
            const diff_func_t &fa = ia->funcs[a];

            for (int b = 0; b < ib->func_count; ++b) {
                if (ws->match_b_to_a[b] >= 0) continue;
                const diff_func_t &fb = ib->funcs[b];

                const uint32_t sim = compute_structural_similarity(ia, fa, ib, fb);
                if (sim < DIFF_SIM_THRESHOLD) continue;

                // Small RVA tie-breaker favors in-place counterparts when scores are equal
                const uint32_t rank = sim + ((fa.rva == fb.rva) ? 20U : 0U);
                if (rank > best_rank) {
                    best_rank = rank;
                    best_sim  = sim;
                    best_a    = a;
                    best_b    = b;
                }
            }
        }

        if (best_a < 0 || best_b < 0) break;

        ws->match_a_to_b[best_a] = (int16_t)best_b;
        ws->match_b_to_a[best_b] = (int16_t)best_a;
        ws->status_a[best_a]     = (best_sim == 1000U) ? DIFF_STATUS_IDENTICAL : DIFF_STATUS_MODIFIED;
        ws->sim_a[best_a]        = best_sim;
    }

    // ------------------------------------------------------------------------
    // PASS 3: Remaining Unmatched -> REMOVED (A) / ADDED (B) & Summary Metrics
    // ------------------------------------------------------------------------
    ws->row_count = 0;

    uint32_t identical_cnt  = 0U;
    uint32_t modified_cnt   = 0U;
    uint32_t removed_cnt    = 0U;
    uint32_t added_cnt      = 0U;
    uint64_t func_changed_b = 0ULL;
    uint64_t weighted_num   = 0ULL;
    uint64_t weighted_den   = 0ULL;

    for (int a = 0; a < ia->func_count; ++a) {
        const diff_func_t &fa = ia->funcs[a];
        const int16_t      b  = ws->match_a_to_b[a];

        if (b >= 0) {
            const diff_func_t &fb = ib->funcs[b];
            const uint64_t     w  = (uint64_t)fa.size + (uint64_t)fb.size;
            const uint64_t     wt = (w > 0ULL) ? w : 1ULL;
            weighted_num += wt * (uint64_t)ws->sim_a[a];
            weighted_den += wt;

            if (ws->status_a[a] == DIFF_STATUS_IDENTICAL) {
                ++identical_cnt;
            } else {
                ++modified_cnt;
                size_t         av_a = 0, av_b = 0, chg = 0;
                const uint8_t *pa = image_vaddr_ptr(ia, fa.vaddr, &av_a);
                const uint8_t *pb = image_vaddr_ptr(ib, fb.vaddr, &av_b);
                compute_byte_overlap(pa, (pa && fa.size <= av_a) ? fa.size : av_a,
                                     pb, (pb && fb.size <= av_b) ? fb.size : av_b,
                                     nullptr, &chg);
                func_changed_b += (chg > 0U) ? (uint64_t)chg : 1ULL;
            }

            if (ws->row_count < DIFF_MAX_FUNCS * 2) {
                diff_func_row_t &row = ws->rows[ws->row_count++];
                row.status           = ws->status_a[a];
                row.idx_a            = (int16_t)a;
                row.idx_b            = b;
                row.sim_permille     = ws->sim_a[a];
                row.sort_key         = fa.rva;
            }
        } else {
            ws->status_a[a] = DIFF_STATUS_REMOVED;
            ++removed_cnt;
            func_changed_b += (uint64_t)fa.size;
            weighted_den   += (fa.size > 0U) ? (uint64_t)fa.size : 1ULL;

            if (ws->row_count < DIFF_MAX_FUNCS * 2) {
                diff_func_row_t &row = ws->rows[ws->row_count++];
                row.status           = DIFF_STATUS_REMOVED;
                row.idx_a            = (int16_t)a;
                row.idx_b            = -1;
                row.sim_permille     = 0U;
                row.sort_key         = fa.rva;
            }
        }
    }

    for (int b = 0; b < ib->func_count; ++b) {
        if (ws->match_b_to_a[b] >= 0) continue;
        const diff_func_t &fb = ib->funcs[b];
        ++added_cnt;
        func_changed_b += (uint64_t)fb.size;
        weighted_den   += (fb.size > 0U) ? (uint64_t)fb.size : 1ULL;

        if (ws->row_count < DIFF_MAX_FUNCS * 2) {
            diff_func_row_t &row = ws->rows[ws->row_count++];
            row.status           = DIFF_STATUS_ADDED;
            row.idx_a            = -1;
            row.idx_b            = (int16_t)b;
            row.sim_permille     = 0U;
            row.sort_key         = fb.rva;
        }
    }

    // Sort report rows ascending by RVA so interleaved functions appear in natural image order
    for (int i = 1; i < ws->row_count; ++i) {
        diff_func_row_t key = ws->rows[i];
        int             j   = i - 1;
        while (j >= 0 && ws->rows[j].sort_key > key.sort_key) {
            ws->rows[j + 1] = ws->rows[j];
            --j;
        }
        ws->rows[j + 1] = key;
    }

    // Match sections & accumulate non-executable data section byte deltas
    for (int i = 0; i < DIFF_MAX_SECTIONS; ++i) {
        ws->sec_a_to_b[i] = -1;
        ws->sec_b_to_a[i] = -1;
    }
    for (int a = 0; a < ia->sec_count; ++a) {
        for (int b = 0; b < ib->sec_count; ++b) {
            if (ws->sec_b_to_a[b] >= 0) continue;
            if (kstrcmp(ia->sections[a].name, ib->sections[b].name) == 0) {
                ws->sec_a_to_b[a] = (int16_t)b;
                ws->sec_b_to_a[b] = (int16_t)a;
                break;
            }
        }
    }

    uint64_t data_sec_changed = 0ULL;
    for (int a = 0; a < ia->sec_count; ++a) {
        const diff_section_t &sa = ia->sections[a];
        if ((sa.flags & DSEC_EXEC) != 0 || (sa.flags & DSEC_ALLOC) == 0) continue;
        const int16_t b = ws->sec_a_to_b[a];
        if (b >= 0) {
            const diff_section_t &sb = ib->sections[b];
            if (sa.raw_avail != sb.raw_avail || sa.crc32 != sb.crc32) {
                const uint8_t *pa = (sa.raw_avail > 0 && sa.file_off + sa.raw_avail <= ia->raw_size)
                                        ? (ia->raw_data + sa.file_off)
                                        : nullptr;
                const uint8_t *pb = (sb.raw_avail > 0 && sb.file_off + sb.raw_avail <= ib->raw_size)
                                        ? (ib->raw_data + sb.file_off)
                                        : nullptr;
                size_t chg = 0;
                compute_byte_overlap(pa, (size_t)sa.raw_avail, pb, (size_t)sb.raw_avail, nullptr, &chg);
                data_sec_changed += (uint64_t)chg;
            }
        } else {
            data_sec_changed += sa.raw_avail;
        }
    }
    for (int b = 0; b < ib->sec_count; ++b) {
        if (ws->sec_b_to_a[b] >= 0) continue;
        const diff_section_t &sb = ib->sections[b];
        if ((sb.flags & DSEC_EXEC) == 0 && (sb.flags & DSEC_ALLOC) != 0) {
            data_sec_changed += sb.raw_avail;
        }
    }

    uint64_t total_changed = func_changed_b + data_sec_changed;
    // Also detect non-function padding/header patches in same-size binaries when func/data delta == 0
    if (total_changed == 0ULL &&
        (ia->raw_size != ib->raw_size || kmemcmp(ia->raw_data, ib->raw_data, ia->raw_size) != 0)) {
        size_t raw_chg = 0;
        compute_byte_overlap(ia->raw_data, ia->raw_size, ib->raw_data, ib->raw_size, nullptr, &raw_chg);
        total_changed = (uint64_t)raw_chg;
    }

    uint32_t overall_sim = 1000U;
    if (ia->raw_size == ib->raw_size && kmemcmp(ia->raw_data, ib->raw_data, ia->raw_size) == 0) {
        overall_sim   = 1000U;
        total_changed = 0ULL;
    } else if (weighted_den > 0ULL) {
        overall_sim = (uint32_t)(weighted_num / weighted_den);
        if (overall_sim >= 1000U && total_changed > 0ULL) {
            overall_sim = 999U;
        }
    } else {
        size_t matched_raw = 0;
        const size_t max_raw = (ia->raw_size > ib->raw_size) ? ia->raw_size : ib->raw_size;
        compute_byte_overlap(ia->raw_data, ia->raw_size, ib->raw_data, ib->raw_size, &matched_raw, nullptr);
        overall_sim = (max_raw > 0U)
                          ? (uint32_t)(((uint64_t)matched_raw * 1000ULL) / (uint64_t)max_raw)
                          : 0U;
        if (overall_sim >= 1000U && total_changed > 0ULL) {
            overall_sim = 999U;
        }
    }

    sum->funcs_a             = (uint32_t)ia->func_count;
    sum->funcs_b             = (uint32_t)ib->func_count;
    sum->identical_funcs     = identical_cnt;
    sum->modified_funcs      = modified_cnt;
    sum->unmatched_a         = removed_cnt;
    sum->unmatched_b         = added_cnt;
    sum->total_changed_bytes = (total_changed > 0xFFFFFFFFULL) ? 0xFFFFFFFFU : (uint32_t)total_changed;
    sum->similarity_permille = overall_sim;
}

// ============================================================================
// Side-by-Side Instruction Diff, HUD Bookmarking & Report Rendering
// ============================================================================

int decode_function_stream(const diff_image_t *img, const diff_func_t &fn,
                           diff_decoded_insn_t *out_arr, int max_insns) {
    if (!img || !out_arr || max_insns <= 0 || fn.size == 0U) return 0;

    size_t         avail = 0;
    const uint8_t *base  = image_vaddr_ptr(img, fn.vaddr, &avail);
    if (!base || avail == 0) return 0;
    const size_t span = ((size_t)fn.size <= avail) ? (size_t)fn.size : avail;

    int    cnt = 0;
    size_t off = 0;
    while (off < span && cnt < max_insns) {
        nexus_insn_t raw_in;
        int len = disasm_image_insn(img, base + off, span - off, fn.vaddr + (uint64_t)off, &raw_in);
        if (len <= 0 || off + (size_t)len > span) {
            // Emit raw byte fallback so no trailing modified byte is ever hidden
            diff_decoded_insn_t &di = out_arr[cnt++];
            kmemset(&di, 0, sizeof(di));
            di.rel_off  = (uint32_t)off;
            di.vaddr    = fn.vaddr + (uint64_t)off;
            di.len      = 1U;
            di.bytes[0] = base[off];
            copy_str_safe(di.mnemonic, sizeof(di.mnemonic), "db");
            ksnprintf(di.operands, sizeof(di.operands), "0x%02x", (unsigned)base[off]);
            ++off;
            continue;
        }

        diff_decoded_insn_t &di = out_arr[cnt++];
        di.rel_off = (uint32_t)off;
        di.vaddr   = fn.vaddr + (uint64_t)off;
        di.len     = raw_in.len;
        kmemcpy(di.bytes, raw_in.bytes, raw_in.len);
        copy_str_safe(di.mnemonic, sizeof(di.mnemonic), raw_in.mnemonic);
        copy_str_safe(di.operands, sizeof(di.operands), raw_in.operands);
        off += (size_t)len;
    }

    return cnt;
}

bool decoded_insn_same(const diff_decoded_insn_t &a, const diff_decoded_insn_t &b) {
    if (a.len != b.len || a.len == 0U) return false;
    return kmemcmp(a.bytes, b.bytes, a.len) == 0;
}

void format_insn_hex(const diff_decoded_insn_t &in, char *out, size_t cap) {
    if (!out || cap == 0) return;
    out[0] = '\0';
    const int max_show = (in.len > 6U) ? 5 : (int)in.len;
    size_t    pos      = 0;
    for (int i = 0; i < max_show && pos + 4 < cap; ++i) {
        const int n = ksnprintf(out + pos, cap - pos, "%s%02x", (i > 0) ? " " : "", (unsigned)in.bytes[i]);
        if (n > 0) pos += (size_t)n;
    }
    if (in.len > 6U && pos + 3 < cap) {
        out[pos++] = '.';
        out[pos++] = '.';
        out[pos]   = '\0';
    }
}

void print_insn_diff_line(char prefix_ch, char side_ch, const diff_decoded_insn_t &in,
                          uint32_t color, const char *ansi) {
    char hex_col[24];
    format_insn_hex(in, hex_col, sizeof(hex_col));
    if (in.operands[0] != '\0') {
        kprintf_color(color, ansi, "  %c [%c 0x%08llx] %-17s %-7s %s\n",
                      prefix_ch, side_ch, (unsigned long long)in.vaddr,
                      hex_col, in.mnemonic, in.operands);
    } else {
        kprintf_color(color, ansi, "  %c [%c 0x%08llx] %-17s %s\n",
                      prefix_ch, side_ch, (unsigned long long)in.vaddr,
                      hex_col, in.mnemonic);
    }
}

__attribute__((noinline))
void render_section_delta_table(const diff_workspace_t *ws) {
    const diff_image_t *ia = &ws->img_a;
    const diff_image_t *ib = &ws->img_b;

    kprintf_color(COLOR_NEON_CYAN, "\x1b[96m",
                  "\n--- [1] SECTION & SHANNON ENTROPY DELTA TABLE --------------------------------\n");

    int changed_secs = 0;
    for (int a = 0; a < ia->sec_count; ++a) {
        const diff_section_t &sa = ia->sections[a];
        const int16_t         b  = ws->sec_a_to_b[a];
        if (b >= 0) {
            const diff_section_t &sb = ib->sections[b];
            if (sa.size != sb.size || sa.crc32 != sb.crc32 ||
                sa.entropy_hundredths != sb.entropy_hundredths) {
                ++changed_secs;
            }
        } else {
            ++changed_secs;
        }
    }
    for (int b = 0; b < ib->sec_count; ++b) {
        if (ws->sec_b_to_a[b] < 0) ++changed_secs;
    }

    if (changed_secs == 0) {
        kprintf_color(COLOR_NEON_GREEN, "\x1b[92m",
                      "  [OK] All %d section(s) match exactly (zero size, CRC32, or entropy deltas).\n",
                      ia->sec_count);
        return;
    }

    kprintf_color(COLOR_FG_DIM, "\x1b[90m",
                  "  %-14s | %-23s | %-19s | %s\n",
                  "SECTION", "SIZE A -> SIZE B", "CRC32 A -> CRC32 B", "ENTROPY A -> B (DELTA)");

    for (int a = 0; a < ia->sec_count; ++a) {
        const diff_section_t &sa = ia->sections[a];
        const int16_t         b  = ws->sec_a_to_b[a];
        if (b >= 0) {
            const diff_section_t &sb = ib->sections[b];
            if (sa.size == sb.size && sa.crc32 == sb.crc32 &&
                sa.entropy_hundredths == sb.entropy_hundredths) {
                continue;
            }

            const int64_t  sz_delta = (int64_t)sb.size - (int64_t)sa.size;
            const int32_t  ent_d    = (int32_t)sb.entropy_hundredths - (int32_t)sa.entropy_hundredths;
            const char     esign    = (ent_d >= 0) ? '+' : '-';
            const uint32_t eabs     = (ent_d >= 0) ? (uint32_t)ent_d : (uint32_t)(-ent_d);

            char sz_col[28];
            ksnprintf(sz_col, sizeof(sz_col), "%llu->%llu (%+lld)",
                      (unsigned long long)sa.size,
                      (unsigned long long)sb.size,
                      (long long)sz_delta);

            kprintf_color(COLOR_NEON_AMBER, "\x1b[93m",
                          "  %-14s | %-23s | %08x -> %08x | %u.%02u -> %u.%02u (%c%u.%02u)\n",
                          sa.name,
                          sz_col,
                          (unsigned)sa.crc32,
                          (unsigned)sb.crc32,
                          (unsigned)(sa.entropy_hundredths / 100U),
                          (unsigned)(sa.entropy_hundredths % 100U),
                          (unsigned)(sb.entropy_hundredths / 100U),
                          (unsigned)(sb.entropy_hundredths % 100U),
                          esign,
                          (unsigned)(eabs / 100U),
                          (unsigned)(eabs % 100U));
        } else {
            char sz_col[28];
            ksnprintf(sz_col, sizeof(sz_col), "%llu -> (removed)", (unsigned long long)sa.size);
            kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                          "  %-14s | %-23s | %08x -> -------- | %u.%02u -> --\n",
                          sa.name, sz_col, (unsigned)sa.crc32,
                          (unsigned)(sa.entropy_hundredths / 100U),
                          (unsigned)(sa.entropy_hundredths % 100U));
        }
    }

    for (int b = 0; b < ib->sec_count; ++b) {
        if (ws->sec_b_to_a[b] >= 0) continue;
        const diff_section_t &sb = ib->sections[b];
        char sz_col[28];
        ksnprintf(sz_col, sizeof(sz_col), "(added) -> %llu", (unsigned long long)sb.size);
        kprintf_color(COLOR_NEON_GREEN, "\x1b[92m",
                      "  %-14s | %-23s | -------- -> %08x | -- -> %u.%02u\n",
                      sb.name, sz_col, (unsigned)sb.crc32,
                      (unsigned)(sb.entropy_hundredths / 100U),
                      (unsigned)(sb.entropy_hundredths % 100U));
    }
}

__attribute__((noinline))
void render_function_matrix(const diff_workspace_t *ws) {
    const diff_image_t *ia = &ws->img_a;
    const diff_image_t *ib = &ws->img_b;

    kprintf_color(COLOR_NEON_CYAN, "\x1b[96m",
                  "\n--- [2] FUNCTION SIMILARITY & CFG PATCH MATRIX -------------------------------\n");

    if (ws->row_count == 0) {
        kprintf_color(COLOR_FG_DIM, "\x1b[90m", "  (No executable functions discovered in either image)\n");
        return;
    }

    kprintf_color(COLOR_FG_DIM, "\x1b[90m",
                  "  %-11s | %-28s -> %-28s | %-6s | %s\n",
                  "STATUS", "FUNC A @ VADDR", "FUNC B @ VADDR", "SIM%", "CFG (insns/br/calls)");

    for (int r = 0; r < ws->row_count; ++r) {
        const diff_func_row_t &row = ws->rows[r];
        char col_a[32];
        char col_b[32];
        char cfg_col[36];

        if (row.idx_a >= 0) {
            const diff_func_t &fa = ia->funcs[row.idx_a];
            ksnprintf(col_a, sizeof(col_a), "%.15s @ 0x%08llx",
                      fa.name, (unsigned long long)fa.vaddr);
        } else {
            copy_str_safe(col_a, sizeof(col_a), "(none)");
        }

        if (row.idx_b >= 0) {
            const diff_func_t &fb = ib->funcs[row.idx_b];
            ksnprintf(col_b, sizeof(col_b), "%.15s @ 0x%08llx",
                      fb.name, (unsigned long long)fb.vaddr);
        } else {
            copy_str_safe(col_b, sizeof(col_b), "(none)");
        }

        if (row.status == DIFF_STATUS_IDENTICAL) {
            const diff_func_t &fa = ia->funcs[row.idx_a];
            ksnprintf(cfg_col, sizeof(cfg_col), "%ui/%ub/%uc",
                      (unsigned)fa.cfg.insn_count,
                      (unsigned)fa.cfg.branch_count,
                      (unsigned)fa.cfg.call_count);
            kprintf_color(COLOR_FG_PRIMARY, nullptr,
                          "  [IDENTICAL] | %-28s -> %-28s | %3u.%u%% | %s\n",
                          col_a, col_b,
                          (unsigned)(row.sim_permille / 10U),
                          (unsigned)(row.sim_permille % 10U),
                          cfg_col);
        } else if (row.status == DIFF_STATUS_MODIFIED) {
            const diff_func_t &fa = ia->funcs[row.idx_a];
            const diff_func_t &fb = ib->funcs[row.idx_b];
            ksnprintf(cfg_col, sizeof(cfg_col), "%ui/%ub/%uc -> %ui/%ub/%uc",
                      (unsigned)fa.cfg.insn_count,
                      (unsigned)fa.cfg.branch_count,
                      (unsigned)fa.cfg.call_count,
                      (unsigned)fb.cfg.insn_count,
                      (unsigned)fb.cfg.branch_count,
                      (unsigned)fb.cfg.call_count);
            kprintf_color(COLOR_NEON_AMBER, "\x1b[93m",
                          "  [MODIFIED ] | %-28s -> %-28s | %3u.%u%% | %s\n",
                          col_a, col_b,
                          (unsigned)(row.sim_permille / 10U),
                          (unsigned)(row.sim_permille % 10U),
                          cfg_col);
        } else if (row.status == DIFF_STATUS_REMOVED) {
            const diff_func_t &fa = ia->funcs[row.idx_a];
            ksnprintf(cfg_col, sizeof(cfg_col), "%ui/%ub/%uc -> --",
                      (unsigned)fa.cfg.insn_count,
                      (unsigned)fa.cfg.branch_count,
                      (unsigned)fa.cfg.call_count);
            kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                          "  [REMOVED  ] | %-28s -> %-28s |   0.0%% | %s\n",
                          col_a, col_b, cfg_col);
        } else if (row.status == DIFF_STATUS_ADDED) {
            const diff_func_t &fb = ib->funcs[row.idx_b];
            ksnprintf(cfg_col, sizeof(cfg_col), "-- -> %ui/%ub/%uc",
                      (unsigned)fb.cfg.insn_count,
                      (unsigned)fb.cfg.branch_count,
                      (unsigned)fb.cfg.call_count);
            kprintf_color(COLOR_NEON_GREEN, "\x1b[92m",
                          "  [ADDED    ] | %-28s -> %-28s |   0.0%% | %s\n",
                          col_a, col_b, cfg_col);
        }
    }
}

void find_next_resync(const diff_decoded_insn_t *ins_a, int na, int cur_a,
                      const diff_decoded_insn_t *ins_b, int nb, int cur_b,
                      int *out_next_a, int *out_next_b) {
    // Strip common trailing suffix first so identical epilogues always resync
    int tail_a = na;
    int tail_b = nb;
    while (tail_a > cur_a && tail_b > cur_b &&
           decoded_insn_same(ins_a[tail_a - 1], ins_b[tail_b - 1])) {
        --tail_a;
        --tail_b;
    }

    // Bounded lookahead window (up to 32 instructions ahead on each side)
    constexpr int MAX_LOOK = 32;
    const int lim_a = ((cur_a + MAX_LOOK) < tail_a) ? (cur_a + MAX_LOOK) : tail_a;
    const int lim_b = ((cur_b + MAX_LOOK) < tail_b) ? (cur_b + MAX_LOOK) : tail_b;

    int best_a    = tail_a;
    int best_b    = tail_b;
    int best_cost = (tail_a - cur_a) + (tail_b - cur_b) + 1000;

    for (int ia = cur_a; ia <= lim_a; ++ia) {
        for (int ib = cur_b; ib <= lim_b; ++ib) {
            if (ia == cur_a && ib == cur_b) continue;
            if (ia >= na || ib >= nb) continue;
            if (!decoded_insn_same(ins_a[ia], ins_b[ib])) continue;

            // Require either exact relative byte-offset sync (in-place patch!),
            // end of differing tail, or 2 consecutive matching instructions.
            const bool rel_sync  = (ins_a[ia].rel_off == ins_b[ib].rel_off);
            const bool at_tail   = (ia == tail_a && ib == tail_b);
            const bool two_match = (ia + 1 < na && ib + 1 < nb &&
                                    decoded_insn_same(ins_a[ia + 1], ins_b[ib + 1]));
            if (!rel_sync && !at_tail && !two_match) continue;

            int cost = (ia - cur_a) + (ib - cur_b);
            if (!rel_sync) cost += 2;
            if (cost < best_cost) {
                best_cost = cost;
                best_a    = ia;
                best_b    = ib;
            }
        }
    }

    *out_next_a = best_a;
    *out_next_b = best_b;
}

__attribute__((noinline))
void render_instruction_diffs_and_annotate(diff_workspace_t *ws,
                                           uint32_t modified_funcs,
                                           bool annotate_target_b) {
    if (modified_funcs == 0U) return;

    const diff_image_t *ia = &ws->img_a;
    const diff_image_t *ib = &ws->img_b;

    kprintf_color(COLOR_NEON_CYAN, "\x1b[96m",
                  "\n--- [3] SIDE-BY-SIDE INSTRUCTION-LEVEL PATCH DIFF ----------------------------\n");

    int  total_hunks     = 0;
    bool hunks_truncated = false;
    int  annotated_sites = 0;

    for (int r = 0; r < ws->row_count; ++r) {
        const diff_func_row_t &row = ws->rows[r];
        if (row.status != DIFF_STATUS_MODIFIED || row.idx_a < 0 || row.idx_b < 0) continue;

        const diff_func_t &fa = ia->funcs[row.idx_a];
        const diff_func_t &fb = ib->funcs[row.idx_b];

        const int na = decode_function_stream(ia, fa, ws->insns_a, DIFF_MAX_FUNC_INSNS);
        const int nb = decode_function_stream(ib, fb, ws->insns_b, DIFF_MAX_FUNC_INSNS);

        bool printed_fn_hdr = false;
        int  ca             = 0;
        int  cb             = 0;

        while (ca < na || cb < nb) {
            if (ca < na && cb < nb && decoded_insn_same(ws->insns_a[ca], ws->insns_b[cb])) {
                ++ca;
                ++cb;
                continue;
            }

            int next_a = na;
            int next_b = nb;
            find_next_resync(ws->insns_a, na, ca, ws->insns_b, nb, cb, &next_a, &next_b);
            if (next_a == ca && next_b == cb) {
                if (ca < na) ++next_a;
                if (cb < nb) ++next_b;
            }

            // Annotate live / loaded Target B modified site in NEXUS-RE HUD
            if (annotate_target_b) {
                uint64_t mark_vaddr = 0ULL;
                if (cb < next_b) {
                    mark_vaddr = ws->insns_b[cb].vaddr;
                } else if (cb < nb) {
                    mark_vaddr = ws->insns_b[cb].vaddr;
                } else {
                    mark_vaddr = fb.vaddr;
                }
                if (mark_vaddr != 0ULL) {
                    re_add_bookmark(mark_vaddr, "BINDIFF_MOD");
                    re_add_comment(mark_vaddr, "[BINDIFF] Modified instruction");
                    ++annotated_sites;
                }
            }

            if (total_hunks >= DIFF_MAX_HUNKS) {
                hunks_truncated = true;
                ca = next_a;
                cb = next_b;
                continue;
            }

            if (!printed_fn_hdr) {
                kprintf_color(COLOR_NEON_MAGENTA, "\x1b[95m",
                              "  @@ Function %s (0x%08llx, %u B) -> %s (0x%08llx, %u B) [SIM %u.%u%%] @@\n",
                              fa.name, (unsigned long long)fa.vaddr, (unsigned)fa.size,
                              fb.name, (unsigned long long)fb.vaddr, (unsigned)fb.size,
                              (unsigned)(row.sim_permille / 10U),
                              (unsigned)(row.sim_permille % 10U));
                printed_fn_hdr = true;
            }

            // Optional 1-instruction leading context
            if (ca > 0 && cb > 0 && decoded_insn_same(ws->insns_a[ca - 1], ws->insns_b[cb - 1])) {
                print_insn_diff_line(' ', '=', ws->insns_b[cb - 1], COLOR_FG_DIM, "\x1b[90m");
            }

            for (int k = ca; k < next_a; ++k) {
                print_insn_diff_line('-', 'A', ws->insns_a[k], COLOR_NEON_RED, "\x1b[91m");
            }
            for (int k = cb; k < next_b; ++k) {
                print_insn_diff_line('+', 'B', ws->insns_b[k], COLOR_NEON_GREEN, "\x1b[92m");
            }

            // Optional 1-instruction trailing context
            if (next_a < na && next_b < nb &&
                decoded_insn_same(ws->insns_a[next_a], ws->insns_b[next_b])) {
                print_insn_diff_line(' ', '=', ws->insns_b[next_b], COLOR_FG_DIM, "\x1b[90m");
            }

            ++total_hunks;
            ca = next_a;
            cb = next_b;
        }
    }

    if (hunks_truncated) {
        kprintf_color(COLOR_FG_DIM, "\x1b[90m",
                      "  ... (capped at %d instruction diff hunks; all modified sites processed) ...\n",
                      DIFF_MAX_HUNKS);
    }
    if (annotate_target_b && annotated_sites > 0) {
        kprintf_color(COLOR_NEON_CYAN, "\x1b[96m",
                      "  [+] Annotated %d modified site(s) in active target (bookmark: BINDIFF_MOD).\n",
                      annotated_sites);
    }
}

void cleanup_workspace(diff_workspace_t *ws) {
    if (!ws) return;
    if (ws->img_a.owned_buf) {
        kfree(ws->img_a.owned_buf);
        ws->img_a.owned_buf = nullptr;
    }
    if (ws->img_b.owned_buf) {
        kfree(ws->img_b.owned_buf);
        ws->img_b.owned_buf = nullptr;
    }
    kfree(ws);
}

} // namespace

// ============================================================================
// Public Structural & Instruction-Level Binary Diffing Engine Entrypoint
// ============================================================================

EXTERN_C_BEGIN

bool re_bindiff_run(const char *path_a, const char *path_b, bindiff_summary_t *out_summary) {
    if (out_summary) {
        kmemset(out_summary, 0, sizeof(*out_summary));
    }

    const bool path_a_empty = (path_a == nullptr || path_a[0] == '\0');
    const bool path_b_live  = (path_b == nullptr || path_b[0] == '\0' ||
                               kstrcasecmp(path_b, "LIVE") == 0);

    if ((path_a_empty || path_b_live) && (!g_target.loaded || !g_target.raw_data)) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[BINDIFF] Live diff requires an active loaded target (or pass <path_a> <path_b>).\n");
        return false;
    }

    diff_workspace_t *ws = (diff_workspace_t *)kzalloc(sizeof(diff_workspace_t));
    if (!ws) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[BINDIFF] Out of kernel heap allocating diff workspace (%llu bytes).\n",
                      (unsigned long long)sizeof(diff_workspace_t));
        return false;
    }

    const char *eff_path_a = path_a_empty ? g_target.filepath : path_a;
    if (!resolve_vfs_or_disk_image(eff_path_a, &ws->img_a)) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[BINDIFF] Failed to load Image A from VFS/Disk: '%s'\n",
                      eff_path_a ? eff_path_a : "(null)");
        cleanup_workspace(ws);
        return false;
    }

    if (path_b_live) {
        if (!build_live_target_image(&ws->img_b)) {
            kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                          "[BINDIFF] Failed to snapshot live in-memory target '%s'.\n",
                          g_target.filepath);
            cleanup_workspace(ws);
            return false;
        }
        maybe_restore_pristine_from_patch_log(path_a_empty, &ws->img_a);
    } else {
        if (!resolve_vfs_or_disk_image(path_b, &ws->img_b)) {
            kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                          "[BINDIFF] Failed to load Image B from VFS/Disk: '%s'\n",
                          path_b ? path_b : "(null)");
            cleanup_workspace(ws);
            return false;
        }
    }

    if (!extract_image_features(&ws->img_a)) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[BINDIFF] Unsupported binary format in Image A ('%s') — expected ELF64 or PE32+.\n",
                      ws->img_a.label);
        cleanup_workspace(ws);
        return false;
    }
    if (!extract_image_features(&ws->img_b)) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[BINDIFF] Unsupported binary format in Image B ('%s') — expected ELF64 or PE32+.\n",
                      ws->img_b.label);
        cleanup_workspace(ws);
        return false;
    }

    bindiff_summary_t local_sum;
    kmemset(&local_sum, 0, sizeof(local_sum));
    run_diaphora_matching(ws, &local_sum);

    // Determine whether Image B corresponds to currently loaded g_target for HUD annotations
    bool annotate_b = false;
    if (g_target.loaded) {
        if (path_b_live) {
            annotate_b = true;
        } else {
            normalize_vfs_path(ws->img_b.label, ws->norm_path_b, sizeof(ws->norm_path_b));
            normalize_vfs_path(g_target.filepath, ws->norm_target, sizeof(ws->norm_target));
            if (ws->norm_target[0] != '\0' && kstrcmp(ws->norm_path_b, ws->norm_target) == 0) {
                annotate_b = true;
            }
        }
    }

    // Emit Header Summary
    char isa_a[40];
    char isa_b[40];
    format_image_isa(&ws->img_a, isa_a, sizeof(isa_a));
    format_image_isa(&ws->img_b, isa_b, sizeof(isa_b));

    kprintf_color(COLOR_NEON_CYAN, "\x1b[96m",
                  "==============================================================================\n"
                  " [NEXUS BINDIFF] STRUCTURAL CFG & INSTRUCTION-LEVEL BINARY DIFF REPORT\n"
                  "==============================================================================\n");
    kprintf("  Image A : %-28s | %-22s | %llu B (%d secs, %d funcs)\n",
            ws->img_a.label, isa_a,
            (unsigned long long)ws->img_a.raw_size,
            ws->img_a.sec_count, ws->img_a.func_count);
    kprintf("  Image B : %-28s | %-22s | %llu B (%d secs, %d funcs)\n",
            ws->img_b.label, isa_b,
            (unsigned long long)ws->img_b.raw_size,
            ws->img_b.sec_count, ws->img_b.func_count);

    const uint32_t sim_color = (local_sum.similarity_permille == 1000U)
                                   ? COLOR_NEON_GREEN
                                   : ((local_sum.similarity_permille >= 700U)
                                          ? COLOR_NEON_AMBER
                                          : COLOR_NEON_RED);
    const char *sim_ansi = (local_sum.similarity_permille == 1000U)
                               ? "\x1b[92m"
                               : ((local_sum.similarity_permille >= 700U)
                                      ? "\x1b[93m"
                                      : "\x1b[91m");

    kprintf_color(sim_color, sim_ansi,
                  "  Overall Similarity: %u.%u%% | Identical: %u | Modified: %u | Removed: %u | Added: %u | Changed Bytes: %u\n",
                  (unsigned)(local_sum.similarity_permille / 10U),
                  (unsigned)(local_sum.similarity_permille % 10U),
                  (unsigned)local_sum.identical_funcs,
                  (unsigned)local_sum.modified_funcs,
                  (unsigned)local_sum.unmatched_a,
                  (unsigned)local_sum.unmatched_b,
                  (unsigned)local_sum.total_changed_bytes);

    render_section_delta_table(ws);
    render_function_matrix(ws);
    render_instruction_diffs_and_annotate(ws, local_sum.modified_funcs, annotate_b);

    kprintf_color(COLOR_NEON_CYAN, "\x1b[96m",
                  "==============================================================================\n");

    if (out_summary) {
        *out_summary = local_sum;
    }

    cleanup_workspace(ws);
    return true;
}

EXTERN_C_END
