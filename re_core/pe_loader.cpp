#include "pe_win64.h"
#include "re_core.h"
#include "scale_index.h"
#include "unwind_plt.h"
#include "klibc.h"
#include "memory.h"
#include "sandbox.h"
#include "plugin_mgr.h"
#include "ui_shell.h"

// ============================================================================
// Windows x64 PE32+ (.exe / .dll) Wire Structures & Constants
// ============================================================================

#define PE_DOS_MAGIC                    0x5A4DU     // "MZ"
#define PE_NT_SIGNATURE                 0x00004550U // "PE\0\0"
#define PE_MACHINE_AMD64                0x8664U
#define PE_OPT_MAGIC_PE32PLUS           0x020BU

#define PE_FILE_DLL                     0x2000U

#define PE_DLLCHAR_DYNAMIC_BASE         0x0040U     // ASLR
#define PE_DLLCHAR_NX_COMPAT            0x0100U     // DEP / W^X

#define PE_DIR_EXPORT                   0U
#define PE_DIR_IMPORT                   1U
#define PE_DIR_BASERELOC                5U
#define PE_MAX_DATA_DIRS                16U

#define PE_SCN_CNT_UNINITIALIZED_DATA   0x00000080U
#define PE_SCN_MEM_DISCARDABLE          0x02000000U
#define PE_SCN_MEM_EXECUTE              0x20000000U
#define PE_SCN_MEM_READ                 0x40000000U
#define PE_SCN_MEM_WRITE                0x80000000U

#define PE_REL_BASED_ABSOLUTE           0U
#define PE_REL_BASED_HIGHLOW            3U
#define PE_REL_BASED_DIR64              10U

#define PE_ORDINAL_FLAG64               (1ULL << 63)

#define COFF_SYM_CLASS_EXTERNAL         2U
#define COFF_SYM_CLASS_STATIC           3U
#define COFF_SYM_DTYPE_FUNCTION         2U

// ELF-compatible flags used across NEXUS-RE sections, segments & paging_ring3
#define NEXUS_PT_LOAD                   1U
#define NEXUS_PF_X                      0x1U
#define NEXUS_PF_W                      0x2U
#define NEXUS_PF_R                      0x4U

#define NEXUS_SHT_PROGBITS              1U
#define NEXUS_SHT_NOBITS                8U

#define NEXUS_SHF_WRITE                 0x1ULL
#define NEXUS_SHF_ALLOC                 0x2ULL
#define NEXUS_SHF_EXECINSTR             0x4ULL

#define NEXUS_STT_OBJECT                1U
#define NEXUS_STT_FUNC                  2U
#define NEXUS_STB_LOCAL                 0U
#define NEXUS_STB_GLOBAL                1U

#define PE_MAX_IMAGE_SPAN               0x01E00000ULL // Fits [0x04000000, 0x05E00000) below thunks & stack
#define PE_WINAPI_RETURN_EXIT_IDX       0xFFU
#define PE_WINAPI_CMDLINE_VADDR         0x05F01C00ULL
#define PE_WINAPI_PEB_VADDR             0x05F01800ULL
#define PE_WINAPI_VALLOC_BASE           0x04A00000ULL
#define PE_WINAPI_VALLOC_LIMIT          0x05A00000ULL

typedef struct PACKED {
    uint16_t e_magic;
    uint16_t e_pad[29];
    int32_t  e_lfanew;
} image_dos_header_t;

typedef struct PACKED {
    uint16_t Machine;
    uint16_t NumberOfSections;
    uint32_t TimeDateStamp;
    uint32_t PointerToSymbolTable;
    uint32_t NumberOfSymbols;
    uint16_t SizeOfOptionalHeader;
    uint16_t Characteristics;
} image_file_header_t;

typedef struct PACKED {
    uint32_t VirtualAddress;
    uint32_t Size;
} image_data_directory_t;

typedef struct PACKED {
    uint16_t               Magic;
    uint8_t                MajorLinkerVersion;
    uint8_t                MinorLinkerVersion;
    uint32_t               SizeOfCode;
    uint32_t               SizeOfInitializedData;
    uint32_t               SizeOfUninitializedData;
    uint32_t               AddressOfEntryPoint;
    uint32_t               BaseOfCode;
    uint64_t               ImageBase;
    uint32_t               SectionAlignment;
    uint32_t               FileAlignment;
    uint16_t               MajorOperatingSystemVersion;
    uint16_t               MinorOperatingSystemVersion;
    uint16_t               MajorImageVersion;
    uint16_t               MinorImageVersion;
    uint16_t               MajorSubsystemVersion;
    uint16_t               MinorSubsystemVersion;
    uint32_t               Win32VersionValue;
    uint32_t               SizeOfImage;
    uint32_t               SizeOfHeaders;
    uint32_t               CheckSum;
    uint16_t               Subsystem;
    uint16_t               DllCharacteristics;
    uint64_t               SizeOfStackReserve;
    uint64_t               SizeOfStackCommit;
    uint64_t               SizeOfHeapReserve;
    uint64_t               SizeOfHeapCommit;
    uint32_t               LoaderFlags;
    uint32_t               NumberOfRvaAndSizes;
    image_data_directory_t DataDirectory[PE_MAX_DATA_DIRS];
} image_optional_header64_t;

typedef struct PACKED {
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
} image_section_header_t;

typedef struct PACKED {
    uint32_t VirtualAddress;
    uint32_t SizeOfBlock;
} image_base_relocation_t;

typedef struct PACKED {
    uint32_t OriginalFirstThunk;
    uint32_t TimeDateStamp;
    uint32_t ForwarderChain;
    uint32_t Name;
    uint32_t FirstThunk;
} image_import_descriptor_t;

typedef struct PACKED {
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
} image_export_directory_t;

typedef struct PACKED {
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
} coff_symbol_t;

// ============================================================================
// Static Ring-0 State & Internal Helpers (Zero FPU/SSE, Tiny ISR Stack Frames)
// ============================================================================

namespace {

constexpr size_t kPeOptFixedSize = 112U; // Offset of DataDirectory[0] inside IMAGE_OPTIONAL_HEADER64

uint64_t s_win64_valloc_cursor = PE_WINAPI_VALLOC_BASE;
uint32_t s_win64_last_error    = 0U;

// BSS scratchpads keep Ring-0 INT 0x80 handler stack frame minimal
char s_winapi_str1[256];
char s_winapi_str2[256];
char s_winapi_msg[576];

void copy_str_trunc(char *dst, size_t cap, const char *src) {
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

bool is_valid_sandbox_mem(uint64_t addr, size_t len) {
    if (len == 0) return true;
    if (len > NEXUS_SANDBOX_SIZE) return false;
    if (addr + len < addr) return false;
    return (addr >= NEXUS_SANDBOX_BASE) &&
           (addr + len <= (NEXUS_SANDBOX_BASE + NEXUS_SANDBOX_SIZE));
}

size_t read_sandbox_cstring(uint64_t addr, char *out_buf, size_t cap) {
    if (!out_buf || cap == 0) return 0;
    out_buf[0] = '\0';
    if (addr < NEXUS_SANDBOX_BASE || addr >= (NEXUS_SANDBOX_BASE + NEXUS_SANDBOX_SIZE)) {
        return 0;
    }
    const uint64_t max_avail = (NEXUS_SANDBOX_BASE + NEXUS_SANDBOX_SIZE) - addr;
    size_t i = 0;
    while (i + 1 < cap && (uint64_t)i < max_avail) {
        const char c = *(const volatile char *)(uintptr_t)(addr + (uint64_t)i);
        if (c == '\0') break;
        out_buf[i++] = c;
    }
    out_buf[i] = '\0';
    return i;
}

size_t read_image_rva_cstring(uint64_t mapped_base, uint32_t image_size,
                              uint32_t rva, char *out_buf, size_t cap) {
    if (!out_buf || cap == 0) return 0;
    out_buf[0] = '\0';
    if (rva == 0 || rva >= image_size) return 0;
    const uint32_t max_avail = image_size - rva;
    const char    *src       = (const char *)(uintptr_t)(mapped_base + (uint64_t)rva);
    size_t         i         = 0;
    while (i + 1 < cap && i < (size_t)max_avail && src[i] != '\0') {
        out_buf[i] = src[i];
        i++;
    }
    out_buf[i] = '\0';
    return i;
}

bool get_pe_data_dir(const image_file_header_t *fh,
                     const image_optional_header64_t *opt,
                     uint32_t dir_idx,
                     uint32_t *out_rva,
                     uint32_t *out_size) {
    if (!fh || !opt || dir_idx >= PE_MAX_DATA_DIRS) return false;
    if (dir_idx >= opt->NumberOfRvaAndSizes) return false;
    if (kPeOptFixedSize + (size_t)(dir_idx + 1U) * sizeof(image_data_directory_t) >
        (size_t)fh->SizeOfOptionalHeader) {
        return false;
    }
    const uint32_t rva = opt->DataDirectory[dir_idx].VirtualAddress;
    const uint32_t sz  = opt->DataDirectory[dir_idx].Size;
    if (rva == 0) return false;
    if (out_rva)  *out_rva  = rva;
    if (out_size) *out_size = sz;
    return true;
}

bool symbol_better_priority(const re_symbol_t *a, const re_symbol_t *b) {
    if (a->vaddr != b->vaddr) return a->vaddr < b->vaddr;
    const int prio_a = (a->type == NEXUS_STT_FUNC) ? 0 : ((a->type == NEXUS_STT_OBJECT) ? 1 : 2);
    const int prio_b = (b->type == NEXUS_STT_FUNC) ? 0 : ((b->type == NEXUS_STT_OBJECT) ? 1 : 2);
    return prio_a < prio_b;
}

void sort_pe_symbols_by_vaddr() {
    for (int i = 1; i < g_target.symbol_count; i++) {
        re_symbol_t key = g_target.symbols[i];
        int j = i - 1;
        while (j >= 0 && symbol_better_priority(&key, &g_target.symbols[j])) {
            g_target.symbols[j + 1] = g_target.symbols[j];
            j--;
        }
        g_target.symbols[j + 1] = key;
    }
}

void add_pe_symbol_dedup(const char *name, uint64_t vaddr, uint64_t size,
                         uint8_t type, uint8_t bind) {
    if (!name || name[0] == '\0' || vaddr == 0) return;
    for (int i = 0; i < g_target.symbol_count; i++) {
        if (g_target.symbols[i].vaddr == vaddr &&
            kstrcmp(g_target.symbols[i].name, name) == 0) {
            if (g_target.symbols[i].size == 0 && size > 0) {
                g_target.symbols[i].size = size;
            }
            if (type == NEXUS_STT_FUNC) {
                g_target.symbols[i].type = NEXUS_STT_FUNC;
            }
            return;
        }
    }
    if (g_target.symbol_count >= RE_MAX_SYMBOLS) return;

    re_symbol_t *sym = &g_target.symbols[g_target.symbol_count++];
    copy_str_trunc(sym->name, sizeof(sym->name), name);
    sym->vaddr = vaddr;
    sym->size  = size;
    sym->type  = type;
    sym->bind  = bind;
}

bool has_any_symbol_at(uint64_t vaddr) {
    for (int i = 0; i < g_target.symbol_count; i++) {
        if (g_target.symbols[i].vaddr == vaddr) return true;
    }
    return false;
}

// Filters out noisy MinGW-w64 / GNU ld internal section-boundary & CRT bookend markers
// so real C/C++ functions, globals, and Win32 IAT symbols keep clean priority at offset 0.
bool is_mingw_internal_noise_symbol(const char *name) {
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

bool is_rva_in_exec_section(const image_section_header_t *secs, uint16_t num_secs, uint32_t rva) {
    for (uint16_t i = 0; i < num_secs; i++) {
        const uint32_t span = (secs[i].VirtualSize > secs[i].SizeOfRawData)
                                  ? secs[i].VirtualSize
                                  : secs[i].SizeOfRawData;
        if (rva >= secs[i].VirtualAddress && rva < secs[i].VirtualAddress + span) {
            return (secs[i].Characteristics & PE_SCN_MEM_EXECUTE) != 0;
        }
    }
    return false;
}

void init_minimal_teb_peb(uint64_t mapped_base) {
    // Populate minimal Windows x64 TEB @ 0x05F01000 & PEB @ 0x05F01800 so inline
    // Ring-3 GS-relative accesses (NtCurrentTeb `gs:[0x30]`, PEB `gs:[0x60]`,
    // `PEB->BeingDebugged`, `PEB->ImageBaseAddress`, `PEB->NtGlobalFlag`) work natively!
    uint8_t *teb = (uint8_t *)(uintptr_t)NEXUS_WINAPI_TEB_PEB_PAGE;
    uint8_t *peb = (uint8_t *)(uintptr_t)PE_WINAPI_PEB_VADDR;

    *(uint64_t *)(teb + 0x08U) = NEXUS_SANDBOX_STACK_TOP;             // NtTib.StackBase
    *(uint64_t *)(teb + 0x10U) = NEXUS_SANDBOX_STACK_TOP - 0x40000ULL;// NtTib.StackLimit
    *(uint64_t *)(teb + 0x30U) = NEXUS_WINAPI_TEB_PEB_PAGE;           // NtTib.Self
    *(uint64_t *)(teb + 0x40U) = 4242ULL;                             // ClientId.UniqueProcess
    *(uint64_t *)(teb + 0x48U) = 4243ULL;                             // ClientId.UniqueThread
    *(uint64_t *)(teb + 0x60U) = PE_WINAPI_PEB_VADDR;                 // ProcessEnvironmentBlock

    peb[0x02U]                 = 0U;                                  // BeingDebugged = 0 (Hidden!)
    *(uint64_t *)(peb + 0x10U) = mapped_base;                         // ImageBaseAddress
    *(uint32_t *)(peb + 0xBCU) = 0U;                                  // NtGlobalFlag = 0 (Hidden!)
}

void append_sandbox_stdout(const char *data, size_t len) {
    if (!data || len == 0) return;
    if (g_sandbox.stdout_len + 1 < SANDBOX_STDOUT_CAP) {
        const size_t room   = (SANDBOX_STDOUT_CAP - 1) - g_sandbox.stdout_len;
        const size_t copy_n = (len < room) ? len : room;
        kmemcpy(g_sandbox.stdout_buf + g_sandbox.stdout_len, data, copy_n);
        g_sandbox.stdout_len += copy_n;
        g_sandbox.stdout_buf[g_sandbox.stdout_len] = '\0';
    }
}

void print_stdout_lines_live(const char *data, size_t len) {
    size_t pos = 0;
    while (pos < len) {
        size_t end = pos;
        while (end < len && data[end] != '\n') {
            ++end;
        }
        size_t line_len = end - pos;
        if (line_len > 0 && data[pos + line_len - 1] == '\r') {
            --line_len;
        }
        if (line_len > 0 || end < len) {
            if (line_len > 0 || pos == 0) {
                kprintf_color(COLOR_NEON_GREEN, "\x1b[92m",
                              "[TARGET STDOUT] %.*s\n", (int)line_len, data + pos);
            }
        }
        pos = (end < len) ? (end + 1) : len;
    }
}

} // namespace

// ============================================================================
// Public Windows x64 PE32+ Loader, Relocator & Win32 IAT API Emulator
// ============================================================================

EXTERN_C_BEGIN

bool pe64_detect_magic(const uint8_t *data, size_t size) {
    if (!data || size < 0x100U) {
        return false;
    }

    const image_dos_header_t *dos = (const image_dos_header_t *)data;
    if (dos->e_magic != PE_DOS_MAGIC || dos->e_lfanew < 4) {
        return false;
    }

    const uint64_t pe_off = (uint64_t)(uint32_t)dos->e_lfanew;
    if (pe_off + 4ULL + sizeof(image_file_header_t) + kPeOptFixedSize > (uint64_t)size) {
        return false;
    }

    const uint32_t nt_sig = *(const uint32_t *)(data + pe_off);
    if (nt_sig != PE_NT_SIGNATURE) {
        return false;
    }

    const image_file_header_t *fh = (const image_file_header_t *)(data + pe_off + 4ULL);
    if (fh->Machine != PE_MACHINE_AMD64 || fh->SizeOfOptionalHeader < kPeOptFixedSize) {
        return false;
    }

    if (pe_off + 4ULL + sizeof(image_file_header_t) + (uint64_t)fh->SizeOfOptionalHeader >
        (uint64_t)size) {
        return false;
    }

    const image_optional_header64_t *opt =
        (const image_optional_header64_t *)(data + pe_off + 4ULL + sizeof(image_file_header_t));
    if (opt->Magic != PE_OPT_MAGIC_PE32PLUS) {
        return false;
    }

    return true;
}

bool pe64_vaddr_to_file_offset(uint64_t vaddr, size_t *out_offset) {
    if (!g_target.loaded || !g_target.is_pe64 || !g_target.raw_data) {
        return false;
    }
    if (vaddr < g_target.base_vaddr || vaddr >= g_target.end_vaddr) {
        return false;
    }
    if (!pe64_detect_magic(g_target.raw_data, g_target.raw_size)) {
        return false;
    }

    const image_dos_header_t *dos = (const image_dos_header_t *)g_target.raw_data;
    const uint64_t            pe_off = (uint64_t)(uint32_t)dos->e_lfanew;
    const image_file_header_t *fh =
        (const image_file_header_t *)(g_target.raw_data + pe_off + 4ULL);
    const image_optional_header64_t *opt =
        (const image_optional_header64_t *)(g_target.raw_data + pe_off + 4ULL + sizeof(image_file_header_t));
    const uint64_t sec_off =
        pe_off + 4ULL + sizeof(image_file_header_t) + (uint64_t)fh->SizeOfOptionalHeader;
    if (sec_off + (uint64_t)fh->NumberOfSections * sizeof(image_section_header_t) >
        (uint64_t)g_target.raw_size) {
        return false;
    }

    const image_section_header_t *secs =
        (const image_section_header_t *)(g_target.raw_data + sec_off);
    const uint64_t rva = vaddr - g_target.base_vaddr;

    for (uint16_t i = 0; i < fh->NumberOfSections; i++) {
        const image_section_header_t &sh = secs[i];
        if (sh.SizeOfRawData == 0 || sh.PointerToRawData == 0) {
            continue;
        }
        if (rva >= (uint64_t)sh.VirtualAddress &&
            (rva - (uint64_t)sh.VirtualAddress) < (uint64_t)sh.SizeOfRawData) {
            const uint64_t foff = (uint64_t)sh.PointerToRawData + (rva - (uint64_t)sh.VirtualAddress);
            if (foff < (uint64_t)g_target.raw_size) {
                if (out_offset) *out_offset = (size_t)foff;
                return true;
            }
        }
    }

    if (rva < (uint64_t)opt->SizeOfHeaders && rva < (uint64_t)g_target.raw_size) {
        if (out_offset) *out_offset = (size_t)rva;
        return true;
    }

    return false;
}

bool pe64_load_image(const char *filepath, const uint8_t *raw_bytes, size_t raw_size) {
    if (!pe64_detect_magic(raw_bytes, raw_size)) {
        kprintf("[PE64] Invalid or unsupported PE32+ image: %s\n", filepath ? filepath : "(null)");
        return false;
    }

    const image_dos_header_t *probe_dos = (const image_dos_header_t *)raw_bytes;
    const uint64_t            pe_off    = (uint64_t)(uint32_t)probe_dos->e_lfanew;
    const image_file_header_t *probe_fh =
        (const image_file_header_t *)(raw_bytes + pe_off + 4ULL);
    const image_optional_header64_t *probe_opt =
        (const image_optional_header64_t *)(raw_bytes + pe_off + 4ULL + sizeof(image_file_header_t));

    const uint64_t sec_table_off =
        pe_off + 4ULL + sizeof(image_file_header_t) + (uint64_t)probe_fh->SizeOfOptionalHeader;
    if (sec_table_off + (uint64_t)probe_fh->NumberOfSections * sizeof(image_section_header_t) >
        (uint64_t)raw_size) {
        kprintf("[PE64] Corrupt section table in %s\n", filepath ? filepath : "(null)");
        return false;
    }

    if (probe_opt->SizeOfImage == 0 || (uint64_t)probe_opt->SizeOfImage > PE_MAX_IMAGE_SPAN) {
        kprintf("[PE64] SizeOfImage (0x%x) exceeds sandbox limit (0x%llx): %s\n",
                probe_opt->SizeOfImage,
                (unsigned long long)PE_MAX_IMAGE_SPAN,
                filepath ? filepath : "(null)");
        return false;
    }

    uint8_t *raw_copy = (uint8_t *)kmalloc(raw_size);
    if (!raw_copy) {
        kprintf("[PE64] Out of kernel heap allocating %llu bytes for %s\n",
                (unsigned long long)raw_size, filepath ? filepath : "(null)");
        return false;
    }

    // 1. Cleanly reset g_target, software breakpoints, sandbox arena & Win64 thunk/TEB pages
    sandbox_clear_all_sw_bps();
    if (g_target.raw_data != NULL) {
        kfree(g_target.raw_data);
        g_target.raw_data = NULL;
    }
    kmemset(&g_target, 0, sizeof(g_target));

    const uint64_t clear_span = ((uint64_t)probe_opt->SizeOfImage > 0x01000000ULL)
                                    ? (uint64_t)probe_opt->SizeOfImage
                                    : 0x01000000ULL;
    kmemset((void *)(uintptr_t)NEXUS_SANDBOX_BASE, 0, (size_t)clear_span);
    kmemset((void *)(uintptr_t)NEXUS_WINAPI_THUNK_BASE, 0, 0x2000U);

    s_win64_valloc_cursor = PE_WINAPI_VALLOC_BASE;
    s_win64_last_error    = 0U;

    kmemcpy(raw_copy, raw_bytes, raw_size);
    g_target.raw_data = raw_copy;
    g_target.raw_size = raw_size;
    copy_str_trunc(g_target.filepath, sizeof(g_target.filepath), filepath ? filepath : "target.exe");

    const image_file_header_t *fh =
        (const image_file_header_t *)(raw_copy + pe_off + 4ULL);
    const image_optional_header64_t *opt =
        (const image_optional_header64_t *)(raw_copy + pe_off + 4ULL + sizeof(image_file_header_t));
    const image_section_header_t *secs =
        (const image_section_header_t *)(raw_copy + sec_table_off);

    const uint64_t mapped_base = NEXUS_SANDBOX_BASE;
    const int64_t  delta       = (int64_t)mapped_base - (int64_t)opt->ImageBase;

    g_target.is_pe64         = true;
    g_target.is_elf64        = false;
    g_target.orig_image_base = opt->ImageBase;
    g_target.elf_machine     = fh->Machine;
    g_target.elf_type        = (fh->Characteristics & PE_FILE_DLL) ? 3U : 2U;
    g_target.is_pie          = (opt->DllCharacteristics & PE_DLLCHAR_DYNAMIC_BASE) != 0;
    g_target.has_nx          = (opt->DllCharacteristics & PE_DLLCHAR_NX_COMPAT) != 0;
    g_target.load_bias       = mapped_base;
    g_target.base_vaddr      = mapped_base;
    g_target.end_vaddr       = mapped_base + (uint64_t)opt->SizeOfImage;
    g_target.entry_vaddr     = mapped_base + (uint64_t)opt->AddressOfEntryPoint;

    // Locate optional COFF symbol table & string table right after it (used for long section names too)
    const uint64_t coff_sym_off = (uint64_t)fh->PointerToSymbolTable;
    const uint32_t coff_sym_cnt = fh->NumberOfSymbols;
    const bool     has_coff_sym = (coff_sym_off > 0 && coff_sym_cnt > 0 &&
                                   coff_sym_off + (uint64_t)coff_sym_cnt * sizeof(coff_symbol_t) <=
                                       (uint64_t)raw_size);
    const char    *coff_strtab    = NULL;
    size_t         coff_strtab_sz = 0;
    if (has_coff_sym) {
        const uint64_t str_off = coff_sym_off + (uint64_t)coff_sym_cnt * sizeof(coff_symbol_t);
        if (str_off + 4ULL <= (uint64_t)raw_size) {
            uint32_t raw_str_sz = *(const uint32_t *)(raw_copy + str_off);
            if (raw_str_sz >= 4U) {
                const uint64_t max_str = (uint64_t)raw_size - str_off;
                coff_strtab    = (const char *)(raw_copy + str_off);
                coff_strtab_sz = ((uint64_t)raw_str_sz <= max_str) ? (size_t)raw_str_sz : (size_t)max_str;
            }
        }
    }

    // 2. Copy PE headers & map each PE Section into mapped_base
    size_t hdr_copy = ((uint64_t)opt->SizeOfHeaders < (uint64_t)raw_size)
                          ? (size_t)opt->SizeOfHeaders
                          : raw_size;
    if (hdr_copy > (size_t)opt->SizeOfImage) {
        hdr_copy = (size_t)opt->SizeOfImage;
    }
    if (hdr_copy > 0) {
        kmemcpy((void *)(uintptr_t)mapped_base, raw_copy, hdr_copy);
    }

    // Reserve 2 segment slots at the end for NEXUS_WINAPI_THUNK_BASE and NEXUS_WINAPI_TEB_PEB_PAGE
    const int max_pe_segs = RE_MAX_SEGMENTS - 2;

    for (uint16_t i = 0; i < fh->NumberOfSections; i++) {
        const image_section_header_t &sh = secs[i];
        const uint64_t v_rva = (uint64_t)sh.VirtualAddress;

        // Extract 8-char section name (or resolve "/<offset>" long name in COFF string table)
        char sec_name[32];
        kmemset(sec_name, 0, sizeof(sec_name));
        for (int c = 0; c < 8 && sh.Name[c] != '\0'; c++) {
            sec_name[c] = (char)sh.Name[c];
        }
        if (sec_name[0] == '/' && kisdigit(sec_name[1]) && coff_strtab && coff_strtab_sz > 4U) {
            const uint64_t soff = kstrtoull(sec_name + 1, NULL, 10);
            if (soff >= 4ULL && soff < (uint64_t)coff_strtab_sz && coff_strtab[soff] != '\0') {
                size_t k = 0;
                while (k + 1 < sizeof(sec_name) && (soff + k) < (uint64_t)coff_strtab_sz &&
                       coff_strtab[soff + k] != '\0') {
                    sec_name[k] = coff_strtab[soff + k];
                    k++;
                }
                sec_name[k] = '\0';
            }
        }

        const uint32_t virt_or_raw = (sh.VirtualSize != 0) ? sh.VirtualSize : sh.SizeOfRawData;
        uint64_t       copy_sz     = (virt_or_raw < sh.SizeOfRawData)
                                         ? (uint64_t)virt_or_raw
                                         : (uint64_t)sh.SizeOfRawData;
        uint64_t       sec_sz      = (sh.VirtualSize > sh.SizeOfRawData)
                                         ? (uint64_t)sh.VirtualSize
                                         : (uint64_t)sh.SizeOfRawData;

        if (v_rva < (uint64_t)opt->SizeOfImage) {
            const uint64_t max_in_img = (uint64_t)opt->SizeOfImage - v_rva;
            if (copy_sz > max_in_img) copy_sz = max_in_img;
            if (sec_sz > max_in_img)  sec_sz  = max_in_img;
        } else {
            copy_sz = 0;
            sec_sz  = 0;
        }

        uint64_t raw_avail = 0;
        if (sh.SizeOfRawData > 0 && sh.PointerToRawData > 0 &&
            (uint64_t)sh.PointerToRawData < (uint64_t)raw_size) {
            raw_avail = (uint64_t)raw_size - (uint64_t)sh.PointerToRawData;
            if (raw_avail > (uint64_t)sh.SizeOfRawData) {
                raw_avail = (uint64_t)sh.SizeOfRawData;
            }
        }
        if (copy_sz > raw_avail) {
            copy_sz = raw_avail;
        }

        if (copy_sz > 0) {
            kmemcpy((void *)(uintptr_t)(mapped_base + v_rva),
                    raw_copy + sh.PointerToRawData,
                    (size_t)copy_sz);
        }

        // Translate PE section characteristics -> re_section_t sh_flags
        uint64_t sh_flags = 0;
        if (sh.Characteristics & PE_SCN_MEM_WRITE)   sh_flags |= NEXUS_SHF_WRITE;     // 0x1
        if (sh.Characteristics & PE_SCN_MEM_READ)    sh_flags |= NEXUS_SHF_ALLOC;     // 0x2
        if (sh.Characteristics & PE_SCN_MEM_EXECUTE) sh_flags |= NEXUS_SHF_EXECINSTR; // 0x4
        if (sh_flags != 0 && (sh.Characteristics & PE_SCN_MEM_DISCARDABLE) == 0) {
            sh_flags |= NEXUS_SHF_ALLOC;
        }

        if (g_target.section_count < RE_MAX_SECTIONS) {
            re_section_t *dst_sec = &g_target.sections[g_target.section_count++];
            copy_str_trunc(dst_sec->name, sizeof(dst_sec->name), sec_name);
            dst_sec->sh_type = (sh.SizeOfRawData == 0 &&
                                (sh.Characteristics & PE_SCN_CNT_UNINITIALIZED_DATA) != 0)
                                   ? NEXUS_SHT_NOBITS
                                   : NEXUS_SHT_PROGBITS;
            dst_sec->sh_flags    = sh_flags;
            dst_sec->vaddr       = mapped_base + v_rva;
            dst_sec->file_offset = sh.PointerToRawData;
            dst_sec->size        = sec_sz;
            dst_sec->entropy_hundredths =
                (raw_avail > 0)
                    ? re_calc_entropy_hundredths(raw_copy + sh.PointerToRawData, (size_t)raw_avail)
                    : 0U;
        }

        // Populate PT_LOAD segment so paging_sync_sandbox_perms() & re_read_vmem/re_write_vmem work identically
        const bool skip_discardable =
            (fh->NumberOfSections > (uint16_t)max_pe_segs) &&
            ((sh.Characteristics & PE_SCN_MEM_DISCARDABLE) != 0);
        if (sec_sz > 0 && !skip_discardable && g_target.segment_count < max_pe_segs) {
            uint32_t pf = 0;
            if (sh.Characteristics & PE_SCN_MEM_READ)    pf |= NEXUS_PF_R;
            if (sh.Characteristics & PE_SCN_MEM_WRITE)   pf |= NEXUS_PF_W;
            if (sh.Characteristics & PE_SCN_MEM_EXECUTE) pf |= NEXUS_PF_X;

            re_segment_t *dst_seg = &g_target.segments[g_target.segment_count++];
            dst_seg->p_type      = NEXUS_PT_LOAD;
            dst_seg->p_flags     = pf;
            dst_seg->file_offset = sh.PointerToRawData;
            dst_seg->vaddr       = mapped_base + v_rva;
            dst_seg->filesz      = (raw_avail < sec_sz) ? raw_avail : sec_sz;
            dst_seg->memsz       = sec_sz;
        }
    }

    // 3. Apply Base Relocations (DataDirectory[5] IMAGE_DIRECTORY_ENTRY_BASERELOC) when delta != 0
    uint32_t reloc_rva  = 0;
    uint32_t reloc_size = 0;
    if (delta != 0 && get_pe_data_dir(fh, opt, PE_DIR_BASERELOC, &reloc_rva, &reloc_size)) {
        if ((uint64_t)reloc_rva < (uint64_t)opt->SizeOfImage &&
            reloc_size >= sizeof(image_base_relocation_t)) {
            const uint64_t max_reloc = (uint64_t)opt->SizeOfImage - (uint64_t)reloc_rva;
            const uint32_t clamp_sz  = ((uint64_t)reloc_size <= max_reloc)
                                           ? reloc_size
                                           : (uint32_t)max_reloc;
            uint32_t off = 0;
            while (off + sizeof(image_base_relocation_t) <= clamp_sz) {
                const image_base_relocation_t *blk =
                    (const image_base_relocation_t *)(uintptr_t)(mapped_base + reloc_rva + off);
                if (blk->SizeOfBlock < sizeof(image_base_relocation_t) ||
                    off + blk->SizeOfBlock > clamp_sz) {
                    break;
                }
                const uint32_t entry_cnt =
                    (blk->SizeOfBlock - (uint32_t)sizeof(image_base_relocation_t)) / 2U;
                const uint16_t *entries =
                    (const uint16_t *)((const uint8_t *)blk + sizeof(image_base_relocation_t));

                for (uint32_t k = 0; k < entry_cnt; k++) {
                    const uint16_t entry      = entries[k];
                    const uint16_t r_type     = (uint16_t)(entry >> 12);
                    const uint32_t r_off      = (uint32_t)(entry & 0x0FFFU);
                    const uint64_t target_rva = (uint64_t)blk->VirtualAddress + (uint64_t)r_off;

                    if (r_type == PE_REL_BASED_ABSOLUTE) {
                        continue;
                    } else if (r_type == PE_REL_BASED_DIR64) {
                        if (target_rva + 8ULL <= (uint64_t)opt->SizeOfImage) {
                            uint64_t *slot = (uint64_t *)(uintptr_t)(mapped_base + target_rva);
                            *slot = (uint64_t)((int64_t)(*slot) + delta);
                        }
                    } else if (r_type == PE_REL_BASED_HIGHLOW) {
                        if (target_rva + 4ULL <= (uint64_t)opt->SizeOfImage) {
                            uint32_t *slot = (uint32_t *)(uintptr_t)(mapped_base + target_rva);
                            *slot = (uint32_t)((int32_t)(*slot) + (int32_t)delta);
                        }
                    }
                }
                off += blk->SizeOfBlock;
            }
        }
    }

    // 4. Synthesize Ring-3 Win64 IAT Thunks (DataDirectory[1] IMAGE_DIRECTORY_ENTRY_IMPORT)
    //    First place fallback Return-to-ExitProcess stub at NEXUS_WINAPI_THUNK_BASE + 0xF00 (0x05F00F00)
    {
        uint8_t *exit_stub = (uint8_t *)(uintptr_t)(NEXUS_WINAPI_THUNK_BASE + 0xF00ULL);
        exit_stub[0]  = 0x89U; // mov ecx, eax
        exit_stub[1]  = 0xC1U;
        exit_stub[2]  = 0xB8U; // mov eax, 0x800000FF
        exit_stub[3]  = 0xFFU;
        exit_stub[4]  = 0x00U;
        exit_stub[5]  = 0x00U;
        exit_stub[6]  = 0x80U;
        exit_stub[7]  = 0xCDU; // int 0x80
        exit_stub[8]  = 0x80U;
        exit_stub[9]  = 0xEBU; // jmp $
        exit_stub[10] = 0xFEU;
        for (int p = 11; p < 16; p++) {
            exit_stub[p] = 0x90U;
        }
    }

    // Initialize minimal TEB/PEB inside 0x05F01000 scratch page
    init_minimal_teb_peb(mapped_base);

    uint32_t imp_rva  = 0;
    uint32_t imp_size = 0;
    if (get_pe_data_dir(fh, opt, PE_DIR_IMPORT, &imp_rva, &imp_size) &&
        (uint64_t)imp_rva + sizeof(image_import_descriptor_t) <= (uint64_t)opt->SizeOfImage) {
        const uint64_t max_imp_bytes = (uint64_t)opt->SizeOfImage - (uint64_t)imp_rva;
        const uint64_t desc_limit =
            (imp_size >= sizeof(image_import_descriptor_t) && (uint64_t)imp_size < max_imp_bytes)
                ? (uint64_t)imp_size
                : max_imp_bytes;

        uint64_t desc_off = 0;
        while (desc_off + sizeof(image_import_descriptor_t) <= desc_limit &&
               g_target.import_count < 64) {
            const image_import_descriptor_t *desc =
                (const image_import_descriptor_t *)(uintptr_t)(mapped_base + imp_rva + desc_off);
            if (desc->FirstThunk == 0 && desc->OriginalFirstThunk == 0 && desc->Name == 0) {
                break;
            }
            if (desc->FirstThunk == 0) {
                desc_off += sizeof(image_import_descriptor_t);
                continue;
            }

            char dll_name[24];
            if (read_image_rva_cstring(mapped_base, opt->SizeOfImage, desc->Name,
                                       dll_name, sizeof(dll_name)) == 0) {
                copy_str_trunc(dll_name, sizeof(dll_name), "WIN32.DLL");
            }

            const uint32_t ilt_base_rva =
                (desc->OriginalFirstThunk != 0) ? desc->OriginalFirstThunk : desc->FirstThunk;
            const uint32_t iat_base_rva = desc->FirstThunk;

            uint32_t slot = 0;
            while (g_target.import_count < 64) {
                const uint64_t ilt_slot_rva = (uint64_t)ilt_base_rva + (uint64_t)slot * 8ULL;
                const uint64_t iat_slot_rva = (uint64_t)iat_base_rva + (uint64_t)slot * 8ULL;
                if (ilt_slot_rva + 8ULL > (uint64_t)opt->SizeOfImage ||
                    iat_slot_rva + 8ULL > (uint64_t)opt->SizeOfImage) {
                    break;
                }

                const uint64_t thunk_data =
                    *(const uint64_t *)(uintptr_t)(mapped_base + ilt_slot_rva);
                if (thunk_data == 0ULL) {
                    break;
                }

                char func_name[40];
                func_name[0] = '\0';
                if ((thunk_data & PE_ORDINAL_FLAG64) != 0) {
                    const uint16_t ord = (uint16_t)(thunk_data & 0xFFFFULL);
                    ksnprintf(func_name, sizeof(func_name), "#%u", (unsigned)ord);
                } else {
                    const uint64_t ibn_rva = thunk_data & 0x7FFFFFFFULL;
                    if (ibn_rva + 3ULL <= (uint64_t)opt->SizeOfImage) {
                        read_image_rva_cstring(mapped_base, opt->SizeOfImage,
                                               (uint32_t)(ibn_rva + 2ULL),
                                               func_name, sizeof(func_name));
                    }
                    if (func_name[0] == '\0') {
                        ksnprintf(func_name, sizeof(func_name), "import_%d", g_target.import_count);
                    }
                }

                const uint32_t idx         = (uint32_t)g_target.import_count++;
                const uint64_t iat_vaddr   = mapped_base + iat_slot_rva;
                const uint64_t thunk_vaddr = NEXUS_WINAPI_THUNK_BASE + (uint64_t)idx * 16ULL;

                copy_str_trunc(g_target.imports[idx].dll_name,
                               sizeof(g_target.imports[idx].dll_name),
                               dll_name);
                copy_str_trunc(g_target.imports[idx].func_name,
                               sizeof(g_target.imports[idx].func_name),
                               func_name);
                g_target.imports[idx].iat_vaddr   = iat_vaddr;
                g_target.imports[idx].thunk_vaddr = thunk_vaddr;
                g_target.imports[idx].winapi_id   = idx;

                // Emit 16-byte Ring-3 executable WinAPI syscall stub at thunk_vaddr
                uint8_t       *th      = (uint8_t *)(uintptr_t)thunk_vaddr;
                const uint32_t sys_tag = (uint32_t)NEXUS_WINAPI_SYSCALL_TAG | idx;
                th[0]  = 0xF3U; // endbr64
                th[1]  = 0x0FU;
                th[2]  = 0x1EU;
                th[3]  = 0xFAU;
                th[4]  = 0xB8U; // mov eax, (0x80000000 | idx)
                th[5]  = (uint8_t)(sys_tag & 0xFFU);
                th[6]  = (uint8_t)((sys_tag >> 8) & 0xFFU);
                th[7]  = (uint8_t)((sys_tag >> 16) & 0xFFU);
                th[8]  = (uint8_t)((sys_tag >> 24) & 0xFFU);
                th[9]  = 0xCDU; // int 0x80
                th[10] = 0x80U;
                th[11] = 0xC3U; // ret
                th[12] = 0x90U; // nop
                th[13] = 0x90U;
                th[14] = 0x90U;
                th[15] = 0x90U;

                // Patch live IAT entry to point to our Ring-3 WinAPI stub
                *(uint64_t *)(uintptr_t)iat_vaddr = thunk_vaddr;

                // Register both __imp_<func_name> @ IAT (OBJ) and <func_name> @ Thunk (FUNC)
                char imp_sym_name[48];
                ksnprintf(imp_sym_name, sizeof(imp_sym_name), "__imp_%s", func_name);
                add_pe_symbol_dedup(imp_sym_name, iat_vaddr, 8ULL,
                                    NEXUS_STT_OBJECT, NEXUS_STB_GLOBAL);
                add_pe_symbol_dedup(func_name, thunk_vaddr, 16ULL,
                                    NEXUS_STT_FUNC, NEXUS_STB_GLOBAL);

                slot++;
            }

            desc_off += sizeof(image_import_descriptor_t);
        }
    }

    // 5. Parse PE Export Directory (DataDirectory[0]) if present (e.g. .dll or exported .exe symbols)
    uint32_t exp_rva  = 0;
    uint32_t exp_size = 0;
    if (get_pe_data_dir(fh, opt, PE_DIR_EXPORT, &exp_rva, &exp_size) &&
        (uint64_t)exp_rva + sizeof(image_export_directory_t) <= (uint64_t)opt->SizeOfImage) {
        const image_export_directory_t *exp =
            (const image_export_directory_t *)(uintptr_t)(mapped_base + exp_rva);
        const uint32_t num_names = (exp->NumberOfNames < 512U) ? exp->NumberOfNames : 512U;
        const uint32_t num_funcs = exp->NumberOfFunctions;

        if ((uint64_t)exp->AddressOfNames + (uint64_t)num_names * 4ULL <= (uint64_t)opt->SizeOfImage &&
            (uint64_t)exp->AddressOfNameOrdinals + (uint64_t)num_names * 2ULL <= (uint64_t)opt->SizeOfImage &&
            (uint64_t)exp->AddressOfFunctions + (uint64_t)num_funcs * 4ULL <= (uint64_t)opt->SizeOfImage) {
            const uint32_t *name_rvas =
                (const uint32_t *)(uintptr_t)(mapped_base + exp->AddressOfNames);
            const uint16_t *ordinals =
                (const uint16_t *)(uintptr_t)(mapped_base + exp->AddressOfNameOrdinals);
            const uint32_t *func_rvas =
                (const uint32_t *)(uintptr_t)(mapped_base + exp->AddressOfFunctions);

            for (uint32_t k = 0; k < num_names; k++) {
                const uint16_t ord_idx = ordinals[k];
                if (ord_idx >= num_funcs) continue;

                const uint32_t fn_rva = func_rvas[ord_idx];
                if (fn_rva == 0 || fn_rva >= opt->SizeOfImage) continue;
                // Skip forwarder RVA strings pointing back inside the export directory
                if (exp_size > 0 && fn_rva >= exp_rva &&
                    (uint64_t)fn_rva < (uint64_t)exp_rva + (uint64_t)exp_size) {
                    continue;
                }

                char exp_name[48];
                if (read_image_rva_cstring(mapped_base, opt->SizeOfImage, name_rvas[k],
                                           exp_name, sizeof(exp_name)) == 0) {
                    continue;
                }

                const bool is_fn = is_rva_in_exec_section(secs, fh->NumberOfSections, fn_rva);
                add_pe_symbol_dedup(exp_name,
                                    mapped_base + (uint64_t)fn_rva,
                                    0ULL,
                                    is_fn ? NEXUS_STT_FUNC : NEXUS_STT_OBJECT,
                                    NEXUS_STB_GLOBAL);
            }
        }
    }

    // 6. Parse COFF Symbol Table (PointerToSymbolTable, NumberOfSymbols + trailing String Table)
    bool any_coff_user_sym = false;
    if (has_coff_sym) {
        const coff_symbol_t *csyms = (const coff_symbol_t *)(raw_copy + coff_sym_off);
        for (uint32_t i = 0; i < coff_sym_cnt; i++) {
            const coff_symbol_t &cs  = csyms[i];
            const uint8_t        aux = cs.NumberOfAuxSymbols;

            if (cs.SectionNumber > 0 && (uint16_t)cs.SectionNumber <= fh->NumberOfSections &&
                (cs.StorageClass == COFF_SYM_CLASS_EXTERNAL ||
                 cs.StorageClass == COFF_SYM_CLASS_STATIC)) {
                char sym_name[48];
                sym_name[0] = '\0';

                if (cs.N.LongName.Zeroes == 0U) {
                    const uint32_t off = cs.N.LongName.Offset;
                    if (coff_strtab && off >= 4U && (size_t)off < coff_strtab_sz) {
                        size_t k = 0;
                        while (k + 1 < sizeof(sym_name) &&
                               ((size_t)off + k) < coff_strtab_sz &&
                               coff_strtab[off + k] != '\0') {
                            sym_name[k] = coff_strtab[off + k];
                            k++;
                        }
                        sym_name[k] = '\0';
                    }
                } else {
                    size_t k = 0;
                    while (k < 8U && cs.N.ShortName[k] != '\0') {
                        sym_name[k] = cs.N.ShortName[k];
                        k++;
                    }
                    sym_name[k] = '\0';
                }

                if (!is_mingw_internal_noise_symbol(sym_name)) {
                    const image_section_header_t &sec_hdr = secs[cs.SectionNumber - 1];
                    const uint64_t sym_rva = (uint64_t)sec_hdr.VirtualAddress + (uint64_t)cs.Value;
                    if (sym_rva < (uint64_t)opt->SizeOfImage) {
                        const bool is_coff_fn =
                            (((cs.Type >> 4) & 0x3U) == COFF_SYM_DTYPE_FUNCTION) ||
                            ((sec_hdr.Characteristics & PE_SCN_MEM_EXECUTE) != 0);
                        const uint8_t bind = (cs.StorageClass == COFF_SYM_CLASS_EXTERNAL)
                                                 ? NEXUS_STB_GLOBAL
                                                 : NEXUS_STB_LOCAL;
                        add_pe_symbol_dedup(sym_name,
                                            mapped_base + sym_rva,
                                            0ULL,
                                            is_coff_fn ? NEXUS_STT_FUNC : NEXUS_STT_OBJECT,
                                            bind);
                        any_coff_user_sym = true;
                    }
                }
            }

            i += (uint32_t)aux;
        }
    }

    // Also auto-label stripped .text `jmp qword ptr [rip + disp32]` (FF 25 disp32) import trampolines
    for (int s = 0; s < g_target.section_count; s++) {
        const re_section_t &sec = g_target.sections[s];
        if ((sec.sh_flags & NEXUS_SHF_EXECINSTR) == 0 || sec.size < 6ULL) continue;
        const uint8_t *code = (const uint8_t *)(uintptr_t)sec.vaddr;
        const uint64_t lim  = sec.size - 6ULL;
        for (uint64_t off = 0; off <= lim; off++) {
            if (code[off] == 0xFFU && code[off + 1] == 0x25U) {
                const int32_t disp32 = (int32_t)((uint32_t)code[off + 2] |
                                                 ((uint32_t)code[off + 3] << 8) |
                                                 ((uint32_t)code[off + 4] << 16) |
                                                 ((uint32_t)code[off + 5] << 24));
                const uint64_t stub_vaddr = sec.vaddr + off;
                const uint64_t target_iat = (uint64_t)((int64_t)(stub_vaddr + 6ULL) + (int64_t)disp32);
                for (int m = 0; m < g_target.import_count; m++) {
                    if (g_target.imports[m].iat_vaddr == target_iat) {
                        if (!has_any_symbol_at(stub_vaddr)) {
                            add_pe_symbol_dedup(g_target.imports[m].func_name,
                                                stub_vaddr,
                                                6ULL,
                                                NEXUS_STT_FUNC,
                                                NEXUS_STB_GLOBAL);
                        }
                        break;
                    }
                }
            }
        }
    }

    // Ensure entry point always carries WinMainCRTStartup (or DllMainCRTStartup) symbol
    if (opt->AddressOfEntryPoint != 0 && !has_any_symbol_at(g_target.entry_vaddr)) {
        const char *entry_sym =
            (fh->Characteristics & PE_FILE_DLL) ? "DllMainCRTStartup" : "WinMainCRTStartup";
        add_pe_symbol_dedup(entry_sym, g_target.entry_vaddr, 0ULL,
                            NEXUS_STT_FUNC, NEXUS_STB_GLOBAL);
    }

    sort_pe_symbols_by_vaddr();
    g_target.is_stripped = !any_coff_user_sym;

    // 7. Add Ring-3 segment descriptors for WinAPI Thunk page (R-X) & TEB/PEB scratch page (RW-)
    //    (filesz == memsz == 0x1000 prevents sandbox_reset_target() from zeroing synthesized thunks/PEB!)
    if (g_target.segment_count < RE_MAX_SEGMENTS) {
        re_segment_t *thunk_seg = &g_target.segments[g_target.segment_count++];
        thunk_seg->p_type      = NEXUS_PT_LOAD;
        thunk_seg->p_flags     = NEXUS_PF_R | NEXUS_PF_X;
        thunk_seg->file_offset = 0ULL;
        thunk_seg->vaddr       = NEXUS_WINAPI_THUNK_BASE;
        thunk_seg->filesz      = 0x1000ULL;
        thunk_seg->memsz       = 0x1000ULL;
    }
    if (g_target.segment_count < RE_MAX_SEGMENTS) {
        re_segment_t *teb_seg = &g_target.segments[g_target.segment_count++];
        teb_seg->p_type      = NEXUS_PT_LOAD;
        teb_seg->p_flags     = NEXUS_PF_R | NEXUS_PF_W;
        teb_seg->file_offset = 0ULL;
        teb_seg->vaddr       = NEXUS_WINAPI_TEB_PEB_PAGE;
        teb_seg->filesz      = 0x1000ULL;
        teb_seg->memsz       = 0x1000ULL;
    }

    // 8. Finalize static analysis passes, Ring-3 sandbox reset, HUD cursor & plugin hooks
    g_target.overall_entropy_hundredths = re_calc_entropy_hundredths(raw_copy, raw_size);
    g_target.loaded                     = true;

    kprintf_color(COLOR_NEON_CYAN, "\x1b[96m",
                  "[PE64] Loaded Win64 PE32+ '%s' | OrigBase=0x%llx -> Mapped=0x%08llx | Entry=0x%08llx | Imports=%d\n",
                  g_target.filepath,
                  (unsigned long long)g_target.orig_image_base,
                  (unsigned long long)g_target.base_vaddr,
                  (unsigned long long)g_target.entry_vaddr,
                  g_target.import_count);

    scale_index_reset();
    re_extract_strings(4);
    re_analyze_xrefs_and_functions();
    unwind_recover_all(nullptr);
    scale_build_smp_index(nullptr);
    sandbox_reset_target("");
    ui_set_cursor(g_target.entry_vaddr);
    plugin_run_analyzers();

    return true;
}

bool pe64_emulate_winapi(cpu_context_t *ctx, uint32_t winapi_index) {
    if (!ctx) {
        return true;
    }

    const uint32_t idx = winapi_index & 0x7FFFFFFFU;

    // Special Return-to-ExitProcess fallback stub @ 0x05F00F00 (mov ecx, eax; mov eax, 0x800000FF; int 0x80)
    if (idx == PE_WINAPI_RETURN_EXIT_IDX) {
        const uint32_t exit_code = (uint32_t)ctx->rcx;
        kprintf_color(COLOR_NEON_CYAN, "\x1b[96m",
                      "[WIN64-API] KERNEL32!ExitProcess(%u)\n", exit_code);
        g_sandbox.exit_code = (int)exit_code;
        ctx->rax            = 0ULL;
        return true;
    }

    if (idx >= (uint32_t)g_target.import_count || idx >= 64U) {
        kprintf_color(COLOR_NEON_AMBER, "\x1b[93m",
                      "[WIN64-API] Unknown IAT thunk #%u -> 0\n", idx);
        ctx->rax = 0ULL;
        return false;
    }

    const char *dll = g_target.imports[idx].dll_name;
    const char *fn  = g_target.imports[idx].func_name;

    // Microsoft x64 ABI arguments: RCX, RDX, R8, R9 + [RSP + 0x28] (past return RIP + 32-byte shadow space)
    const uint64_t arg1 = ctx->rcx;
    const uint64_t arg2 = ctx->rdx;
    const uint64_t arg3 = ctx->r8;
    const uint64_t arg4 = ctx->r9;
    uint64_t       arg5 = 0ULL;
    if (is_valid_sandbox_mem(ctx->rsp + 0x28ULL, 8U)) {
        arg5 = *(const uint64_t *)(uintptr_t)(ctx->rsp + 0x28ULL);
    }
    (void)arg5;

    // ---- Anti-Debug & Process/Timing Telemetry APIs ----
    if (kstrcasecmp(fn, "IsDebuggerPresent") == 0) {
        kprintf_color(COLOR_NEON_CYAN, "\x1b[96m",
                      "[WIN64-API] KERNEL32!IsDebuggerPresent() -> 0 (Hidden)\n");
        ctx->rax = 0ULL;
        return false;
    }

    if (kstrcasecmp(fn, "CheckRemoteDebuggerPresent") == 0) {
        if (arg2 != 0 && is_valid_sandbox_mem(arg2, 4U)) {
            *(uint32_t *)(uintptr_t)arg2 = 0U;
        }
        kprintf_color(COLOR_NEON_CYAN, "\x1b[96m",
                      "[WIN64-API] KERNEL32!CheckRemoteDebuggerPresent(0x%llx, 0x%llx) -> 1 (Hidden)\n",
                      (unsigned long long)arg1, (unsigned long long)arg2);
        ctx->rax = 1ULL;
        return false;
    }

    if (kstrcasecmp(fn, "GetCurrentProcess") == 0) {
        ctx->rax = ~0ULL;
        return false;
    }

    if (kstrcasecmp(fn, "GetCurrentProcessId") == 0) {
        kprintf_color(COLOR_NEON_CYAN, "\x1b[96m",
                      "[WIN64-API] KERNEL32!GetCurrentProcessId() -> 4242\n");
        ctx->rax = 4242ULL;
        return false;
    }

    if (kstrcasecmp(fn, "GetCurrentThreadId") == 0) {
        ctx->rax = 4243ULL;
        return false;
    }

    if (kstrcasecmp(fn, "GetTickCount") == 0 || kstrcasecmp(fn, "GetTickCount64") == 0) {
        kprintf_color(COLOR_NEON_CYAN, "\x1b[96m",
                      "[WIN64-API] KERNEL32!%s() -> 0x133700\n", fn);
        ctx->rax = 0x133700ULL;
        return false;
    }

    if (kstrcasecmp(fn, "QueryPerformanceCounter") == 0) {
        if (arg1 != 0 && is_valid_sandbox_mem(arg1, 8U)) {
            *(uint64_t *)(uintptr_t)arg1 = 0x133700ULL;
        }
        ctx->rax = 1ULL;
        return false;
    }

    if (kstrcasecmp(fn, "Sleep") == 0) {
        kprintf_color(COLOR_NEON_CYAN, "\x1b[96m",
                      "[WIN64-API] KERNEL32!Sleep(%u ms) -> 0\n", (unsigned)(uint32_t)arg1);
        ctx->rax = 0ULL;
        return false;
    }

    if (kstrcasecmp(fn, "GetLastError") == 0) {
        ctx->rax = (uint64_t)s_win64_last_error;
        return false;
    }

    if (kstrcasecmp(fn, "SetLastError") == 0) {
        s_win64_last_error = (uint32_t)arg1;
        ctx->rax           = 0ULL;
        return false;
    }

    if (kstrcasecmp(fn, "GetModuleHandleA") == 0 || kstrcasecmp(fn, "GetModuleHandleW") == 0) {
        ctx->rax = (arg1 == 0ULL) ? g_target.base_vaddr : 0ULL;
        return false;
    }

    // ---- Console, Command-Line, Debug & UI APIs ----
    if (kstrcasecmp(fn, "GetStdHandle") == 0) {
        ctx->rax = 0x70ULL + (arg1 & 0xFULL);
        kprintf_color(COLOR_NEON_CYAN, "\x1b[96m",
                      "[WIN64-API] KERNEL32!GetStdHandle(0x%x) -> 0x%llx\n",
                      (unsigned)(uint32_t)arg1, (unsigned long long)ctx->rax);
        return false;
    }

    if (kstrcasecmp(fn, "GetCommandLineA") == 0) {
        const char *slash    = kstrrchr(g_target.filepath, '/');
        const char *exe_name = (slash && slash[1] != '\0')
                                   ? (slash + 1)
                                   : (g_target.filepath[0] != '\0' ? g_target.filepath : "win64_vault.exe");

        // Strip trailing \r / \n from g_sandbox.arg_input
        copy_str_trunc(s_winapi_str1, sizeof(s_winapi_str1), g_sandbox.arg_input);
        size_t alen = kstrlen(s_winapi_str1);
        while (alen > 0 && (s_winapi_str1[alen - 1] == '\n' || s_winapi_str1[alen - 1] == '\r')) {
            s_winapi_str1[--alen] = '\0';
        }

        char *cmd_dst = (char *)(uintptr_t)PE_WINAPI_CMDLINE_VADDR;
        ksnprintf(cmd_dst, 256U, "%s %s", exe_name, s_winapi_str1);

        kprintf_color(COLOR_NEON_CYAN, "\x1b[96m",
                      "[WIN64-API] KERNEL32!GetCommandLineA() -> \"%s\" (0x%08llx)\n",
                      cmd_dst, (unsigned long long)PE_WINAPI_CMDLINE_VADDR);
        ctx->rax = PE_WINAPI_CMDLINE_VADDR;
        return false;
    }

    if (kstrcasecmp(fn, "OutputDebugStringA") == 0) {
        const size_t slen = read_sandbox_cstring(arg1, s_winapi_str1, sizeof(s_winapi_str1));
        append_sandbox_stdout(s_winapi_str1, slen);
        if (slen > 0 && s_winapi_str1[slen - 1] != '\n') {
            append_sandbox_stdout("\n", 1U);
        }

        size_t clean_len = slen;
        while (clean_len > 0 &&
               (s_winapi_str1[clean_len - 1] == '\n' || s_winapi_str1[clean_len - 1] == '\r')) {
            s_winapi_str1[--clean_len] = '\0';
        }
        kprintf_color(COLOR_NEON_CYAN, "\x1b[96m", "[WIN64-DBG] %s\n", s_winapi_str1);
        ctx->rax = 0ULL;
        return false;
    }

    if (kstrcasecmp(fn, "WriteFile") == 0) {
        const size_t n_bytes = (arg3 > 4096ULL) ? 4096U : (size_t)arg3;
        if (n_bytes > 0 && is_valid_sandbox_mem(arg2, n_bytes)) {
            const char *src = (const char *)(uintptr_t)arg2;
            append_sandbox_stdout(src, n_bytes);
            print_stdout_lines_live(src, n_bytes);
        }
        if (arg4 != 0 && is_valid_sandbox_mem(arg4, 4U)) {
            *(uint32_t *)(uintptr_t)arg4 = (uint32_t)n_bytes;
        }
        ctx->rax = 1ULL;
        return false;
    }

    if (kstrcasecmp(fn, "ReadFile") == 0) {
        const size_t req      = (arg3 > 4096ULL) ? 4096U : (size_t)arg3;
        size_t       got      = 0;
        if (req > 0 && is_valid_sandbox_mem(arg2, req)) {
            const size_t total_in = kstrlen(g_sandbox.arg_input);
            const size_t avail    = (total_in > g_sandbox.stdin_pos)
                                        ? (total_in - g_sandbox.stdin_pos)
                                        : 0U;
            got = (req < avail) ? req : avail;
            if (got > 0) {
                kmemcpy((void *)(uintptr_t)arg2, g_sandbox.arg_input + g_sandbox.stdin_pos, got);
                g_sandbox.stdin_pos += got;
            }
        }
        if (arg4 != 0 && is_valid_sandbox_mem(arg4, 4U)) {
            *(uint32_t *)(uintptr_t)arg4 = (uint32_t)got;
        }
        ctx->rax = 1ULL;
        return false;
    }

    if (kstrcasecmp(fn, "MessageBoxA") == 0) {
        read_sandbox_cstring(arg2, s_winapi_str1, sizeof(s_winapi_str1)); // lpText
        read_sandbox_cstring(arg3, s_winapi_str2, sizeof(s_winapi_str2)); // lpCaption

        const int msg_len = ksnprintf(s_winapi_msg, sizeof(s_winapi_msg),
                                      "[WIN64-MSGBOX] [%s] %s\n",
                                      s_winapi_str2, s_winapi_str1);
        if (msg_len > 0) {
            const size_t clamp_len = ((size_t)msg_len < sizeof(s_winapi_msg))
                                         ? (size_t)msg_len
                                         : (sizeof(s_winapi_msg) - 1U);
            append_sandbox_stdout(s_winapi_msg, clamp_len);
        }

        kprintf_color(COLOR_NEON_GREEN, "\x1b[92m",
                      "[WIN64-API] USER32!MessageBoxA(caption=\"%s\", text=\"%s\") -> IDOK (1)\n",
                      s_winapi_str2, s_winapi_str1);
        ctx->rax = 1ULL; // IDOK
        return false;
    }

    // ---- Virtual Memory & Process Termination APIs ----
    if (kstrcasecmp(fn, "VirtualAlloc") == 0) {
        const uint64_t req_sz = (arg2 == 0ULL) ? 0x1000ULL : ((arg2 + 0xFFFULL) & ~0xFFFULL);
        uint64_t       alloc  = 0ULL;
        if (req_sz <= 0x01000000ULL && s_win64_valloc_cursor + req_sz <= PE_WINAPI_VALLOC_LIMIT) {
            alloc = s_win64_valloc_cursor;
            s_win64_valloc_cursor += req_sz;
            kmemset((void *)(uintptr_t)alloc, 0, (size_t)req_sz);
        }
        kprintf_color(COLOR_NEON_CYAN, "\x1b[96m",
                      "[WIN64-API] KERNEL32!VirtualAlloc(0x%llx, 0x%llx) -> 0x%08llx\n",
                      (unsigned long long)arg1,
                      (unsigned long long)arg2,
                      (unsigned long long)alloc);
        ctx->rax = alloc;
        return false;
    }

    if (kstrcasecmp(fn, "VirtualFree") == 0) {
        ctx->rax = 1ULL;
        return false;
    }

    if (kstrcasecmp(fn, "ExitProcess") == 0) {
        const uint32_t exit_code = (uint32_t)arg1;
        kprintf_color(COLOR_NEON_CYAN, "\x1b[96m",
                      "[WIN64-API] KERNEL32!ExitProcess(%u)\n", exit_code);
        g_sandbox.exit_code = (int)exit_code;
        ctx->rax            = 0ULL;
        return true;
    }

    if (kstrcasecmp(fn, "TerminateProcess") == 0) {
        const uint32_t exit_code = (uint32_t)arg2;
        kprintf_color(COLOR_NEON_CYAN, "\x1b[96m",
                      "[WIN64-API] KERNEL32!TerminateProcess(0x%llx, %u)\n",
                      (unsigned long long)arg1, exit_code);
        g_sandbox.exit_code = (int)exit_code;
        ctx->rax            = 1ULL;
        return true;
    }

    // Default unknown Win32 import stub
    kprintf_color(COLOR_NEON_CYAN, "\x1b[96m",
                  "[WIN64-API] %s!%s(0x%llx, 0x%llx) -> 0\n",
                  dll, fn,
                  (unsigned long long)arg1,
                  (unsigned long long)arg2);
    ctx->rax = 0ULL;
    return false;
}

EXTERN_C_END
