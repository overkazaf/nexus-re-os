#include "minidump_loader.h"
#include "ata_disk.h"
#include "cross_arch.h"
#include "klibc.h"
#include "memory.h"
#include "paging_ring3.h"
#include "plugin_mgr.h"
#include "project_db.h"
#include "re_core.h"
#include "sandbox.h"
#include "scale_index.h"
#include "tarfs.h"
#include "timetravel.h"
#include "ui_shell.h"

// ============================================================================
// NEXUS-RE OS v9.0 HYPERION // Live-Dump-to-NEXUS Zero-Injection Snapshot Bridge
// Dual-Format Loader & Exporter: NXMD v1 (0x444D584E) + Linux ELF64 ET_CORE
// ============================================================================

static_assert(sizeof(nxmd_regs_t) == 160, "nxmd_regs_t wire size must be 160 bytes");
static_assert(sizeof(nxmd_region_t) == 64, "nxmd_region_t wire size must be 64 bytes");
static_assert(sizeof(nxmd_symbol_t) == 64, "nxmd_symbol_t wire size must be 64 bytes");
static_assert(sizeof(nxmd_header_t) == 260, "nxmd_header_t wire size must be 260 bytes");

namespace {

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
constexpr uint8_t  kElfData2Lsb    = 1U;
constexpr uint16_t kElfEtExec      = 2U;
constexpr uint16_t kElfEtCore      = 4U;
constexpr uint16_t kElfEmX86_64    = 62U;

constexpr uint32_t kElfPtLoad      = 1U;
constexpr uint32_t kElfPtNote      = 4U;
constexpr uint32_t kElfPfX         = 0x1U;
constexpr uint32_t kElfPfW         = 0x2U;
constexpr uint32_t kElfPfR         = 0x4U;

constexpr uint32_t kElfShtProgbits = 1U;
constexpr uint32_t kElfShtSymtab   = 2U;
constexpr uint32_t kElfShtNobits   = 8U;
constexpr uint32_t kElfShtDynsym   = 11U;

constexpr uint64_t kElfShfWrite    = 0x1ULL;
constexpr uint64_t kElfShfAlloc    = 0x2ULL;
constexpr uint64_t kElfShfExec     = 0x4ULL;

constexpr uint8_t  kElfSttNotype   = 0U;
constexpr uint8_t  kElfSttObject   = 1U;
constexpr uint8_t  kElfSttFunc     = 2U;
constexpr uint8_t  kElfSttSection  = 3U;
constexpr uint8_t  kElfSttFile     = 4U;
constexpr uint16_t kElfShnUndef    = 0U;

constexpr uint32_t kNtPrstatus     = 1U;
constexpr uint32_t kNtPrpsinfo     = 3U;
constexpr uint32_t kPrstatusMinSz  = 336U;
constexpr uint32_t kPrpsinfoMinSz  = 136U;

// Deterministic Sandbox Rebase Windows & Return Trampoline
constexpr uint64_t kRebaseCodeBase    = 0x04000000ULL;
constexpr uint64_t kRebaseHeapBase    = 0x04800000ULL;
constexpr uint64_t kRebaseStackBase   = 0x05FE0000ULL;
constexpr uint64_t kTrampolinePageVa  = 0x05FF8000ULL;
constexpr uint64_t kExitTrampolineVa  = 0x05FF8F00ULL;
constexpr uint64_t kDefaultStackRsp   = 0x05FEFF00ULL;
constexpr uint64_t kCaptureHeapStart  = 0x04800000ULL;
constexpr uint64_t kCaptureHeapSize   = 0x00004000ULL;
constexpr uint64_t kCaptureStackStart = 0x05FE8000ULL;
constexpr uint64_t kCaptureStackSize  = 0x00008000ULL;

constexpr uint32_t kMsrIa32FsBase     = 0xC0000100U;
constexpr uint32_t kMsrIa32GsBase     = 0xC0000101U;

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

struct PACKED RawElf64Shdr {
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

struct PACKED RawElf64Sym {
    uint32_t st_name;
    uint8_t  st_info;
    uint8_t  st_other;
    uint16_t st_shndx;
    uint64_t st_value;
    uint64_t st_size;
};

struct PACKED RawElf64Nhdr {
    uint32_t n_namesz;
    uint32_t n_descsz;
    uint32_t n_type;
};

struct RegionRebaseEntry {
    uint64_t orig_vaddr;
    uint64_t orig_memsz;
    uint64_t mapped_vaddr;
};

// Static .bss workspace keeps all Ring-0 stack frames tiny (< 256 bytes)
struct MinidumpWorkspace {
    char              norm_path[128];
    char              cand_path[128];
    char              note_proc_name[48];
    uint32_t          last_payload_crc;
    bool              last_crc_verified;
    nxmd_regs_t       parsed_regs;
    nxmd_region_t     work_regions[NXMD_MAX_REGIONS];
    RegionRebaseEntry rebase_map[NXMD_MAX_REGIONS];
    nxmd_header_t     cap_hdr;
    nxmd_region_t     cap_regions[NXMD_MAX_REGIONS];
    nxmd_symbol_t     cap_symbols[NXMD_MAX_SYMBOLS];
};

minidump_status_t g_md_status;
MinidumpWorkspace g_md_ws;

inline uint64_t align_up64(uint64_t val, uint64_t align) {
    return (val + align - 1ULL) & ~(align - 1ULL);
}

inline uint32_t align_up32(uint32_t val, uint32_t align) {
    return (val + align - 1U) & ~(align - 1U);
}

inline void write_msr64(uint32_t msr, uint64_t val) {
    const uint32_t lo = (uint32_t)(val & 0xFFFFFFFFULL);
    const uint32_t hi = (uint32_t)(val >> 32);
    __asm__ volatile("wrmsr" : : "c"(msr), "a"(lo), "d"(hi));
}

void copy_str_safe(char *dst, size_t cap, const char *src) {
    if (!dst || cap == 0U) {
        return;
    }
    size_t i = 0U;
    if (src) {
        while (i + 1U < cap && src[i] != '\0') {
            dst[i] = src[i];
            ++i;
        }
    }
    dst[i] = '\0';
}

void copy_fixed_field_str(char *dst, size_t dst_cap, const char *src, size_t src_max) {
    if (!dst || dst_cap == 0U) {
        return;
    }
    size_t i = 0U;
    if (src) {
        while (i + 1U < dst_cap && i < src_max && src[i] != '\0') {
            dst[i] = src[i];
            ++i;
        }
    }
    dst[i] = '\0';
}

const char *path_basename_ptr(const char *path) {
    if (!path) {
        return "unknown";
    }
    const char *sl = kstrrchr(path, '/');
    return (sl && sl[1] != '\0') ? (sl + 1) : path;
}

void normalize_rel_path(const char *in_path, char *out_buf, size_t cap) {
    if (!out_buf || cap == 0U) {
        return;
    }
    out_buf[0] = '\0';
    if (!in_path) {
        return;
    }
    const char *p = in_path;
    while (*p != '\0' && kisspace(*p)) {
        ++p;
    }
    while (p[0] == '/' || (p[0] == '.' && p[1] == '/')) {
        p += (p[0] == '/') ? 1 : 2;
    }
    copy_str_safe(out_buf, cap, p);
    size_t len = kstrlen(out_buf);
    while (len > 0U && kisspace(out_buf[len - 1U])) {
        out_buf[--len] = '\0';
    }
}

bool is_in_sandbox_arena(uint64_t addr, uint64_t len) {
    if (len == 0ULL) {
        return addr >= NEXUS_SANDBOX_BASE && addr < NEXUS_SANDBOX_EXT_LIMIT;
    }
    const uint64_t end = addr + len;
    if (end < addr) {
        return false;
    }
    return addr >= NEXUS_SANDBOX_BASE && end <= NEXUS_SANDBOX_EXT_LIMIT;
}

const char *region_kind_label(uint16_t kind) {
    switch (kind) {
        case NXMD_REGION_CODE:   return "CODE";
        case NXMD_REGION_RODATA: return "RODATA";
        case NXMD_REGION_DATA:   return "DATA";
        case NXMD_REGION_HEAP:   return "HEAP";
        case NXMD_REGION_STACK:  return "STACK";
        case NXMD_REGION_TLS:    return "TLS";
        default:                 return "MEM";
    }
}

const char *default_region_name(uint16_t kind) {
    switch (kind) {
        case NXMD_REGION_CODE:   return ".text";
        case NXMD_REGION_RODATA: return ".rodata";
        case NXMD_REGION_DATA:   return ".data";
        case NXMD_REGION_HEAP:   return "[heap]";
        case NXMD_REGION_STACK:  return "[stack]";
        case NXMD_REGION_TLS:    return "[tls]";
        default:                 return ".segment";
    }
}

void format_prot_rwx(uint16_t prot, char out_rwx[4]) {
    out_rwx[0] = (prot & NXMD_PROT_READ)  ? 'R' : '-';
    out_rwx[1] = (prot & NXMD_PROT_WRITE) ? 'W' : '-';
    out_rwx[2] = (prot & NXMD_PROT_EXEC)  ? 'X' : '-';
    out_rwx[3] = '\0';
}

bool is_nxmd_buffer(const uint8_t *data, size_t size) {
    if (!data || size < sizeof(nxmd_header_t)) {
        return false;
    }
    const nxmd_header_t *hdr = reinterpret_cast<const nxmd_header_t *>(data);
    return (hdr->magic == NXMD_MAGIC && hdr->version == NXMD_VERSION);
}

bool is_elf64_et_core_buffer(const uint8_t *data, size_t size) {
    if (!data || size < sizeof(RawElf64Ehdr)) {
        return false;
    }
    const RawElf64Ehdr *eh = reinterpret_cast<const RawElf64Ehdr *>(data);
    return (eh->e_ident[0] == kElfMagic0 &&
            eh->e_ident[1] == kElfMagic1 &&
            eh->e_ident[2] == kElfMagic2 &&
            eh->e_ident[3] == kElfMagic3 &&
            eh->e_ident[4] == kElfClass64 &&
            eh->e_ident[5] == kElfData2Lsb &&
            eh->e_type == kElfEtCore);
}

bool symbol_less_priority(const re_symbol_t &a, const re_symbol_t &b) {
    if (a.vaddr != b.vaddr) {
        return a.vaddr < b.vaddr;
    }
    const int pa = (a.type == kElfSttFunc) ? 0 : ((a.type == kElfSttObject) ? 1 : 2);
    const int pb = (b.type == kElfSttFunc) ? 0 : ((b.type == kElfSttObject) ? 1 : 2);
    return pa < pb;
}

void sort_target_symbols(void) {
    for (int i = 1; i < g_target.symbol_count; ++i) {
        const re_symbol_t key = g_target.symbols[i];
        int               j   = i - 1;
        while (j >= 0 && symbol_less_priority(key, g_target.symbols[j])) {
            g_target.symbols[j + 1] = g_target.symbols[j];
            --j;
        }
        g_target.symbols[j + 1] = key;
    }
}

void ensure_sized_func_symbols_registered(void) {
    for (int i = 0; i < g_target.symbol_count; ++i) {
        const re_symbol_t &sym = g_target.symbols[i];
        if (sym.type != kElfSttFunc || sym.size == 0ULL || sym.vaddr == 0ULL) {
            continue;
        }
        bool found = false;
        for (int f = 0; f < g_target.function_count; ++f) {
            if (g_target.functions[f].start_addr == sym.vaddr) {
                if (g_target.functions[f].end_addr <= sym.vaddr) {
                    g_target.functions[f].end_addr = sym.vaddr + sym.size;
                }
                if (g_target.functions[f].name[0] == '\0') {
                    copy_str_safe(g_target.functions[f].name,
                                  sizeof(g_target.functions[f].name),
                                  sym.name);
                }
                found = true;
                break;
            }
        }
        if (!found && g_target.function_count < RE_MAX_FUNCTIONS) {
            re_function_t &fn = g_target.functions[g_target.function_count++];
            kmemset(&fn, 0, sizeof(fn));
            copy_str_safe(fn.name, sizeof(fn.name), sym.name);
            fn.start_addr  = sym.vaddr;
            fn.end_addr    = sym.vaddr + sym.size;
            fn.insn_count  = 1U;
            fn.block_count = 1U;
        }
    }
}

// Deterministically rebase any region outside [NEXUS_SANDBOX_BASE, NEXUS_SANDBOX_EXT_LIMIT)
// while keeping regions already inside [0x04000000, 0x0C000000) at their exact reg.vaddr.
void compute_region_rebasing(nxmd_region_t *regs, uint16_t count, RegionRebaseEntry *out_map) {
    uint64_t min_code_orig  = ~0ULL;
    uint64_t min_heap_orig  = ~0ULL;
    uint64_t min_stack_orig = ~0ULL;

    for (uint16_t i = 0U; i < count; ++i) {
        const uint64_t va  = regs[i].vaddr;
        const uint64_t msz = regs[i].memsz ? regs[i].memsz : (uint64_t)regs[i].filesz;
        if (is_in_sandbox_arena(va, msz)) {
            continue;
        }
        const uint16_t kind = regs[i].region_kind;
        if (kind == NXMD_REGION_HEAP) {
            if (va < min_heap_orig) {
                min_heap_orig = va;
            }
        } else if (kind == NXMD_REGION_STACK) {
            if (va < min_stack_orig) {
                min_stack_orig = va;
            }
        } else {
            if (va < min_code_orig) {
                min_code_orig = va;
            }
        }
    }

    if (min_code_orig != ~0ULL) {
        min_code_orig &= ~0xFFFULL;
    }
    if (min_heap_orig != ~0ULL) {
        min_heap_orig &= ~0xFFFULL;
    }
    if (min_stack_orig != ~0ULL) {
        min_stack_orig &= ~0xFFFULL;
    }

    uint64_t code_seq_cursor  = kRebaseCodeBase;
    uint64_t heap_seq_cursor  = kRebaseHeapBase;
    uint64_t stack_seq_cursor = kRebaseStackBase;
    uint64_t ext_seq_cursor   = NEXUS_SANDBOX_EXT_BASE;

    for (uint16_t i = 0U; i < count; ++i) {
        const uint64_t orig_va = regs[i].vaddr;
        uint64_t       memsz   = regs[i].memsz;
        if (memsz < (uint64_t)regs[i].filesz) {
            memsz = (uint64_t)regs[i].filesz;
            regs[i].memsz = memsz;
        }

        out_map[i].orig_vaddr = orig_va;
        out_map[i].orig_memsz = memsz;

        if (is_in_sandbox_arena(orig_va, memsz)) {
            out_map[i].mapped_vaddr = orig_va;
            continue;
        }

        const uint16_t kind     = regs[i].region_kind;
        const uint64_t page_off = orig_va & 0xFFFULL;
        uint64_t       mapped   = kRebaseCodeBase;

        if (kind == NXMD_REGION_HEAP) {
            const uint64_t rel = (min_heap_orig != ~0ULL && orig_va >= min_heap_orig)
                                     ? (orig_va - min_heap_orig)
                                     : ~0ULL;
            if (rel <= 0x01500000ULL && (kRebaseHeapBase + rel + memsz) <= 0x05F00000ULL) {
                mapped = kRebaseHeapBase + rel;
            } else {
                mapped = align_up64(heap_seq_cursor, 0x1000ULL) + page_off;
                if (mapped + memsz > 0x05F00000ULL) {
                    mapped = align_up64(ext_seq_cursor, 0x1000ULL) + page_off;
                    ext_seq_cursor = align_up64(mapped + memsz, 0x1000ULL);
                }
            }
            if (mapped + memsz > heap_seq_cursor && mapped < 0x05F00000ULL) {
                heap_seq_cursor = align_up64(mapped + memsz, 0x1000ULL);
            }
        } else if (kind == NXMD_REGION_STACK) {
            const uint64_t rel = (min_stack_orig != ~0ULL && orig_va >= min_stack_orig)
                                     ? (orig_va - min_stack_orig)
                                     : ~0ULL;
            if (rel <= 0x18000ULL && (kRebaseStackBase + rel + memsz) <= kTrampolinePageVa) {
                mapped = kRebaseStackBase + rel;
            } else if (memsz <= 0x50000ULL && NEXUS_SANDBOX_STACK_TOP >= memsz) {
                mapped = (NEXUS_SANDBOX_STACK_TOP - memsz) & ~0xFFFULL;
            } else {
                mapped = align_up64(stack_seq_cursor, 0x1000ULL);
                if (mapped + memsz > kTrampolinePageVa) {
                    mapped = align_up64(ext_seq_cursor, 0x1000ULL);
                    ext_seq_cursor = align_up64(mapped + memsz, 0x1000ULL);
                }
            }
            if (mapped + memsz > stack_seq_cursor && mapped < kTrampolinePageVa) {
                stack_seq_cursor = align_up64(mapped + memsz, 0x1000ULL);
            }
        } else {
            const uint64_t rel = (min_code_orig != ~0ULL && orig_va >= min_code_orig)
                                     ? (orig_va - min_code_orig)
                                     : ~0ULL;
            if (rel <= 0x007E0000ULL && (kRebaseCodeBase + rel + memsz) <= kRebaseHeapBase) {
                mapped = kRebaseCodeBase + rel;
            } else {
                mapped = align_up64(code_seq_cursor, 0x1000ULL) + page_off;
                if (mapped + memsz > kRebaseHeapBase) {
                    mapped = align_up64(ext_seq_cursor, 0x1000ULL) + page_off;
                    ext_seq_cursor = align_up64(mapped + memsz, 0x1000ULL);
                }
            }
            if (mapped + memsz > code_seq_cursor && mapped < kRebaseHeapBase) {
                code_seq_cursor = align_up64(mapped + memsz, 0x1000ULL);
            }
        }

        if (!is_in_sandbox_arena(mapped, memsz)) {
            mapped = NEXUS_SANDBOX_BASE;
            if (memsz > (NEXUS_SANDBOX_EXT_LIMIT - NEXUS_SANDBOX_BASE)) {
                memsz = NEXUS_SANDBOX_EXT_LIMIT - NEXUS_SANDBOX_BASE;
                regs[i].memsz = memsz;
                if ((uint64_t)regs[i].filesz > memsz) {
                    regs[i].filesz = (uint32_t)memsz;
                }
            }
        }

        regs[i].vaddr           = mapped;
        out_map[i].mapped_vaddr = mapped;
    }
}

uint64_t translate_rebased_addr(uint64_t addr, const RegionRebaseEntry *map, uint16_t count) {
    if (addr == 0ULL) {
        return 0ULL;
    }
    for (uint16_t i = 0U; i < count; ++i) {
        const uint64_t base = map[i].orig_vaddr;
        const uint64_t sz   = map[i].orig_memsz;
        if (sz == 0ULL) {
            continue;
        }
        // Include exact end-of-stack boundary (e.g. RSP == stack_base + stack_size)
        if (addr >= base && (addr < base + sz || (addr == base + sz && map[i].mapped_vaddr != base))) {
            if (addr == base + sz && addr != base) {
                // Only match exact upper boundary if no subsequent region starts at `addr`
                bool next_starts_here = false;
                for (uint16_t j = 0U; j < count; ++j) {
                    if (j != i && map[j].orig_vaddr == addr) {
                        next_starts_here = true;
                        break;
                    }
                }
                if (next_starts_here) {
                    continue;
                }
            }
            return map[i].mapped_vaddr + (addr - base);
        }
    }
    return addr;
}

void rebase_regs_in_place(nxmd_regs_t *r, const RegionRebaseEntry *map, uint16_t count) {
    bool any_rebased = false;
    for (uint16_t i = 0U; i < count; ++i) {
        if (map[i].orig_vaddr != map[i].mapped_vaddr) {
            any_rebased = true;
            break;
        }
    }
    if (!any_rebased) {
        return;
    }
    r->rax     = translate_rebased_addr(r->rax,     map, count);
    r->rbx     = translate_rebased_addr(r->rbx,     map, count);
    r->rcx     = translate_rebased_addr(r->rcx,     map, count);
    r->rdx     = translate_rebased_addr(r->rdx,     map, count);
    r->rsi     = translate_rebased_addr(r->rsi,     map, count);
    r->rdi     = translate_rebased_addr(r->rdi,     map, count);
    r->rbp     = translate_rebased_addr(r->rbp,     map, count);
    r->rsp     = translate_rebased_addr(r->rsp,     map, count);
    r->r8      = translate_rebased_addr(r->r8,      map, count);
    r->r9      = translate_rebased_addr(r->r9,      map, count);
    r->r10     = translate_rebased_addr(r->r10,     map, count);
    r->r11     = translate_rebased_addr(r->r11,     map, count);
    r->r12     = translate_rebased_addr(r->r12,     map, count);
    r->r13     = translate_rebased_addr(r->r13,     map, count);
    r->r14     = translate_rebased_addr(r->r14,     map, count);
    r->r15     = translate_rebased_addr(r->r15,     map, count);
    r->rip     = translate_rebased_addr(r->rip,     map, count);
    r->fs_base = translate_rebased_addr(r->fs_base, map, count);
    r->gs_base = translate_rebased_addr(r->gs_base, map, count);
}

void install_exit_trampoline_and_guard_rsp(void) {
    // Place safe Linux SYS_exit(rax) return stub at 0x05FF8F00:
    //   48 89 C7          mov rdi, rax
    //   B8 3C 00 00 00    mov eax, 60
    //   CD 80             int 0x80
    //   EB FE             jmp $
    static const uint8_t kStubBytes[12] = {
        0x48U, 0x89U, 0xC7U,
        0xB8U, 0x3CU, 0x00U, 0x00U, 0x00U,
        0xCDU, 0x80U,
        0xEBU, 0xFEU
    };

    paging_set_sandbox_page_perms(kTrampolinePageVa, true, true);
    kmemcpy(reinterpret_cast<void *>(static_cast<uintptr_t>(kExitTrampolineVa)),
            kStubBytes,
            sizeof(kStubBytes));
    paging_set_sandbox_page_perms(kTrampolinePageVa, false, true);

    const uint64_t rsp = g_sandbox.regs.rsp;
    if (rsp >= NEXUS_SANDBOX_BASE &&
        rsp + sizeof(uint64_t) <= (NEXUS_SANDBOX_BASE + NEXUS_SANDBOX_SIZE) &&
        !(rsp >= kTrampolinePageVa && rsp < (kTrampolinePageVa + 0x1000ULL))) {
        uint64_t *top_slot = reinterpret_cast<uint64_t *>(static_cast<uintptr_t>(rsp));
        if (*top_slot == 0ULL) {
            *top_slot = kExitTrampolineVa;
        }
    }
}

void clear_sandbox_for_new_snapshot(void) {
    sandbox_clear_all_sw_bps();
    proj_db_clear_for_new_target();
    if (g_target.raw_data != nullptr) {
        kfree(g_target.raw_data);
        g_target.raw_data = nullptr;
    }
    kmemset(&g_target, 0, sizeof(g_target));

    // Reset sandbox page permissions to writable before wiping memory spans
    paging_sync_sandbox_perms();

    // Clear primary 16 MiB target image/heap span + 320 KiB top-of-sandbox stack/trampoline span
    kmemset(reinterpret_cast<void *>(static_cast<uintptr_t>(NEXUS_SANDBOX_BASE)), 0, 0x01000000ULL);
    kmemset(reinterpret_cast<void *>(static_cast<uintptr_t>(0x05FB0000ULL)), 0, 0x00050000ULL);
}

void map_regions_into_target(const uint8_t *raw_copy,
                             size_t         raw_size,
                             nxmd_region_t *regs,
                             uint16_t       reg_count,
                             uint64_t      *out_total_mapped) {
    uint64_t min_va       = ~0ULL;
    uint64_t max_va       = 0ULL;
    uint64_t total_mapped = 0ULL;

    for (uint16_t i = 0U; i < reg_count; ++i) {
        nxmd_region_t &reg = regs[i];
        if (reg.memsz == 0ULL || !is_in_sandbox_arena(reg.vaddr, reg.memsz)) {
            continue;
        }

        uint32_t copy_sz = reg.filesz;
        if ((uint64_t)copy_sz > reg.memsz) {
            copy_sz = (uint32_t)reg.memsz;
        }
        if ((uint64_t)reg.data_offset >= (uint64_t)raw_size) {
            copy_sz = 0U;
        } else if ((uint64_t)copy_sz > (uint64_t)raw_size - (uint64_t)reg.data_offset) {
            copy_sz = (uint32_t)((uint64_t)raw_size - (uint64_t)reg.data_offset);
        }
        reg.filesz = copy_sz;

        uint8_t *dst = reinterpret_cast<uint8_t *>(static_cast<uintptr_t>(reg.vaddr));
        kmemset(dst, 0, static_cast<size_t>(reg.memsz));
        if (copy_sz > 0U) {
            kmemcpy(dst, raw_copy + reg.data_offset, static_cast<size_t>(copy_sz));
        }

        uint16_t prot = reg.prot_flags & 0x7U;
        if (prot == 0U) {
            prot = NXMD_PROT_READ;
            if (reg.region_kind == NXMD_REGION_CODE) {
                prot |= NXMD_PROT_EXEC;
            } else if (reg.region_kind != NXMD_REGION_RODATA) {
                prot |= NXMD_PROT_WRITE;
            }
            reg.prot_flags = prot;
        }
        if (reg.name[0] == '\0') {
            copy_str_safe(reg.name, sizeof(reg.name), default_region_name(reg.region_kind));
        }

        if (g_target.segment_count < RE_MAX_SEGMENTS) {
            re_segment_t &seg = g_target.segments[g_target.segment_count++];
            seg.p_type        = kElfPtLoad;
            seg.p_flags       = (uint32_t)prot;
            seg.file_offset   = (uint64_t)reg.data_offset;
            seg.vaddr         = reg.vaddr;
            seg.filesz        = (uint64_t)copy_sz;
            seg.memsz         = reg.memsz;
        }

        if (g_target.section_count < RE_MAX_SECTIONS) {
            re_section_t &sec = g_target.sections[g_target.section_count++];
            copy_str_safe(sec.name, sizeof(sec.name), reg.name);
            sec.sh_type     = (copy_sz > 0U) ? kElfShtProgbits : kElfShtNobits;
            sec.sh_flags    = kElfShfAlloc |
                              ((prot & NXMD_PROT_WRITE) ? kElfShfWrite : 0ULL) |
                              ((prot & NXMD_PROT_EXEC)  ? kElfShfExec  : 0ULL);
            sec.vaddr       = reg.vaddr;
            sec.file_offset = (uint64_t)reg.data_offset;
            sec.size        = reg.memsz;
            sec.entropy_hundredths = (copy_sz > 0U)
                                         ? re_calc_entropy_hundredths(dst, static_cast<size_t>(copy_sz))
                                         : 0U;
        }

        if (reg.vaddr < min_va) {
            min_va = reg.vaddr;
        }
        if (reg.vaddr + reg.memsz > max_va) {
            max_va = reg.vaddr + reg.memsz;
        }
        total_mapped += reg.memsz;
    }

    if (min_va == ~0ULL) {
        min_va = NEXUS_SANDBOX_BASE;
        max_va = NEXUS_SANDBOX_BASE + 0x1000ULL;
    }
    g_target.base_vaddr = min_va;
    g_target.end_vaddr  = max_va;
    if (out_total_mapped) {
        *out_total_mapped = total_mapped;
    }
}

void finalize_snapshot_analysis(uint64_t entry_va, uint64_t heap_ctx_va) {
    sort_target_symbols();
    g_target.is_stripped                = (g_target.symbol_count == 0);
    g_target.overall_entropy_hundredths = re_calc_entropy_hundredths(g_target.raw_data, g_target.raw_size);

    scale_index_reset();
    scale_decomp_cache_invalidate();
    re_extract_strings(4);
    re_analyze_xrefs_and_functions();
    ensure_sized_func_symbols_registered();
    scale_build_smp_index(nullptr);
    paging_sync_sandbox_perms();

    minidump_restore_regs();

    ttd_clear_history();
    snap_save_named("minidump_init");

    const uint64_t rip_bm = (entry_va != 0ULL) ? entry_va : g_sandbox.regs.rip;
    if (rip_bm != 0ULL) {
        re_add_bookmark(rip_bm, "LIVE_MINIDUMP_RIP");
    }
    if (heap_ctx_va != 0ULL) {
        re_add_bookmark(heap_ctx_va, "LIVE_HEAP_CTX");
    }

    const uint64_t cursor_va = (g_sandbox.regs.rip != 0ULL) ? g_sandbox.regs.rip : g_target.entry_vaddr;
    if (cursor_va != 0ULL) {
        ui_set_cursor(cursor_va);
    }
    plugin_run_analyzers();
}

bool load_nxmd_v1_image(const char *source_label, const uint8_t *data, size_t size) {
    if (size < sizeof(nxmd_header_t)) {
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[MINIDUMP] File too small for NXMD v1 header (%llu bytes)\n",
                      (unsigned long long)size);
        return false;
    }

    const nxmd_header_t *hdr = reinterpret_cast<const nxmd_header_t *>(data);
    if (hdr->magic != NXMD_MAGIC || hdr->version != NXMD_VERSION) {
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[MINIDUMP] Invalid NXMD header magic/version (0x%08x v%u)\n",
                      hdr->magic, (unsigned)hdr->version);
        return false;
    }
    if (hdr->region_count > NXMD_MAX_REGIONS || hdr->symbol_count > NXMD_MAX_SYMBOLS) {
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[MINIDUMP] NXMD table bounds exceeded (regions=%u, symbols=%u)\n",
                      (unsigned)hdr->region_count, (unsigned)hdr->symbol_count);
        return false;
    }

    const size_t total_bytes = (hdr->total_bytes != 0U) ? (size_t)hdr->total_bytes : size;
    if (total_bytes < sizeof(nxmd_header_t) || total_bytes > size) {
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[MINIDUMP] NXMD total_bytes (%llu) out of range for buffer (%llu)\n",
                      (unsigned long long)total_bytes, (unsigned long long)size);
        return false;
    }

    const size_t   payload_len = total_bytes - sizeof(nxmd_header_t);
    const uint32_t calc_crc    = (payload_len > 0U)
                                     ? kcrc32(data + sizeof(nxmd_header_t), payload_len)
                                     : 0U;
    if (hdr->payload_crc32 != 0U && calc_crc != hdr->payload_crc32) {
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[MINIDUMP] NXMD payload CRC32 mismatch (expected 0x%08x, got 0x%08x)\n",
                      hdr->payload_crc32, calc_crc);
        return false;
    }

    if (hdr->region_count > 0U) {
        const uint64_t reg_end = (uint64_t)hdr->regions_offset +
                                 (uint64_t)hdr->region_count * sizeof(nxmd_region_t);
        if (hdr->regions_offset < sizeof(nxmd_header_t) || reg_end > (uint64_t)total_bytes) {
            kprintf_color(COLOR_NEON_RED, kAnsiRed,
                          "[MINIDUMP] NXMD regions table offset/size out of bounds\n");
            return false;
        }
    }

    if (hdr->symbol_count > 0U) {
        const uint64_t sym_end = (uint64_t)hdr->symbols_offset +
                                 (uint64_t)hdr->symbol_count * sizeof(nxmd_symbol_t);
        if (hdr->symbols_offset < sizeof(nxmd_header_t) || sym_end > (uint64_t)total_bytes) {
            kprintf_color(COLOR_NEON_RED, kAnsiRed,
                          "[MINIDUMP] NXMD symbols table offset/size out of bounds\n");
            return false;
        }
    }

    const nxmd_region_t *src_regs = (hdr->region_count > 0U)
                                        ? reinterpret_cast<const nxmd_region_t *>(data + hdr->regions_offset)
                                        : nullptr;
    for (uint16_t i = 0U; i < hdr->region_count; ++i) {
        nxmd_region_t reg = src_regs[i];
        reg.name[sizeof(reg.name) - 1U] = '\0';
        if (reg.filesz > 0U) {
            const uint64_t end_off = (uint64_t)reg.data_offset + (uint64_t)reg.filesz;
            if (end_off > (uint64_t)total_bytes) {
                kprintf_color(COLOR_NEON_RED, kAnsiRed,
                              "[MINIDUMP] Region #%u ('%s') payload exceeds file bounds\n",
                              (unsigned)i, reg.name);
                return false;
            }
            if (reg.crc32 != 0U) {
                const uint32_t rcrc = kcrc32(data + reg.data_offset, (size_t)reg.filesz);
                if (rcrc != reg.crc32) {
                    kprintf_color(COLOR_NEON_RED, kAnsiRed,
                                  "[MINIDUMP] Region #%u ('%s') CRC32 mismatch (expected 0x%08x, got 0x%08x)\n",
                                  (unsigned)i, reg.name, reg.crc32, rcrc);
                    return false;
                }
            }
        }
        g_md_ws.work_regions[i] = reg;
    }

    uint8_t *raw_copy = static_cast<uint8_t *>(enterprise_alloc(size));
    if (!raw_copy) {
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[MINIDUMP] Out of enterprise arena memory (%llu bytes)\n",
                      (unsigned long long)size);
        return false;
    }
    kmemcpy(raw_copy, data, size);

    const nxmd_header_t *chdr = reinterpret_cast<const nxmd_header_t *>(raw_copy);
    g_md_ws.parsed_regs       = chdr->regs;
    compute_region_rebasing(g_md_ws.work_regions, chdr->region_count, g_md_ws.rebase_map);
    rebase_regs_in_place(&g_md_ws.parsed_regs, g_md_ws.rebase_map, chdr->region_count);

    clear_sandbox_for_new_snapshot();

    g_target.raw_data    = raw_copy;
    g_target.raw_size    = size;
    copy_str_safe(g_target.filepath, sizeof(g_target.filepath), source_label);
    g_target.loaded      = true;
    g_target.is_elf64    = (chdr->flags & 1U) == 0U;
    g_target.is_pe64     = (chdr->flags & 1U) != 0U;
    g_target.has_nx      = true;
    g_target.elf_type    = kElfEtExec;
    g_target.elf_machine = (chdr->elf_machine != 0U) ? chdr->elf_machine : kElfEmX86_64;
    g_target.load_bias   = 0ULL;

    uint64_t total_mapped = 0ULL;
    map_regions_into_target(raw_copy, size, g_md_ws.work_regions, chdr->region_count, &total_mapped);

    uint64_t entry_va = translate_rebased_addr(chdr->entry_vaddr, g_md_ws.rebase_map, chdr->region_count);
    if (entry_va == 0ULL) {
        entry_va = (g_md_ws.parsed_regs.rip != 0ULL) ? g_md_ws.parsed_regs.rip : g_target.base_vaddr;
    }
    if (g_md_ws.parsed_regs.rip == 0ULL) {
        g_md_ws.parsed_regs.rip = entry_va;
    }
    if (g_md_ws.parsed_regs.rsp == 0ULL) {
        g_md_ws.parsed_regs.rsp = kDefaultStackRsp;
    }
    g_target.entry_vaddr = entry_va;

    uint64_t heap_ctx_va = translate_rebased_addr(chdr->heap_ctx_vaddr, g_md_ws.rebase_map, chdr->region_count);

    // Populate symbols (and function candidates) from nxmd_symbol_t table
    if (chdr->symbol_count > 0U) {
        const nxmd_symbol_t *syms =
            reinterpret_cast<const nxmd_symbol_t *>(raw_copy + chdr->symbols_offset);
        for (uint16_t k = 0U; k < chdr->symbol_count && g_target.symbol_count < RE_MAX_SYMBOLS; ++k) {
            const uint64_t sym_va = translate_rebased_addr(syms[k].vaddr,
                                                           g_md_ws.rebase_map,
                                                           chdr->region_count);
            if (sym_va == 0ULL || syms[k].name[0] == '\0') {
                continue;
            }
            re_symbol_t &dst = g_target.symbols[g_target.symbol_count++];
            copy_fixed_field_str(dst.name, sizeof(dst.name), syms[k].name, sizeof(syms[k].name));
            dst.vaddr = sym_va;
            dst.size  = syms[k].size;
            dst.type  = syms[k].type;
            dst.bind  = syms[k].bind;
        }
    }

    // Record live minidump status descriptor
    kmemset(&g_md_status, 0, sizeof(g_md_status));
    g_md_status.active             = true;
    g_md_status.from_et_core       = (chdr->flags & 4U) != 0U;
    copy_str_safe(g_md_status.source_path, sizeof(g_md_status.source_path), source_label);
    copy_fixed_field_str(g_md_status.proc_name,
                         sizeof(g_md_status.proc_name),
                         chdr->proc_name,
                         sizeof(chdr->proc_name));
    if (g_md_status.proc_name[0] == '\0') {
        copy_str_safe(g_md_status.proc_name,
                      sizeof(g_md_status.proc_name),
                      path_basename_ptr(source_label));
    }
    g_md_status.pid                = chdr->pid;
    g_md_status.elf_machine        = g_target.elf_machine;
    g_md_status.region_count       = chdr->region_count;
    g_md_status.symbol_count       = (uint16_t)g_target.symbol_count;
    g_md_status.captured_rip       = g_md_ws.parsed_regs.rip;
    g_md_status.captured_rsp       = g_md_ws.parsed_regs.rsp;
    g_md_status.heap_ctx_vaddr     = heap_ctx_va;
    g_md_status.total_mapped_bytes = total_mapped;
    g_md_status.captured_regs      = g_md_ws.parsed_regs;
    for (uint16_t i = 0U; i < chdr->region_count; ++i) {
        g_md_status.regions[i] = g_md_ws.work_regions[i];
    }

    g_md_ws.last_payload_crc  = calc_crc;
    g_md_ws.last_crc_verified = (chdr->payload_crc32 != 0U);

    finalize_snapshot_analysis(entry_va, heap_ctx_va);

    kprintf_color(COLOR_NEON_CYAN, kAnsiCyan,
                  "[MINIDUMP] Loaded NXMD v1 snapshot '%s' | proc='%s' pid=%u | regions=%u syms=%u | "
                  "RIP=0x%08llx RSP=0x%08llx HEAP_CTX=0x%08llx | CRC32=0x%08x (%s)\n",
                  g_md_status.source_path,
                  g_md_status.proc_name,
                  g_md_status.pid,
                  (unsigned)g_md_status.region_count,
                  (unsigned)g_md_status.symbol_count,
                  (unsigned long long)g_md_status.captured_rip,
                  (unsigned long long)g_md_status.captured_rsp,
                  (unsigned long long)g_md_status.heap_ctx_vaddr,
                  g_md_ws.last_payload_crc,
                  g_md_ws.last_crc_verified ? "VERIFIED" : "UNCHECKED");
    return true;
}

bool parse_et_core_notes(const uint8_t      *data,
                         size_t              size,
                         const RawElf64Ehdr *eh,
                         uint32_t           *out_pid,
                         nxmd_regs_t        *out_regs,
                         bool               *out_found_prstatus) {
    *out_pid            = 0U;
    *out_found_prstatus = false;
    kmemset(out_regs, 0, sizeof(*out_regs));
    g_md_ws.note_proc_name[0] = '\0';

    if (eh->e_phentsize < sizeof(RawElf64Phdr)) {
        return false;
    }

    for (uint16_t i = 0U; i < eh->e_phnum; ++i) {
        const uint64_t ph_off = eh->e_phoff + (uint64_t)i * (uint64_t)eh->e_phentsize;
        if (ph_off > (uint64_t)size || (uint64_t)size - ph_off < sizeof(RawElf64Phdr)) {
            break;
        }
        const RawElf64Phdr *ph = reinterpret_cast<const RawElf64Phdr *>(data + ph_off);
        if (ph->p_type != kElfPtNote || ph->p_filesz < sizeof(RawElf64Nhdr)) {
            continue;
        }
        if (ph->p_offset > (uint64_t)size || ph->p_filesz > (uint64_t)size - ph->p_offset) {
            continue;
        }

        const uint8_t *note_cur = data + ph->p_offset;
        size_t         rem      = static_cast<size_t>(ph->p_filesz);

        while (rem >= sizeof(RawElf64Nhdr)) {
            const RawElf64Nhdr *nh = reinterpret_cast<const RawElf64Nhdr *>(note_cur);
            const size_t name_pad  = (size_t)align_up32(nh->n_namesz, 4U);
            const size_t desc_pad  = (size_t)align_up32(nh->n_descsz, 4U);
            if (name_pad > rem - sizeof(RawElf64Nhdr)) {
                break;
            }
            const size_t after_name = rem - sizeof(RawElf64Nhdr) - name_pad;
            if (desc_pad > after_name || nh->n_descsz > after_name) {
                break;
            }

            const uint8_t *desc = note_cur + sizeof(RawElf64Nhdr) + name_pad;

            if (nh->n_type == kNtPrstatus && nh->n_descsz >= kPrstatusMinSz && !(*out_found_prstatus)) {
                int32_t raw_pid = 0;
                kmemcpy(&raw_pid, desc + 32U, sizeof(int32_t));
                *out_pid = (raw_pid > 0) ? (uint32_t)raw_pid : 0U;

                // Linux x86_64 user_regs_struct at elf_prstatus + 112 (23+ uint64_t slots)
                uint64_t gregs[23];
                kmemcpy(gregs, desc + 112U, sizeof(gregs));

                out_regs->r15     = gregs[0];
                out_regs->r14     = gregs[1];
                out_regs->r13     = gregs[2];
                out_regs->r12     = gregs[3];
                out_regs->rbp     = gregs[4];
                out_regs->rbx     = gregs[5];
                out_regs->r11     = gregs[6];
                out_regs->r10     = gregs[7];
                out_regs->r9      = gregs[8];
                out_regs->r8      = gregs[9];
                out_regs->rax     = gregs[10];
                out_regs->rcx     = gregs[11];
                out_regs->rdx     = gregs[12];
                out_regs->rsi     = gregs[13];
                out_regs->rdi     = gregs[14];
                // gregs[15] is orig_rax
                out_regs->rip     = gregs[16];
                // gregs[17] is cs
                out_regs->rflags  = gregs[18];
                out_regs->rsp     = gregs[19];
                // gregs[20] is ss
                out_regs->fs_base = gregs[21];
                out_regs->gs_base = gregs[22];

                *out_found_prstatus = true;
            } else if (nh->n_type == kNtPrpsinfo && nh->n_descsz >= kPrpsinfoMinSz &&
                       g_md_ws.note_proc_name[0] == '\0') {
                // Linux x86_64 elf_prpsinfo: pr_fname[16] @ +40, pr_psargs[80] @ +56
                const char *psargs = reinterpret_cast<const char *>(desc + 56U);
                const char *fname  = reinterpret_cast<const char *>(desc + 40U);
                if (psargs[0] != '\0') {
                    copy_fixed_field_str(g_md_ws.note_proc_name,
                                         sizeof(g_md_ws.note_proc_name),
                                         psargs,
                                         80U);
                } else if (fname[0] != '\0') {
                    copy_fixed_field_str(g_md_ws.note_proc_name,
                                         sizeof(g_md_ws.note_proc_name),
                                         fname,
                                         16U);
                }
            }

            const size_t step = sizeof(RawElf64Nhdr) + name_pad + desc_pad;
            note_cur += step;
            rem      -= step;
        }
    }
    return true;
}

void parse_optional_elf_symbols(const uint8_t           *raw,
                                size_t                   raw_sz,
                                const RawElf64Ehdr      *eh,
                                const RegionRebaseEntry *map,
                                uint16_t                 map_count) {
    if (eh->e_shoff == 0ULL || eh->e_shnum == 0U || eh->e_shentsize < sizeof(RawElf64Shdr)) {
        return;
    }
    for (uint16_t i = 0U; i < eh->e_shnum; ++i) {
        const uint64_t sh_off = eh->e_shoff + (uint64_t)i * (uint64_t)eh->e_shentsize;
        if (sh_off > (uint64_t)raw_sz || (uint64_t)raw_sz - sh_off < sizeof(RawElf64Shdr)) {
            break;
        }
        const RawElf64Shdr *sh = reinterpret_cast<const RawElf64Shdr *>(raw + sh_off);
        if (sh->sh_type != kElfShtSymtab && sh->sh_type != kElfShtDynsym) {
            continue;
        }
        if (sh->sh_offset > (uint64_t)raw_sz || sh->sh_size > (uint64_t)raw_sz - sh->sh_offset) {
            continue;
        }
        if (sh->sh_link >= eh->e_shnum) {
            continue;
        }

        const uint64_t str_sh_off = eh->e_shoff + (uint64_t)sh->sh_link * (uint64_t)eh->e_shentsize;
        if (str_sh_off > (uint64_t)raw_sz || (uint64_t)raw_sz - str_sh_off < sizeof(RawElf64Shdr)) {
            continue;
        }
        const RawElf64Shdr *str_sh = reinterpret_cast<const RawElf64Shdr *>(raw + str_sh_off);
        if (str_sh->sh_offset > (uint64_t)raw_sz ||
            str_sh->sh_size > (uint64_t)raw_sz - str_sh->sh_offset) {
            continue;
        }

        const char  *strtab    = reinterpret_cast<const char *>(raw + str_sh->sh_offset);
        const size_t strtab_sz = static_cast<size_t>(str_sh->sh_size);
        const size_t entsz     = (sh->sh_entsize >= sizeof(RawElf64Sym))
                                     ? static_cast<size_t>(sh->sh_entsize)
                                     : sizeof(RawElf64Sym);
        const size_t nsyms     = static_cast<size_t>(sh->sh_size) / entsz;

        for (size_t k = 1U; k < nsyms && g_target.symbol_count < RE_MAX_SYMBOLS; ++k) {
            const RawElf64Sym *es =
                reinterpret_cast<const RawElf64Sym *>(raw + sh->sh_offset + k * entsz);
            const uint8_t st_type = es->st_info & 0x0FU;
            const uint8_t st_bind = (es->st_info >> 4) & 0x0FU;
            if (st_type == kElfSttSection || st_type == kElfSttFile) {
                continue;
            }
            if (es->st_shndx == kElfShnUndef || es->st_value == 0ULL || es->st_name >= strtab_sz) {
                continue;
            }
            const char *sname = strtab + es->st_name;
            if (sname[0] == '\0' || sname[0] == '$') {
                continue;
            }
            const uint64_t sva = translate_rebased_addr(es->st_value, map, map_count);
            if (sva == 0ULL) {
                continue;
            }
            re_symbol_t &dst = g_target.symbols[g_target.symbol_count++];
            copy_fixed_field_str(dst.name, sizeof(dst.name), sname, strtab_sz - es->st_name);
            dst.vaddr = sva;
            dst.size  = es->st_size;
            dst.type  = st_type;
            dst.bind  = st_bind;
        }
    }
}

bool load_elf64_et_core_image(const char *source_label, const uint8_t *data, size_t size) {
    const RawElf64Ehdr *eh = reinterpret_cast<const RawElf64Ehdr *>(data);
    if (eh->e_phentsize < sizeof(RawElf64Phdr) || eh->e_phnum == 0U) {
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[MINIDUMP] ELF64 ET_CORE missing program headers: %s\n",
                      source_label);
        return false;
    }

    uint32_t pid            = 0U;
    bool     found_prstatus = false;
    parse_et_core_notes(data, size, eh, &pid, &g_md_ws.parsed_regs, &found_prstatus);

    const uint64_t orig_rsp = g_md_ws.parsed_regs.rsp;
    uint16_t       reg_cnt  = 0U;
    bool           saw_data = false;
    uint64_t       last_code_end = 0ULL;

    for (uint16_t i = 0U; i < eh->e_phnum && reg_cnt < NXMD_MAX_REGIONS; ++i) {
        const uint64_t ph_off = eh->e_phoff + (uint64_t)i * (uint64_t)eh->e_phentsize;
        if (ph_off > (uint64_t)size || (uint64_t)size - ph_off < sizeof(RawElf64Phdr)) {
            break;
        }
        const RawElf64Phdr *ph = reinterpret_cast<const RawElf64Phdr *>(data + ph_off);
        if (ph->p_type != kElfPtLoad || ph->p_memsz == 0ULL) {
            continue;
        }
        if (ph->p_offset > 0xFFFFFFFFULL || ph->p_memsz > 0x04000000ULL) {
            continue;
        }

        uint64_t fsz = ph->p_filesz;
        if (fsz > ph->p_memsz) {
            fsz = ph->p_memsz;
        }
        if (ph->p_offset >= (uint64_t)size) {
            fsz = 0ULL;
        } else if (fsz > (uint64_t)size - ph->p_offset) {
            fsz = (uint64_t)size - ph->p_offset;
        }

        nxmd_region_t &reg = g_md_ws.work_regions[reg_cnt];
        kmemset(&reg, 0, sizeof(reg));
        reg.vaddr       = ph->p_vaddr;
        reg.memsz       = ph->p_memsz;
        reg.data_offset = (uint32_t)ph->p_offset;
        reg.filesz      = (uint32_t)fsz;
        reg.prot_flags  = (uint16_t)(ph->p_flags & 0x7U);
        if (reg.prot_flags == 0U) {
            reg.prot_flags = NXMD_PROT_READ;
        }

        if ((reg.prot_flags & NXMD_PROT_EXEC) != 0U) {
            reg.region_kind = NXMD_REGION_CODE;
            copy_str_safe(reg.name, sizeof(reg.name), ".text");
            if (ph->p_vaddr + ph->p_memsz > last_code_end) {
                last_code_end = ph->p_vaddr + ph->p_memsz;
            }
        } else if ((reg.prot_flags & NXMD_PROT_WRITE) == 0U) {
            reg.region_kind = NXMD_REGION_RODATA;
            copy_str_safe(reg.name, sizeof(reg.name), ".rodata");
            if (ph->p_vaddr + ph->p_memsz > last_code_end) {
                last_code_end = ph->p_vaddr + ph->p_memsz;
            }
        } else {
            const bool contains_rsp =
                (orig_rsp != 0ULL && orig_rsp >= ph->p_vaddr && orig_rsp <= ph->p_vaddr + ph->p_memsz);
            const bool sandbox_stack =
                (ph->p_vaddr >= 0x05FA0000ULL && ph->p_vaddr < 0x06000000ULL);
            const bool linux_hi_stack =
                (ph->p_vaddr >= 0x7FFE00000000ULL && ph->p_vaddr < 0x800000000000ULL);
            const bool sandbox_heap =
                (ph->p_vaddr >= 0x04800000ULL && ph->p_vaddr < 0x05F00000ULL);

            if (contains_rsp || sandbox_stack || linux_hi_stack) {
                reg.region_kind = NXMD_REGION_STACK;
                copy_str_safe(reg.name, sizeof(reg.name), "[stack]");
            } else if (sandbox_heap) {
                reg.region_kind = NXMD_REGION_HEAP;
                copy_str_safe(reg.name, sizeof(reg.name), "[heap]");
            } else if (!saw_data &&
                       (last_code_end == 0ULL ||
                        (ph->p_vaddr >= last_code_end && (ph->p_vaddr - last_code_end) <= 0x00400000ULL))) {
                reg.region_kind = NXMD_REGION_DATA;
                copy_str_safe(reg.name, sizeof(reg.name), ".data");
                saw_data = true;
            } else {
                reg.region_kind = NXMD_REGION_HEAP;
                copy_str_safe(reg.name, sizeof(reg.name), "[heap]");
            }
        }

        reg.crc32 = (reg.filesz > 0U)
                        ? kcrc32(data + reg.data_offset, static_cast<size_t>(reg.filesz))
                        : 0U;
        ++reg_cnt;
    }

    if (reg_cnt == 0U) {
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[MINIDUMP] ELF64 ET_CORE contains zero PT_LOAD segments: %s\n",
                      source_label);
        return false;
    }

    uint8_t *raw_copy = static_cast<uint8_t *>(enterprise_alloc(size));
    if (!raw_copy) {
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[MINIDUMP] Out of enterprise arena memory (%llu bytes)\n",
                      (unsigned long long)size);
        return false;
    }
    kmemcpy(raw_copy, data, size);

    compute_region_rebasing(g_md_ws.work_regions, reg_cnt, g_md_ws.rebase_map);
    rebase_regs_in_place(&g_md_ws.parsed_regs, g_md_ws.rebase_map, reg_cnt);

    clear_sandbox_for_new_snapshot();

    g_target.raw_data    = raw_copy;
    g_target.raw_size    = size;
    copy_str_safe(g_target.filepath, sizeof(g_target.filepath), source_label);
    g_target.loaded      = true;
    g_target.is_elf64    = true;
    g_target.is_pe64     = false;
    g_target.has_nx      = true;
    g_target.elf_type    = kElfEtExec;
    g_target.elf_machine = (eh->e_machine != 0U) ? eh->e_machine : kElfEmX86_64;
    g_target.load_bias   = 0ULL;

    uint64_t total_mapped = 0ULL;
    map_regions_into_target(raw_copy, size, g_md_ws.work_regions, reg_cnt, &total_mapped);

    const RawElf64Ehdr *ceh = reinterpret_cast<const RawElf64Ehdr *>(raw_copy);
    parse_optional_elf_symbols(raw_copy, size, ceh, g_md_ws.rebase_map, reg_cnt);

    uint64_t entry_va = g_md_ws.parsed_regs.rip;
    if (entry_va == 0ULL && ceh->e_entry != 0ULL) {
        entry_va = translate_rebased_addr(ceh->e_entry, g_md_ws.rebase_map, reg_cnt);
    }
    if (entry_va == 0ULL) {
        for (uint16_t i = 0U; i < reg_cnt; ++i) {
            if ((g_md_ws.work_regions[i].prot_flags & NXMD_PROT_EXEC) != 0U) {
                entry_va = g_md_ws.work_regions[i].vaddr;
                break;
            }
        }
    }
    if (entry_va == 0ULL) {
        entry_va = g_target.base_vaddr;
    }
    if (g_md_ws.parsed_regs.rip == 0ULL) {
        g_md_ws.parsed_regs.rip = entry_va;
    }
    if (g_md_ws.parsed_regs.rsp == 0ULL) {
        g_md_ws.parsed_regs.rsp = kDefaultStackRsp;
    }
    g_target.entry_vaddr = entry_va;

    uint64_t heap_ctx_va = 0ULL;
    for (uint16_t i = 0U; i < reg_cnt; ++i) {
        if (g_md_ws.work_regions[i].region_kind == NXMD_REGION_HEAP &&
            g_md_ws.work_regions[i].memsz >= sizeof(uint64_t)) {
            heap_ctx_va = g_md_ws.work_regions[i].vaddr;
            break;
        }
    }

    kmemset(&g_md_status, 0, sizeof(g_md_status));
    g_md_status.active             = true;
    g_md_status.from_et_core       = true;
    copy_str_safe(g_md_status.source_path, sizeof(g_md_status.source_path), source_label);
    if (g_md_ws.note_proc_name[0] != '\0') {
        copy_str_safe(g_md_status.proc_name, sizeof(g_md_status.proc_name), g_md_ws.note_proc_name);
    } else {
        copy_str_safe(g_md_status.proc_name,
                      sizeof(g_md_status.proc_name),
                      path_basename_ptr(source_label));
    }
    g_md_status.pid                = pid;
    g_md_status.elf_machine        = g_target.elf_machine;
    g_md_status.region_count       = reg_cnt;
    g_md_status.symbol_count       = (uint16_t)g_target.symbol_count;
    g_md_status.captured_rip       = g_md_ws.parsed_regs.rip;
    g_md_status.captured_rsp       = g_md_ws.parsed_regs.rsp;
    g_md_status.heap_ctx_vaddr     = heap_ctx_va;
    g_md_status.total_mapped_bytes = total_mapped;
    g_md_status.captured_regs      = g_md_ws.parsed_regs;
    for (uint16_t i = 0U; i < reg_cnt; ++i) {
        g_md_status.regions[i] = g_md_ws.work_regions[i];
    }

    g_md_ws.last_payload_crc  = kcrc32(raw_copy, size);
    g_md_ws.last_crc_verified = found_prstatus;

    finalize_snapshot_analysis(entry_va, heap_ctx_va);

    kprintf_color(COLOR_NEON_CYAN, kAnsiCyan,
                  "[MINIDUMP] Loaded ELF64 ET_CORE '%s' | proc='%s' pid=%u | PT_NOTE=%s | "
                  "regions=%u | RIP=0x%08llx RSP=0x%08llx HEAP_CTX=0x%08llx | CRC32=0x%08x\n",
                  g_md_status.source_path,
                  g_md_status.proc_name,
                  g_md_status.pid,
                  found_prstatus ? "NT_PRSTATUS" : "NONE",
                  (unsigned)g_md_status.region_count,
                  (unsigned long long)g_md_status.captured_rip,
                  (unsigned long long)g_md_status.captured_rsp,
                  (unsigned long long)g_md_status.heap_ctx_vaddr,
                  g_md_ws.last_payload_crc);
    return true;
}

bool rewind_snapshot_memory_and_regs(void) {
    if (!g_md_status.active || !g_target.loaded || !g_target.raw_data) {
        return false;
    }

    // Re-sync writable PTEs temporarily to restore read-only/data/heap/stack bytes cleanly
    for (uint16_t i = 0U; i < g_md_status.region_count; ++i) {
        const nxmd_region_t &reg = g_md_status.regions[i];
        if (reg.memsz == 0ULL || !is_in_sandbox_arena(reg.vaddr, reg.memsz)) {
            continue;
        }
        uint8_t *dst = reinterpret_cast<uint8_t *>(static_cast<uintptr_t>(reg.vaddr));
        kmemset(dst, 0, static_cast<size_t>(reg.memsz));
        if (reg.filesz > 0U &&
            (uint64_t)reg.data_offset + (uint64_t)reg.filesz <= (uint64_t)g_target.raw_size) {
            kmemcpy(dst, g_target.raw_data + reg.data_offset, static_cast<size_t>(reg.filesz));
        }
    }

    paging_sync_sandbox_perms();
    if (!minidump_restore_regs()) {
        return false;
    }
    if (g_sandbox.regs.rip != 0ULL) {
        ui_set_cursor(g_sandbox.regs.rip);
    }
    return true;
}

void print_regions_table(void) {
    if (!g_md_status.active) {
        kprintf_color(COLOR_NEON_AMBER, kAnsiAmber,
                      "[MINIDUMP] No active live snapshot loaded.\n");
        return;
    }
    kprintf_color(COLOR_NEON_CYAN, kAnsiCyan,
                  "[MINIDUMP] Mapped Regions (%u) // %s // total=%llu bytes:\n",
                  (unsigned)g_md_status.region_count,
                  g_md_status.from_et_core ? "ELF64 ET_CORE" : "NXMD v1",
                  (unsigned long long)g_md_status.total_mapped_bytes);
    for (uint16_t i = 0U; i < g_md_status.region_count; ++i) {
        const nxmd_region_t &r = g_md_status.regions[i];
        char rwx[4];
        format_prot_rwx(r.prot_flags, rwx);
        kprintf("  [%2u] %-22s %-6s %s  0x%08llx..0x%08llx  filesz=0x%06x memsz=0x%06llx crc32=0x%08x\n",
                (unsigned)i,
                r.name,
                region_kind_label(r.region_kind),
                rwx,
                (unsigned long long)r.vaddr,
                (unsigned long long)(r.vaddr + r.memsz),
                r.filesz,
                (unsigned long long)r.memsz,
                r.crc32);
    }
}

void print_captured_regs(void) {
    if (!g_md_status.active) {
        kprintf_color(COLOR_NEON_AMBER, kAnsiAmber,
                      "[MINIDUMP] No active live snapshot loaded.\n");
        return;
    }
    const nxmd_regs_t &r = g_md_status.captured_regs;
    kprintf_color(COLOR_NEON_CYAN, kAnsiCyan,
                  "[MINIDUMP] Captured CPU Register Context (pid=%u, %s):\n",
                  g_md_status.pid,
                  g_md_status.from_et_core ? "ELF64 ET_CORE" : "NXMD v1");
    kprintf("  RIP=0x%016llx  RSP=0x%016llx  RBP=0x%016llx  RFLAGS=0x%08llx\n",
            (unsigned long long)r.rip,
            (unsigned long long)r.rsp,
            (unsigned long long)r.rbp,
            (unsigned long long)r.rflags);
    kprintf("  RAX=0x%016llx  RBX=0x%016llx  RCX=0x%016llx  RDX=0x%016llx\n",
            (unsigned long long)r.rax,
            (unsigned long long)r.rbx,
            (unsigned long long)r.rcx,
            (unsigned long long)r.rdx);
    kprintf("  RDI=0x%016llx  RSI=0x%016llx  R8 =0x%016llx  R9 =0x%016llx\n",
            (unsigned long long)r.rdi,
            (unsigned long long)r.rsi,
            (unsigned long long)r.r8,
            (unsigned long long)r.r9);
    kprintf("  R10=0x%016llx  R11=0x%016llx  R12=0x%016llx  R13=0x%016llx\n",
            (unsigned long long)r.r10,
            (unsigned long long)r.r11,
            (unsigned long long)r.r12,
            (unsigned long long)r.r13);
    kprintf("  R14=0x%016llx  R15=0x%016llx  FS =0x%016llx  GS =0x%016llx\n",
            (unsigned long long)r.r14,
            (unsigned long long)r.r15,
            (unsigned long long)r.fs_base,
            (unsigned long long)r.gs_base);
}

bool ranges_overlap(uint64_t a_start, uint64_t a_len, uint64_t b_start, uint64_t b_len) {
    if (a_len == 0ULL || b_len == 0ULL) {
        return false;
    }
    return (a_start < b_start + b_len) && (b_start < a_start + a_len);
}

bool is_range_nonzero(uint64_t vaddr, size_t len) {
    const uint64_t *q   = reinterpret_cast<const uint64_t *>(static_cast<uintptr_t>(vaddr));
    const size_t    nq  = len >> 3;
    for (size_t i = 0U; i < nq; ++i) {
        if (q[i] != 0ULL) {
            return true;
        }
    }
    const uint8_t *b = reinterpret_cast<const uint8_t *>(static_cast<uintptr_t>(vaddr));
    for (size_t i = nq << 3; i < len; ++i) {
        if (b[i] != 0U) {
            return true;
        }
    }
    return false;
}

} // namespace

EXTERN_C_BEGIN

void minidump_init(void) {
    kmemset(&g_md_status, 0, sizeof(g_md_status));
    kmemset(&g_md_ws, 0, sizeof(g_md_ws));
}

bool minidump_is_dump_buffer(const uint8_t *data, size_t size) {
    return is_nxmd_buffer(data, size) || is_elf64_et_core_buffer(data, size);
}

bool minidump_load_file(const char *tarfs_or_disk_path) {
    if (!tarfs_or_disk_path || tarfs_or_disk_path[0] == '\0') {
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[MINIDUMP] Missing snapshot file path.\n");
        return false;
    }

    normalize_rel_path(tarfs_or_disk_path, g_md_ws.norm_path, sizeof(g_md_ws.norm_path));
    if (g_md_ws.norm_path[0] == '\0') {
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[MINIDUMP] Empty snapshot file path.\n");
        return false;
    }

    const tarfs_entry_t *entry = tarfs_find(g_md_ws.norm_path);
    if (!entry && kstrchr(g_md_ws.norm_path, '/') == nullptr) {
        ksnprintf(g_md_ws.cand_path, sizeof(g_md_ws.cand_path), "samples/%s", g_md_ws.norm_path);
        entry = tarfs_find(g_md_ws.cand_path);
        if (!entry) {
            ksnprintf(g_md_ws.cand_path, sizeof(g_md_ws.cand_path), "disk/%s", g_md_ws.norm_path);
            entry = tarfs_find(g_md_ws.cand_path);
        }
    }

    if (entry && entry->data && entry->size > 0U) {
        if (is_nxmd_buffer(entry->data, entry->size)) {
            return load_nxmd_v1_image(entry->name, entry->data, entry->size);
        }
        if (is_elf64_et_core_buffer(entry->data, entry->size)) {
            return load_elf64_et_core_image(entry->name, entry->data, entry->size);
        }
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[MINIDUMP] Unrecognized dump format in '%s' (expected NXMD v1 or ELF64 ET_CORE)\n",
                      entry->name);
        return false;
    }

    // Fallback: probe ATA NXFS persistent volume directly
    if (ata_disk_is_present()) {
        const char *nxfs_name = (kstrncmp(g_md_ws.norm_path, "disk/", 5) == 0)
                                    ? (g_md_ws.norm_path + 5)
                                    : g_md_ws.norm_path;
        uint8_t *disk_buf = nullptr;
        size_t   disk_sz  = 0U;
        if (nxfs_name[0] != '\0' && nxfs_read_file(nxfs_name, &disk_buf, &disk_sz) && disk_buf) {
            ksnprintf(g_md_ws.cand_path, sizeof(g_md_ws.cand_path), "disk/%s", nxfs_name);
            tarfs_write_file(g_md_ws.cand_path, disk_buf, disk_sz);
            bool ok = false;
            if (is_nxmd_buffer(disk_buf, disk_sz)) {
                ok = load_nxmd_v1_image(g_md_ws.cand_path, disk_buf, disk_sz);
            } else if (is_elf64_et_core_buffer(disk_buf, disk_sz)) {
                ok = load_elf64_et_core_image(g_md_ws.cand_path, disk_buf, disk_sz);
            } else {
                kprintf_color(COLOR_NEON_RED, kAnsiRed,
                              "[MINIDUMP] Unrecognized dump format on NXFS '%s'\n",
                              g_md_ws.cand_path);
            }
            kfree(disk_buf);
            return ok;
        }
    }

    kprintf_color(COLOR_NEON_RED, kAnsiRed,
                  "[MINIDUMP] Snapshot file not found in TarFS or NXFS: %s\n",
                  g_md_ws.norm_path);
    return false;
}

bool minidump_restore_regs(void) {
    if (!g_md_status.active || !g_target.loaded) {
        return false;
    }

    const nxmd_regs_t &src = g_md_status.captured_regs;

    g_sandbox.state                = SANDBOX_IDLE;
    g_sandbox.in_target_context    = false;
    g_sandbox.exit_code            = 0;
    g_sandbox.last_fault_vector    = 0ULL;
    g_sandbox.last_fault_addr      = 0ULL;
    g_sandbox.stdout_len           = 0U;
    g_sandbox.stdout_buf[0]        = '\0';

    kmemset(&g_sandbox.regs, 0, sizeof(g_sandbox.regs));
    g_sandbox.regs.rax = src.rax;
    g_sandbox.regs.rbx = src.rbx;
    g_sandbox.regs.rcx = src.rcx;
    g_sandbox.regs.rdx = src.rdx;
    g_sandbox.regs.rsi = src.rsi;
    g_sandbox.regs.rdi = src.rdi;
    g_sandbox.regs.rbp = src.rbp;
    g_sandbox.regs.rsp = (src.rsp != 0ULL) ? src.rsp : kDefaultStackRsp;
    g_sandbox.regs.r8  = src.r8;
    g_sandbox.regs.r9  = src.r9;
    g_sandbox.regs.r10 = src.r10;
    g_sandbox.regs.r11 = src.r11;
    g_sandbox.regs.r12 = src.r12;
    g_sandbox.regs.r13 = src.r13;
    g_sandbox.regs.r14 = src.r14;
    g_sandbox.regs.r15 = src.r15;
    g_sandbox.regs.rip = (src.rip != 0ULL) ? src.rip : g_target.entry_vaddr;

    const uint64_t raw_rf  = (src.rflags != 0ULL) ? src.rflags : 0x202ULL;
    g_sandbox.regs.rflags  = (raw_rf & ~(RFLAGS_TF | RFLAGS_IF | RFLAGS_RF | 0x3000ULL)) | 0x002ULL;
    g_sandbox.regs.cs      = sandbox_get_ring3_mode() ? GDT_USER_CS : GDT_KERNEL_CS;
    g_sandbox.regs.ss      = sandbox_get_ring3_mode() ? GDT_USER_DS : GDT_KERNEL_DS;

    if (cross_arch_is_native_x86_64()) {
        if (src.fs_base == 0ULL || is_in_sandbox_arena(src.fs_base, 8ULL)) {
            write_msr64(kMsrIa32FsBase, src.fs_base);
        }
        if (src.gs_base == 0ULL || is_in_sandbox_arena(src.gs_base, 8ULL)) {
            write_msr64(kMsrIa32GsBase, src.gs_base);
        } else if (!g_target.is_pe64) {
            write_msr64(kMsrIa32GsBase, 0ULL);
        }
    }

    install_exit_trampoline_and_guard_rsp();

    g_sandbox.prev_regs = g_sandbox.regs;
    return true;
}

bool minidump_capture_current(const char *out_path) {
    if (!g_target.loaded) {
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[MINIDUMP] Cannot capture snapshot: no target binary loaded.\n");
        return false;
    }

    normalize_rel_path(out_path ? out_path : "disk/captured.nxmd",
                       g_md_ws.norm_path,
                       sizeof(g_md_ws.norm_path));
    if (g_md_ws.norm_path[0] == '\0' ||
        kstrcmp(g_md_ws.norm_path, "disk") == 0 ||
        kstrcmp(g_md_ws.norm_path, "disk/") == 0) {
        copy_str_safe(g_md_ws.norm_path, sizeof(g_md_ws.norm_path), "disk/captured.nxmd");
    }

    kmemset(&g_md_ws.cap_hdr, 0, sizeof(g_md_ws.cap_hdr));
    kmemset(g_md_ws.cap_regions, 0, sizeof(g_md_ws.cap_regions));
    kmemset(g_md_ws.cap_symbols, 0, sizeof(g_md_ws.cap_symbols));

    uint16_t reg_count    = 0U;
    bool     has_heap_seg = false;
    bool     has_stk_seg  = false;

    for (int i = 0; i < g_target.segment_count && reg_count < NXMD_MAX_REGIONS; ++i) {
        const re_segment_t &seg = g_target.segments[i];
        if (seg.p_type != kElfPtLoad || seg.memsz == 0ULL || seg.memsz > 0x02000000ULL) {
            continue;
        }
        uint64_t seg_va = seg.vaddr;
        if (seg_va < NEXUS_SANDBOX_BASE && g_target.load_bias != 0ULL) {
            seg_va += g_target.load_bias;
        }

        if (ranges_overlap(seg_va, seg.memsz, kCaptureHeapStart, kCaptureHeapSize)) {
            has_heap_seg = true;
        }
        if (ranges_overlap(seg_va, seg.memsz, kCaptureStackStart, kCaptureStackSize)) {
            has_stk_seg = true;
        }

        nxmd_region_t &dst = g_md_ws.cap_regions[reg_count];
        dst.vaddr          = seg_va;
        dst.memsz          = seg.memsz;
        dst.filesz         = (uint32_t)seg.memsz;
        dst.prot_flags     = (uint16_t)(seg.p_flags & 0x7U);
        if (dst.prot_flags == 0U) {
            dst.prot_flags = NXMD_PROT_READ;
        }

        // Preserve original region metadata or match ELF section name
        bool named = false;
        if (g_md_status.active) {
            for (uint16_t r = 0U; r < g_md_status.region_count; ++r) {
                if (g_md_status.regions[r].vaddr == seg_va) {
                    dst.region_kind = g_md_status.regions[r].region_kind;
                    copy_str_safe(dst.name, sizeof(dst.name), g_md_status.regions[r].name);
                    named = (dst.name[0] != '\0');
                    break;
                }
            }
        }
        if (!named) {
            for (int s = 0; s < g_target.section_count; ++s) {
                const re_section_t &sec = g_target.sections[s];
                if ((sec.sh_flags & kElfShfAlloc) != 0ULL &&
                    sec.vaddr >= seg_va && sec.vaddr < seg_va + seg.memsz &&
                    sec.name[0] != '\0') {
                    copy_str_safe(dst.name, sizeof(dst.name), sec.name);
                    named = true;
                    break;
                }
            }
        }

        if (dst.region_kind == 0U) {
            if (seg_va >= 0x05FA0000ULL && seg_va < 0x06000000ULL) {
                dst.region_kind = NXMD_REGION_STACK;
            } else if (seg_va >= 0x04800000ULL && seg_va < 0x05F00000ULL) {
                dst.region_kind = NXMD_REGION_HEAP;
            } else if ((dst.prot_flags & NXMD_PROT_EXEC) != 0U) {
                dst.region_kind = NXMD_REGION_CODE;
            } else if ((dst.prot_flags & NXMD_PROT_WRITE) != 0U) {
                dst.region_kind = NXMD_REGION_DATA;
            } else {
                dst.region_kind = NXMD_REGION_RODATA;
            }
        }
        if (!named) {
            copy_str_safe(dst.name, sizeof(dst.name), default_region_name(dst.region_kind));
        }
        ++reg_count;
    }

    // Append live heap [0x04800000, 0x04804000) if mapped & non-zero
    bool captured_extra_heap = false;
    if (!has_heap_seg && reg_count < NXMD_MAX_REGIONS &&
        paging_get_sandbox_page_perms(kCaptureHeapStart, nullptr, nullptr) &&
        is_range_nonzero(kCaptureHeapStart, static_cast<size_t>(kCaptureHeapSize))) {
        nxmd_region_t &hreg = g_md_ws.cap_regions[reg_count++];
        hreg.vaddr          = kCaptureHeapStart;
        hreg.memsz          = kCaptureHeapSize;
        hreg.filesz         = (uint32_t)kCaptureHeapSize;
        hreg.prot_flags     = NXMD_PROT_READ | NXMD_PROT_WRITE;
        hreg.region_kind    = NXMD_REGION_HEAP;
        copy_str_safe(hreg.name, sizeof(hreg.name), "[heap]");
        captured_extra_heap = true;
    }

    // Append live stack [0x05FE8000, 0x05FF0000) if mapped
    if (!has_stk_seg && reg_count < NXMD_MAX_REGIONS &&
        paging_get_sandbox_page_perms(kCaptureStackStart, nullptr, nullptr)) {
        nxmd_region_t &sreg = g_md_ws.cap_regions[reg_count++];
        sreg.vaddr          = kCaptureStackStart;
        sreg.memsz          = kCaptureStackSize;
        sreg.filesz         = (uint32_t)kCaptureStackSize;
        sreg.prot_flags     = NXMD_PROT_READ | NXMD_PROT_WRITE;
        sreg.region_kind    = NXMD_REGION_STACK;
        copy_str_safe(sreg.name, sizeof(sreg.name), "[stack]");
    }

    // Collect up to NXMD_MAX_SYMBOLS symbols
    uint16_t sym_count = 0U;
    for (int i = 0; i < g_target.symbol_count && sym_count < NXMD_MAX_SYMBOLS; ++i) {
        const re_symbol_t &src_sym = g_target.symbols[i];
        if (src_sym.vaddr == 0ULL || src_sym.name[0] == '\0') {
            continue;
        }
        nxmd_symbol_t &dst_sym = g_md_ws.cap_symbols[sym_count++];
        dst_sym.vaddr          = src_sym.vaddr;
        dst_sym.size           = src_sym.size;
        dst_sym.type           = src_sym.type;
        dst_sym.bind           = src_sym.bind;
        dst_sym.reserved       = 0U;
        copy_str_safe(dst_sym.name, sizeof(dst_sym.name), src_sym.name);
    }

    const uint32_t regions_off = (uint32_t)sizeof(nxmd_header_t);
    const uint32_t symbols_off = regions_off + (uint32_t)reg_count * (uint32_t)sizeof(nxmd_region_t);
    uint32_t       data_cursor = align_up32(
        symbols_off + (uint32_t)sym_count * (uint32_t)sizeof(nxmd_symbol_t), 16U);

    for (uint16_t i = 0U; i < reg_count; ++i) {
        data_cursor = align_up32(data_cursor, 16U);
        g_md_ws.cap_regions[i].data_offset = data_cursor;
        data_cursor += g_md_ws.cap_regions[i].filesz;
    }

    const uint32_t total_bytes = data_cursor;
    uint8_t       *out_buf     = static_cast<uint8_t *>(enterprise_zalloc(total_bytes));
    if (!out_buf) {
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[MINIDUMP] Failed to allocate %u bytes for snapshot capture.\n",
                      total_bytes);
        return false;
    }

    // Copy live virtual memory for each region (re_read_vmem strips armed 0xCC SW BPs cleanly)
    for (uint16_t i = 0U; i < reg_count; ++i) {
        nxmd_region_t &reg = g_md_ws.cap_regions[i];
        uint8_t       *dst = out_buf + reg.data_offset;
        if (reg.filesz > 0U) {
            if (!re_read_vmem(reg.vaddr, dst, reg.filesz)) {
                if (is_in_sandbox_arena(reg.vaddr, reg.filesz)) {
                    kmemcpy(dst,
                            reinterpret_cast<const void *>(static_cast<uintptr_t>(reg.vaddr)),
                            reg.filesz);
                }
            }
            reg.crc32 = kcrc32(dst, reg.filesz);
        } else {
            reg.crc32 = 0U;
        }
    }

    if (reg_count > 0U) {
        kmemcpy(out_buf + regions_off,
                g_md_ws.cap_regions,
                (size_t)reg_count * sizeof(nxmd_region_t));
    }
    if (sym_count > 0U) {
        kmemcpy(out_buf + symbols_off,
                g_md_ws.cap_symbols,
                (size_t)sym_count * sizeof(nxmd_symbol_t));
    }

    uint64_t heap_ctx = (g_md_status.active && g_md_status.heap_ctx_vaddr != 0ULL)
                            ? g_md_status.heap_ctx_vaddr
                            : (captured_extra_heap ? kCaptureHeapStart : 0ULL);

    nxmd_header_t &hdr = g_md_ws.cap_hdr;
    hdr.magic          = NXMD_MAGIC;
    hdr.version        = NXMD_VERSION;
    hdr.elf_machine    = (g_target.elf_machine != 0U) ? g_target.elf_machine : kElfEmX86_64;
    hdr.flags          = (g_target.is_pe64 ? 1U : 0U) | ((heap_ctx != 0ULL) ? 2U : 0U);
    hdr.pid            = (g_md_status.active && g_md_status.pid != 0U) ? g_md_status.pid : 1337U;
    hdr.region_count   = reg_count;
    hdr.symbol_count   = sym_count;
    hdr.regions_offset = regions_off;
    hdr.symbols_offset = symbols_off;
    hdr.total_bytes    = total_bytes;
    hdr.entry_vaddr    = (g_sandbox.regs.rip != 0ULL) ? g_sandbox.regs.rip : g_target.entry_vaddr;
    hdr.heap_ctx_vaddr = heap_ctx;

    if (g_md_status.active && g_md_status.proc_name[0] != '\0') {
        copy_str_safe(hdr.proc_name, sizeof(hdr.proc_name), g_md_status.proc_name);
    } else {
        copy_str_safe(hdr.proc_name, sizeof(hdr.proc_name), path_basename_ptr(g_target.filepath));
    }

    hdr.regs.rax     = g_sandbox.regs.rax;
    hdr.regs.rbx     = g_sandbox.regs.rbx;
    hdr.regs.rcx     = g_sandbox.regs.rcx;
    hdr.regs.rdx     = g_sandbox.regs.rdx;
    hdr.regs.rsi     = g_sandbox.regs.rsi;
    hdr.regs.rdi     = g_sandbox.regs.rdi;
    hdr.regs.rbp     = g_sandbox.regs.rbp;
    hdr.regs.rsp     = (g_sandbox.regs.rsp != 0ULL) ? g_sandbox.regs.rsp : kDefaultStackRsp;
    hdr.regs.r8      = g_sandbox.regs.r8;
    hdr.regs.r9      = g_sandbox.regs.r9;
    hdr.regs.r10     = g_sandbox.regs.r10;
    hdr.regs.r11     = g_sandbox.regs.r11;
    hdr.regs.r12     = g_sandbox.regs.r12;
    hdr.regs.r13     = g_sandbox.regs.r13;
    hdr.regs.r14     = g_sandbox.regs.r14;
    hdr.regs.r15     = g_sandbox.regs.r15;
    hdr.regs.rip     = hdr.entry_vaddr;
    hdr.regs.rflags  = (g_sandbox.regs.rflags != 0ULL) ? g_sandbox.regs.rflags : 0x202ULL;
    hdr.regs.fs_base = (g_md_status.active) ? g_md_status.captured_regs.fs_base : 0ULL;
    hdr.regs.gs_base = (g_md_status.active) ? g_md_status.captured_regs.gs_base : 0ULL;

    hdr.payload_crc32 = (total_bytes > sizeof(nxmd_header_t))
                            ? kcrc32(out_buf + sizeof(nxmd_header_t),
                                     total_bytes - sizeof(nxmd_header_t))
                            : 0U;
    kmemcpy(out_buf, &hdr, sizeof(nxmd_header_t));

    const bool tar_ok = tarfs_write_file(g_md_ws.norm_path, out_buf, total_bytes);
    bool       nxfs_ok = false;
    if (kstrncmp(g_md_ws.norm_path, "disk/", 5) == 0 &&
        g_md_ws.norm_path[5] != '\0' &&
        ata_disk_is_present()) {
        nxfs_ok = nxfs_write_file(g_md_ws.norm_path + 5, out_buf, total_bytes);
    }

    enterprise_free(out_buf);

    if (!tar_ok && !nxfs_ok) {
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[MINIDUMP] Failed to write captured NXMD v1 snapshot to '%s'\n",
                      g_md_ws.norm_path);
        return false;
    }

    kprintf_color(COLOR_NEON_GREEN, kAnsiGreen,
                  "[MINIDUMP] Captured NXMD v1 snapshot -> '%s' (%u bytes, regions=%u, syms=%u, "
                  "RIP=0x%08llx, RSP=0x%08llx, CRC32=0x%08x, TarFS=%s, NXFS=%s)\n",
                  g_md_ws.norm_path,
                  total_bytes,
                  (unsigned)reg_count,
                  (unsigned)sym_count,
                  (unsigned long long)hdr.regs.rip,
                  (unsigned long long)hdr.regs.rsp,
                  hdr.payload_crc32,
                  tar_ok ? "OK" : "NO",
                  nxfs_ok ? "PERSISTED" : "RAM-ONLY");
    return true;
}

void minidump_print_status(void) {
    if (!g_md_status.active) {
        kprintf_color(COLOR_NEON_AMBER, kAnsiAmber,
                      "[MINIDUMP] Status: INACTIVE (use 'minidump load <path>' or 'minidump capture <disk/out.nxmd>')\n");
        return;
    }

    kprintf_color(COLOR_NEON_CYAN, kAnsiCyan,
                  "[MINIDUMP] Active Live-Dump Bridge // Format: %s // Source: %s\n",
                  g_md_status.from_et_core ? "ELF64 ET_CORE" : "NXMD v1",
                  g_md_status.source_path);
    kprintf("  Process  : %s (PID %u, arch=%u)\n",
            g_md_status.proc_name,
            g_md_status.pid,
            (unsigned)g_md_status.elf_machine);
    kprintf("  Context  : RIP=0x%016llx  RSP=0x%016llx  RDI=0x%016llx  HEAP_CTX=0x%016llx\n",
            (unsigned long long)g_md_status.captured_rip,
            (unsigned long long)g_md_status.captured_rsp,
            (unsigned long long)g_md_status.captured_regs.rdi,
            (unsigned long long)g_md_status.heap_ctx_vaddr);
    kprintf("  Payload  : regions=%u  symbols=%u  mapped=%llu bytes  CRC32=0x%08x (%s)\n",
            (unsigned)g_md_status.region_count,
            (unsigned)g_md_status.symbol_count,
            (unsigned long long)g_md_status.total_mapped_bytes,
            g_md_ws.last_payload_crc,
            g_md_ws.last_crc_verified ? "VERIFIED" : "UNCHECKED");
}

const minidump_status_t *minidump_get_status(void) {
    return &g_md_status;
}

int minidump_cli_dispatch(int argc, char **argv) {
    int idx = 0;
    if (argc > 0 && argv && argv[0] &&
        (kstrcasecmp(argv[0], "minidump") == 0 || kstrcasecmp(argv[0], "nxmd") == 0)) {
        idx = 1;
    }

    if (idx >= argc || !argv || !argv[idx]) {
        minidump_print_status();
        return 0;
    }

    const char *sub = argv[idx];

    if (kstrcasecmp(sub, "status") == 0 || kstrcasecmp(sub, "info") == 0) {
        minidump_print_status();
        print_regions_table();
        return 0;
    }

    if (kstrcasecmp(sub, "regions") == 0) {
        print_regions_table();
        return 0;
    }

    if (kstrcasecmp(sub, "regs") == 0) {
        print_captured_regs();
        return 0;
    }

    if (kstrcasecmp(sub, "restore") == 0) {
        if (!rewind_snapshot_memory_and_regs()) {
            kprintf_color(COLOR_NEON_RED, kAnsiRed,
                          "[MINIDUMP] Cannot restore: no active minidump snapshot loaded.\n");
            return -1;
        }
        kprintf_color(COLOR_NEON_GREEN, kAnsiGreen,
                      "[MINIDUMP] Rewound memory (%u regions) & CPU registers -> RIP=0x%08llx RSP=0x%08llx RDI=0x%08llx\n",
                      (unsigned)g_md_status.region_count,
                      (unsigned long long)g_sandbox.regs.rip,
                      (unsigned long long)g_sandbox.regs.rsp,
                      (unsigned long long)g_sandbox.regs.rdi);
        return 0;
    }

    if (kstrcasecmp(sub, "load") == 0) {
        if (idx + 1 >= argc || !argv[idx + 1]) {
            kprintf_color(COLOR_NEON_AMBER, kAnsiAmber,
                          "[MINIDUMP] Usage: minidump load <samples/file.nxmd|file.core>\n");
            return -1;
        }
        return minidump_load_file(argv[idx + 1]) ? 0 : -1;
    }

    if (kstrcasecmp(sub, "capture") == 0) {
        const char *dest = (idx + 1 < argc && argv[idx + 1]) ? argv[idx + 1] : "disk/captured.nxmd";
        return minidump_capture_current(dest) ? 0 : -1;
    }

    if (kstrcasecmp(sub, "help") == 0) {
        kprintf_color(COLOR_NEON_CYAN, kAnsiCyan,
                      "[MINIDUMP] Live-Dump Zero-Injection Snapshot Bridge Commands:\n");
        kprintf("  minidump load <path>            Load NXMD v1 (.nxmd) or Linux ELF64 ET_CORE (.core)\n");
        kprintf("  minidump status | info          Display PID, format, RIP/RSP/HEAP_CTX & CRC32 status\n");
        kprintf("  minidump regions                List mapped virtual memory regions & permissions\n");
        kprintf("  minidump regs                   Dump captured 64-bit GPR & RIP/RSP/RFLAGS register bank\n");
        kprintf("  minidump restore                Rewind memory & CPU registers to captured snapshot state\n");
        kprintf("  minidump capture <disk/x.nxmd>  Export active sandbox memory + regs to NXMD v1\n");
        return 0;
    }

    // Direct shorthand: `minidump <path>` when `<path>` contains '/', '.nxmd', or '.core'
    if (kstrchr(sub, '/') != nullptr ||
        kstrstr(sub, ".nxmd") != nullptr ||
        kstrstr(sub, ".core") != nullptr ||
        tarfs_find(sub) != nullptr) {
        return minidump_load_file(sub) ? 0 : -1;
    }

    kprintf_color(COLOR_NEON_AMBER, kAnsiAmber,
                  "[MINIDUMP] Unknown subcommand '%s' (try: load, status, info, regions, regs, restore, capture)\n",
                  sub);
    return -1;
}

EXTERN_C_END
