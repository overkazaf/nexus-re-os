#include "re_core.h"
#include "scale_index.h"
#include "unwind_plt.h"
#include "so_rebuilder.h"
#include "minidump_loader.h"
#include "frida_dsl.h"
#include "vclock_smc.h"
#include "cross_arch.h"
#include "pe_win64.h"
#include "project_db.h"
#include "klibc.h"
#include "memory.h"
#include "tarfs.h"
#include "sandbox.h"
#include "plugin_mgr.h"
#include "ui_shell.h"
#include "boot_info.h"

// ============================================================================
// ELF64 Wire Structures & Constants
// ============================================================================

#define ELF_MAGIC0       0x7FU
#define ELF_MAGIC1       'E'
#define ELF_MAGIC2       'L'
#define ELF_MAGIC3       'F'

#define ELFCLASS64       2U
#define ELFDATA2LSB      1U

#define ET_REL           1U
#define ET_EXEC          2U
#define ET_DYN           3U
#define EM_X86_64        62U

#define PT_LOAD          1U
#define PT_GNU_STACK     0x6474E551U
#define PF_X             0x1U

#define SHT_NULL         0U
#define SHT_SYMTAB       2U
#define SHT_STRTAB       3U
#define SHT_NOBITS       8U
#define SHT_DYNSYM       11U

#define SHF_WRITE        0x1ULL
#define SHF_ALLOC        0x2ULL
#define SHF_EXECINSTR    0x4ULL

#define SHN_UNDEF        0U
#define SHN_ABS          0xFFF1U

#define STT_NOTYPE       0U
#define STT_OBJECT       1U
#define STT_FUNC         2U
#define STT_SECTION      3U
#define STT_FILE         4U

typedef struct PACKED {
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
} elf64_ehdr_t;

typedef struct PACKED {
    uint32_t p_type;
    uint32_t p_flags;
    uint64_t p_offset;
    uint64_t p_vaddr;
    uint64_t p_paddr;
    uint64_t p_filesz;
    uint64_t p_memsz;
    uint64_t p_align;
} elf64_phdr_t;

typedef struct PACKED {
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
} elf64_shdr_t;

typedef struct PACKED {
    uint32_t st_name;
    uint8_t  st_info;
    uint8_t  st_other;
    uint16_t st_shndx;
    uint64_t st_value;
    uint64_t st_size;
} elf64_sym_t;

// ============================================================================
// Global Target Instance & Internal Helpers
// ============================================================================

EXTERN_C_BEGIN
re_target_t g_target;
EXTERN_C_END

static void copy_str_trunc(char *dst, size_t cap, const char *src) {
    if (!dst || cap == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t i = 0;
    while (i + 1 < cap && src[i] != '\0') {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
}

static void copy_elf_str_safe(char *dst, size_t dst_cap,
                              const char *strtab, size_t strtab_sz, uint32_t off) {
    if (!dst || dst_cap == 0) return;
    dst[0] = '\0';
    if (!strtab || off >= strtab_sz) return;
    size_t max_avail = strtab_sz - off;
    size_t i = 0;
    while (i + 1 < dst_cap && i < max_avail && strtab[off + i] != '\0') {
        dst[i] = strtab[off + i];
        i++;
    }
    dst[i] = '\0';
}

static bool range_overlaps_initrd(uint64_t addr, uint64_t len) {
    if (!g_boot_info.has_initrd || len == 0) return false;
    uint64_t end = addr + len;
    if (end < addr) return true;
    return (addr < g_boot_info.initrd_end && end > g_boot_info.initrd_start);
}

// Allowed direct-mapped virtual memory windows:
//   1) Dedicated 128 MiB Sandbox Arena: [NEXUS_SANDBOX_BASE, NEXUS_SANDBOX_EXT_LIMIT)
//   2) Classic non-PIE user window: [0x00400000, 0x00F00000), if free of Multiboot initrd
static bool is_safe_live_range(uint64_t addr, uint64_t len) {
    if (len == 0) return true;
    uint64_t end = addr + len;
    if (end < addr) return false;

    if (addr >= NEXUS_SANDBOX_BASE && end <= NEXUS_SANDBOX_EXT_LIMIT) {
        return true;
    }
    if (addr >= 0x00400000ULL && end <= 0x00F00000ULL && !range_overlaps_initrd(addr, len)) {
        return true;
    }
    return false;
}

static const elf64_shdr_t *get_elf_shdr(const uint8_t *raw, size_t raw_sz,
                                        const elf64_ehdr_t *eh, uint16_t idx) {
    if (!eh || idx >= eh->e_shnum || eh->e_shentsize < sizeof(elf64_shdr_t)) return NULL;
    uint64_t off = eh->e_shoff + (uint64_t)idx * (uint64_t)eh->e_shentsize;
    if (off > raw_sz || raw_sz - off < sizeof(elf64_shdr_t)) return NULL;
    return (const elf64_shdr_t *)(raw + off);
}

static const elf64_phdr_t *get_elf_phdr(const uint8_t *raw, size_t raw_sz,
                                        const elf64_ehdr_t *eh, uint16_t idx) {
    if (!eh || idx >= eh->e_phnum || eh->e_phentsize < sizeof(elf64_phdr_t)) return NULL;
    uint64_t off = eh->e_phoff + (uint64_t)idx * (uint64_t)eh->e_phentsize;
    if (off > raw_sz || raw_sz - off < sizeof(elf64_phdr_t)) return NULL;
    return (const elf64_phdr_t *)(raw + off);
}

static const re_segment_t *find_pt_load_for_vaddr(uint64_t vaddr) {
    for (int i = 0; i < g_target.segment_count; i++) {
        const re_segment_t *seg = &g_target.segments[i];
        if (seg->p_type == PT_LOAD && seg->memsz > 0) {
            if (vaddr >= seg->vaddr && vaddr < seg->vaddr + seg->memsz) {
                return seg;
            }
        }
    }
    return NULL;
}

static const re_section_t *find_alloc_section_for_vaddr(uint64_t vaddr) {
    for (int i = 0; i < g_target.section_count; i++) {
        const re_section_t *sec = &g_target.sections[i];
        if ((sec->sh_flags & SHF_ALLOC) && sec->size > 0) {
            if (vaddr >= sec->vaddr && vaddr < sec->vaddr + sec->size) {
                return sec;
            }
        }
    }
    return NULL;
}

static bool is_target_vaddr_accessible(uint64_t vaddr) {
    if (find_pt_load_for_vaddr(vaddr) != NULL) return true;
    if (g_target.segment_count == 0 && find_alloc_section_for_vaddr(vaddr) != NULL) return true;
    if (vaddr >= NEXUS_SANDBOX_BASE && vaddr < NEXUS_SANDBOX_EXT_LIMIT) {
        return true;
    }
    return false;
}

static bool symbol_better_priority(const re_symbol_t *a, const re_symbol_t *b) {
    if (a->vaddr != b->vaddr) return a->vaddr < b->vaddr;
    // Prefer STT_FUNC over STT_OBJECT / STT_NOTYPE at identical addresses
    int prio_a = (a->type == STT_FUNC) ? 0 : ((a->type == STT_OBJECT) ? 1 : 2);
    int prio_b = (b->type == STT_FUNC) ? 0 : ((b->type == STT_OBJECT) ? 1 : 2);
    return prio_a < prio_b;
}

static void sort_symbols_by_vaddr(void) {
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

static const tarfs_entry_t *resolve_tarfs_target(const char *tarfs_path) {
    if (!tarfs_path || !tarfs_path[0]) return NULL;

    const tarfs_entry_t *entry = tarfs_find(tarfs_path);
    if (entry) return entry;

    const char *stripped = tarfs_path;
    while (*stripped == '/') stripped++;
    if (stripped[0] == '.' && stripped[1] == '/') {
        stripped += 2;
        while (*stripped == '/') stripped++;
    }
    if (*stripped) {
        entry = tarfs_find(stripped);
        if (entry) return entry;
    }

    if (*stripped && kstrchr(stripped, '/') == NULL) {
        char candidate[96];
        ksnprintf(candidate, sizeof(candidate), "samples/%s", stripped);
        entry = tarfs_find(candidate);
        if (entry) return entry;
    }

    if (*stripped && kstrchr(stripped, '.') == NULL) {
        char candidate_exe[96];
        if (kstrchr(stripped, '/') == NULL) {
            ksnprintf(candidate_exe, sizeof(candidate_exe), "samples/%s.exe", stripped);
        } else {
            ksnprintf(candidate_exe, sizeof(candidate_exe), "%s.exe", stripped);
        }
        entry = tarfs_find(candidate_exe);
        if (entry) return entry;
    }
    return NULL;
}

// ============================================================================
// Public Target Lifecycle & ELF64 Analyzer API
// ============================================================================

EXTERN_C_BEGIN

void re_core_init(void) {
    kmemset(&g_target, 0, sizeof(g_target));
}

bool re_load_target(const char *tarfs_path) {
    const tarfs_entry_t *entry = resolve_tarfs_target(tarfs_path);
    if (!entry || !entry->data || entry->size < sizeof(elf64_ehdr_t)) {
        kprintf("[RE] Failed to locate valid target binary: %s\n", tarfs_path ? tarfs_path : "(null)");
        return false;
    }

    frida_dsl_clear_all();
    smc_disarm();

    // Dispatch Live-Dump-to-NEXUS snapshots (NXMD v1 or Linux ELF64 ET_CORE) directly to Minidump Bridge
    if (minidump_is_dump_buffer(entry->data, entry->size)) {
        proj_db_clear_for_new_target();
        return minidump_load_file(entry->name);
    }

    // Dispatch Windows x64 PE32+ (.exe / .dll) targets directly to the PE64 Loader
    if (pe64_detect_magic(entry->data, entry->size)) {
        proj_db_clear_for_new_target();
        return pe64_load_image(entry->name, entry->data, entry->size);
    }

    const elf64_ehdr_t *probe = (const elf64_ehdr_t *)entry->data;
    const bool valid_machine  = (probe->e_machine == NEXUS_EM_X86_64  ||
                                 probe->e_machine == NEXUS_EM_AARCH64 ||
                                 probe->e_machine == NEXUS_EM_RISCV);
    if (probe->e_ident[0] != ELF_MAGIC0 ||
        probe->e_ident[1] != ELF_MAGIC1 ||
        probe->e_ident[2] != ELF_MAGIC2 ||
        probe->e_ident[3] != ELF_MAGIC3 ||
        probe->e_ident[4] != ELFCLASS64 ||
        probe->e_ident[5] != ELFDATA2LSB ||
        !valid_machine) {
        kprintf("[RE] Unsupported binary format (expected 64-bit x86_64/ARM64/RISCV64 ELF64 or Win64 PE32+): %s\n",
                entry->name);
        return false;
    }

    // Release active software breakpoints, project DB bindings, and previous raw target allocation
    sandbox_clear_all_sw_bps();
    proj_db_clear_for_new_target();
    if (g_target.raw_data != NULL) {
        kfree(g_target.raw_data);
        g_target.raw_data = NULL;
    }
    kmemset(&g_target, 0, sizeof(g_target));

    uint8_t *raw_copy = (uint8_t *)kmalloc(entry->size);
    if (!raw_copy) {
        kprintf("[RE] Out of kernel heap allocating %llu bytes for %s\n",
                (unsigned long long)entry->size, entry->name);
        return false;
    }
    kmemcpy(raw_copy, entry->data, entry->size);

    // Clear 16 MiB sandbox target memory arena [NEXUS_SANDBOX_BASE, NEXUS_SANDBOX_BASE + 16 MiB)
    kmemset((void *)(uintptr_t)NEXUS_SANDBOX_BASE, 0, 0x01000000ULL);

    g_target.raw_data    = raw_copy;
    g_target.raw_size    = entry->size;
    copy_str_trunc(g_target.filepath, sizeof(g_target.filepath), entry->name);

    const elf64_ehdr_t *eh = (const elf64_ehdr_t *)raw_copy;
    g_target.is_elf64    = true;
    g_target.elf_type    = eh->e_type;
    g_target.elf_machine = eh->e_machine;
    g_target.is_pie      = (eh->e_type == ET_DYN);
    g_target.has_nx      = false;

    // Pass 1 over Program Headers: locate lowest PT_LOAD vaddr & inspect PT_GNU_STACK
    bool     has_pt_load   = false;
    uint64_t lowest_load_v = ~0ULL;
    for (uint16_t i = 0; i < eh->e_phnum; i++) {
        const elf64_phdr_t *ph = get_elf_phdr(raw_copy, entry->size, eh, i);
        if (!ph) break;
        if (ph->p_type == PT_LOAD && ph->p_memsz > 0) {
            if (!has_pt_load || ph->p_vaddr < lowest_load_v) {
                lowest_load_v = ph->p_vaddr;
                has_pt_load   = true;
            }
        } else if (ph->p_type == PT_GNU_STACK) {
            g_target.has_nx = ((ph->p_flags & PF_X) == 0);
        }
    }

    uint64_t load_bias = 0;
    if (eh->e_type == ET_DYN || eh->e_type == ET_REL || !has_pt_load || lowest_load_v < 0x00400000ULL) {
        load_bias = NEXUS_SANDBOX_BASE;
    }
    g_target.load_bias = load_bias;

    // Pass 2 over Program Headers: record segments & map PT_LOAD into safe virtual memory
    uint64_t min_vaddr = ~0ULL;
    uint64_t max_vaddr = 0;
    for (uint16_t i = 0; i < eh->e_phnum; i++) {
        const elf64_phdr_t *ph = get_elf_phdr(raw_copy, entry->size, eh, i);
        if (!ph) break;

        uint64_t seg_vaddr = (ph->p_type == PT_LOAD) ? (ph->p_vaddr + load_bias) : ph->p_vaddr;
        uint64_t copy_sz   = ph->p_filesz;
        if (copy_sz > ph->p_memsz) copy_sz = ph->p_memsz;
        if (ph->p_offset >= entry->size) {
            copy_sz = 0;
        } else if (copy_sz > entry->size - ph->p_offset) {
            copy_sz = entry->size - ph->p_offset;
        }

        if (g_target.segment_count < RE_MAX_SEGMENTS) {
            re_segment_t *dst_seg = &g_target.segments[g_target.segment_count++];
            dst_seg->p_type      = ph->p_type;
            dst_seg->p_flags     = ph->p_flags;
            dst_seg->file_offset = ph->p_offset;
            dst_seg->vaddr       = seg_vaddr;
            dst_seg->filesz      = copy_sz;
            dst_seg->memsz       = ph->p_memsz;
        }

        if (ph->p_type == PT_LOAD && ph->p_memsz > 0) {
            if (seg_vaddr < min_vaddr) min_vaddr = seg_vaddr;
            if (seg_vaddr + ph->p_memsz > max_vaddr) max_vaddr = seg_vaddr + ph->p_memsz;

            if (is_safe_live_range(seg_vaddr, ph->p_memsz)) {
                uint8_t *dest = (uint8_t *)(uintptr_t)seg_vaddr;
                if (copy_sz > 0) {
                    kmemcpy(dest, raw_copy + ph->p_offset, (size_t)copy_sz);
                }
                if (ph->p_memsz > copy_sz) {
                    kmemset(dest + copy_sz, 0, (size_t)(ph->p_memsz - copy_sz));
                }
            }
        }
    }

    // Parse Section Headers & per-section integer Shannon entropy
    const char *shstrtab    = NULL;
    size_t      shstrtab_sz = 0;
    if (eh->e_shstrndx < eh->e_shnum) {
        const elf64_shdr_t *shstr = get_elf_shdr(raw_copy, entry->size, eh, eh->e_shstrndx);
        if (shstr && shstr->sh_offset <= entry->size &&
            shstr->sh_size <= entry->size - shstr->sh_offset) {
            shstrtab    = (const char *)(raw_copy + shstr->sh_offset);
            shstrtab_sz = (size_t)shstr->sh_size;
        }
    }

    // Track per-ELF-shndx resolved virtual base (also supports ET_REL objects cleanly)
    uint64_t shndx_vaddr[64];
    kmemset(shndx_vaddr, 0, sizeof(shndx_vaddr));

    for (uint16_t i = 0; i < eh->e_shnum; i++) {
        const elf64_shdr_t *sh = get_elf_shdr(raw_copy, entry->size, eh, i);
        if (!sh) break;
        if (i == 0 && sh->sh_type == SHT_NULL && sh->sh_size == 0) continue;

        uint64_t sec_vaddr = 0;
        if (sh->sh_flags & SHF_ALLOC) {
            if (eh->e_type == ET_REL && !has_pt_load) {
                sec_vaddr = load_bias + sh->sh_offset;
                if (sec_vaddr < min_vaddr) min_vaddr = sec_vaddr;
                if (sec_vaddr + sh->sh_size > max_vaddr) max_vaddr = sec_vaddr + sh->sh_size;
            } else {
                sec_vaddr = sh->sh_addr + load_bias;
                if (!has_pt_load && sh->sh_size > 0) {
                    if (sec_vaddr < min_vaddr) min_vaddr = sec_vaddr;
                    if (sec_vaddr + sh->sh_size > max_vaddr) max_vaddr = sec_vaddr + sh->sh_size;
                }
            }
        } else {
            sec_vaddr = sh->sh_addr;
        }

        if (i < 64) {
            shndx_vaddr[i] = sec_vaddr;
        }

        if (g_target.section_count < RE_MAX_SECTIONS) {
            re_section_t *dst_sec = &g_target.sections[g_target.section_count++];
            copy_elf_str_safe(dst_sec->name, sizeof(dst_sec->name), shstrtab, shstrtab_sz, sh->sh_name);
            dst_sec->sh_type     = sh->sh_type;
            dst_sec->sh_flags    = sh->sh_flags;
            dst_sec->vaddr       = sec_vaddr;
            dst_sec->file_offset = sh->sh_offset;
            dst_sec->size        = sh->sh_size;

            if (sh->sh_type != SHT_NOBITS && sh->sh_size > 0 &&
                sh->sh_offset <= entry->size && sh->sh_size <= entry->size - sh->sh_offset) {
                dst_sec->entropy_hundredths =
                    re_calc_entropy_hundredths(raw_copy + sh->sh_offset, (size_t)sh->sh_size);
            } else {
                dst_sec->entropy_hundredths = 0;
            }
        }
    }

    if (min_vaddr == ~0ULL) {
        min_vaddr = load_bias;
        max_vaddr = load_bias + entry->size;
    }
    g_target.base_vaddr = min_vaddr;
    g_target.end_vaddr  = max_vaddr;

    if (eh->e_type == ET_REL && eh->e_entry == 0) {
        // Default entry for relocatable objects: start of first executable section
        g_target.entry_vaddr = min_vaddr;
        for (int i = 0; i < g_target.section_count; i++) {
            if (g_target.sections[i].sh_flags & SHF_EXECINSTR) {
                g_target.entry_vaddr = g_target.sections[i].vaddr;
                break;
            }
        }
    } else {
        g_target.entry_vaddr = eh->e_entry + load_bias;
    }

    // Parse Symbol Tables (SHT_SYMTAB = 2 and SHT_DYNSYM = 11)
    bool symtab_found = false;
    for (uint16_t i = 0; i < eh->e_shnum; i++) {
        const elf64_shdr_t *sh = get_elf_shdr(raw_copy, entry->size, eh, i);
        if (!sh) break;
        if (sh->sh_type != SHT_SYMTAB && sh->sh_type != SHT_DYNSYM) continue;
        if (sh->sh_type == SHT_SYMTAB && sh->sh_size > 0) {
            symtab_found = true;
        }
        if (sh->sh_offset > entry->size || sh->sh_size > entry->size - sh->sh_offset) continue;
        if (sh->sh_link >= eh->e_shnum) continue;

        const elf64_shdr_t *str_sh = get_elf_shdr(raw_copy, entry->size, eh, (uint16_t)sh->sh_link);
        if (!str_sh || str_sh->sh_offset > entry->size ||
            str_sh->sh_size > entry->size - str_sh->sh_offset) {
            continue;
        }

        const char *sym_strtab    = (const char *)(raw_copy + str_sh->sh_offset);
        size_t      sym_strtab_sz = (size_t)str_sh->sh_size;
        uint64_t    entsize       = (sh->sh_entsize >= sizeof(elf64_sym_t))
                                        ? sh->sh_entsize
                                        : (uint64_t)sizeof(elf64_sym_t);
        uint64_t    num_syms      = sh->sh_size / entsize;

        for (uint64_t k = 1; k < num_syms; k++) {
            if (g_target.symbol_count >= RE_MAX_SYMBOLS) break;

            const elf64_sym_t *esym =
                (const elf64_sym_t *)(raw_copy + sh->sh_offset + k * entsize);
            uint8_t st_type = esym->st_info & 0x0FU;
            uint8_t st_bind = (esym->st_info >> 4) & 0x0FU;

            if (st_type == STT_SECTION || st_type == STT_FILE) continue;
            if (esym->st_shndx == SHN_UNDEF && esym->st_value == 0) continue;

            char sym_name[48];
            copy_elf_str_safe(sym_name, sizeof(sym_name), sym_strtab, sym_strtab_sz, esym->st_name);
            if (sym_name[0] == '\0' || sym_name[0] == '$') continue;

            uint64_t sym_vaddr = esym->st_value;
            if (esym->st_shndx != SHN_UNDEF) {
                if (eh->e_type == ET_REL && esym->st_shndx < 64 && shndx_vaddr[esym->st_shndx] != 0) {
                    sym_vaddr = shndx_vaddr[esym->st_shndx] + esym->st_value;
                } else if (esym->st_shndx != SHN_ABS) {
                    sym_vaddr = esym->st_value + load_bias;
                }
            }
            if (sym_vaddr == 0) continue;

            // Deduplicate identical (vaddr, name) across .dynsym and .symtab
            bool dup = false;
            for (int s = 0; s < g_target.symbol_count; s++) {
                if (g_target.symbols[s].vaddr == sym_vaddr &&
                    kstrcmp(g_target.symbols[s].name, sym_name) == 0) {
                    if (g_target.symbols[s].size == 0 && esym->st_size > 0) {
                        g_target.symbols[s].size = esym->st_size;
                    }
                    dup = true;
                    break;
                }
            }
            if (dup) continue;

            re_symbol_t *dst_sym = &g_target.symbols[g_target.symbol_count++];
            copy_str_trunc(dst_sym->name, sizeof(dst_sym->name), sym_name);
            dst_sym->vaddr = sym_vaddr;
            dst_sym->size  = esym->st_size;
            dst_sym->type  = st_type;
            dst_sym->bind  = st_bind;
        }
    }

    sort_symbols_by_vaddr();
    g_target.is_stripped = !symtab_found;

    // Overall entropy + v8.0 Phdr-only SoFixer fallback + DWARF CFI unwind + 4-Core SMP Scale Index
    g_target.overall_entropy_hundredths = re_calc_entropy_hundredths(raw_copy, entry->size);
    g_target.loaded = true;

    scale_index_reset();
    sofix_populate_dynamic_fallback(nullptr);
    re_extract_strings(4);
    re_analyze_xrefs_and_functions();
    unwind_recover_all(nullptr);
    scale_build_smp_index(nullptr);
    sandbox_reset_target("");
    ui_set_cursor(g_target.entry_vaddr);
    plugin_run_analyzers();

    return true;
}

bool re_read_vmem(uint64_t vaddr, void *out_buf, size_t len) {
    if (!g_target.loaded || !out_buf) return false;
    if (len == 0) return true;

    uint8_t *dst = (uint8_t *)out_buf;
    for (size_t i = 0; i < len; i++) {
        uint64_t cur = vaddr + i;
        const re_segment_t *seg = find_pt_load_for_vaddr(cur);
        if (seg != NULL) {
            if (is_safe_live_range(seg->vaddr, seg->memsz)) {
                uint8_t b = *(const volatile uint8_t *)(uintptr_t)cur;
                if (b == 0xCCU) {
                    const sw_bp_t *bp = sandbox_find_sw_bp(cur);
                    if (bp && bp->active) {
                        b = bp->saved_byte;
                    }
                }
                dst[i] = b;
            } else {
                uint64_t off = cur - seg->vaddr;
                if (off < seg->filesz && seg->file_offset + off < g_target.raw_size) {
                    dst[i] = g_target.raw_data[seg->file_offset + off];
                } else {
                    dst[i] = 0;
                }
            }
            continue;
        }

        if (g_target.segment_count == 0) {
            const re_section_t *sec = find_alloc_section_for_vaddr(cur);
            if (sec != NULL) {
                uint64_t off = cur - sec->vaddr;
                if (sec->sh_type != SHT_NOBITS && sec->file_offset + off < g_target.raw_size) {
                    dst[i] = g_target.raw_data[sec->file_offset + off];
                } else {
                    dst[i] = 0;
                }
                continue;
            }
        }

        if (cur >= NEXUS_SANDBOX_BASE && cur < NEXUS_SANDBOX_EXT_LIMIT) {
            uint8_t b = *(const volatile uint8_t *)(uintptr_t)cur;
            if (b == 0xCCU) {
                const sw_bp_t *bp = sandbox_find_sw_bp(cur);
                if (bp && bp->active) {
                    b = bp->saved_byte;
                }
            }
            dst[i] = b;
            continue;
        }

        return false;
    }
    return true;
}

bool re_write_vmem(uint64_t vaddr, const void *buf, size_t len) {
    if (!g_target.loaded || !buf) return false;
    if (len == 0) return true;
    if (vaddr + len < vaddr) return false;

    for (size_t i = 0; i < len; i++) {
        if (!is_target_vaddr_accessible(vaddr + i)) {
            return false;
        }
    }

    const uint8_t *src = (const uint8_t *)buf;
    for (size_t i = 0; i < len; i++) {
        uint64_t cur   = vaddr + i;
        uint8_t  new_b = src[i];

        // Determine current clean byte prior to applying this write
        uint8_t cur_b = 0;
        re_read_vmem(cur, &cur_b, 1);

        // Update or insert patch record (only for file/image-backed addresses or existing patches)
        const re_segment_t *seg = find_pt_load_for_vaddr(cur);
        const re_section_t *sec = (g_target.segment_count == 0) ? find_alloc_section_for_vaddr(cur) : NULL;
        size_t pe_file_off = 0;
        const bool has_pe_off = g_target.is_pe64 && pe64_vaddr_to_file_offset(cur, &pe_file_off);
        const bool is_image_addr = g_target.is_pe64
                                       ? (has_pe_off ||
                                          (cur >= g_target.base_vaddr && cur < g_target.end_vaddr && seg != NULL))
                                       : ((seg != NULL) || (sec != NULL));

        if (is_image_addr) {
            int existing_idx = -1;
            for (int p = 0; p < g_target.patch_count; p++) {
                if (g_target.patches[p].vaddr == cur) {
                    existing_idx = p;
                    break;
                }
            }

            if (existing_idx >= 0) {
                if (g_target.patches[existing_idx].orig_byte == new_b) {
                    // Restored back to original unpatched byte: remove from patch list
                    for (int k = existing_idx; k + 1 < g_target.patch_count; k++) {
                        g_target.patches[k] = g_target.patches[k + 1];
                    }
                    g_target.patch_count--;
                } else {
                    g_target.patches[existing_idx].new_byte = new_b;
                }
            } else if (cur_b != new_b && g_target.patch_count < RE_MAX_PATCHES) {
                re_patch_t *pt = &g_target.patches[g_target.patch_count++];
                pt->vaddr      = cur;
                pt->orig_byte  = cur_b;
                pt->new_byte   = new_b;
            }
        }

        // 1) Update backing file offset inside g_target.raw_data
        if (g_target.is_pe64) {
            if (has_pe_off && pe_file_off < g_target.raw_size) {
                g_target.raw_data[pe_file_off] = new_b;
            }
        } else if (seg != NULL) {
            uint64_t off = cur - seg->vaddr;
            if (off < seg->filesz && seg->file_offset + off < g_target.raw_size) {
                g_target.raw_data[seg->file_offset + off] = new_b;
            }
        } else if (sec != NULL && sec->sh_type != SHT_NOBITS) {
            uint64_t off = cur - sec->vaddr;
            if (sec->file_offset + off < g_target.raw_size) {
                g_target.raw_data[sec->file_offset + off] = new_b;
            }
        }

        // 2) Update live mapped virtual memory (preserving active software breakpoints if any)
        bool write_live = false;
        if (seg != NULL && is_safe_live_range(seg->vaddr, seg->memsz)) {
            write_live = true;
        } else if (cur >= NEXUS_SANDBOX_BASE && cur < NEXUS_SANDBOX_EXT_LIMIT) {
            write_live = true;
        }

        if (write_live) {
            const sw_bp_t *bp = sandbox_find_sw_bp(cur);
            if (bp && bp->active) {
                sandbox_clear_sw_bp(cur);
                *(volatile uint8_t *)(uintptr_t)cur = new_b;
                sandbox_set_sw_bp(cur);
            } else {
                *(volatile uint8_t *)(uintptr_t)cur = new_b;
            }
        }
    }

    scale_decomp_cache_invalidate();
    return true;
}

bool re_is_byte_patched(uint64_t vaddr, uint8_t *out_orig) {
    if (!g_target.loaded) return false;
    for (int i = 0; i < g_target.patch_count; i++) {
        if (g_target.patches[i].vaddr == vaddr &&
            g_target.patches[i].orig_byte != g_target.patches[i].new_byte) {
            if (out_orig) {
                *out_orig = g_target.patches[i].orig_byte;
            }
            return true;
        }
    }
    return false;
}

bool re_save_patched_target(const char *dest_tarfs_path) {
    if (!g_target.loaded || !g_target.raw_data || g_target.raw_size == 0) return false;
    const char *path = (dest_tarfs_path && dest_tarfs_path[0]) ? dest_tarfs_path : g_target.filepath;
    while (*path == '/') path++;
    if (path[0] == '.' && path[1] == '/') {
        path += 2;
        while (*path == '/') path++;
    }
    if (!path[0]) return false;
    return tarfs_write_file(path, g_target.raw_data, g_target.raw_size);
}

const re_section_t *re_section_for_vaddr(uint64_t vaddr) {
    if (!g_target.loaded) return NULL;
    for (int i = 0; i < g_target.section_count; i++) {
        const re_section_t *sec = &g_target.sections[i];
        if ((sec->sh_flags & SHF_ALLOC) && sec->size > 0) {
            if (vaddr >= sec->vaddr && vaddr < sec->vaddr + sec->size) {
                return sec;
            }
        }
    }
    return NULL;
}

bool re_symbol_at(uint64_t vaddr, char *out_name, size_t max_len, uint64_t *out_delta) {
    if (!g_target.loaded) return false;

    // 1) Check exact symbol match first (preserves interactive user renames in g_target.symbols)
    for (int i = 0; i < g_target.symbol_count; i++) {
        if (g_target.symbols[i].vaddr == vaddr) {
            if (out_name && max_len > 0) {
                copy_str_trunc(out_name, max_len, g_target.symbols[i].name);
            }
            if (out_delta) *out_delta = 0;
            return true;
        }
        if (g_target.symbols[i].vaddr > vaddr) break;
    }

    // 2) If exact match only was requested (out_delta == NULL), check g_target.functions + O(log N) scale_index!
    if (out_delta == NULL) {
        for (int i = 0; i < g_target.function_count; i++) {
            if (g_target.functions[i].start_addr == vaddr) {
                if (out_name && max_len > 0) {
                    copy_str_trunc(out_name, max_len, g_target.functions[i].name);
                }
                return true;
            }
        }
        return scale_symbol_at_ologn(vaddr, out_name, max_len, nullptr);
    }

    // 3) Nearest preceding ELF symbol within symbol bounds in same section
    const re_section_t *target_sec = re_section_for_vaddr(vaddr);
    int best_idx = -1;
    for (int i = 0; i < g_target.symbol_count; i++) {
        if (g_target.symbols[i].vaddr < vaddr) {
            best_idx = i;
        } else {
            break;
        }
    }

    // If scale_index holds more functions/symbols than legacy g_target caps (e.g. 1,062 stripped funcs!),
    // check whether scale_symbol_at_ologn resolves a closer or exact function interval first!
    if (scale_function_count() > (uint32_t)g_target.function_count ||
        scale_symbol_count() > (uint32_t)g_target.symbol_count) {
        uint64_t scale_delta = ~0ULL;
        char     scale_name[56];
        scale_name[0] = '\0';
        if (scale_symbol_at_ologn(vaddr, scale_name, sizeof(scale_name), &scale_delta)) {
            bool use_scale = true;
            if (best_idx >= 0) {
                uint64_t legacy_delta = vaddr - g_target.symbols[best_idx].vaddr;
                if (legacy_delta <= scale_delta &&
                    (g_target.symbols[best_idx].size == 0 || legacy_delta < g_target.symbols[best_idx].size)) {
                    use_scale = false;
                }
            }
            if (use_scale) {
                if (out_name && max_len > 0) {
                    copy_str_trunc(out_name, max_len, scale_name);
                }
                *out_delta = scale_delta;
                return true;
            }
        }
    }

    if (best_idx >= 0) {
        uint64_t best_v = g_target.symbols[best_idx].vaddr;
        while (best_idx > 0 && g_target.symbols[best_idx - 1].vaddr == best_v) {
            best_idx--;
        }
        const re_symbol_t *sym = &g_target.symbols[best_idx];
        uint64_t delta = vaddr - sym->vaddr;
        bool same_sec = (target_sec == NULL) || (re_section_for_vaddr(sym->vaddr) == target_sec);
        bool in_range = (sym->size > 0) ? (delta < sym->size) : (delta < 0x1000ULL);
        if (same_sec && in_range) {
            if (out_name && max_len > 0) {
                copy_str_trunc(out_name, max_len, sym->name);
            }
            *out_delta = delta;
            return true;
        }
    }

    // 4) Fallback to discovered functions + O(log N) 32K Enterprise Scale Index!
    for (int i = 0; i < g_target.function_count; i++) {
        const re_function_t *fn = &g_target.functions[i];
        if (vaddr >= fn->start_addr && vaddr < fn->end_addr) {
            if (out_name && max_len > 0) {
                copy_str_trunc(out_name, max_len, fn->name);
            }
            *out_delta = vaddr - fn->start_addr;
            return true;
        }
    }

    return scale_symbol_at_ologn(vaddr, out_name, max_len, out_delta);
}

bool re_find_symbol(const char *name, uint64_t *out_vaddr) {
    if (!g_target.loaded || !name || !name[0]) return false;

    for (int i = 0; i < g_target.symbol_count; i++) {
        if (kstrcmp(g_target.symbols[i].name, name) == 0) {
            if (out_vaddr) *out_vaddr = g_target.symbols[i].vaddr;
            return true;
        }
    }
    for (int i = 0; i < g_target.function_count; i++) {
        if (kstrcmp(g_target.functions[i].name, name) == 0) {
            if (out_vaddr) *out_vaddr = g_target.functions[i].start_addr;
            return true;
        }
    }
    // v8.0 Enterprise O(1) 131,072-slot FNV-1a Open-Addressing Hash Lookup (65,536 symbols & @plt stubs)
    if (scale_find_symbol_o1(name, out_vaddr, nullptr)) {
        return true;
    }
    for (int i = 0; i < g_target.bookmark_count; i++) {
        if (kstrcmp(g_target.bookmarks[i].label, name) == 0) {
            if (out_vaddr) *out_vaddr = g_target.bookmarks[i].vaddr;
            return true;
        }
    }
    if (kstrcmp(name, "_start") == 0 || kstrcmp(name, "entry") == 0 ||
        (g_target.is_pe64 && kstrcmp(name, "WinMainCRTStartup") == 0)) {
        if (out_vaddr) *out_vaddr = g_target.entry_vaddr;
        return true;
    }
    return false;
}

void re_add_comment(uint64_t vaddr, const char *text) {
    if (!text) return;
    for (int i = 0; i < g_target.comment_count; i++) {
        if (g_target.comments[i].vaddr == vaddr) {
            copy_str_trunc(g_target.comments[i].text, sizeof(g_target.comments[i].text), text);
            return;
        }
    }
    if (g_target.comment_count < RE_MAX_COMMENTS) {
        re_comment_t *c = &g_target.comments[g_target.comment_count++];
        c->vaddr = vaddr;
        copy_str_trunc(c->text, sizeof(c->text), text);
    }
}

const char *re_get_comment(uint64_t vaddr) {
    for (int i = 0; i < g_target.comment_count; i++) {
        if (g_target.comments[i].vaddr == vaddr) {
            return g_target.comments[i].text;
        }
    }
    return NULL;
}

void re_add_bookmark(uint64_t vaddr, const char *label) {
    const char *lbl = (label && label[0]) ? label : "bookmark";
    for (int i = 0; i < g_target.bookmark_count; i++) {
        if (g_target.bookmarks[i].vaddr == vaddr) {
            copy_str_trunc(g_target.bookmarks[i].label, sizeof(g_target.bookmarks[i].label), lbl);
            return;
        }
    }
    if (g_target.bookmark_count < RE_MAX_BOOKMARKS) {
        re_bookmark_t *bm = &g_target.bookmarks[g_target.bookmark_count++];
        bm->vaddr = vaddr;
        copy_str_trunc(bm->label, sizeof(bm->label), lbl);
    }
}

EXTERN_C_END
