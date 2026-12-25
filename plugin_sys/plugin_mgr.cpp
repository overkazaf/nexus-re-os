#include "../include/plugin_mgr.h"
#include "../include/re_core.h"
#include "../include/sandbox.h"
#include "../include/memory.h"
#include "../include/tarfs.h"
#include "../include/drivers.h"
#include "../include/klibc.h"
#include "../include/ui_shell.h"
#include "../include/arch_x86_64.h"

static_assert(sizeof(cpu_context_t) == sizeof(nexus_regs_t),
              "cpu_context_t and nexus_regs_t must match layout identically");

namespace {

// ============================================================================
// Minimal Freestanding ELF64 Definitions (x86_64 ET_REL Dynamic Linker)
// ============================================================================

constexpr uint8_t  ELFMAG0_VAL      = 0x7FU;
constexpr uint8_t  ELFCLASS64_VAL   = 2U;
constexpr uint8_t  ELFDATA2LSB_VAL  = 1U;
constexpr uint16_t ET_REL_VAL       = 1U;
constexpr uint16_t EM_X86_64_VAL    = 62U;

constexpr uint32_t SHT_NULL_VAL       = 0U;
constexpr uint32_t SHT_PROGBITS_VAL   = 1U;
constexpr uint32_t SHT_SYMTAB_VAL     = 2U;
constexpr uint32_t SHT_STRTAB_VAL     = 3U;
constexpr uint32_t SHT_RELA_VAL       = 4U;
constexpr uint32_t SHT_NOBITS_VAL     = 8U;
constexpr uint32_t SHT_INIT_ARRAY_VAL = 14U;

constexpr uint64_t SHF_WRITE_VAL      = 0x1ULL;
constexpr uint64_t SHF_ALLOC_VAL      = 0x2ULL;
constexpr uint64_t SHF_EXECINSTR_VAL  = 0x4ULL;

constexpr uint16_t SHN_UNDEF_VAL      = 0U;
constexpr uint16_t SHN_ABS_VAL        = 0xFFF1U;
constexpr uint16_t SHN_COMMON_VAL     = 0xFFF2U;

constexpr uint8_t  STB_WEAK_VAL       = 2U;

constexpr uint32_t R_X86_64_NONE_VAL  = 0U;
constexpr uint32_t R_X86_64_64_VAL    = 1U;
constexpr uint32_t R_X86_64_PC32_VAL  = 2U;
constexpr uint32_t R_X86_64_PLT32_VAL = 4U;
constexpr uint32_t R_X86_64_32_VAL    = 10U;
constexpr uint32_t R_X86_64_32S_VAL   = 11U;

struct elf64_ehdr_t {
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

struct elf64_shdr_t {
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

struct elf64_sym_t {
    uint32_t st_name;
    uint8_t  st_info;
    uint8_t  st_other;
    uint16_t st_shndx;
    uint64_t st_value;
    uint64_t st_size;
};

struct elf64_rela_t {
    uint64_t r_offset;
    uint64_t r_info;
    int64_t  r_addend;
};

// ============================================================================
// Plugin Subsystem Registries
// ============================================================================

struct plugin_analyzer_entry_t {
    bool             active;
    int              plugin_id;
    char             pass_name[32];
    nexus_analyze_fn fn;
};

struct plugin_trap_entry_t {
    bool               active;
    int                plugin_id;
    char               hook_name[32];
    nexus_trap_hook_fn fn;
};

loaded_plugin_t         g_plugins[MAX_LOADED_PLUGINS];
plugin_cmd_entry_t      g_plugin_cmds[MAX_PLUGIN_COMMANDS];
plugin_analyzer_entry_t g_plugin_analyzers[MAX_PLUGIN_ANALYZERS];
plugin_trap_entry_t     g_plugin_traps[MAX_PLUGIN_TRAPS];
int                     g_next_plugin_id = 1;

void copy_cstr_bounded(char *dst, size_t cap, const char *src) {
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

uint64_t align_up_u64(uint64_t val, uint64_t align) {
    if (align < 16ULL) align = 16ULL;
    // Normalize non-power-of-two sh_addralign values defensively
    if ((align & (align - 1ULL)) != 0ULL) {
        uint64_t p = 16ULL;
        while (p < align && p < (1ULL << 20)) {
            p <<= 1;
        }
        align = p;
    }
    return (val + align - 1ULL) & ~(align - 1ULL);
}

bool range_within(uint64_t offset, uint64_t size, size_t limit) {
    if (offset > (uint64_t)limit) return false;
    if (size > (uint64_t)limit - offset) return false;
    return true;
}

void purge_plugin_registrations(int plugin_id) {
    // Remove and compact commands
    int cmd_write = 0;
    for (int i = 0; i < MAX_PLUGIN_COMMANDS; i++) {
        if (g_plugin_cmds[i].active && g_plugin_cmds[i].plugin_id != plugin_id) {
            if (cmd_write != i) {
                kmemcpy(&g_plugin_cmds[cmd_write], &g_plugin_cmds[i], sizeof(plugin_cmd_entry_t));
            }
            cmd_write++;
        }
    }
    for (int i = cmd_write; i < MAX_PLUGIN_COMMANDS; i++) {
        kmemset(&g_plugin_cmds[i], 0, sizeof(plugin_cmd_entry_t));
    }

    // Remove and compact analyzers
    int ana_write = 0;
    for (int i = 0; i < MAX_PLUGIN_ANALYZERS; i++) {
        if (g_plugin_analyzers[i].active && g_plugin_analyzers[i].plugin_id != plugin_id) {
            if (ana_write != i) {
                kmemcpy(&g_plugin_analyzers[ana_write], &g_plugin_analyzers[i], sizeof(plugin_analyzer_entry_t));
            }
            ana_write++;
        }
    }
    for (int i = ana_write; i < MAX_PLUGIN_ANALYZERS; i++) {
        kmemset(&g_plugin_analyzers[i], 0, sizeof(plugin_analyzer_entry_t));
    }

    // Remove and compact trap hooks
    int trap_write = 0;
    for (int i = 0; i < MAX_PLUGIN_TRAPS; i++) {
        if (g_plugin_traps[i].active && g_plugin_traps[i].plugin_id != plugin_id) {
            if (trap_write != i) {
                kmemcpy(&g_plugin_traps[trap_write], &g_plugin_traps[i], sizeof(plugin_trap_entry_t));
            }
            trap_write++;
        }
    }
    for (int i = trap_write; i < MAX_PLUGIN_TRAPS; i++) {
        kmemset(&g_plugin_traps[i], 0, sizeof(plugin_trap_entry_t));
    }
}

bool plugin_id_exists(int plugin_id) {
    if (plugin_id <= 0) return false;
    for (int i = 0; i < MAX_LOADED_PLUGINS; i++) {
        if (g_plugins[i].active && g_plugins[i].id == plugin_id) {
            return true;
        }
    }
    return false;
}

// ============================================================================
// Exported Kernel Symbol Table for Undefined Plugin References
// ============================================================================

struct kernel_export_sym_t {
    const char *name;
    uint64_t    addr;
};

bool lookup_kernel_symbol(const char *sym_name, uint64_t *out_addr) {
    if (!sym_name || sym_name[0] == '\0') return false;

    const kernel_export_sym_t exports[] = {
        // Standard libc intrinsics GCC -O2 may emit implicitly
        { "memcpy",         (uint64_t)(uintptr_t)&kmemcpy },
        { "memmove",        (uint64_t)(uintptr_t)&kmemmove },
        { "memset",         (uint64_t)(uintptr_t)&kmemset },
        { "memcmp",         (uint64_t)(uintptr_t)&kmemcmp },
        { "strlen",         (uint64_t)(uintptr_t)&kstrlen },
        { "strcpy",         (uint64_t)(uintptr_t)&kstrcpy },
        { "strncpy",        (uint64_t)(uintptr_t)&kstrncpy },
        { "strcat",         (uint64_t)(uintptr_t)&kstrcat },
        { "strncat",        (uint64_t)(uintptr_t)&kstrncat },
        { "strcmp",         (uint64_t)(uintptr_t)&kstrcmp },
        { "strncmp",        (uint64_t)(uintptr_t)&kstrncmp },
        { "strcasecmp",     (uint64_t)(uintptr_t)&kstrcasecmp },
        { "strchr",         (uint64_t)(uintptr_t)&kstrchr },
        { "strrchr",        (uint64_t)(uintptr_t)&kstrrchr },
        { "strstr",         (uint64_t)(uintptr_t)&kstrstr },
        { "snprintf",       (uint64_t)(uintptr_t)&ksnprintf },

        // Kernel klibc & subsystem exports
        { "kmemcpy",        (uint64_t)(uintptr_t)&kmemcpy },
        { "kmemmove",       (uint64_t)(uintptr_t)&kmemmove },
        { "kmemset",        (uint64_t)(uintptr_t)&kmemset },
        { "kmemcmp",        (uint64_t)(uintptr_t)&kmemcmp },
        { "kstrlen",        (uint64_t)(uintptr_t)&kstrlen },
        { "kstrcpy",        (uint64_t)(uintptr_t)&kstrcpy },
        { "kstrncpy",       (uint64_t)(uintptr_t)&kstrncpy },
        { "kstrcat",        (uint64_t)(uintptr_t)&kstrcat },
        { "kstrncat",       (uint64_t)(uintptr_t)&kstrncat },
        { "kstrcmp",        (uint64_t)(uintptr_t)&kstrcmp },
        { "kstrncmp",       (uint64_t)(uintptr_t)&kstrncmp },
        { "kstrcasecmp",    (uint64_t)(uintptr_t)&kstrcasecmp },
        { "kstrchr",        (uint64_t)(uintptr_t)&kstrchr },
        { "kstrrchr",       (uint64_t)(uintptr_t)&kstrrchr },
        { "kstrstr",        (uint64_t)(uintptr_t)&kstrstr },
        { "kstrtoull",      (uint64_t)(uintptr_t)&kstrtoull },
        { "kstrtoll",       (uint64_t)(uintptr_t)&kstrtoll },
        { "ksnprintf",      (uint64_t)(uintptr_t)&ksnprintf },
        { "kvsnprintf",     (uint64_t)(uintptr_t)&kvsnprintf },
        { "kprintf",        (uint64_t)(uintptr_t)&kprintf },
        { "kprintf_color",  (uint64_t)(uintptr_t)&kprintf_color },
        { "kcrc32",         (uint64_t)(uintptr_t)&kcrc32 },
        { "kmalloc",        (uint64_t)(uintptr_t)&kmalloc },
        { "kzalloc",        (uint64_t)(uintptr_t)&kzalloc },
        { "kfree",          (uint64_t)(uintptr_t)&kfree },
        { "ui_notify",      (uint64_t)(uintptr_t)&ui_notify }
    };

    constexpr size_t count = sizeof(exports) / sizeof(exports[0]);
    for (size_t i = 0; i < count; i++) {
        if (kstrcmp(sym_name, exports[i].name) == 0) {
            *out_addr = exports[i].addr;
            return true;
        }
    }
    return false;
}

// ============================================================================
// nexus_api_t Callback Bridges
// ============================================================================

bool api_has_target(void) {
    return g_target.loaded;
}

const char *api_target_name(void) {
    return g_target.loaded ? g_target.filepath : "";
}

uint64_t api_target_entry(void) {
    return g_target.loaded ? g_target.entry_vaddr : 0ULL;
}

uint64_t api_target_base(void) {
    return g_target.loaded ? g_target.base_vaddr : 0ULL;
}

size_t api_target_size(void) {
    if (!g_target.loaded) return 0;
    if (g_target.end_vaddr > g_target.base_vaddr) {
        return (size_t)(g_target.end_vaddr - g_target.base_vaddr);
    }
    return g_target.raw_size;
}

int api_section_count(void) {
    return g_target.loaded ? g_target.section_count : 0;
}

bool api_section_get(int index, nexus_section_info_t *out_sec) {
    if (!g_target.loaded || !out_sec) return false;
    if (index < 0 || index >= g_target.section_count) return false;

    const re_section_t *s = &g_target.sections[index];
    kmemset(out_sec, 0, sizeof(nexus_section_info_t));
    copy_cstr_bounded(out_sec->name, sizeof(out_sec->name), s->name);
    out_sec->vaddr  = s->vaddr;
    out_sec->offset = s->file_offset;
    out_sec->size   = s->size;

    uint32_t fl = 0;
    if (s->sh_flags & SHF_WRITE_VAL)     fl |= 0x1U;
    if (s->sh_flags & SHF_ALLOC_VAL)     fl |= 0x2U;
    if (s->sh_flags & SHF_EXECINSTR_VAL) fl |= 0x4U;
    out_sec->flags              = fl;
    out_sec->reserved_pad       = 0;
    out_sec->entropy_hundredths = s->entropy_hundredths;
    return true;
}

bool api_set_hw_bp(int slot, uint64_t vaddr, int type, int len) {
    if (slot < 0 || slot > 3) return false;
    if (type < 0 || type > 3) return false;

    hw_bp_len_t hw_len = HW_BP_LEN_1;
    if (len == 0)      hw_len = HW_BP_LEN_1;
    else if (len == 1) hw_len = HW_BP_LEN_2;
    else if (len == 2) hw_len = HW_BP_LEN_8;
    else if (len == 3) hw_len = HW_BP_LEN_4;
    else if (len == 4) hw_len = HW_BP_LEN_4;
    else if (len == 8) hw_len = HW_BP_LEN_8;
    else return false;

    return hw_debug_set_slot(slot, vaddr, (hw_bp_type_t)type, hw_len);
}

bool api_register_cmd(int plugin_id, const char *cmd, const char *usage, const char *help, nexus_cmd_fn fn) {
    if (!plugin_id_exists(plugin_id) || !cmd || cmd[0] == '\0' || !fn) {
        return false;
    }
    for (int i = 0; i < MAX_PLUGIN_COMMANDS; i++) {
        if (g_plugin_cmds[i].active && kstrcmp(g_plugin_cmds[i].cmd, cmd) == 0) {
            return false;
        }
    }
    for (int i = 0; i < MAX_PLUGIN_COMMANDS; i++) {
        if (!g_plugin_cmds[i].active) {
            g_plugin_cmds[i].active    = true;
            g_plugin_cmds[i].plugin_id = plugin_id;
            copy_cstr_bounded(g_plugin_cmds[i].cmd, sizeof(g_plugin_cmds[i].cmd), cmd);
            copy_cstr_bounded(g_plugin_cmds[i].usage, sizeof(g_plugin_cmds[i].usage), usage ? usage : cmd);
            copy_cstr_bounded(g_plugin_cmds[i].help, sizeof(g_plugin_cmds[i].help), help ? help : "");
            g_plugin_cmds[i].fn = fn;
            return true;
        }
    }
    return false;
}

bool api_register_analyzer(int plugin_id, const char *pass_name, nexus_analyze_fn fn) {
    if (!plugin_id_exists(plugin_id) || !fn) {
        return false;
    }
    for (int i = 0; i < MAX_PLUGIN_ANALYZERS; i++) {
        if (!g_plugin_analyzers[i].active) {
            g_plugin_analyzers[i].active    = true;
            g_plugin_analyzers[i].plugin_id = plugin_id;
            copy_cstr_bounded(g_plugin_analyzers[i].pass_name,
                              sizeof(g_plugin_analyzers[i].pass_name),
                              pass_name ? pass_name : "analyzer");
            g_plugin_analyzers[i].fn = fn;
            return true;
        }
    }
    return false;
}

bool api_register_trap_hook(int plugin_id, const char *hook_name, nexus_trap_hook_fn fn) {
    if (!plugin_id_exists(plugin_id) || !fn) {
        return false;
    }
    for (int i = 0; i < MAX_PLUGIN_TRAPS; i++) {
        if (!g_plugin_traps[i].active) {
            g_plugin_traps[i].active    = true;
            g_plugin_traps[i].plugin_id = plugin_id;
            copy_cstr_bounded(g_plugin_traps[i].hook_name,
                              sizeof(g_plugin_traps[i].hook_name),
                              hook_name ? hook_name : "trap_hook");
            g_plugin_traps[i].fn = fn;
            return true;
        }
    }
    return false;
}

const uint8_t *api_raw_image(size_t *out_size) {
    if (!g_target.loaded || !g_target.raw_data) {
        if (out_size) *out_size = 0;
        return nullptr;
    }
    if (out_size) *out_size = g_target.raw_size;
    return g_target.raw_data;
}

bool api_sandbox_reset(const char *arg_or_stdin) {
    return sandbox_reset_target(arg_or_stdin ? arg_or_stdin : "");
}

bool api_sandbox_get_regs(nexus_regs_t *out_regs) {
    if (!out_regs) return false;
    kmemcpy(out_regs, &g_sandbox.regs, sizeof(nexus_regs_t));
    return true;
}

int api_sandbox_state(void) {
    return (int)g_sandbox.state;
}

int api_sandbox_exit_code(void) {
    return g_sandbox.exit_code;
}

const char *api_sandbox_stdout(size_t *out_len) {
    if (out_len) *out_len = g_sandbox.stdout_len;
    return g_sandbox.stdout_buf;
}

const nexus_api_t g_plugin_api = {
    NEXUS_PLUGIN_ABI_VERSION,
    &kprintf,
    &kprintf_color,
    &ui_notify,
    &kmalloc,
    &kfree,
    &api_has_target,
    &api_target_name,
    &api_target_entry,
    &api_target_base,
    &api_target_size,
    &re_read_vmem,
    &re_write_vmem,
    &re_disasm_one,
    &re_symbol_at,
    &re_find_symbol,
    &api_section_count,
    &api_section_get,
    &re_add_comment,
    &re_add_bookmark,
    &sandbox_set_sw_bp,
    &sandbox_clear_sw_bp,
    &api_set_hw_bp,
    &hw_debug_clear_slot,
    &api_register_cmd,
    &api_register_analyzer,
    &api_register_trap_hook,
    &api_raw_image,
    &api_sandbox_reset,
    &sandbox_step_n,
    &sandbox_continue,
    &api_sandbox_get_regs,
    &api_sandbox_state,
    &api_sandbox_exit_code,
    &api_sandbox_stdout
};

// ============================================================================
// Core Bare-Metal ELF64 ET_REL Dynamic Linker Implementation
// ============================================================================

const char *safe_strtab_get(const char *strtab, size_t strtab_size, uint32_t offset) {
    if (!strtab || (size_t)offset >= strtab_size) return nullptr;
    size_t i = (size_t)offset;
    while (i < strtab_size) {
        if (strtab[i] == '\0') {
            return strtab + offset;
        }
        i++;
    }
    return nullptr;
}

bool plugin_load_internal(const char *source_label, const void *elf_bytes, size_t elf_size, bool replace_existing) {
    const char *label = (source_label && source_label[0]) ? source_label : "<memory>";
    if (!elf_bytes || elf_size < sizeof(elf64_ehdr_t)) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m", "[PLUGIN] '%s': buffer too small for ELF64 header\n", label);
        return false;
    }

    const uint8_t *raw = static_cast<const uint8_t *>(elf_bytes);
    const elf64_ehdr_t *ehdr = reinterpret_cast<const elf64_ehdr_t *>(raw);

    // 1. Validate ELF64 ET_REL x86_64 header
    if (ehdr->e_ident[0] != ELFMAG0_VAL ||
        ehdr->e_ident[1] != 'E' ||
        ehdr->e_ident[2] != 'L' ||
        ehdr->e_ident[3] != 'F' ||
        ehdr->e_ident[4] != ELFCLASS64_VAL ||
        ehdr->e_ident[5] != ELFDATA2LSB_VAL) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m", "[PLUGIN] '%s': invalid ELF64 little-endian magic\n", label);
        return false;
    }

    if (ehdr->e_type != ET_REL_VAL || ehdr->e_machine != EM_X86_64_VAL) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[PLUGIN] '%s': expected ET_REL (1) / EM_X86_64 (62), got type=%u machine=%u\n",
                      label, (unsigned)ehdr->e_type, (unsigned)ehdr->e_machine);
        return false;
    }

    if (ehdr->e_shnum == 0 || ehdr->e_shnum > 512 ||
        ehdr->e_shentsize != sizeof(elf64_shdr_t) ||
        !range_within(ehdr->e_shoff, (uint64_t)ehdr->e_shnum * sizeof(elf64_shdr_t), elf_size)) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m", "[PLUGIN] '%s': corrupted section header table\n", label);
        return false;
    }

    const uint16_t shnum = ehdr->e_shnum;
    const elf64_shdr_t *shdrs = reinterpret_cast<const elf64_shdr_t *>(raw + ehdr->e_shoff);

    if (ehdr->e_shstrndx >= shnum || shdrs[ehdr->e_shstrndx].sh_type != SHT_STRTAB_VAL ||
        !range_within(shdrs[ehdr->e_shstrndx].sh_offset, shdrs[ehdr->e_shstrndx].sh_size, elf_size)) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m", "[PLUGIN] '%s': invalid section header string table\n", label);
        return false;
    }
    const char  *shstrtab      = reinterpret_cast<const char *>(raw + shdrs[ehdr->e_shstrndx].sh_offset);
    const size_t shstrtab_size = (size_t)shdrs[ehdr->e_shstrndx].sh_size;

    // Locate SHT_SYMTAB upfront so we can also account for any SHN_COMMON symbols
    int symtab_sec = -1;
    for (uint16_t i = 0; i < shnum; i++) {
        if (shdrs[i].sh_type == SHT_SYMTAB_VAL) {
            symtab_sec = (int)i;
            break;
        }
    }
    if (symtab_sec < 0) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m", "[PLUGIN] '%s': missing SHT_SYMTAB symbol table\n", label);
        return false;
    }

    const elf64_shdr_t *sym_shdr = &shdrs[symtab_sec];
    if (sym_shdr->sh_entsize != sizeof(elf64_sym_t) ||
        !range_within(sym_shdr->sh_offset, sym_shdr->sh_size, elf_size) ||
        sym_shdr->sh_link >= shnum ||
        shdrs[sym_shdr->sh_link].sh_type != SHT_STRTAB_VAL ||
        !range_within(shdrs[sym_shdr->sh_link].sh_offset, shdrs[sym_shdr->sh_link].sh_size, elf_size)) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m", "[PLUGIN] '%s': invalid SHT_SYMTAB or string table bounds\n", label);
        return false;
    }

    const size_t num_syms       = (size_t)(sym_shdr->sh_size / sizeof(elf64_sym_t));
    const elf64_sym_t *syms     = reinterpret_cast<const elf64_sym_t *>(raw + sym_shdr->sh_offset);
    const char *strtab          = reinterpret_cast<const char *>(raw + shdrs[sym_shdr->sh_link].sh_offset);
    const size_t strtab_size    = (size_t)shdrs[sym_shdr->sh_link].sh_size;

    // 2. Compute total aligned arena footprint for all SHF_ALLOC sections (+ SHN_COMMON if any)
    uint64_t *sec_offsets = static_cast<uint64_t *>(kzalloc((size_t)shnum * sizeof(uint64_t)));
    uint64_t *sec_addr    = static_cast<uint64_t *>(kzalloc((size_t)shnum * sizeof(uint64_t)));
    uint64_t *sym_addr    = (num_syms > 0) ? static_cast<uint64_t *>(kzalloc(num_syms * sizeof(uint64_t))) : nullptr;
    uint8_t  *sym_valid   = (num_syms > 0) ? static_cast<uint8_t *>(kzalloc(num_syms)) : nullptr;

    if (!sec_offsets || !sec_addr || (num_syms > 0 && (!sym_addr || !sym_valid))) {
        kfree(sec_offsets);
        kfree(sec_addr);
        kfree(sym_addr);
        kfree(sym_valid);
        kprintf_color(COLOR_NEON_RED, "\x1b[91m", "[PLUGIN] '%s': out of kernel heap during link setup\n", label);
        return false;
    }

    uint64_t total_size = 0;
    int meta_sec = -1;

    for (uint16_t i = 0; i < shnum; i++) {
        const elf64_shdr_t *sh = &shdrs[i];
        const char *sname = safe_strtab_get(shstrtab, shstrtab_size, sh->sh_name);
        if (sname && kstrcmp(sname, ".nexus_plugin") == 0) {
            meta_sec = (int)i;
        }

        if (!(sh->sh_flags & SHF_ALLOC_VAL)) {
            continue;
        }

        if (sh->sh_type != SHT_NOBITS_VAL && !range_within(sh->sh_offset, sh->sh_size, elf_size)) {
            kprintf_color(COLOR_NEON_RED, "\x1b[91m", "[PLUGIN] '%s': section %u exceeds ELF bounds\n", label, (unsigned)i);
            kfree(sec_offsets);
            kfree(sec_addr);
            kfree(sym_addr);
            kfree(sym_valid);
            return false;
        }

        total_size = align_up_u64(total_size, sh->sh_addralign);
        sec_offsets[i] = total_size;
        // Reserve at least 1 byte for empty SHF_ALLOC sections so sec_addr[i] stays distinct/non-null
        total_size += (sh->sh_size > 0) ? sh->sh_size : 1ULL;
    }

    // Reserve space for any SHN_COMMON symbols
    for (size_t s = 1; s < num_syms; s++) {
        if (syms[s].st_shndx == SHN_COMMON_VAL) {
            total_size = align_up_u64(total_size, syms[s].st_value);
            sym_addr[s] = total_size; // temporary offset from arena base
            total_size += (syms[s].st_size > 0) ? syms[s].st_size : 1ULL;
        }
    }

    if (total_size == 0 || total_size > (4ULL * 1024ULL * 1024ULL) || meta_sec < 0 ||
        !(shdrs[meta_sec].sh_flags & SHF_ALLOC_VAL) ||
        shdrs[meta_sec].sh_size < sizeof(nexus_plugin_desc_t)) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[PLUGIN] '%s': missing or invalid .nexus_plugin descriptor section\n", label);
        kfree(sec_offsets);
        kfree(sec_addr);
        kfree(sym_addr);
        kfree(sym_valid);
        return false;
    }

    // 3. Allocate executable Plugin Arena block (64-byte aligned, < 64 MiB for 32-bit PC32 reach!)
    uint8_t *arena = static_cast<uint8_t *>(plugin_arena_alloc((size_t)total_size, 64));
    if (!arena) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[PLUGIN] '%s': plugin_arena_alloc(%llu) failed\n",
                      label, (unsigned long long)total_size);
        kfree(sec_offsets);
        kfree(sec_addr);
        kfree(sym_addr);
        kfree(sym_valid);
        return false;
    }

    // Zero entire block first (handles SHT_NOBITS .bss and alignment padding cleanly)
    kmemset(arena, 0, (size_t)total_size);

    for (uint16_t i = 0; i < shnum; i++) {
        const elf64_shdr_t *sh = &shdrs[i];
        if (!(sh->sh_flags & SHF_ALLOC_VAL)) continue;

        sec_addr[i] = (uint64_t)(uintptr_t)(arena + sec_offsets[i]);
        if (sh->sh_type != SHT_NOBITS_VAL && sh->sh_size > 0) {
            kmemcpy(reinterpret_cast<void *>(sec_addr[i]), raw + sh->sh_offset, (size_t)sh->sh_size);
        }
    }

    // 4. Resolve all symbols in SHT_SYMTAB
    if (num_syms > 0) {
        sym_addr[0]  = 0;
        sym_valid[0] = 1;
    }

    for (size_t s = 1; s < num_syms; s++) {
        const elf64_sym_t *sym = &syms[s];
        const char *sname = safe_strtab_get(strtab, strtab_size, sym->st_name);
        const uint8_t bind = (uint8_t)(sym->st_info >> 4);

        if (sym->st_shndx == SHN_ABS_VAL) {
            sym_addr[s]  = sym->st_value;
            sym_valid[s] = 1;
        } else if (sym->st_shndx == SHN_COMMON_VAL) {
            sym_addr[s]  = (uint64_t)(uintptr_t)arena + sym_addr[s];
            sym_valid[s] = 1;
        } else if (sym->st_shndx == SHN_UNDEF_VAL) {
            uint64_t kaddr = 0;
            if (sname && lookup_kernel_symbol(sname, &kaddr)) {
                sym_addr[s]  = kaddr;
                sym_valid[s] = 1;
            } else if (bind == STB_WEAK_VAL) {
                sym_addr[s]  = 0;
                sym_valid[s] = 1;
            } else if (sname && sname[0] != '\0') {
                kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                              "[PLUGIN] Link error in '%s': missing kernel symbol '%s'\n",
                              label, sname);
                plugin_arena_free(arena, (size_t)total_size);
                kfree(sec_offsets);
                kfree(sec_addr);
                kfree(sym_addr);
                kfree(sym_valid);
                return false;
            }
        } else if (sym->st_shndx < shnum) {
            if (sec_addr[sym->st_shndx] != 0) {
                sym_addr[s]  = sec_addr[sym->st_shndx] + sym->st_value;
                sym_valid[s] = 1;
            }
        }
    }

    // 5. Process all SHT_RELA relocation sections targeting SHF_ALLOC sections
    for (uint16_t i = 0; i < shnum; i++) {
        const elf64_shdr_t *rsh = &shdrs[i];
        if (rsh->sh_type != SHT_RELA_VAL) continue;

        const uint32_t target_idx = rsh->sh_info;
        if (target_idx >= shnum) {
            kprintf_color(COLOR_NEON_RED, "\x1b[91m", "[PLUGIN] '%s': SHT_RELA sh_info out of bounds\n", label);
            plugin_arena_free(arena, (size_t)total_size);
            kfree(sec_offsets);
            kfree(sec_addr);
            kfree(sym_addr);
            kfree(sym_valid);
            return false;
        }

        // Ignore relocations targeting non-allocated sections (e.g. .rela.debug_*)
        if (!(shdrs[target_idx].sh_flags & SHF_ALLOC_VAL)) {
            continue;
        }

        if (rsh->sh_entsize != sizeof(elf64_rela_t) ||
            !range_within(rsh->sh_offset, rsh->sh_size, elf_size)) {
            kprintf_color(COLOR_NEON_RED, "\x1b[91m", "[PLUGIN] '%s': corrupted SHT_RELA table\n", label);
            plugin_arena_free(arena, (size_t)total_size);
            kfree(sec_offsets);
            kfree(sec_addr);
            kfree(sym_addr);
            kfree(sym_valid);
            return false;
        }

        const size_t rela_count     = (size_t)(rsh->sh_size / sizeof(elf64_rela_t));
        const elf64_rela_t *relas   = reinterpret_cast<const elf64_rela_t *>(raw + rsh->sh_offset);
        const uint64_t target_base  = sec_addr[target_idx];
        const uint64_t target_limit = shdrs[target_idx].sh_size;

        for (size_t r = 0; r < rela_count; r++) {
            const uint64_t r_off  = relas[r].r_offset;
            const uint32_t r_sym  = (uint32_t)(relas[r].r_info >> 32);
            const uint32_t r_type = (uint32_t)(relas[r].r_info & 0xFFFFFFFFULL);
            const int64_t  A      = relas[r].r_addend;

            if (r_type == R_X86_64_NONE_VAL) continue;

            const uint64_t patch_len = (r_type == R_X86_64_64_VAL) ? 8ULL : 4ULL;
            if (!range_within(r_off, patch_len, (size_t)target_limit)) {
                kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                              "[PLUGIN] '%s': relocation offset 0x%llx out of section bounds\n",
                              label, (unsigned long long)r_off);
                plugin_arena_free(arena, (size_t)total_size);
                kfree(sec_offsets);
                kfree(sec_addr);
                kfree(sym_addr);
                kfree(sym_valid);
                return false;
            }

            if (r_sym >= num_syms || !sym_valid[r_sym]) {
                const char *missing = (r_sym < num_syms)
                    ? safe_strtab_get(strtab, strtab_size, syms[r_sym].st_name)
                    : "<bad_sym>";
                kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                              "[PLUGIN] Link error in '%s': unresolved symbol '%s'\n",
                              label, missing ? missing : "<unnamed>");
                plugin_arena_free(arena, (size_t)total_size);
                kfree(sec_offsets);
                kfree(sec_addr);
                kfree(sym_addr);
                kfree(sym_valid);
                return false;
            }

            const uint64_t P = target_base + r_off;
            const uint64_t S = sym_addr[r_sym];

            switch (r_type) {
                case R_X86_64_64_VAL: {
                    *reinterpret_cast<uint64_t *>(P) = (uint64_t)((int64_t)S + A);
                    break;
                }
                case R_X86_64_PC32_VAL:
                case R_X86_64_PLT32_VAL: {
                    const int64_t disp = ((int64_t)S + A) - (int64_t)P;
                    if (disp < -2147483648LL || disp > 2147483647LL) {
                        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                                      "[PLUGIN] '%s': PC32/PLT32 relocation overflow (%lld)\n",
                                      label, (long long)disp);
                        plugin_arena_free(arena, (size_t)total_size);
                        kfree(sec_offsets);
                        kfree(sec_addr);
                        kfree(sym_addr);
                        kfree(sym_valid);
                        return false;
                    }
                    *reinterpret_cast<int32_t *>(P) = (int32_t)disp;
                    break;
                }
                case R_X86_64_32_VAL: {
                    const uint64_t val = (uint64_t)((int64_t)S + A);
                    if (val > 0xFFFFFFFFULL) {
                        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                                      "[PLUGIN] '%s': R_X86_64_32 relocation overflow (0x%llx)\n",
                                      label, (unsigned long long)val);
                        plugin_arena_free(arena, (size_t)total_size);
                        kfree(sec_offsets);
                        kfree(sec_addr);
                        kfree(sym_addr);
                        kfree(sym_valid);
                        return false;
                    }
                    *reinterpret_cast<uint32_t *>(P) = (uint32_t)val;
                    break;
                }
                case R_X86_64_32S_VAL: {
                    const int64_t sval = (int64_t)S + A;
                    if (sval < -2147483648LL || sval > 2147483647LL) {
                        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                                      "[PLUGIN] '%s': R_X86_64_32S relocation overflow (%lld)\n",
                                      label, (long long)sval);
                        plugin_arena_free(arena, (size_t)total_size);
                        kfree(sec_offsets);
                        kfree(sec_addr);
                        kfree(sym_addr);
                        kfree(sym_valid);
                        return false;
                    }
                    *reinterpret_cast<int32_t *>(P) = (int32_t)sval;
                    break;
                }
                default: {
                    kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                                  "[PLUGIN] '%s': unsupported x86_64 relocation type %u\n",
                                  label, (unsigned)r_type);
                    plugin_arena_free(arena, (size_t)total_size);
                    kfree(sec_offsets);
                    kfree(sec_addr);
                    kfree(sym_addr);
                    kfree(sym_valid);
                    return false;
                }
            }
        }
    }

    // 6. Validate .nexus_plugin metadata descriptor
    const nexus_plugin_desc_t *desc =
        reinterpret_cast<const nexus_plugin_desc_t *>(sec_addr[meta_sec]);

    if (desc->magic != NEXUS_PLUGIN_MAGIC || desc->abi_version != NEXUS_PLUGIN_ABI_VERSION) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[PLUGIN] '%s': bad descriptor magic/ABI (0x%08x / 0x%08x)\n",
                      label, (unsigned)desc->magic, (unsigned)desc->abi_version);
        plugin_arena_free(arena, (size_t)total_size);
        kfree(sec_offsets);
        kfree(sec_addr);
        kfree(sym_addr);
        kfree(sym_valid);
        return false;
    }

    if (!desc->name || desc->name[0] == '\0' || !desc->on_load) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[PLUGIN] '%s': incomplete .nexus_plugin descriptor\n", label);
        plugin_arena_free(arena, (size_t)total_size);
        kfree(sec_offsets);
        kfree(sec_addr);
        kfree(sym_addr);
        kfree(sym_valid);
        return false;
    }

    // Reject (or replace during hotload) duplicate plugin names
    for (int i = 0; i < MAX_LOADED_PLUGINS; i++) {
        if (g_plugins[i].active && kstrcmp(g_plugins[i].name, desc->name) == 0) {
            if (replace_existing) {
                plugin_unload_by_name(desc->name);
                break;
            } else {
                kprintf_color(COLOR_NEON_AMBER, "\x1b[93m",
                              "[PLUGIN] Duplicate plugin '%s' rejected (unload first)\n",
                              desc->name);
                plugin_arena_free(arena, (size_t)total_size);
                kfree(sec_offsets);
                kfree(sec_addr);
                kfree(sym_addr);
                kfree(sym_valid);
                return false;
            }
        }
    }

    int slot_idx = -1;
    for (int i = 0; i < MAX_LOADED_PLUGINS; i++) {
        if (!g_plugins[i].active) {
            slot_idx = i;
            break;
        }
    }

    if (slot_idx < 0) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m", "[PLUGIN] Plugin table full (%d max)\n", MAX_LOADED_PLUGINS);
        plugin_arena_free(arena, (size_t)total_size);
        kfree(sec_offsets);
        kfree(sec_addr);
        kfree(sym_addr);
        kfree(sym_valid);
        return false;
    }

    // Run any C++ .init_array static constructors in the relocated image
    for (uint16_t i = 0; i < shnum; i++) {
        if ((shdrs[i].sh_flags & SHF_ALLOC_VAL) && shdrs[i].sh_type == SHT_INIT_ARRAY_VAL) {
            using init_fn_t = void (*)(void);
            init_fn_t *ctors = reinterpret_cast<init_fn_t *>(sec_addr[i]);
            const size_t n_ctors = (size_t)(shdrs[i].sh_size / sizeof(init_fn_t));
            for (size_t c = 0; c < n_ctors; c++) {
                if (ctors[c]) ctors[c]();
            }
        }
    }

    kfree(sec_offsets);
    kfree(sec_addr);
    kfree(sym_addr);
    kfree(sym_valid);

    // 7. Commit slot and invoke plugin's on_load entrypoint
    loaded_plugin_t *slot = &g_plugins[slot_idx];
    const int plugin_id   = g_next_plugin_id++;

    kmemset(slot, 0, sizeof(loaded_plugin_t));
    slot->active     = true;
    slot->id         = plugin_id;
    slot->arena_base = arena;
    slot->arena_size = (size_t)total_size;
    slot->desc       = desc;
    copy_cstr_bounded(slot->name, sizeof(slot->name), desc->name);
    copy_cstr_bounded(slot->version, sizeof(slot->version), desc->version ? desc->version : "1.0.0");
    copy_cstr_bounded(slot->author, sizeof(slot->author), desc->author ? desc->author : "NEXUS-RE");
    copy_cstr_bounded(slot->description, sizeof(slot->description), desc->description ? desc->description : "");
    copy_cstr_bounded(slot->source_path, sizeof(slot->source_path), label);

    const int load_rc = desc->on_load(plugin_id, &g_plugin_api);
    if (load_rc != 0) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[PLUGIN] '%s' on_load returned error %d; rolling back\n",
                      slot->name, load_rc);
        purge_plugin_registrations(plugin_id);
        kmemset(slot, 0, sizeof(loaded_plugin_t));
        plugin_arena_free(arena, (size_t)total_size);
        return false;
    }

    kprintf_color(COLOR_NEON_GREEN, "\x1b[92m",
                  "[PLUGIN] Linked '%s' v%s @ 0x%08llx (%u B)\n",
                  slot->name, slot->version,
                  (unsigned long long)(uintptr_t)arena,
                  (unsigned)total_size);
    return true;
}

} // namespace

// ============================================================================
// Public Kernel Plugin Manager API
// ============================================================================

extern "C" void plugin_mgr_init(void) {
    kmemset(g_plugins, 0, sizeof(g_plugins));
    kmemset(g_plugin_cmds, 0, sizeof(g_plugin_cmds));
    kmemset(g_plugin_analyzers, 0, sizeof(g_plugin_analyzers));
    kmemset(g_plugin_traps, 0, sizeof(g_plugin_traps));
    g_next_plugin_id = 1;
}

extern "C" bool plugin_load_from_memory(const char *source_label, const void *elf_bytes, size_t elf_size) {
    return plugin_load_internal(source_label, elf_bytes, elf_size, false);
}

extern "C" bool plugin_load_from_tarfs(const char *tarfs_path) {
    if (!tarfs_path || tarfs_path[0] == '\0') return false;

    const char *norm = tarfs_path;
    if (norm[0] == '.' && norm[1] == '/') norm += 2;
    else if (norm[0] == '/') norm += 1;

    const tarfs_entry_t *ent = tarfs_find(norm);
    char alt_path[96];
    if (!ent && !kstrchr(norm, '/')) {
        const size_t nlen = kstrlen(norm);
        if (nlen >= 4 && kstrcmp(norm + nlen - 4, ".rpl") == 0) {
            ksnprintf(alt_path, sizeof(alt_path), "plugins/%s", norm);
        } else {
            ksnprintf(alt_path, sizeof(alt_path), "plugins/%s.rpl", norm);
        }
        ent = tarfs_find(alt_path);
    }

    if (!ent || !ent->data || ent->size == 0) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m", "[PLUGIN] File not found in tarfs: '%s'\n", tarfs_path);
        return false;
    }

    return plugin_load_from_memory(ent->name, ent->data, ent->size);
}

extern "C" bool plugin_unload_by_name(const char *name) {
    if (!name || name[0] == '\0') return false;

    int found = -1;
    for (int i = 0; i < MAX_LOADED_PLUGINS; i++) {
        if (g_plugins[i].active && kstrcmp(g_plugins[i].name, name) == 0) {
            found = i;
            break;
        }
    }
    if (found < 0) return false;

    const int pid      = g_plugins[found].id;
    void *arena_base   = g_plugins[found].arena_base;
    size_t arena_size  = g_plugins[found].arena_size;
    char unloaded_name[32];
    copy_cstr_bounded(unloaded_name, sizeof(unloaded_name), g_plugins[found].name);

    if (g_plugins[found].desc && g_plugins[found].desc->on_unload) {
        g_plugins[found].desc->on_unload(pid);
    }

    purge_plugin_registrations(pid);
    if (arena_base && arena_size > 0) {
        plugin_arena_free(arena_base, arena_size);
    }

    // Compact g_plugins so active plugins always occupy [0 .. count - 1]
    for (int i = found; i + 1 < MAX_LOADED_PLUGINS; i++) {
        kmemcpy(&g_plugins[i], &g_plugins[i + 1], sizeof(loaded_plugin_t));
    }
    kmemset(&g_plugins[MAX_LOADED_PLUGINS - 1], 0, sizeof(loaded_plugin_t));

    kprintf_color(COLOR_NEON_AMBER, "\x1b[93m", "[PLUGIN] Unloaded '%s'\n", unloaded_name);
    return true;
}

extern "C" void plugin_autoload_all(void) {
    const int count = tarfs_count();
    for (int i = 0; i < count; i++) {
        const tarfs_entry_t *ent = tarfs_get_by_index(i);
        if (!ent || !ent->data || ent->size == 0) continue;

        if (kstrncmp(ent->name, "plugins/", 8) != 0) continue;
        const size_t len = kstrlen(ent->name);
        if (len <= 12 || kstrcmp(ent->name + len - 4, ".rpl") != 0) continue;

        plugin_load_from_memory(ent->name, ent->data, ent->size);
    }
}

extern "C" bool plugin_hotload_com2(uint32_t wait_spins) {
    // Wait up to wait_spins for incoming data on COM2 (0x2F8).
    // If idle (no transmitter), return quietly without writing ERR on COM2.
    bool ready = serial_has_data(SERIAL_COM2);
    for (uint32_t spin = 0; !ready && spin < wait_spins; spin++) {
        if (serial_has_data(SERIAL_COM2)) {
            ready = true;
            break;
        }
        __asm__ volatile("pause");
    }
    if (!ready) {
        return false;
    }

    const uint32_t io_timeout = (wait_spins > 2500000U) ? wait_spins : 2500000U;

    uint8_t magic[4] = {0, 0, 0, 0};
    if (!serial_read_exact_timeout(SERIAL_COM2, magic, 4, io_timeout)) {
        serial_puts(SERIAL_COM2, "ERR\n");
        return false;
    }

    if (magic[0] != 'N' || magic[1] != 'E' || magic[2] != 'X' || magic[3] != 'P') {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m", "[HOTLOAD] COM2 bad magic (expected NEXP)\n");
        serial_puts(SERIAL_COM2, "ERR\n");
        return false;
    }

    struct PACKED com2_hdr_rest_t {
        char     name[32];
        uint32_t size_le;
        uint32_t crc32_le;
    } hdr;

    if (!serial_read_exact_timeout(SERIAL_COM2, &hdr, sizeof(hdr), io_timeout)) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m", "[HOTLOAD] COM2 header timeout\n");
        serial_puts(SERIAL_COM2, "ERR\n");
        return false;
    }

    char raw_name[33];
    kmemcpy(raw_name, hdr.name, 32);
    raw_name[32] = '\0';

    // Sanitize plugin name (strip directory components and optional .rpl suffix)
    const char *base_name = raw_name;
    for (int i = 0; raw_name[i] != '\0'; i++) {
        if (raw_name[i] == '/' || raw_name[i] == '\\') {
            base_name = &raw_name[i + 1];
        }
    }

    char clean_name[33];
    copy_cstr_bounded(clean_name, sizeof(clean_name), base_name);
    const size_t cn_len = kstrlen(clean_name);
    if (cn_len > 4 && kstrcmp(clean_name + cn_len - 4, ".rpl") == 0) {
        clean_name[cn_len - 4] = '\0';
    }

    if (clean_name[0] == '\0' || hdr.size_le < sizeof(elf64_ehdr_t) || hdr.size_le > (512U * 1024U)) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[HOTLOAD] Invalid COM2 payload '%s' (%u bytes)\n",
                      clean_name, (unsigned)hdr.size_le);
        serial_puts(SERIAL_COM2, "ERR\n");
        return false;
    }

    uint8_t *buf = static_cast<uint8_t *>(kmalloc(hdr.size_le));
    if (!buf) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m", "[HOTLOAD] Out of heap memory (%u bytes)\n", (unsigned)hdr.size_le);
        serial_puts(SERIAL_COM2, "ERR\n");
        return false;
    }

    if (!serial_read_exact_timeout(SERIAL_COM2, buf, hdr.size_le, io_timeout)) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m", "[HOTLOAD] COM2 payload stream timeout\n");
        kfree(buf);
        serial_puts(SERIAL_COM2, "ERR\n");
        return false;
    }

    const uint32_t actual_crc = kcrc32(buf, hdr.size_le);
    if (actual_crc != hdr.crc32_le) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[HOTLOAD] CRC32 mismatch for '%s' (got 0x%08x, expected 0x%08x)\n",
                      clean_name, (unsigned)actual_crc, (unsigned)hdr.crc32_le);
        kfree(buf);
        serial_puts(SERIAL_COM2, "ERR\n");
        return false;
    }

    char vfs_path[64];
    ksnprintf(vfs_path, sizeof(vfs_path), "plugins/%s.rpl", clean_name);
    tarfs_write_file(vfs_path, buf, hdr.size_le);

    // Unload older version if loaded under clean_name, and allow replacing matching desc->name
    plugin_unload_by_name(clean_name);

    const bool ok = plugin_load_internal(vfs_path, buf, hdr.size_le, true);
    kfree(buf);

    if (!ok) {
        serial_puts(SERIAL_COM2, "ERR\n");
        return false;
    }

    char banner[96];
    ksnprintf(banner, sizeof(banner), "COM2 Hot-Loaded plugin: %s (%u B)", clean_name, (unsigned)hdr.size_le);
    ui_notify(banner);
    serial_puts(SERIAL_COM2, "OK\n");
    return true;
}

extern "C" int plugin_loaded_count(void) {
    int count = 0;
    for (int i = 0; i < MAX_LOADED_PLUGINS; i++) {
        if (g_plugins[i].active) count++;
    }
    return count;
}

extern "C" const loaded_plugin_t *plugin_get_slot(int idx) {
    if (idx < 0 || idx >= MAX_LOADED_PLUGINS) return nullptr;
    return &g_plugins[idx];
}

extern "C" int plugin_cmd_count(void) {
    int count = 0;
    for (int i = 0; i < MAX_PLUGIN_COMMANDS; i++) {
        if (g_plugin_cmds[i].active) count++;
    }
    return count;
}

extern "C" const plugin_cmd_entry_t *plugin_cmd_get(int idx) {
    if (idx < 0 || idx >= MAX_PLUGIN_COMMANDS) return nullptr;
    return &g_plugin_cmds[idx];
}

extern "C" bool plugin_try_dispatch_cmd(int argc, char **argv, int *out_rc) {
    if (argc <= 0 || !argv || !argv[0]) return false;

    for (int i = 0; i < MAX_PLUGIN_COMMANDS; i++) {
        if (g_plugin_cmds[i].active && kstrcmp(g_plugin_cmds[i].cmd, argv[0]) == 0) {
            const int rc = g_plugin_cmds[i].fn(argc, argv);
            if (out_rc) *out_rc = rc;
            return true;
        }
    }
    return false;
}

extern "C" void plugin_run_analyzers(void) {
    if (!g_target.loaded) return;

    const uint64_t base = g_target.base_vaddr;
    const size_t img_size = (g_target.end_vaddr > g_target.base_vaddr)
        ? (size_t)(g_target.end_vaddr - g_target.base_vaddr)
        : g_target.raw_size;

    for (int i = 0; i < MAX_PLUGIN_ANALYZERS; i++) {
        if (g_plugin_analyzers[i].active && g_plugin_analyzers[i].fn) {
            g_plugin_analyzers[i].fn(base, img_size);
        }
    }
}

extern "C" int plugin_dispatch_trap(int event_type, cpu_context_t *ctx, uint64_t fault_or_dr6) {
    if (!ctx) return NEXUS_TRAP_PASS;

    nexus_regs_t *regs = reinterpret_cast<nexus_regs_t *>(ctx);
    for (int i = 0; i < MAX_PLUGIN_TRAPS; i++) {
        if (g_plugin_traps[i].active && g_plugin_traps[i].fn) {
            const int action = g_plugin_traps[i].fn(event_type, regs, fault_or_dr6);
            if (action != NEXUS_TRAP_PASS) {
                return action;
            }
        }
    }
    return NEXUS_TRAP_PASS;
}
