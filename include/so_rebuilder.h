#pragma once

#include "types.h"

EXTERN_C_BEGIN

// ============================================================================
// NEXUS-RE OS v8.0 ENTERPRISE // Corrupted .so Unpacker & PT_DYNAMIC SoFixer
// ============================================================================
// Reconstructs corrupted / section-header-wiped / .init_array-packed ELF64 .so
// shared libraries (similar to Frida memory dump + SoFixer, at Ring-0/Emu level):
//   1) Phdr-Only Fallback Loader: extracts PT_DYNAMIC (.dynsym/.dynstr/relocs/
//      DT_INIT_ARRAY) even when e_shoff == 0 / 0xDEAD... or shstrtab is wiped.
//   2) Zero-Hook Constructor Unpacker: applies RELATIVE relocations and runs
//      DT_INIT / DT_INIT_ARRAY constructors without inline hooks to decrypt
//      self-modifying .text / .rodata segments in isolated memory.
//   3) PT_DYNAMIC -> Elf64_Shdr Rebuilder: realigns VMA to file offsets
//      (p_offset = p_vaddr - base, p_filesz = p_memsz), restores GOT entries,
//      synthesizes full Elf64_Shdr + .shstrtab, and exports standard ELF64.
// ============================================================================

typedef struct {
    bool     is_shared_so;
    bool     shdr_corrupted;
    bool     has_pt_dynamic;
    bool     has_init_unpacker;
    bool     unpack_executed;
    uint16_t orig_e_shnum;
    uint64_t orig_e_shoff;
    uint32_t pt_load_count;
    uint32_t dyn_tag_count;
    uint32_t dynsym_recovered;
    uint32_t relocs_applied;
    uint32_t init_funcs_executed;
    uint32_t rebuilt_shnum;
    uint64_t dt_init_vaddr;
    uint64_t dt_init_array_vaddr;
    uint32_t dt_init_array_count;
    size_t   rebuilt_file_size;
    char     soname[48];
    char     output_path[96];
} sofix_report_t;

// Called automatically during re_load_target() so corrupted .so files with
// e_shoff == 0 / garbage immediately expose synthetic sections & PT_DYNAMIC symbols!
bool sofix_populate_dynamic_fallback(sofix_report_t *out_rep);

// Inspect current loaded ELF64 .so health, PT_DYNAMIC tags, and corruption status
bool sofix_inspect_target(sofix_report_t *out_rep);
void sofix_print_status(void);

// Run zero-hook DT_INIT / DT_INIT_ARRAY memory unpacker, realign VMA segments,
// rebuild full Elf64_Shdr table from PT_DYNAMIC, write repaired ELF64 to TarFS
// (and NXFS persistent disk when prefixed with "disk/" or persistent disk present),
// and optionally hot-reload the repaired .so as active target!
bool sofix_unpack_and_rebuild(const char *out_path, bool auto_reload, sofix_report_t *out_rep);

EXTERN_C_END
