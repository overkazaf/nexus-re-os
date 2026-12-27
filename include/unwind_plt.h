#pragma once

#include "types.h"

EXTERN_C_BEGIN

// ============================================================================
// NEXUS-RE OS v8.0 ENTERPRISE // Stripped Commercial Function & PLT Recovery
// ============================================================================
// Recovers thousands of frameless (-O2 -fomit-frame-pointer) functions and
// dynamic @plt import thunks from 100% stripped commercial binaries via:
//   1) ELF64 `.eh_frame` / `PT_GNU_EH_FRAME` DWARF CFI (CIE + FDE) records
//   2) Windows x64 PE32+ `.pdata` (`RUNTIME_FUNCTION`) exception unwind tables
//   3) ELF64 `.dynsym` + `.rela.plt` / `.rela.dyn` / `PT_DYNAMIC` @plt synthesis
// ============================================================================

typedef struct {
    bool     has_eh_frame;
    bool     has_pe_pdata;
    bool     has_plt_relocs;
    uint32_t cie_count;
    uint32_t fde_total;
    uint32_t eh_funcs_recovered;
    uint32_t pdata_funcs_recovered;
    uint32_t plt_stubs_recovered;
    uint64_t eh_frame_vaddr;
    uint64_t eh_frame_size;
    uint64_t min_func_vaddr;
    uint64_t max_func_vaddr;
} unwind_report_t;

// Automatically invoked on target load and callable on-demand via `unwind`:
// Parses .eh_frame / PT_GNU_EH_FRAME / .pdata + .rela.plt, populates
// scale_index (up to 32,768 functions & 65,536 symbols) and g_target tables.
// Returns total newly recovered functions + @plt symbols.
int  unwind_recover_all(unwind_report_t *out_report);
void unwind_get_last_report(unwind_report_t *out_report);
void unwind_print_report(void);

EXTERN_C_END
