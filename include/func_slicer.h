#pragma once
#include "types.h"
#include "re_core.h"

EXTERN_C_BEGIN

typedef struct {
    bool     valid;
    char     func_name[48];
    uint64_t start_addr;
    uint64_t end_addr;
    bool     is_win64_abi;
    uint32_t block_count;
    uint32_t insn_count;
    uint32_t loop_backedges;
    uint32_t rodata_regions;
    uint32_t rodata_bytes;
    uint32_t simd_insns;
    uint32_t helper_funcs;
    uint32_t verify_total;
    uint32_t verify_passed;
    char     c_out_path[96];
    char     vec_out_path[96];
} slice_report_t;

void func_slicer_init(void);

// Slice an x86_64 (SysV ELF64 or Win64 PE32+) function into standalone compilable C99 source.
// If out_c_path is non-null/non-empty (e.g. "disk/sliced_fn.c" or "host/sliced_fn.c"), saves to TarFS (and ATA NXFS if "disk/...").
bool func_slice_to_c99(const char *func_sym_or_addr,
                       const char *out_c_path,
                       slice_report_t *out_report);

// Run in-kernel hardware Ring-3 differential vector collection & verification across `num_vectors`
// deterministic PRNG (SplitMix64) input pairs `(arg0, arg1)` (default 64, up to 1000).
// Optionally exports a standalone C99 1000-vector differential test harness or JSON vector file.
bool func_slice_verify_vectors(const char *func_sym_or_addr,
                               uint32_t num_vectors,
                               const char *out_harness_c_path,
                               slice_report_t *out_report);

// CLI dispatcher for `slice` shell command:
//   slice info <func|addr>
//   slice c <func|addr> [out.c]
//   slice verify <func|addr> [num_vectors] [out_harness.c]
int cmd_slice(int argc, char **argv);

const slice_report_t *func_slicer_last_report(void);

EXTERN_C_END
