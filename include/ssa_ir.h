#pragma once

#include "types.h"

EXTERN_C_BEGIN

/*
 * NEXUS-RE OS v6.0 ZENITH — NXIR Medium-Level SSA Microcode & Optimizer
 * Commercial Hex-Rays Microcode / Binary Ninja MLIL-style SSA Intermediate Representation
 * Supports x86_64 ELF64, Windows x64 PE32+, ARM64 (AArch64), and RISC-V 64 (RV64IMAC).
 * Strictly integer-only (-mno-sse safe).
 */

#define SSA_MAX_VIEW_LINES 160

typedef struct {
    uint64_t addr;       // Originating instruction vaddr (0 for block headers / PHI nodes)
    uint32_t color;      // Suggested ARGB syntax color for 1280x800 HUD rendering
    char     text[96];   // Formatted SSA IR line
} re_ssa_line_t;

typedef struct {
    uint32_t block_count;
    uint32_t raw_ir_ops;
    uint32_t opt_ir_ops;
    uint32_t phi_count;
    uint32_t folded_consts;
    uint32_t dead_eliminated;
} re_ssa_stats_t;

// Lift a function across any of the 4 supported ISAs into NXIR SSA form (opt_level: 0=raw, 2=const-prop + DSE)
int  re_lift_function_ssa(uint64_t func_or_cursor_addr,
                          int opt_level,
                          re_ssa_line_t *out_lines,
                          int max_lines,
                          char *out_header,
                          size_t hdr_size,
                          re_ssa_stats_t *out_stats);

// Print colorized NXIR SSA Microcode + optimization telemetry to dual-head console
void re_print_function_ssa(const char *sym_or_addr, int opt_level);

EXTERN_C_END
