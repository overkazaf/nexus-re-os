#pragma once

#include "types.h"
#include "re_core.h"

EXTERN_C_BEGIN

// ============================================================================
// NEXUS-RE OS v8.0 ENTERPRISE // Unified Multi-Arch Execution & Dataflow Tracer
// ============================================================================
// Unidbg / Frida-Stalker style cycle-level execution & memory dataflow recorder
// supporting x86_64 (Ring-3 + Function Micro-Emulator) and ARM64 (AArch64):
//   - [TRACE-CODE]  : PC, symbol+delta, raw opcode bytes, disassembled mnemonic,
//                     and differential register mutations (Δ REG: old -> new)
//   - [TRACE-MEM]   : Memory Read / Write watch (effective addr, 1/2/4/8B width,
//                     concrete value, and ASCII preview)
//   - [TRACE-SLICE] : Reverse register/address filtering & hot basic-block stats
//   - Backed by a 16,384-record ring buffer in the 128 MiB Enterprise Arena
// ============================================================================

#define TRACE_MAX_RECORDS  8192U

#define TRACE_FLG_CODE     0x01U
#define TRACE_FLG_MEM      0x02U
#define TRACE_FLG_BRANCH   0x04U
#define TRACE_FLG_ALL      0x07U

#define TRACE_MEM_NONE     0U
#define TRACE_MEM_READ     1U
#define TRACE_MEM_WRITE    2U

typedef struct {
    uint32_t step_idx;
    uint16_t arch_machine;  // NEXUS_EM_X86_64 or NEXUS_EM_AARCH64
    uint8_t  mem_op;        // TRACE_MEM_NONE / TRACE_MEM_READ / TRACE_MEM_WRITE
    uint8_t  mem_width;     // 1, 2, 4, or 8 bytes
    uint64_t pc;
    uint64_t mem_addr;
    uint64_t mem_val;
    uint64_t ret_or_x0;
    char     sym_off[40];   // e.g. "compute_vault_token+0x12"
    char     disasm[56];    // e.g. "imul rax, rdx" or "eor w3, w3, w5"
    char     reg_delta[72]; // e.g. "RAX: 0x1337 -> 0x4e58..."
} exec_trace_rec_t;

typedef struct {
    bool     has_run;
    uint16_t arch_machine;
    char     target_name[64];
    char     entry_label[48];
    uint64_t start_pc;
    uint64_t end_pc;
    uint64_t final_ret_val;
    uint32_t steps_recorded;
    uint32_t total_steps;
    uint32_t mem_reads;
    uint32_t mem_writes;
    uint32_t branches_taken;
    uint32_t unique_bbs;
} exec_trace_stats_t;

void trace_engine_init(void);
void trace_engine_reset(void);

// Trace a function (x86_64 / ARM64) or full program entry with optional argument
// (decimal/hex uint64 for `arg0`, or ASCII string payload).
bool trace_run_target(const char *func_or_entry,
                      const char *arg_or_hex,
                      uint32_t max_steps,
                      uint32_t flags,
                      exec_trace_stats_t *out_stats);

// Print formatted [TRACE-CODE] + [TRACE-MEM] table, optionally filtered by
// register name, mnemonic, address substring, or "mem" / "branch".
void trace_print_records(uint32_t max_rows, const char *filter_tok);

// Print execution summary & top hot basic blocks
void trace_print_summary(void);

// Persist Unidbg/Stalker-formatted trace log to TarFS & ATA NXFS ("disk/...")
bool trace_save_log(const char *out_path);

const exec_trace_stats_t *trace_get_stats(void);

EXTERN_C_END
