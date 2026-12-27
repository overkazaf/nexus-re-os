#pragma once

#include "types.h"
#include "re_core.h"

EXTERN_C_BEGIN

// ============================================================================
// NEXUS-RE OS v8.0 ENTERPRISE // angr-Style Symbolic Execution & Claripy Solver
// ============================================================================
// Multi-Architecture (x86_64 + ARM64/AArch64) freestanding symbolic execution
// & BitVector SMT constraint solving engine inspired by angr + Claripy:
//   - Claripy BitVector AST (BVV / BVS, 8..64-bit arithmetic, bitwise, shifts,
//     rotates, xorshift bijections, ZExt/SExt/Extract, algebraic simplifier)
//   - SimState (Copy-on-Write symbolic byte memory + symbolic register file)
//   - SimulationManager (`active`, `found`, `avoided`, `deadended`, `pruned`)
//   - Coupled Solver:
//       1) Analytic BV64 Bijection Inverter (XOR, ADD/SUB, odd MUL Newton-Raphson
//          mod 2^64, triangular x ^ (x >> k) / x ^ (x << k) xorshift inverse,
//          ROL/ROR, NOT/NEG)
//       2) Multi-Byte Domain Propagation + Backtracking DPLL-BV Search
//       3) Concrete Model Evaluation & Hardware/Emulator Witness Verification
// ============================================================================

typedef struct {
    bool     has_run;
    bool     sat;
    bool     verified;
    uint16_t arch_machine;
    char     mode[24];          // "SimManager.explore" or "Claripy.solve_fn"
    char     target_name[64];
    char     entry_name[48];
    uint64_t entry_addr;
    uint64_t find_addr;
    uint64_t avoid_addr;
    uint32_t stash_active;
    uint32_t stash_found;
    uint32_t stash_avoided;
    uint32_t stash_deadended;
    uint32_t stash_pruned;
    uint32_t insns_lifted;
    uint32_t ast_nodes;
    uint32_t constraints_count;
    uint64_t target_ret_goal;
    uint64_t solved_arg0;
    uint64_t verified_ret_val;
    uint32_t solved_buf_len;
    uint8_t  solved_buf[64];
    char     solved_ascii[65];
    char     ast_summary[160];
} angr_report_t;

void angr_engine_init(void);
void angr_engine_reset(void);

// Run angr SimulationManager path exploration (`simgr.explore(find=..., avoid=...)`)
// Works on both x86_64 binaries (e.g. crackme_01_xor, sym_cwe_audit_lab) and
// ARM64 binaries (e.g. arm64_iot_vault.elf, arm64_jni_sign_demo.so)!
bool angr_explore(const char *start_sym_or_addr,
                  const char *find_sym_or_addr,
                  const char *avoid_sym_or_addr,
                  angr_report_t *out_report);

// Symbolically execute a function `f(BVS("arg0", 64), BVS("buf", ...))` on
// x86_64 or ARM64 (including unpacked SoFixer `.so` functions such as
// `compute_vault_token`!), build its exact Claripy BV64 return AST & path
// predicates, solve `RET == target_ret` (or non-zero / satisfiable branch goal
// when `has_target_ret == false`), and concretely verify `f(solved) == target_ret`.
bool angr_solve_function(const char *func_sym_or_addr,
                         bool has_target_ret,
                         uint64_t target_ret,
                         angr_report_t *out_report);

// Print SimulationManager stash telemetry, Claripy AST predicates & solved model
void angr_print_status(void);

// Export solved SimState predicates & concrete witness JSON to TarFS & ATA NXFS
bool angr_save_model(const char *out_path);

const angr_report_t *angr_get_last_report(void);

EXTERN_C_END
