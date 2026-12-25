#pragma once

#include "types.h"

EXTERN_C_BEGIN

// Lighthouse / drcov-style Basic-Block & Instruction Execution Coverage Profiler
// Covers [NEXUS_SANDBOX_BASE (0x04000000), 0x04010000) (64 KiB code window) at 1-byte
// precision with saturating uint16_t hit counters + up to 4 named coverage snapshots!

#define COV_WINDOW_BASE   0x04000000ULL
#define COV_WINDOW_SIZE   0x00010000ULL  // 64 KiB code window
#define COV_MAX_PROFILES  4

void     cov_init(void);
void     cov_reset_live(void);
void     cov_record_pc(uint64_t rip);
uint16_t cov_get_hit_count(uint64_t vaddr);
uint32_t cov_unique_insns_hit(void);

// Execute target under instruction-level coverage collection (`cov run [profile_name] [input_arg]`)
bool cov_run_and_record(const char *profile_name, const char *input_arg, uint32_t max_steps);

// Save/load/list named coverage profiles & compute differential coverage (`cov diff <prof_a> <prof_b>`)
bool cov_save_profile(const char *name, const char *input_label);
void cov_print_summary(void);
bool cov_diff_profiles(const char *prof_a, const char *prof_b);

EXTERN_C_END
