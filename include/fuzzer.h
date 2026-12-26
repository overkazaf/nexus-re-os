#pragma once

#include "types.h"

EXTERN_C_BEGIN

/*
 * NEXUS-RE OS v7.0 SINGULARITY — In-Kernel Coverage-Guided Greybox Snapshot Fuzzer
 * Combines fast Ring-3 sandbox reset + Lighthouse 1-Byte instruction/edge hit bitmap
 * feedback to evolve an input corpus (AFL++/LibFuzzer style, pure integer -mno-sse).
 */

#define FUZZ_MAX_CORPUS   24
#define FUZZ_MAX_INPUT    48

typedef struct {
    bool     used;
    char     input[FUZZ_MAX_INPUT];
    uint16_t len;
    uint32_t cov_insns;
    uint32_t iter_found;
    bool     unlocked_exit0;
    bool     triggered_fault;
} fuzz_corpus_entry_t;

typedef struct {
    uint32_t total_execs;
    uint32_t corpus_count;
    uint32_t best_cov_insns;
    uint32_t faults_found;
    uint32_t exit0_solutions;
    char     winning_input[FUZZ_MAX_INPUT];
} fuzz_stats_t;

void fuzz_init(void);
void fuzz_reset(void);

// Run coverage-guided greybox fuzzing campaign on active native x86_64 target
bool fuzz_run_campaign(uint32_t max_iters, const char *initial_seed, fuzz_stats_t *out_stats);

// Print discovered coverage-increasing corpus entries and campaign telemetry
void fuzz_print_corpus(void);

EXTERN_C_END
