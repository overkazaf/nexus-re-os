#pragma once

#include "types.h"

EXTERN_C_BEGIN

#define SMP_MAX_CPUS 8

typedef struct {
    uint32_t logical_id;
    uint32_t apic_id;
    bool     is_bsp;
    volatile bool     online;
    volatile uint64_t jobs_completed;
    volatile uint64_t last_cycles;
    volatile uint64_t bytes_processed;
} smp_cpu_info_t;

typedef struct {
    uint32_t total_cpus_online;
    uint32_t high_entropy_pages;
    uint32_t exec_branch_ops;
    uint32_t signature_hits;
    uint32_t image_fnv1a_xor;
    uint64_t wall_cycles;
    uint64_t aggregate_core_cycles;
} smp_sweep_report_t;

// Discover CPUs via ACPI MADT, wake Application Processors via LAPIC INIT-SIPI-SIPI
// trampoline at 0x00008000 into 64-bit Long Mode, and launch AP worker pool.
void                  smp_init(void);
uint32_t              smp_cpu_count(void);
uint32_t              smp_online_count(void);
const smp_cpu_info_t *smp_get_cpu_info(uint32_t logical_id);

// Dispatch multi-core parallel binary analysis sweep across BSP + all online APs!
bool smp_run_parallel_sweep(smp_sweep_report_t *out_report);

// Dispatch multi-core 16-MiB RAM hashing stress benchmark across all online cores
bool smp_run_parallel_bench(smp_sweep_report_t *out_report);

// v8.0 Enterprise: Generic lock-free multi-core chunk worker callback across BSP + all online APs
typedef void (*smp_chunk_worker_fn)(uint32_t chunk_idx,
                                    uint32_t total_chunks,
                                    uint32_t logical_cpu_id,
                                    void    *ctx);

bool smp_run_custom_parallel(smp_chunk_worker_fn fn,
                             void               *ctx,
                             uint32_t            num_chunks,
                             uint64_t           *out_wall_cycles,
                             uint64_t           *out_agg_core_cycles);

EXTERN_C_END
