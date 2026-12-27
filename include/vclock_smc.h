#pragma once

#include "types.h"
#include "arch_x86_64.h"
#include "../sdk/nexus_plugin.h"

EXTERN_C_BEGIN

// ============================================================================
// NEXUS-RE OS v9.0 HYPERION // Ring-0 Deterministic Virtual Clock (CR4.TSD)
// & Page-Table W^X Ping-Pong Self-Modifying Code (SMC) Multi-Wave Unpacker
// ============================================================================

#define SMC_MAX_WAVES         8
#define SMC_MAX_TRACKED_PAGES 32
#define SMC_WAVE_SNAP_CAP     4096

typedef struct {
    bool     valid;
    uint32_t wave_id;             // 1-based wave index (Wave #1, Wave #2, ...)
    uint64_t page_base;           // 4-KiB aligned page base
    uint64_t entry_rip;           // First executed instruction VA in this wave
    uint64_t last_writer_rip;     // Last instruction VA that mutated this page before EXEC
    uint32_t write_faults;        // Number of W-transitions preceding this wave
    uint32_t captured_len;        // Bytes captured (up to 4096)
    uint32_t crc32;               // IEEE CRC32 of captured code page
    uint32_t entropy_hundredths;  // Shannon entropy * 100
    char     symbol_name[32];     // Auto-registered symbol, e.g. "smc_wave_1"
    char     disasm_preview[64];  // Disassembled instruction at entry_rip
    uint8_t *raw_bytes;           // Allocated from enterprise_alloc(SMC_WAVE_SNAP_CAP)
} smc_wave_record_t;

typedef struct {
    // Deterministic Virtual TSC (CR4.TSD + #GP trap on Ring-3 RDTSC / RDTSCP)
    bool     vclock_enabled;
    uint64_t virtual_tsc;
    uint64_t step_cycles;         // Deterministic increment per trapped RDTSC (default: 16)
    uint32_t aux_core_id;         // Value returned in ECX for RDTSCP
    uint32_t rdtsc_trap_count;
    uint64_t last_rdtsc_rip;

    // W^X Ping-Pong SMC Multi-Wave Unpacker
    bool     smc_enabled;
    uint64_t watch_start;
    uint64_t watch_end;
    uint32_t wx_write_transitions;
    uint32_t wx_exec_transitions;
    uint32_t wave_count;
    smc_wave_record_t waves[SMC_MAX_WAVES];
} vclock_smc_state_t;

void                      vclock_smc_init(void);
void                      vclock_set_enabled(bool enable);
bool                      vclock_is_enabled(void);
void                      vclock_configure(uint64_t base_tsc, uint64_t step_cycles);
void                      vclock_sync_hw_cr4_for_target_entry(void);
void                      vclock_sync_hw_cr4_for_kernel_exit(void);

bool                      smc_arm_range(uint64_t start_vaddr, uint64_t len);
bool                      smc_arm_auto_target(void);
void                      smc_disarm(void);
bool                      smc_is_enabled(void);
bool                      smc_dump_wave(uint32_t wave_id, const char *out_path);

// Invoked on Ring-3 traps (#GP Vec 13 for RDTSC/RDTSCP, #PF Vec 14 for W<->X SMC transitions)
// Returns NEXUS_TRAP_HANDLED_CONTINUE (1) if handled, NEXUS_TRAP_PASS (0) otherwise.
int                       vclock_smc_handle_trap(int event_type, nexus_regs_t *regs, uint64_t fault_addr);

const vclock_smc_state_t *vclock_smc_get_state(void);
int                       vclock_cli_dispatch(int argc, char **argv);
int                       smc_cli_dispatch(int argc, char **argv);

EXTERN_C_END
