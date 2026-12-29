#pragma once

#include "types.h"
#include "arch_x86_64.h"
#include "../sdk/nexus_plugin.h"

EXTERN_C_BEGIN

#define SANDBOX_MAX_SW_BPS      32
#define SANDBOX_MAX_TRACE_LOG   128
#define SANDBOX_STDOUT_CAP      2048

#define NEXUS_LINUX_TLS_PAGE    0x05F02000ULL
#define NEXUS_CALL_HARNESS_PAGE 0x05F03000ULL

typedef struct {
    bool     active;
    uint64_t addr;
    uint8_t  saved_byte;
    uint32_t hit_count;
} sw_bp_t;

typedef struct {
    uint64_t rip;
    uint64_t rax;
    uint64_t rbx;
    uint64_t rcx;
    uint64_t rdx;
    uint64_t rdi;
    uint64_t rsi;
    uint64_t rflags;
    char     disasm[64];
} trace_record_t;

typedef enum {
    SANDBOX_IDLE       = 0,
    SANDBOX_RUNNING    = 1,
    SANDBOX_PAUSED_BP  = 2,
    SANDBOX_PAUSED_STEP= 3,
    SANDBOX_EXITED     = 4,
    SANDBOX_FAULTED    = 5
} sandbox_state_t;

typedef struct {
    sandbox_state_t state;
    bool            in_target_context;
    int             exit_code;
    uint64_t        last_fault_vector;
    uint64_t        last_fault_addr;
    uint64_t        total_steps_executed;
    uint32_t        max_trace_steps;
    bool            trace_recording;

    // Live & previous CPU register snapshots (so UI highlights register deltas!)
    cpu_context_t   regs;
    cpu_context_t   prev_regs;

    // Target FPU/XMM0..XMM15 state (512-byte FXSAVE64 format) and Linux x86_64 TLS metadata
    ALIGNED(16) uint8_t fxsave_state[512];
    uint64_t            fs_base;
    uint64_t            tls_canary;

    // Target arguments / stdin buffer for crackme testing!
    char            arg_input[128];
    size_t          stdin_pos;

    // Captured target stdout from INT 0x80 SYS_write
    char            stdout_buf[SANDBOX_STDOUT_CAP];
    size_t          stdout_len;

    // Software breakpoints (0xCC)
    sw_bp_t         sw_bps[SANDBOX_MAX_SW_BPS];

    // Ring buffer / list of instruction trace records
    int             trace_count;
    trace_record_t  trace_log[SANDBOX_MAX_TRACE_LOG];
} sandbox_t;

extern sandbox_t g_sandbox;

// Low-level x87/SSE enablement and 512-byte FXSAVE64 context helpers (boot.asm)
void arch_enable_fpu_sse(void);
void arch_fxsave64(void *buf_512_aligned16);
void arch_fxrstor64(const void *buf_512_aligned16);

// Core Ring-0 trap and single-step multiplex registration callbacks
typedef int  (*sandbox_trap_hook_fn)(int event_type, nexus_regs_t *regs, uint64_t fault_or_dr6);
typedef bool (*sandbox_tf_query_fn)(void);
void sandbox_register_core_trap_hook(sandbox_trap_hook_fn fn);
void sandbox_register_tf_query_hook(sandbox_tf_query_fn fn);

void sandbox_init(void);
bool sandbox_reset_target(const char *arg_or_stdin);

// Execution controls
bool sandbox_step_single(void);              // Execute 1 instruction via hardware RFLAGS.TF!
bool sandbox_step_n(uint32_t count);         // Execute N instructions recording trace & checking BPs
bool sandbox_continue(uint32_t max_insns);   // Run until exit, breakpoint, watchpoint, or fault

// Standalone Ring-3 native function execution harness (SysV ELF64 and Win64 PE32+)
bool sandbox_call_function(uint64_t func_vaddr,
                           uint64_t arg0,
                           uint64_t arg1,
                           uint64_t arg2,
                           uint64_t arg3,
                           uint64_t *out_rax,
                           uint32_t max_insns);

// Software Breakpoints (INT 3 / 0xCC)
bool sandbox_set_sw_bp(uint64_t vaddr);
bool sandbox_clear_sw_bp(uint64_t vaddr);
void sandbox_clear_all_sw_bps(void);
const sw_bp_t *sandbox_find_sw_bp(uint64_t vaddr);

// Called from IDT ISR handler when an exception/interrupt fires while g_sandbox.in_target_context == true
// Returns true if handled/recovered by sandbox (modifying frame `ctx` in-place to continue or unwind to kernel!)
bool sandbox_handle_exception(cpu_context_t *ctx);

EXTERN_C_END
