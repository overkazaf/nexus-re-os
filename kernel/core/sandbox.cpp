#include "sandbox.h"
#include "coverage.h"
#include "cross_arch.h"
#include "frida_dsl.h"
#include "klibc.h"
#include "paging_ring3.h"
#include "pe_win64.h"
#include "plugin_mgr.h"
#include "re_core.h"
#include "timetravel.h"
#include "vclock_smc.h"

sandbox_t g_sandbox;

extern "C" {
uint64_t g_sandbox_host_rsp = 0;
void     sandbox_enter_context(const cpu_context_t *ctx);
void     sandbox_exit_trampoline(void);
void     hw_debug_activate_hardware(void);
void     hw_debug_deactivate_hardware(void);
}

namespace {

constexpr uint32_t kMsrIa32FsBase     = 0xC0000100U;
constexpr uint32_t kMsrIa32GsBase     = 0xC0000101U;

constexpr uint64_t kLinuxTlsCanary    = 0x4E58544C5343414EULL;
constexpr uint64_t kLinuxTlsPtrGuard  = 0x4E58505452475244ULL;
constexpr uint64_t kCallHarnessRetVa  = NEXUS_LINUX_TLS_PAGE + 0xFF0ULL;

constexpr uint64_t kArchSetGs         = 0x1001ULL;
constexpr uint64_t kArchSetFs         = 0x1002ULL;
constexpr uint64_t kArchGetFs         = 0x1003ULL;
constexpr uint64_t kArchGetGs         = 0x1004ULL;
constexpr uint64_t kUserCanonicalLim  = 0x0000800000000000ULL;

static_assert((__builtin_offsetof(sandbox_t, fxsave_state) & 0xFULL) == 0ULL,
              "sandbox_t::fxsave_state must be 16-byte aligned");
static_assert(alignof(sandbox_t) >= 16U,
              "sandbox_t must be 16-byte aligned");

ALIGNED(16) uint8_t  g_host_fxsave_state[512];
sandbox_trap_hook_fn g_core_trap_hook     = nullptr;
sandbox_tf_query_fn  g_core_tf_query_hook = nullptr;

inline void write_msr_fs_base(uint64_t val) {
    uint16_t sel = 0U;
    __asm__ volatile("mov %%fs, %0" : "=r"(sel));
    if ((sel & 0xFFFCU) != 0U) {
        const uint16_t null_sel = 0U;
        __asm__ volatile("mov %0, %%fs" : : "r"(null_sel));
    }
    const uint32_t lo = (uint32_t)(val & 0xFFFFFFFFULL);
    const uint32_t hi = (uint32_t)(val >> 32);
    __asm__ volatile("wrmsr" : : "c"(kMsrIa32FsBase), "a"(lo), "d"(hi));
}

inline void write_msr_gs_base(uint64_t val) {
    uint16_t sel = 0U;
    __asm__ volatile("mov %%gs, %0" : "=r"(sel));
    if ((sel & 0xFFFCU) != 0U) {
        const uint16_t null_sel = 0U;
        __asm__ volatile("mov %0, %%gs" : : "r"(null_sel));
    }
    const uint32_t lo = (uint32_t)(val & 0xFFFFFFFFULL);
    const uint32_t hi = (uint32_t)(val >> 32);
    __asm__ volatile("wrmsr" : : "c"(kMsrIa32GsBase), "a"(lo), "d"(hi));
}

void init_default_fxsave_state(uint8_t *fx) {
    kmemset(fx, 0, 512);
    *(uint16_t *)(fx + 0)  = 0x037FU;     // x87 FCW
    *(uint32_t *)(fx + 24) = 0x00001F80U; // SSE MXCSR (all SIMD FP exceptions masked)
    *(uint32_t *)(fx + 28) = 0x0000FFFFU; // MXCSR_MASK
}

void init_linux_tls_page() {
    uint8_t *tls = (uint8_t *)(uintptr_t)NEXUS_LINUX_TLS_PAGE;
    kmemset(tls, 0, 0x1000);
    *(uint64_t *)(tls + 0x00) = NEXUS_LINUX_TLS_PAGE; // glibc/Bionic TCB self-pointer fs:[0x0]
    *(uint64_t *)(tls + 0x10) = NEXUS_LINUX_TLS_PAGE; // dtv pointer fs:[0x10]
    *(uint64_t *)(tls + 0x28) = kLinuxTlsCanary;      // stack-protector canary fs:[0x28]
    *(uint64_t *)(tls + 0x30) = kLinuxTlsPtrGuard;    // pointer guard fs:[0x30]
    g_sandbox.fs_base         = NEXUS_LINUX_TLS_PAGE;
    g_sandbox.tls_canary      = kLinuxTlsCanary;
    write_msr_fs_base(g_sandbox.fs_base);
}

void sync_target_segment_bases() {
    if (g_target.is_pe64) {
        write_msr_gs_base(NEXUS_WINAPI_TEB_PEB_PAGE);
    } else {
        if (g_sandbox.fs_base == 0ULL) {
            init_linux_tls_page();
        } else {
            write_msr_fs_base(g_sandbox.fs_base);
        }
    }
}

bool needs_forced_tf_multiplex() {
    if (frida_dsl_needs_tf_multiplex()) {
        return true;
    }
    if (g_core_tf_query_hook != nullptr && g_core_tf_query_hook()) {
        return true;
    }
    return false;
}

enum exec_mode_t {
    EXEC_SINGLE_STEP        = 0,
    EXEC_STEP_N             = 1,
    EXEC_CONTINUE_UNBOUNDED = 2,
    EXEC_CONTINUE_BOUNDED   = 3
};

exec_mode_t g_exec_mode               = EXEC_SINGLE_STEP;
uint32_t    g_steps_remaining         = 0;
bool        g_sandbox_forced_tf       = false;
bool        g_stepping_over_bp        = false;
uint64_t    g_step_over_bp_addr       = 0;
bool        g_record_step_trace       = false;
bool        g_ttd_record_intermediate = false;
uint64_t    g_current_insn_rip        = 0;
bool        g_sw_bp_armed[SANDBOX_MAX_SW_BPS];

bool is_valid_sandbox_range(uint64_t addr, size_t len) {
    const uint64_t active_span = (g_target.loaded &&
                                  g_target.end_vaddr > (NEXUS_SANDBOX_BASE + NEXUS_SANDBOX_SIZE))
                                     ? (NEXUS_SANDBOX_EXT_LIMIT - NEXUS_SANDBOX_BASE)
                                     : NEXUS_SANDBOX_SIZE;
    if (len > active_span) {
        return false;
    }
    return addr >= NEXUS_SANDBOX_BASE &&
           (addr + len) <= (NEXUS_SANDBOX_BASE + active_span) &&
           (addr + len) >= addr;
}

sw_bp_t *find_mutable_sw_bp(uint64_t vaddr) {
    for (int i = 0; i < SANDBOX_MAX_SW_BPS; ++i) {
        if (g_sandbox.sw_bps[i].active && g_sandbox.sw_bps[i].addr == vaddr) {
            return &g_sandbox.sw_bps[i];
        }
    }
    return nullptr;
}

// Temporarily inject 0xCC into mapped target memory ONLY while target executes!
void arm_sw_bps(bool skip_addr_flag, uint64_t skip_addr) {
    for (int i = 0; i < SANDBOX_MAX_SW_BPS; ++i) {
        sw_bp_t *bp = &g_sandbox.sw_bps[i];
        if (!bp->active || !is_valid_sandbox_range(bp->addr, 1)) {
            continue;
        }
        if (skip_addr_flag && bp->addr == skip_addr) {
            continue;
        }
        if (!g_sw_bp_armed[i]) {
            uint8_t *p     = (uint8_t *)(uintptr_t)bp->addr;
            bp->saved_byte = *p;
            *p             = 0xCCU;
            g_sw_bp_armed[i] = true;
        }
    }
}

// Restore clean original instruction bytes whenever returning to kernel/plugins/UI!
void disarm_sw_bps() {
    for (int i = 0; i < SANDBOX_MAX_SW_BPS; ++i) {
        if (g_sw_bp_armed[i]) {
            sw_bp_t *bp = &g_sandbox.sw_bps[i];
            if (is_valid_sandbox_range(bp->addr, 1)) {
                *(uint8_t *)(uintptr_t)bp->addr = bp->saved_byte;
            }
            g_sw_bp_armed[i] = false;
        }
    }
}

bool rip_matches_enabled_hw_bp(uint64_t rip) {
    for (int i = 0; i < 4; ++i) {
        if (hw_debug_is_enabled(i) && hw_debug_get_addr(i) == rip) {
            return true;
        }
    }
    return false;
}

void sync_regs_from_ctx(const cpu_context_t *ctx) {
    g_sandbox.regs = *ctx;
    if (g_sandbox_forced_tf) {
        g_sandbox.regs.rflags &= ~RFLAGS_TF;
    }
    g_sandbox.regs.rflags &= ~RFLAGS_RF;
}

void record_trace_entry(uint64_t executed_rip, const cpu_context_t *post_ctx) {
    trace_record_t rec;
    kmemset(&rec, 0, sizeof(rec));
    rec.rip    = executed_rip;
    rec.rax    = post_ctx->rax;
    rec.rbx    = post_ctx->rbx;
    rec.rcx    = post_ctx->rcx;
    rec.rdx    = post_ctx->rdx;
    rec.rdi    = post_ctx->rdi;
    rec.rsi    = post_ctx->rsi;
    rec.rflags = post_ctx->rflags & ~(RFLAGS_TF | RFLAGS_RF);

    nexus_insn_t insn;
    if (re_disasm_one(executed_rip, &insn) > 0) {
        if (insn.operands[0] != '\0') {
            ksnprintf(rec.disasm, sizeof(rec.disasm), "%s %s", insn.mnemonic, insn.operands);
        } else {
            kstrncpy(rec.disasm, insn.mnemonic, sizeof(rec.disasm) - 1);
        }
    } else {
        kstrcpy(rec.disasm, "db ??");
    }

    if (g_sandbox.trace_count < SANDBOX_MAX_TRACE_LOG) {
        g_sandbox.trace_log[g_sandbox.trace_count++] = rec;
    } else {
        kmemmove(&g_sandbox.trace_log[0],
                 &g_sandbox.trace_log[1],
                 (SANDBOX_MAX_TRACE_LOG - 1) * sizeof(trace_record_t));
        g_sandbox.trace_log[SANDBOX_MAX_TRACE_LOG - 1] = rec;
    }
}

bool unwind_to_kernel(cpu_context_t *ctx) {
    disarm_sw_bps();
    hw_debug_deactivate_hardware();
    vclock_sync_hw_cr4_for_kernel_exit();
    arch_fxrstor64(g_host_fxsave_state);
    g_sandbox.in_target_context = false;
    g_stepping_over_bp          = false;

    ctx->rip    = (uint64_t)(uintptr_t)&sandbox_exit_trampoline;
    ctx->cs     = GDT_KERNEL_CS;
    ctx->ss     = GDT_KERNEL_DS;
    ctx->rflags = 0x002ULL;
    ctx->rsp    = g_sandbox_host_rsp;
    return true;
}

bool resume_target_from_trap(cpu_context_t *ctx, bool allow_step_over_bp) {
    ctx->cs     = sandbox_get_ring3_mode() ? GDT_USER_CS : GDT_KERNEL_CS;
    ctx->ss     = sandbox_get_ring3_mode() ? GDT_USER_DS : GDT_KERNEL_DS;
    ctx->rflags = (ctx->rflags & ~(RFLAGS_IF | 0x3000ULL)) | 0x002ULL;

    const sw_bp_t *bp_at_rip = allow_step_over_bp ? sandbox_find_sw_bp(ctx->rip) : nullptr;
    if (bp_at_rip != nullptr) {
        g_stepping_over_bp  = true;
        g_step_over_bp_addr = ctx->rip;
        g_sandbox_forced_tf = true;
        ctx->rflags |= RFLAGS_TF;
        arm_sw_bps(true, ctx->rip);
    } else {
        g_stepping_over_bp = false;
        if (g_exec_mode == EXEC_CONTINUE_UNBOUNDED && !needs_forced_tf_multiplex()) {
            ctx->rflags &= ~RFLAGS_TF;
            g_sandbox_forced_tf = false;
        } else {
            ctx->rflags |= RFLAGS_TF;
            g_sandbox_forced_tf = true;
        }
        arm_sw_bps(false, 0);
    }

    if (rip_matches_enabled_hw_bp(ctx->rip)) {
        ctx->rflags |= RFLAGS_RF;
    }

    g_current_insn_rip          = ctx->rip;
    sync_target_segment_bases();
    vclock_sync_hw_cr4_for_target_entry();
    hw_debug_activate_hardware();
    arch_fxrstor64(g_sandbox.fxsave_state);
    g_sandbox.in_target_context = true;
    return true;
}

int invoke_plugin_trap(int event_type, cpu_context_t *ctx, uint64_t fault_or_dr6) {
    if (g_sandbox_forced_tf) {
        ctx->rflags &= ~RFLAGS_TF;
    }
    nexus_regs_t *nregs = reinterpret_cast<nexus_regs_t *>(ctx);
    if (g_core_trap_hook != nullptr) {
        const int crc = g_core_trap_hook(event_type, nregs, fault_or_dr6);
        if (crc != NEXUS_TRAP_PASS) {
            sync_regs_from_ctx(ctx);
            return crc;
        }
    }
    if (event_type == NEXUS_EVENT_FAULT || event_type == NEXUS_EVENT_SINGLE_STEP) {
        const int vrc = vclock_smc_handle_trap(event_type, nregs, fault_or_dr6);
        if (vrc != NEXUS_TRAP_PASS) {
            sync_regs_from_ctx(ctx);
            return vrc;
        }
    }
    if (event_type == NEXUS_EVENT_HW_BREAKPOINT || event_type == NEXUS_EVENT_SINGLE_STEP) {
        const int frc = frida_dsl_handle_trap(event_type, nregs, fault_or_dr6);
        if (frc != NEXUS_TRAP_PASS) {
            sync_regs_from_ctx(ctx);
            return frc;
        }
    }
    const int rc = plugin_dispatch_trap(event_type, ctx, fault_or_dr6);
    sync_regs_from_ctx(ctx);
    return rc;
}

void print_target_stdout_live(const char *data, size_t len) {
    size_t pos = 0;
    while (pos < len) {
        size_t end = pos;
        while (end < len && data[end] != '\n') {
            ++end;
        }
        size_t line_len = end - pos;
        if (line_len > 0 && data[pos + line_len - 1] == '\r') {
            --line_len;
        }
        if (line_len > 0 || end < len) {
            // Skip printing a trailing empty segment right after final '\n'
            if (line_len > 0 || pos == 0) {
                kprintf_color(COLOR_NEON_GREEN, "\x1b[92m",
                              "[TARGET STDOUT] %.*s\n", (int)line_len, data + pos);
            }
        }
        pos = (end < len) ? (end + 1) : len;
    }
}

// Emulate Linux x86_64 syscalls & Win64 IAT traps triggered via INT 0x80 or `syscall` (0F 05)
bool emulate_linux_syscall(cpu_context_t *ctx, uint64_t insn_rip) {
    if (ctx->rax == 60ULL &&
        insn_rip >= NEXUS_CALL_HARNESS_PAGE &&
        insn_rip < (NEXUS_CALL_HARNESS_PAGE + 64ULL)) {
        g_sandbox.exit_code = (int)ctx->rdi;
        g_sandbox.total_steps_executed++;
        sync_regs_from_ctx(ctx);
        g_sandbox.state = SANDBOX_EXITED;
        return unwind_to_kernel(ctx);
    }

    sync_regs_from_ctx(ctx);
    const int hook_rc = invoke_plugin_trap(NEXUS_EVENT_SYSCALL, ctx, ctx->rax);
    if (hook_rc == NEXUS_TRAP_HANDLED_STOP) {
        g_sandbox.state = SANDBOX_PAUSED_BP;
        return unwind_to_kernel(ctx);
    }

    if (hook_rc != NEXUS_TRAP_HANDLED_CONTINUE) {
        if (g_target.is_pe64 && ((ctx->rax & NEXUS_WINAPI_SYSCALL_TAG) != 0ULL)) {
            const bool should_exit = pe64_emulate_winapi(ctx, (uint32_t)(ctx->rax & 0x7FFFFFFFULL));
            if (should_exit) {
                g_sandbox.total_steps_executed++;
                cov_record_pc(insn_rip);
                if (g_record_step_trace || g_sandbox.trace_recording) {
                    record_trace_entry(insn_rip, ctx);
                }
                sync_regs_from_ctx(ctx);
                g_sandbox.state = SANDBOX_EXITED;
                return unwind_to_kernel(ctx);
            }
        } else {
            const uint64_t sysno = ctx->rax;
            switch (sysno) {
                case 0: { // SYS_read(fd=rdi, buf=rsi, count=rdx)
                    const uint64_t fd    = ctx->rdi;
                    const uint64_t buf   = ctx->rsi;
                    const size_t   count = (size_t)ctx->rdx;
                    if (fd == 0 && count > 0 && is_valid_sandbox_range(buf, count)) {
                        const size_t total_in = kstrlen(g_sandbox.arg_input);
                        const size_t avail    = (total_in > g_sandbox.stdin_pos)
                                                    ? (total_in - g_sandbox.stdin_pos)
                                                    : 0;
                        const size_t n = (count < avail) ? count : avail;
                        if (n > 0) {
                            kmemcpy((void *)(uintptr_t)buf,
                                    g_sandbox.arg_input + g_sandbox.stdin_pos,
                                    n);
                            g_sandbox.stdin_pos += n;
                        }
                        ctx->rax = n;
                    } else {
                        ctx->rax = 0;
                    }
                    break;
                }
                case 1: { // SYS_write(fd=rdi, buf=rsi, count=rdx)
                    const uint64_t buf   = ctx->rsi;
                    const size_t   count = (size_t)ctx->rdx;
                    if (count > 0 && is_valid_sandbox_range(buf, count)) {
                        const char *src = (const char *)(uintptr_t)buf;
                        if (g_sandbox.stdout_len + 1 < SANDBOX_STDOUT_CAP) {
                            const size_t room = (SANDBOX_STDOUT_CAP - 1) - g_sandbox.stdout_len;
                            const size_t copy_n = (count < room) ? count : room;
                            kmemcpy(g_sandbox.stdout_buf + g_sandbox.stdout_len, src, copy_n);
                            g_sandbox.stdout_len += copy_n;
                            g_sandbox.stdout_buf[g_sandbox.stdout_len] = '\0';
                        }
                        print_target_stdout_live(src, count);
                        ctx->rax = count;
                    } else {
                        ctx->rax = count;
                    }
                    break;
                }
                case 12: { // SYS_brk(addr=rdi)
                    const uint64_t min_brk = NEXUS_SANDBOX_BASE + 0x00800000ULL;
                    const uint64_t max_brk = NEXUS_SANDBOX_BASE + 0x01800000ULL;
                    if (ctx->rdi >= min_brk && ctx->rdi <= max_brk) {
                        ctx->rax = ctx->rdi;
                    } else {
                        ctx->rax = min_brk;
                    }
                    break;
                }
                case 39: { // SYS_getpid
                    ctx->rax = 1337ULL;
                    break;
                }
                case 101: { // SYS_ptrace (anti-ptrace auto-pass!)
                    ctx->rax = 0ULL;
                    break;
                }
                case 158: { // SYS_arch_prctl(code=rdi, addr=rsi)
                    if (ctx->rdi == kArchSetFs) {
                        if (ctx->rsi < kUserCanonicalLim) {
                            g_sandbox.fs_base = ctx->rsi;
                            write_msr_fs_base(g_sandbox.fs_base);
                            ctx->rax = 0ULL;
                        } else {
                            ctx->rax = (uint64_t)(int64_t)-22;
                        }
                    } else if (ctx->rdi == kArchGetFs) {
                        if (is_valid_sandbox_range(ctx->rsi, sizeof(uint64_t))) {
                            *(uint64_t *)(uintptr_t)ctx->rsi = g_sandbox.fs_base;
                            ctx->rax = 0ULL;
                        } else {
                            ctx->rax = (uint64_t)(int64_t)-14;
                        }
                    } else if (ctx->rdi == kArchSetGs || ctx->rdi == kArchGetGs) {
                        if (ctx->rdi == kArchGetGs && is_valid_sandbox_range(ctx->rsi, sizeof(uint64_t))) {
                            *(uint64_t *)(uintptr_t)ctx->rsi = 0ULL;
                        }
                        ctx->rax = 0ULL;
                    } else {
                        ctx->rax = (uint64_t)(int64_t)-22;
                    }
                    break;
                }
                case 60:  // SYS_exit
                case 231: // SYS_exit_group
                {
                    g_sandbox.exit_code = (int)ctx->rdi;
                    g_sandbox.total_steps_executed++;
                    cov_record_pc(insn_rip);
                    if (g_record_step_trace || g_sandbox.trace_recording) {
                        record_trace_entry(insn_rip, ctx);
                    }
                    sync_regs_from_ctx(ctx);
                    g_sandbox.state = SANDBOX_EXITED;
                    return unwind_to_kernel(ctx);
                }
                default: {
                    ctx->rax = 0ULL;
                    break;
                }
            }
        }
    }

    // Non-exiting syscall completed 1 instruction
    g_sandbox.total_steps_executed++;
    cov_record_pc(insn_rip);
    if (g_record_step_trace || g_sandbox.trace_recording) {
        record_trace_entry(insn_rip, ctx);
    }
    sync_regs_from_ctx(ctx);
    g_stepping_over_bp = false;

    if (g_exec_mode == EXEC_SINGLE_STEP) {
        g_sandbox.state = SANDBOX_PAUSED_STEP;
        return unwind_to_kernel(ctx);
    }
    if (g_exec_mode == EXEC_STEP_N || g_exec_mode == EXEC_CONTINUE_BOUNDED) {
        if (g_steps_remaining > 0) {
            --g_steps_remaining;
        }
        if (g_steps_remaining == 0) {
            g_sandbox.state = SANDBOX_PAUSED_STEP;
            return unwind_to_kernel(ctx);
        }
    }

    if (g_ttd_record_intermediate && sandbox_find_sw_bp(ctx->rip) == nullptr) {
        ttd_record_step_checkpoint();
        g_sandbox.prev_regs = g_sandbox.regs;
    }
    return resume_target_from_trap(ctx, false);
}

bool reject_if_non_native_arch(void) {
    if (!cross_arch_is_native_x86_64()) {
        kprintf_color(COLOR_NEON_AMBER, "\x1b[93m",
                      "[SANDBOX] Target architecture is %s (non-x86_64); use 'xemu [arg]' / 'xtrace' Cross-Arch CPU Emulator plugin!\n",
                      cross_arch_name(g_target.elf_machine, g_target.is_pe64));
        return true;
    }
    return false;
}

bool launch_target_execution(exec_mode_t mode, uint32_t step_budget, bool record_trace) {
    if (!g_target.loaded || !cross_arch_is_native_x86_64()) {
        return false;
    }
    if (g_sandbox.regs.rip == 0) {
        if (!sandbox_reset_target("")) {
            return false;
        }
    }
    if (g_sandbox.state == SANDBOX_EXITED || g_sandbox.state == SANDBOX_FAULTED) {
        return false;
    }

    if (mode == EXEC_SINGLE_STEP || mode == EXEC_STEP_N) {
        ttd_record_step_checkpoint();
    }
    g_ttd_record_intermediate = (mode == EXEC_STEP_N && step_budget <= 64U);

    g_sandbox.prev_regs = g_sandbox.regs;
    g_exec_mode         = mode;
    g_steps_remaining   = step_budget;
    g_record_step_trace = record_trace;
    g_current_insn_rip  = g_sandbox.regs.rip;
    g_sandbox.state     = SANDBOX_RUNNING;

    cpu_context_t enter_ctx = g_sandbox.regs;
    enter_ctx.cs            = sandbox_get_ring3_mode() ? GDT_USER_CS : GDT_KERNEL_CS;
    enter_ctx.ss            = sandbox_get_ring3_mode() ? GDT_USER_DS : GDT_KERNEL_DS;
    g_sandbox.regs.cs       = enter_ctx.cs;
    g_sandbox.regs.ss       = enter_ctx.ss;
    enter_ctx.rflags        = (enter_ctx.rflags & ~(RFLAGS_IF | RFLAGS_TF | RFLAGS_RF | 0x3000ULL)) | 0x002ULL;

    const sw_bp_t *bp_at_rip = sandbox_find_sw_bp(enter_ctx.rip);
    if (bp_at_rip != nullptr) {
        // Step 1 instruction WITHOUT 0xCC at starting RIP before arming it
        g_stepping_over_bp  = true;
        g_step_over_bp_addr = enter_ctx.rip;
        g_sandbox_forced_tf = true;
        enter_ctx.rflags |= RFLAGS_TF;
        arm_sw_bps(true, enter_ctx.rip);
    } else {
        g_stepping_over_bp = false;
        if (mode == EXEC_CONTINUE_UNBOUNDED && !needs_forced_tf_multiplex()) {
            g_sandbox_forced_tf = false;
        } else {
            g_sandbox_forced_tf = true;
            enter_ctx.rflags |= RFLAGS_TF;
        }
        arm_sw_bps(false, 0);
    }

    if (rip_matches_enabled_hw_bp(enter_ctx.rip)) {
        enter_ctx.rflags |= RFLAGS_RF;
    }

    hw_debug_write_dr6(0);
    sync_target_segment_bases();
    vclock_sync_hw_cr4_for_target_entry();
    hw_debug_activate_hardware();
    arch_fxsave64(g_host_fxsave_state);
    arch_fxrstor64(g_sandbox.fxsave_state);
    g_sandbox.in_target_context = true;

    sandbox_enter_context(&enter_ctx);

    // Guaranteed clean post-exit state on return from sandbox_exit_trampoline
    arch_fxrstor64(g_host_fxsave_state);
    g_ttd_record_intermediate   = false;
    g_sandbox.in_target_context = false;
    vclock_sync_hw_cr4_for_kernel_exit();
    hw_debug_deactivate_hardware();
    disarm_sw_bps();
    return true;
}

} // namespace

extern "C" void sandbox_register_core_trap_hook(sandbox_trap_hook_fn fn) {
    g_core_trap_hook = fn;
}

extern "C" void sandbox_register_tf_query_hook(sandbox_tf_query_fn fn) {
    g_core_tf_query_hook = fn;
}

extern "C" void sandbox_init(void) {
    kmemset(&g_sandbox, 0, sizeof(g_sandbox));
    kmemset(g_sw_bp_armed, 0, sizeof(g_sw_bp_armed));
    init_default_fxsave_state(g_sandbox.fxsave_state);
    g_sandbox.state           = SANDBOX_IDLE;
    g_sandbox.max_trace_steps = SANDBOX_MAX_TRACE_LOG;
    g_sandbox.trace_recording = false;
    g_sandbox.regs.cs         = sandbox_get_ring3_mode() ? GDT_USER_CS : GDT_KERNEL_CS;
    g_sandbox.regs.ss         = sandbox_get_ring3_mode() ? GDT_USER_DS : GDT_KERNEL_DS;
}

extern "C" bool sandbox_reset_target(const char *arg_or_stdin) {
    if (!g_target.loaded) {
        return false;
    }

    disarm_sw_bps();
    hw_debug_deactivate_hardware();
    hw_debug_write_dr6(0);
    ttd_clear_history();

    // Preserve live patches in mapped code/data memory while zeroing writable .bss tails
    for (int i = 0; i < g_target.segment_count; ++i) {
        const re_segment_t &seg = g_target.segments[i];
        if (seg.p_type == 1 && (seg.p_flags & 0x2U) != 0 && seg.memsz > seg.filesz) {
            uint64_t seg_vaddr = seg.vaddr;
            if (seg_vaddr < NEXUS_SANDBOX_BASE) {
                seg_vaddr += g_target.load_bias;
            }
            const uint64_t bss_start = seg_vaddr + seg.filesz;
            const uint64_t bss_len   = seg.memsz - seg.filesz;
            if (is_valid_sandbox_range(bss_start, (size_t)bss_len) &&
                (bss_start + bss_len) <= NEXUS_WINAPI_THUNK_BASE) {
                kmemset((void *)(uintptr_t)bss_start, 0, (size_t)bss_len);
            }
        }
    }

    // Zero entire 260 KiB sandbox stack region [STACK_TOP - 0x40000, STACK_TOP + 0x1000)
    const uint64_t stack_region_low  = NEXUS_SANDBOX_STACK_TOP - 0x40000ULL;
    const uint64_t stack_region_size = 0x41000ULL;
    kmemset((void *)(uintptr_t)stack_region_low, 0, (size_t)stack_region_size);

    // Populate stdin buffer for SYS_read(0, ...) / Win32 ReadFile(STD_INPUT_HANDLE, ...)
    kmemset(g_sandbox.arg_input, 0, sizeof(g_sandbox.arg_input));
    g_sandbox.stdin_pos = 0;
    const bool has_arg  = (arg_or_stdin != nullptr && arg_or_stdin[0] != '\0');
    if (has_arg) {
        kstrncpy(g_sandbox.arg_input, arg_or_stdin, sizeof(g_sandbox.arg_input) - 3);
        const size_t alen = kstrlen(g_sandbox.arg_input);
        if (alen == 0 || g_sandbox.arg_input[alen - 1] != '\n') {
            g_sandbox.arg_input[alen]     = '\n';
            g_sandbox.arg_input[alen + 1] = '\0';
        }
    }

    // Clear captured stdout, execution telemetry, and target FPU/SIMD state
    kmemset(g_sandbox.stdout_buf, 0, sizeof(g_sandbox.stdout_buf));
    g_sandbox.stdout_len           = 0;
    g_sandbox.exit_code            = 0;
    g_sandbox.last_fault_vector    = 0;
    g_sandbox.last_fault_addr      = 0;
    g_sandbox.total_steps_executed = 0;
    g_sandbox.trace_count          = 0;
    init_default_fxsave_state(g_sandbox.fxsave_state);

    if (!cross_arch_is_native_x86_64()) {
        kmemset(&g_sandbox.regs, 0, sizeof(g_sandbox.regs));
        g_sandbox.regs.rip          = g_target.entry_vaddr;
        g_sandbox.regs.rsp          = NEXUS_SANDBOX_STACK_TOP;
        g_sandbox.regs.cs           = sandbox_get_ring3_mode() ? GDT_USER_CS : GDT_KERNEL_CS;
        g_sandbox.regs.ss           = sandbox_get_ring3_mode() ? GDT_USER_DS : GDT_KERNEL_DS;
        g_sandbox.regs.rflags       = 0x002ULL;
        g_sandbox.fs_base           = 0ULL;
        g_sandbox.tls_canary        = 0ULL;
        g_sandbox.prev_regs         = g_sandbox.regs;
        g_sandbox.state             = SANDBOX_IDLE;
        g_sandbox.in_target_context = false;
        paging_sync_sandbox_perms();
        return true;
    }

    uint64_t str_cursor = NEXUS_SANDBOX_STACK_TOP - 256ULL;
    char    *argv0_ptr  = (char *)(uintptr_t)str_cursor;
    kstrncpy(argv0_ptr, g_target.filepath, 95);
    argv0_ptr[95] = '\0';
    str_cursor += kstrlen(argv0_ptr) + 1;

    char *argv1_ptr = nullptr;
    if (has_arg) {
        argv1_ptr = (char *)(uintptr_t)str_cursor;
        kstrncpy(argv1_ptr, arg_or_stdin, 120);
        argv1_ptr[120] = '\0';
    }

    const uint64_t frame_top = (NEXUS_SANDBOX_STACK_TOP - 320ULL) & ~0xFULL;
    kmemset(&g_sandbox.regs, 0, sizeof(g_sandbox.regs));
    g_sandbox.regs.rip    = g_target.entry_vaddr;
    g_sandbox.regs.cs     = sandbox_get_ring3_mode() ? GDT_USER_CS : GDT_KERNEL_CS;
    g_sandbox.regs.ss     = sandbox_get_ring3_mode() ? GDT_USER_DS : GDT_KERNEL_DS;
    g_sandbox.regs.rflags = 0x002ULL; // IF = 0, IOPL = 0 inside target sandbox context

    if (g_target.is_pe64) {
        // Ensure synthetic 4-KiB Win64 IAT thunk page (0x05F00000) is marked R-X in W^X PTEs
        bool thunk_page_mapped = false;
        for (int i = 0; i < g_target.segment_count; ++i) {
            const re_segment_t &seg = g_target.segments[i];
            if (seg.p_type == 1 &&
                seg.vaddr <= NEXUS_WINAPI_THUNK_BASE &&
                (seg.vaddr + seg.memsz) >= (NEXUS_WINAPI_THUNK_BASE + 0x1000ULL) &&
                (seg.p_flags & 0x1U) != 0) {
                thunk_page_mapped = true;
                break;
            }
        }
        if (!thunk_page_mapped && g_target.segment_count < RE_MAX_SEGMENTS) {
            re_segment_t &tseg = g_target.segments[g_target.segment_count++];
            tseg.p_type        = 1U;
            tseg.p_flags       = 0x5U; // PF_R | PF_X
            tseg.file_offset   = 0ULL;
            tseg.vaddr         = NEXUS_WINAPI_THUNK_BASE;
            tseg.filesz        = 0x1000ULL;
            tseg.memsz         = 0x1000ULL;
        }

        // Synthesize BaseThreadInitThunk return stub at 0x05F00F00:
        //   mov ecx, eax; mov eax, (0x80000000 | exit_idx); int 0x80
        uint32_t exit_syscall_eax = (uint32_t)NEXUS_WINAPI_SYSCALL_TAG;
        for (int i = 0; i < g_target.import_count && i < RE_MAX_IMPORTS; ++i) {
            if (kstrcasecmp(g_target.imports[i].func_name, "ExitProcess") == 0) {
                const uint64_t tv = g_target.imports[i].thunk_vaddr;
                if (is_valid_sandbox_range(tv, 5)) {
                    const uint8_t *tp = (const uint8_t *)(uintptr_t)tv;
                    if (tp[0] == 0xB8U) {
                        uint32_t tag_val = 0;
                        kmemcpy(&tag_val, tp + 1, sizeof(uint32_t));
                        if ((tag_val & 0x80000000U) != 0) {
                            exit_syscall_eax = tag_val;
                        }
                    }
                }
                break;
            }
        }

        const uint64_t exit_stub_vaddr = NEXUS_WINAPI_THUNK_BASE + 0xF00ULL;
        uint8_t       *ret_stub        = (uint8_t *)(uintptr_t)exit_stub_vaddr;
        ret_stub[0]                    = 0x89U; // mov ecx, eax
        ret_stub[1]                    = 0xC1U;
        ret_stub[2]                    = 0xB8U; // mov eax, exit_syscall_eax
        kmemcpy(&ret_stub[3], &exit_syscall_eax, sizeof(uint32_t));
        ret_stub[7]                    = 0xCDU; // int 0x80
        ret_stub[8]                    = 0x80U;
        ret_stub[9]                    = 0x89U; // fallback: mov edi, ecx; mov eax, 60; int 0x80
        ret_stub[10]                   = 0xCFU;
        ret_stub[11]                   = 0xB8U;
        ret_stub[12]                   = 0x3CU;
        ret_stub[13]                   = 0x00U;
        ret_stub[14]                   = 0x00U;
        ret_stub[15]                   = 0x00U;
        ret_stub[16]                   = 0xCDU;
        ret_stub[17]                   = 0x80U;

        // Initialize authentic Win64 TEB (0x05F01000) & PEB (0x05F01800) for Ring-3 gs:[0x60]
        const uint64_t teb_vaddr = NEXUS_WINAPI_TEB_PEB_PAGE;
        const uint64_t peb_vaddr = NEXUS_WINAPI_TEB_PEB_PAGE + 0x800ULL;
        uint8_t       *teb       = (uint8_t *)(uintptr_t)teb_vaddr;
        uint8_t       *peb       = (uint8_t *)(uintptr_t)peb_vaddr;
        kmemset(teb, 0, 0x1000);

        *(uint64_t *)(teb + 0x08) = NEXUS_SANDBOX_STACK_TOP;
        *(uint64_t *)(teb + 0x10) = stack_region_low;
        *(uint64_t *)(teb + 0x30) = teb_vaddr;                        // NtTib.Self (gs:[0x30])
        *(uint64_t *)(teb + 0x40) = 1337ULL;                          // UniqueProcess
        *(uint64_t *)(teb + 0x48) = 1338ULL;                          // UniqueThread
        *(uint64_t *)(teb + 0x60) = peb_vaddr;                        // PEB pointer (gs:[0x60])
        *(uint32_t *)(teb + 0x68) = 0U;                               // LastErrorValue

        peb[0x02]                 = 0U;                               // BeingDebugged = 0
        *(uint64_t *)(peb + 0x10) = g_target.base_vaddr;              // ImageBaseAddress
        *(uint64_t *)(peb + 0x20) = NEXUS_WINAPI_TEB_PEB_PAGE + 0xC00ULL;
        *(uint64_t *)(peb + 0x30) = NEXUS_SANDBOX_BASE + 0x00800000ULL; // ProcessHeap
        *(uint32_t *)(peb + 0x68) = 0U;                               // NtGlobalFlag = 0
        *(uint32_t *)(peb + 0x118) = 10U;                             // OSMajorVersion (Win10/11)
        *(uint16_t *)(peb + 0x120) = 19045U;                          // OSBuildNumber

        char *cmdline_buf = (char *)(uintptr_t)(NEXUS_WINAPI_TEB_PEB_PAGE + 0xD00ULL);
        if (has_arg) {
            ksnprintf(cmdline_buf, 256, "%s %s", argv0_ptr, argv1_ptr);
        } else {
            ksnprintf(cmdline_buf, 256, "%s", argv0_ptr);
        }

        // Microsoft x64 ABI: 32-byte shadow home space + 8-byte return address ([RSP], RSP % 16 == 8)
        const uint64_t caller_rsp        = frame_top - 48ULL; // 16-byte aligned + 32-byte shadow space
        const uint64_t win64_rsp         = caller_rsp - 8ULL; // RSP % 16 == 8 right after CALL EntryPoint
        *(uint64_t *)(uintptr_t)win64_rsp = exit_stub_vaddr;

        g_sandbox.regs.rsp   = win64_rsp;
        g_sandbox.regs.rcx   = peb_vaddr; // BaseThreadInitThunk passes PEB in RCX
        g_sandbox.regs.rdx   = 0ULL;
        g_sandbox.regs.r8    = 0ULL;
        g_sandbox.regs.r9    = 0ULL;
        g_sandbox.fs_base    = 0ULL;
        g_sandbox.tls_canary = 0ULL;

        write_msr_fs_base(0ULL);
        write_msr_gs_base(teb_vaddr);
    } else {
        // Build Linux x86_64 SysV ABI initial stack frame at 16-byte aligned RSP
        uint64_t *sp        = nullptr;
        uint64_t  stack_rsp = 0;
        const int argc      = has_arg ? 2 : 1;

        if (argc == 1) {
            // 6 qwords (48 bytes) -> 16-byte aligned RSP
            stack_rsp = frame_top - 48ULL;
            sp        = (uint64_t *)(uintptr_t)stack_rsp;
            sp[0]     = 1ULL;                           // argc
            sp[1]     = (uint64_t)(uintptr_t)argv0_ptr; // argv[0]
            sp[2]     = 0ULL;                           // argv[1] = NULL
            sp[3]     = 0ULL;                           // envp[0] = NULL
            sp[4]     = 0ULL;                           // AT_NULL
            sp[5]     = 0ULL;
        } else {
            // 8 qwords (64 bytes) -> 16-byte aligned RSP
            stack_rsp = frame_top - 64ULL;
            sp        = (uint64_t *)(uintptr_t)stack_rsp;
            sp[0]     = 2ULL;                           // argc
            sp[1]     = (uint64_t)(uintptr_t)argv0_ptr; // argv[0]
            sp[2]     = (uint64_t)(uintptr_t)argv1_ptr; // argv[1]
            sp[3]     = 0ULL;                           // argv[2] = NULL
            sp[4]     = 0ULL;                           // envp[0] = NULL
            sp[5]     = 0ULL;                           // AT_NULL
            sp[6]     = 0ULL;
            sp[7]     = 0ULL;
        }

        g_sandbox.regs.rsp = stack_rsp;
        g_sandbox.regs.rdi = (uint64_t)argc;
        g_sandbox.regs.rsi = stack_rsp + 8ULL;
        g_sandbox.regs.rdx = stack_rsp + 8ULL + (uint64_t)(argc + 1) * 8ULL;

        init_linux_tls_page();
        write_msr_gs_base(0ULL);
    }

    paging_sync_sandbox_perms();

    g_sandbox.prev_regs         = g_sandbox.regs;
    g_sandbox.state             = SANDBOX_IDLE;
    g_sandbox.in_target_context = false;
    return true;
}

extern "C" bool sandbox_step_single(void) {
    if (reject_if_non_native_arch()) {
        return false;
    }
    return launch_target_execution(EXEC_SINGLE_STEP, 1, true);
}

extern "C" bool sandbox_step_n(uint32_t count) {
    if (reject_if_non_native_arch()) {
        return false;
    }
    if (count == 0) {
        return true;
    }
    return launch_target_execution(EXEC_STEP_N, count, true);
}

extern "C" bool sandbox_continue(uint32_t max_insns) {
    if (reject_if_non_native_arch()) {
        return false;
    }
    if (max_insns == 0 && !g_sandbox.trace_recording) {
        return launch_target_execution(EXEC_CONTINUE_UNBOUNDED, 0, false);
    }
    const uint32_t budget = (max_insns == 0) ? 500000U : max_insns;
    return launch_target_execution(EXEC_CONTINUE_BOUNDED, budget, g_sandbox.trace_recording);
}

extern "C" bool sandbox_call_function(uint64_t func_vaddr,
                                      uint64_t arg0,
                                      uint64_t arg1,
                                      uint64_t arg2,
                                      uint64_t arg3,
                                      uint64_t *out_rax,
                                      uint32_t max_insns) {
    if (!g_target.loaded || !cross_arch_is_native_x86_64() ||
        !is_valid_sandbox_range(func_vaddr, 1)) {
        return false;
    }

    if (g_target.is_pe64) {
        const uint64_t teb_self = *(const uint64_t *)(uintptr_t)(NEXUS_WINAPI_TEB_PEB_PAGE + 0x30ULL);
        if (teb_self != NEXUS_WINAPI_TEB_PEB_PAGE) {
            if (!sandbox_reset_target("")) {
                return false;
            }
        }
        write_msr_gs_base(NEXUS_WINAPI_TEB_PEB_PAGE);
    } else {
        const uint64_t cur_canary = *(const uint64_t *)(uintptr_t)(NEXUS_LINUX_TLS_PAGE + 0x28ULL);
        if (g_sandbox.fs_base == 0ULL || cur_canary == 0ULL) {
            init_linux_tls_page();
        } else {
            write_msr_fs_base(g_sandbox.fs_base);
        }
    }

    paging_set_sandbox_page_perms(NEXUS_LINUX_TLS_PAGE, true, false);
    volatile uint64_t *ret_slot = (volatile uint64_t *)(uintptr_t)kCallHarnessRetVa;
    *ret_slot = 0ULL;

    // Synthesize Ring-3 return harness at NEXUS_CALL_HARNESS_PAGE (0x05F03000):
    //   movabs [0x05F02FF0], rax ; xor edi, edi ; mov eax, 60 ; int 0x80
    uint8_t *stub = (uint8_t *)(uintptr_t)NEXUS_CALL_HARNESS_PAGE;
    const uint64_t ret_va = kCallHarnessRetVa;
    stub[0]  = 0x48U;
    stub[1]  = 0xA3U;
    kmemcpy(&stub[2], &ret_va, sizeof(uint64_t));
    stub[10] = 0x31U;
    stub[11] = 0xFFU;
    stub[12] = 0xB8U;
    stub[13] = 0x3CU;
    stub[14] = 0x00U;
    stub[15] = 0x00U;
    stub[16] = 0x00U;
    stub[17] = 0xCDU;
    stub[18] = 0x80U;
    stub[19] = 0xEBU;
    stub[20] = 0xFEU;
    paging_set_sandbox_page_perms(NEXUS_CALL_HARNESS_PAGE, false, true);

    // Construct ABI-compliant 16-byte aligned call frame (RSP % 16 == 8 on function entry)
    uint64_t caller_rsp = (NEXUS_SANDBOX_STACK_TOP - 0x2000ULL) & ~0xFULL;
    kmemset((void *)(uintptr_t)(caller_rsp - 0x1000ULL), 0, 0x1100U);
    if (g_target.is_pe64) {
        caller_rsp -= 32ULL; // 32-byte Microsoft x64 shadow home space
    }
    const uint64_t call_rsp = caller_rsp - 8ULL;
    *(uint64_t *)(uintptr_t)call_rsp = NEXUS_CALL_HARNESS_PAGE;

    kmemset(&g_sandbox.regs, 0, sizeof(g_sandbox.regs));
    g_sandbox.regs.rip    = func_vaddr;
    g_sandbox.regs.rsp    = call_rsp;
    g_sandbox.regs.rbp    = caller_rsp;
    g_sandbox.regs.cs     = sandbox_get_ring3_mode() ? GDT_USER_CS : GDT_KERNEL_CS;
    g_sandbox.regs.ss     = sandbox_get_ring3_mode() ? GDT_USER_DS : GDT_KERNEL_DS;
    g_sandbox.regs.rflags = 0x002ULL;

    if (g_target.is_pe64) {
        g_sandbox.regs.rcx = arg0;
        g_sandbox.regs.rdx = arg1;
        g_sandbox.regs.r8  = arg2;
        g_sandbox.regs.r9  = arg3;
    } else {
        g_sandbox.regs.rdi = arg0;
        g_sandbox.regs.rsi = arg1;
        g_sandbox.regs.rdx = arg2;
        g_sandbox.regs.rcx = arg3;
    }

    init_default_fxsave_state(g_sandbox.fxsave_state);
    g_sandbox.exit_code         = 0;
    g_sandbox.last_fault_vector = 0;
    g_sandbox.last_fault_addr   = 0;
    g_sandbox.state             = SANDBOX_IDLE;

    const exec_mode_t mode = (max_insns == 0U) ? EXEC_CONTINUE_UNBOUNDED : EXEC_CONTINUE_BOUNDED;
    if (!launch_target_execution(mode, max_insns, false)) {
        return false;
    }
    if (g_sandbox.state != SANDBOX_EXITED ||
        g_sandbox.regs.rip < NEXUS_CALL_HARNESS_PAGE ||
        g_sandbox.regs.rip >= (NEXUS_CALL_HARNESS_PAGE + 64ULL)) {
        return false;
    }

    const uint64_t ret_val = *ret_slot;
    g_sandbox.regs.rax     = ret_val;
    if (out_rax != nullptr) {
        *out_rax = ret_val;
    }
    return true;
}

extern "C" bool sandbox_set_sw_bp(uint64_t vaddr) {
    if (!g_target.loaded || !is_valid_sandbox_range(vaddr, 1)) {
        return false;
    }

    // Idempotent if already set
    if (find_mutable_sw_bp(vaddr) != nullptr) {
        return true;
    }

    for (int i = 0; i < SANDBOX_MAX_SW_BPS; ++i) {
        if (!g_sandbox.sw_bps[i].active) {
            g_sandbox.sw_bps[i].active     = true;
            g_sandbox.sw_bps[i].addr       = vaddr;
            g_sandbox.sw_bps[i].saved_byte = *(const uint8_t *)(uintptr_t)vaddr;
            g_sandbox.sw_bps[i].hit_count  = 0;
            g_sw_bp_armed[i]               = false;
            return true;
        }
    }
    return false;
}

extern "C" bool sandbox_clear_sw_bp(uint64_t vaddr) {
    for (int i = 0; i < SANDBOX_MAX_SW_BPS; ++i) {
        if (g_sandbox.sw_bps[i].active && g_sandbox.sw_bps[i].addr == vaddr) {
            if (g_sw_bp_armed[i] && is_valid_sandbox_range(vaddr, 1)) {
                *(uint8_t *)(uintptr_t)vaddr = g_sandbox.sw_bps[i].saved_byte;
                g_sw_bp_armed[i]             = false;
            }
            kmemset(&g_sandbox.sw_bps[i], 0, sizeof(sw_bp_t));
            return true;
        }
    }
    return false;
}

extern "C" void sandbox_clear_all_sw_bps(void) {
    disarm_sw_bps();
    kmemset(g_sandbox.sw_bps, 0, sizeof(g_sandbox.sw_bps));
}

extern "C" const sw_bp_t *sandbox_find_sw_bp(uint64_t vaddr) {
    return find_mutable_sw_bp(vaddr);
}

extern "C" bool sandbox_handle_exception(cpu_context_t *ctx) {
    // Capture live target FPU and XMM0..XMM15 state immediately before any C or hook logic runs
    arch_fxsave64(g_sandbox.fxsave_state);

    // Disarm 0xCC bytes & hardware DR7 immediately so kernel/UI/plugin hooks
    // always inspect pristine target memory and never re-trap on IST1!
    g_sandbox.in_target_context = false;
    hw_debug_deactivate_hardware();
    disarm_sw_bps();

    // -------------------------------------------------------------------------
    // Vector 3 (#BP / INT 3): Software Breakpoint or Target Embedded INT3
    // -------------------------------------------------------------------------
    if (ctx->int_no == 3) {
        sw_bp_t *bp = find_mutable_sw_bp(ctx->rip - 1ULL);
        if (bp != nullptr) {
            ctx->rip -= 1ULL;
            bp->hit_count++;
            sync_regs_from_ctx(ctx);

            const int rc = invoke_plugin_trap(NEXUS_EVENT_SW_BREAKPOINT, ctx, 0);
            if (rc == NEXUS_TRAP_HANDLED_CONTINUE) {
                if (g_ttd_record_intermediate) {
                    ttd_record_step_checkpoint();
                    g_sandbox.prev_regs = g_sandbox.regs;
                }
                return resume_target_from_trap(ctx, true);
            }
            g_sandbox.state = SANDBOX_PAUSED_BP;
            return unwind_to_kernel(ctx);
        }

        // Embedded INT3 inside target binary (e.g. anti-debug check!)
        sync_regs_from_ctx(ctx);
        const int rc = invoke_plugin_trap(NEXUS_EVENT_SW_BREAKPOINT, ctx, 1);
        if (rc == NEXUS_TRAP_HANDLED_CONTINUE) {
            if (g_ttd_record_intermediate && sandbox_find_sw_bp(ctx->rip) == nullptr) {
                ttd_record_step_checkpoint();
                g_sandbox.prev_regs = g_sandbox.regs;
            }
            return resume_target_from_trap(ctx, false);
        }
        g_sandbox.state = SANDBOX_PAUSED_BP;
        return unwind_to_kernel(ctx);
    }

    // -------------------------------------------------------------------------
    // Vector 1 (#DB): Hardware DR0-DR3 Breakpoint/Watchpoint or RFLAGS.TF Step
    // -------------------------------------------------------------------------
    if (ctx->int_no == 1) {
        const uint64_t dr6 = hw_debug_read_dr6();
        hw_debug_write_dr6(0);

        g_stepping_over_bp = false;

        if ((dr6 & 0xFULL) != 0) {
            if (ctx->rip != g_current_insn_rip) {
                g_sandbox.total_steps_executed++;
                cov_record_pc(g_current_insn_rip);
                if (g_record_step_trace || g_sandbox.trace_recording) {
                    record_trace_entry(g_current_insn_rip, ctx);
                }
                g_current_insn_rip = ctx->rip;
            }
            sync_regs_from_ctx(ctx);
            ctx->rflags |= RFLAGS_RF;
            const int rc = invoke_plugin_trap(NEXUS_EVENT_HW_BREAKPOINT, ctx, dr6);
            if (rc == NEXUS_TRAP_HANDLED_CONTINUE) {
                ctx->rflags |= RFLAGS_RF;
                return resume_target_from_trap(ctx, false);
            }
            g_sandbox.state = SANDBOX_PAUSED_BP;
            return unwind_to_kernel(ctx);
        }

        // Single-step completion (RFLAGS.TF)
        g_sandbox.total_steps_executed++;
        cov_record_pc(g_current_insn_rip);
        if (g_record_step_trace || g_sandbox.trace_recording) {
            record_trace_entry(g_current_insn_rip, ctx);
        }
        g_current_insn_rip = ctx->rip;
        sync_regs_from_ctx(ctx);

        const int rc = invoke_plugin_trap(NEXUS_EVENT_SINGLE_STEP, ctx, dr6);
        if (rc == NEXUS_TRAP_HANDLED_STOP) {
            g_sandbox.state = SANDBOX_PAUSED_STEP;
            return unwind_to_kernel(ctx);
        }

        if (g_exec_mode == EXEC_SINGLE_STEP) {
            g_sandbox.state = SANDBOX_PAUSED_STEP;
            return unwind_to_kernel(ctx);
        }

        if (g_exec_mode == EXEC_STEP_N || g_exec_mode == EXEC_CONTINUE_BOUNDED) {
            if (g_steps_remaining > 0) {
                --g_steps_remaining;
            }
            if (g_steps_remaining == 0) {
                if (g_exec_mode == EXEC_CONTINUE_BOUNDED) {
                    kprintf_color(COLOR_NEON_AMBER, "\x1b[93m",
                                  "[SANDBOX] Instruction budget reached at RIP=0x%016llx (paused)\n",
                                  (unsigned long long)ctx->rip);
                }
                g_sandbox.state = SANDBOX_PAUSED_STEP;
                return unwind_to_kernel(ctx);
            }
        }

        if (g_ttd_record_intermediate && sandbox_find_sw_bp(ctx->rip) == nullptr) {
            ttd_record_step_checkpoint();
            g_sandbox.prev_regs = g_sandbox.regs;
        }
        return resume_target_from_trap(ctx, false);
    }

    // -------------------------------------------------------------------------
    // Vector 0x80 (INT 0x80) or Vector 6 (#UD on `syscall` 0F 05)
    // -------------------------------------------------------------------------
    if (ctx->int_no == 0x80) {
        return emulate_linux_syscall(ctx, ctx->rip - 2ULL);
    }

    if (ctx->int_no == 6 && is_valid_sandbox_range(ctx->rip, 2)) {
        const uint8_t *pc = (const uint8_t *)(uintptr_t)ctx->rip;
        if (pc[0] == 0x0FU && pc[1] == 0x05U) { // `syscall`
            const uint64_t sys_rip = ctx->rip;
            ctx->rip += 2ULL;
            return emulate_linux_syscall(ctx, sys_rip);
        }
    }

    // -------------------------------------------------------------------------
    // Target Fault (#DE, #UD, #GP, #PF, etc.)
    // -------------------------------------------------------------------------
    g_sandbox.last_fault_vector = ctx->int_no;
    g_sandbox.last_fault_addr   = (ctx->int_no == 14) ? read_cr2() : ctx->rip;
    sync_regs_from_ctx(ctx);

    const int rc = invoke_plugin_trap(NEXUS_EVENT_FAULT, ctx, g_sandbox.last_fault_addr);
    if (rc == NEXUS_TRAP_HANDLED_CONTINUE) {
        return resume_target_from_trap(ctx, false);
    }

    kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                  "[SANDBOX FAULT] Vec #%llu (err=0x%llx) at RIP=0x%016llx addr=0x%016llx\n",
                  (unsigned long long)ctx->int_no,
                  (unsigned long long)ctx->err_code,
                  (unsigned long long)ctx->rip,
                  (unsigned long long)g_sandbox.last_fault_addr);

    if (ctx->int_no == 14) {
        const uint64_t err        = ctx->err_code;
        const uint64_t fault_addr = g_sandbox.last_fault_addr;
        const unsigned p_bit      = (unsigned)(err & 1ULL);
        const unsigned wr_bit     = (unsigned)((err >> 1) & 1ULL);
        const unsigned us_bit     = (unsigned)((err >> 2) & 1ULL);
        const unsigned id_bit     = (unsigned)((err >> 4) & 1ULL);

        if ((err & 0x4ULL) != 0) {
            const char *violation = "PAGE PROTECTION VIOLATION";
            if (fault_addr < 0x1000ULL) {
                violation = "NULL-PTR GUARD";
            } else if (fault_addr < NEXUS_SANDBOX_BASE) {
                violation = "KERNEL MEMORY ACCESS VIOLATION";
            } else if ((err & 0x10ULL) != 0 && (err & 0x1ULL) != 0) {
                violation = "NX INSTRUCTION-FETCH VIOLATION (W^X)";
            } else if ((err & 0x2ULL) != 0 &&
                       fault_addr < (NEXUS_SANDBOX_BASE + NEXUS_SANDBOX_SIZE)) {
                violation = "WRITE TO READ-ONLY SEGMENT";
            } else if (fault_addr >= (NEXUS_SANDBOX_BASE + NEXUS_SANDBOX_SIZE) &&
                       (err & 0x1ULL) != 0) {
                violation = "KERNEL / MMIO MEMORY ACCESS VIOLATION";
            } else if ((err & 0x10ULL) != 0) {
                violation = "NX INSTRUCTION-FETCH VIOLATION (W^X)";
            }

            kprintf_color(COLOR_NEON_MAGENTA, "\x1b[95m",
                          "[RING-3 ISOLATION] %s | CR2=0x%016llx [P=%u W/R=%u U/S=%u I/D=%u]\n",
                          violation,
                          (unsigned long long)fault_addr,
                          p_bit, wr_bit, us_bit, id_bit);
        } else if ((err & 0x10ULL) != 0) {
            kprintf_color(COLOR_NEON_MAGENTA, "\x1b[95m",
                          "[RING-3 ISOLATION] NX INSTRUCTION-FETCH VIOLATION (W^X) | CR2=0x%016llx [P=%u W/R=%u U/S=%u I/D=%u]\n",
                          (unsigned long long)fault_addr,
                          p_bit, wr_bit, us_bit, id_bit);
        }
    } else if (ctx->int_no == 13 && (ctx->cs & 3ULL) == 3ULL) {
        char         insn_desc[80];
        nexus_insn_t fault_insn;
        if (re_disasm_one(ctx->rip, &fault_insn) > 0) {
            if (fault_insn.operands[0] != '\0') {
                ksnprintf(insn_desc, sizeof(insn_desc), "%s %s", fault_insn.mnemonic, fault_insn.operands);
            } else {
                kstrncpy(insn_desc, fault_insn.mnemonic, sizeof(insn_desc) - 1);
                insn_desc[sizeof(insn_desc) - 1] = '\0';
            }
        } else {
            kstrcpy(insn_desc, "privileged/non-canonical op");
        }
        kprintf_color(COLOR_NEON_MAGENTA, "\x1b[95m",
                      "[RING-3 ISOLATION] CPL=3 PRIVILEGED INSTRUCTION VIOLATION (#GP) | op='%s' err=0x%llx\n",
                      insn_desc,
                      (unsigned long long)ctx->err_code);
    } else if (ctx->int_no == 6 && (ctx->cs & 3ULL) == 3ULL) {
        kprintf_color(COLOR_NEON_MAGENTA, "\x1b[95m",
                      "[RING-3 ISOLATION] CPL=3 UNDEFINED OPCODE VIOLATION (#UD) at RIP=0x%016llx\n",
                      (unsigned long long)ctx->rip);
    }

    g_sandbox.state = SANDBOX_FAULTED;
    return unwind_to_kernel(ctx);
}
