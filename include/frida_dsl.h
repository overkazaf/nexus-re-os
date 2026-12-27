#pragma once

#include "types.h"
#include "arch_x86_64.h"
#include "../sdk/nexus_plugin.h"

EXTERN_C_BEGIN

// ============================================================================
// NEXUS-RE OS v9.0 HYPERION // Frida-Compatible Zero-Footprint Hook DSL Engine
// Compiles Frida `Interceptor.attach(target, { onEnter, onLeave })` semantics
// into Ring-0 Hardware Debug Register (DR0-DR3) & TF traps with ZERO .text mutation.
// ============================================================================

#define FRIDA_MAX_HOOKS          8
#define FRIDA_MAX_ACTIONS        8
#define FRIDA_MAX_LOG_EVENTS     64

typedef enum {
    FRIDA_ACT_NONE          = 0,
    FRIDA_ACT_LOG_MSG       = 1, // console.log("...") / log text + arg/retval
    FRIDA_ACT_LOG_ARG       = 2, // log args[idx] (hex + optional ASCII/hexdump)
    FRIDA_ACT_SET_ARG       = 3, // args[idx] = imm64
    FRIDA_ACT_LOG_RETVAL    = 4, // log retval (RAX)
    FRIDA_ACT_SET_RETVAL    = 5, // retval.replace(imm64)
    FRIDA_ACT_SET_REG       = 6, // this.context.<reg> = imm64
    FRIDA_ACT_HEXDUMP_ARG   = 7, // hexdump(args[idx], len)
    FRIDA_ACT_BYPASS_RET    = 8  // immediate skip & return imm64 at onEnter
} frida_action_kind_t;

typedef struct {
    frida_action_kind_t kind;
    uint8_t             arg_or_reg_idx;
    uint16_t            dump_len;
    uint64_t            imm_val;
    char                msg[48];
} frida_action_t;

typedef struct {
    bool           active;
    uint32_t       id;
    char           target_sym[48];
    uint64_t       entry_vaddr;
    uint64_t       active_ret_vaddr;
    int8_t         hw_dr_slot;        // 0..3 when bound to DR0-DR3, -1 if TF-multiplexed
    int8_t         ret_dr_slot;       // 0..3 when return trap armed in DR0-DR3
    bool           awaiting_leave;
    uint32_t       enter_hits;
    uint32_t       leave_hits;
    uint32_t       baseline_crc32;    // .text prologue 32-byte CRC32 before hooking
    uint32_t       last_verified_crc32;
    bool           crc_intact;        // true when .text bytes remain 100% unmodified
    uint8_t        enter_action_count;
    frida_action_t enter_actions[FRIDA_MAX_ACTIONS];
    uint8_t        leave_action_count;
    frida_action_t leave_actions[FRIDA_MAX_ACTIONS];
} frida_hook_t;

typedef struct {
    uint32_t hook_id;
    bool     is_leave;
    uint64_t rip;
    uint64_t arg0_or_ret;
    uint32_t text_crc32;
    char     detail[80];
} frida_event_t;

typedef struct {
    uint32_t active_hooks;
    uint32_t total_enter_hits;
    uint32_t total_leave_hits;
    uint32_t total_ret_overrides;
    uint32_t total_arg_overrides;
    bool     all_crc_intact;
    uint32_t event_count;
} frida_dsl_stats_t;

void                    frida_dsl_init(void);
void                    frida_dsl_clear_all(void);
bool                    frida_dsl_eval_script(const char *js_source);
bool                    frida_dsl_load_file(const char *tarfs_or_disk_path);
bool                    frida_dsl_export_rpl_cpp(const char *out_path);
int                     frida_dsl_handle_trap(int event_type, nexus_regs_t *regs, uint64_t fault_or_dr6);
bool                    frida_dsl_needs_tf_multiplex(void);
const frida_dsl_stats_t *frida_dsl_get_stats(void);
int                     frida_dsl_cli_dispatch(int argc, char **argv);

EXTERN_C_END
