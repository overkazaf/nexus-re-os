#pragma once

#include "types.h"

EXTERN_C_BEGIN

/*
 * NEXUS-RE OS v6.0 ZENITH — Commercial Platform Type Libraries (TIL) & Calling-Convention Recovery
 * Equivalent to IDA Pro .til Type Libraries & Hex-Rays Function Prototype / Arity Recovery.
 */

#define TIL_MAX_FUNC_PROTOS 128

typedef struct {
    bool     used;
    uint64_t func_addr;
    char     cc_name[20];      // "__sysv_amd64", "__ms_fastcall", "__aarch64", "__riscv64"
    char     ret_type[20];     // "int64_t", "int32_t", "const char *", "void", "BOOL"
    int      arg_count;        // 0..6
    char     arg_types[6][20];
    char     arg_names[6][24];
    char     source_til[24];   // e.g. "auto-dfa", "linux_x64.til", "win64_sdk.til", "user"
} til_func_proto_t;

void til_init(void);
void til_reset_target(void);

// Auto-apply matching platform TIL (structs, syscalls, Win32 IAT APIs) & recover calling conventions
int  til_apply_auto(bool verbose);

// List available built-in commercial TIL libraries and loaded struct/API count
void til_print_libraries(void);

// Print recovered function prototypes & calling conventions across g_target
void til_print_signatures(const char *filter_or_null);

// Manually override a function prototype (e.g. til_set_user_proto("verify_license", "int32_t", 1))
bool til_set_user_proto(const char *sym_or_addr, const char *ret_type, int arg_count);

// Query recovered prototype for a function start vaddr (optional hook for UI / reports)
const til_func_proto_t *til_lookup_proto(uint64_t func_addr);

EXTERN_C_END
