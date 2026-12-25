#pragma once

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NEXUS_PLUGIN_ABI_VERSION 0x00010000U

// Plugin trap handler return codes
#define NEXUS_TRAP_PASS              0  // Let default kernel debugger handle trap
#define NEXUS_TRAP_HANDLED_CONTINUE  1  // Plugin handled trap; resume target execution immediately
#define NEXUS_TRAP_HANDLED_STOP      2  // Plugin requests stopping execution and returning to shell

// Trap event types delivered to plugin trap hooks
#define NEXUS_EVENT_SINGLE_STEP      1  // #DB via RFLAGS.TF
#define NEXUS_EVENT_HW_BREAKPOINT    2  // #DB via DR0-DR3 hardware breakpoint/watchpoint
#define NEXUS_EVENT_SW_BREAKPOINT    3  // #BP via INT3 (0xCC)
#define NEXUS_EVENT_SYSCALL          4  // Target INT 0x80 syscall
#define NEXUS_EVENT_FAULT            5  // #UD / #GP / #PF fault inside target sandbox

// Portable CPU register snapshot matching kernel cpu_context_t layout
typedef struct __attribute__((packed)) {
    uint64_t r15, r14, r13, r12, r11, r10, r9, r8;
    uint64_t rbp, rdi, rsi, rdx, rcx, rbx, rax;
    uint64_t int_no;
    uint64_t err_code;
    uint64_t rip;
    uint64_t cs;
    uint64_t rflags;
    uint64_t rsp;
    uint64_t ss;
} nexus_regs_t;

// Portable Disassembled Instruction Descriptor
typedef struct {
    uint64_t addr;
    uint8_t  bytes[15];
    uint8_t  len;
    char     mnemonic[16];
    char     operands[48];
    bool     is_branch;
    bool     is_cond_branch;
    bool     is_call;
    bool     is_ret;
    bool     is_trap_or_priv;
    bool     has_target;
    uint64_t target_addr;
} nexus_insn_t;

// Portable Section Descriptor
typedef struct {
    char     name[32];
    uint64_t vaddr;
    uint64_t offset;
    uint64_t size;
    uint32_t flags;     // bit 0: WRITE, bit 1: ALLOC, bit 2: EXEC
    uint32_t reserved_pad;
    uint32_t entropy_hundredths; // e.g. 785 = 7.85 bits/byte (no FPU/SSE required!)
} nexus_section_info_t;

// Hook callback types
typedef int  (*nexus_cmd_fn)(int argc, char **argv);
typedef void (*nexus_analyze_fn)(uint64_t base_vaddr, size_t image_size);
typedef int  (*nexus_trap_hook_fn)(int event_type, nexus_regs_t *regs, uint64_t fault_or_dr6);

// Kernel API table passed to every plugin on initialization
typedef struct {
    uint32_t abi_version;

    // Console & Graphical HUD output
    void (*printf)(const char *fmt, ...);
    void (*printf_color)(uint32_t fg_argb, const char *ansi_code, const char *fmt, ...);
    void (*ui_notify)(const char *banner_msg);

    // Memory allocation
    void *(*malloc)(size_t size);
    void  (*free)(void *ptr);

    // Target Binary Inspection & Live Patching
    bool        (*has_target)(void);
    const char *(*target_name)(void);
    uint64_t    (*target_entry)(void);
    uint64_t    (*target_base)(void);
    size_t      (*target_size)(void);
    bool        (*read_mem)(uint64_t vaddr, void *buf, size_t len);
    bool        (*write_mem)(uint64_t vaddr, const void *buf, size_t len);

    // Disassembly, Symbols, Sections & Annotations
    int         (*disasm_one)(uint64_t vaddr, nexus_insn_t *out_insn);
    bool        (*symbol_at)(uint64_t vaddr, char *out_name, size_t max_len, uint64_t *out_delta);
    bool        (*find_symbol)(const char *name, uint64_t *out_vaddr);
    int         (*section_count)(void);
    bool        (*section_get)(int index, nexus_section_info_t *out_sec);
    void        (*add_comment)(uint64_t vaddr, const char *comment);
    void        (*add_bookmark)(uint64_t vaddr, const char *label);

    // Hardware & Software Debugger Controls
    bool        (*set_sw_bp)(uint64_t vaddr);
    bool        (*clear_sw_bp)(uint64_t vaddr);
    bool        (*set_hw_bp)(int slot, uint64_t vaddr, int type, int len);
    void        (*clear_hw_bp)(int slot);

    // Extension Point Registration
    bool        (*register_cmd)(int plugin_id, const char *cmd, const char *usage, const char *help, nexus_cmd_fn fn);
    bool        (*register_analyzer)(int plugin_id, const char *pass_name, nexus_analyze_fn fn);
    bool        (*register_trap_hook)(int plugin_id, const char *hook_name, nexus_trap_hook_fn fn);

    // v2.0 Extensions: Raw ELF Image (for DWARF debug sections) & Autonomous Concolic/Taint Sandbox Control
    const uint8_t *(*raw_image)(size_t *out_size);
    bool           (*sandbox_reset)(const char *arg_or_stdin);
    bool           (*sandbox_step_n)(uint32_t count);
    bool           (*sandbox_continue)(uint32_t max_insns);
    bool           (*sandbox_get_regs)(nexus_regs_t *out_regs);
    int            (*sandbox_state)(void);
    int            (*sandbox_exit_code)(void);
    const char    *(*sandbox_stdout)(size_t *out_len);
} nexus_api_t;

// Metadata descriptor embedded in every `.rpl` ELF64 relocatable plugin's `.nexus_plugin` section
typedef struct {
    uint32_t    magic;          // Must be NEXUS_PLUGIN_MAGIC (0x5058454E = "NEXP")
    uint32_t    abi_version;    // Must be NEXUS_PLUGIN_ABI_VERSION
    const char *name;           // Short identifier, e.g. "crypto_find"
    const char *version;        // e.g. "1.0.0"
    const char *author;         // e.g. "NEXUS Ring-0 Labs"
    const char *description;    // Brief capability summary
    int       (*on_load)(int plugin_id, const nexus_api_t *api);
    void      (*on_unload)(int plugin_id);
} nexus_plugin_desc_t;

#define NEXUS_PLUGIN_MAGIC 0x5058454EU

#define NEXUS_DECLARE_PLUGIN(_name, _ver, _author, _desc, _onload, _onunload) \
    extern "C" __attribute__((used, section(".nexus_plugin"), aligned(8)))    \
    const nexus_plugin_desc_t __nexus_plugin_descriptor = {                   \
        NEXUS_PLUGIN_MAGIC,                                                   \
        NEXUS_PLUGIN_ABI_VERSION,                                             \
        (_name),                                                              \
        (_ver),                                                               \
        (_author),                                                            \
        (_desc),                                                              \
        (_onload),                                                            \
        (_onunload)                                                           \
    }

#ifndef __cplusplus
#undef NEXUS_DECLARE_PLUGIN
#define NEXUS_DECLARE_PLUGIN(_name, _ver, _author, _desc, _onload, _onunload) \
    __attribute__((used, section(".nexus_plugin"), aligned(8)))               \
    const nexus_plugin_desc_t __nexus_plugin_descriptor = {                   \
        NEXUS_PLUGIN_MAGIC,                                                   \
        NEXUS_PLUGIN_ABI_VERSION,                                             \
        (_name),                                                              \
        (_ver),                                                               \
        (_author),                                                            \
        (_desc),                                                              \
        (_onload),                                                            \
        (_onunload)                                                           \
    }
#endif

#ifdef __cplusplus
}
#endif
