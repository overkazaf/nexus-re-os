#include "typelib_sig.h"
#include "re_core.h"
#include "cross_arch.h"
#include "project_db.h"
#include "memory.h"
#include "ui_shell.h"
#include "klibc.h"

// ============================================================================
// NEXUS-RE OS v6.0 ZENITH // Commercial Platform Type Libraries (.til) &
// Multi-Arch Live-Before-Def Calling-Convention / Prototype Recovery Engine
// Bare-Metal Ring-0 Implementation (-mno-sse, zero FPU, static .bss workspace)
// ============================================================================

namespace {

// ============================================================================
// Built-In Commercial .til Type Library Descriptors
// ============================================================================

enum til_isa_t : uint8_t {
    TIL_ISA_X86_64_SYSV = 0,
    TIL_ISA_X86_64_MS   = 1,
    TIL_ISA_ARM64       = 2,
    TIL_ISA_RISCV64     = 3
};

struct til_struct_spec_t {
    const char        *name;
    int                field_count;
    const char *const *fields;
};

struct til_param_spec_t {
    const char *type;
    const char *name;
};

struct til_api_sig_t {
    const char      *func_name;
    const char      *ret_type;
    int              arg_count;
    bool             is_noreturn;
    til_param_spec_t args[6];
};

struct til_library_t {
    const char              *til_name;
    const char              *cc_name;
    const char              *arch_desc;
    til_isa_t                isa;
    int                      max_reg_args;
    const til_api_sig_t     *sigs;
    int                      sig_count;
    const til_struct_spec_t *structs;
    int                      struct_count;
};

// ----------------------------------------------------------------------------
// 1. linux_x64_sysv.til (__sysv_amd64: rdi, rsi, rdx, rcx, r8, r9)
// ----------------------------------------------------------------------------

const char *const kElf64EhdrFields[] = {
    "0:uint32_t:e_magic",
    "16:uint16_t:e_type",
    "18:uint16_t:e_machine",
    "24:uint64_t:e_entry"
};

const char *const kIovecFields[] = {
    "0:void*:iov_base",
    "8:uint64_t:iov_len"
};

const til_struct_spec_t kLinuxX64Structs[] = {
    { "elf64_ehdr_t", 4, kElf64EhdrFields },
    { "iovec_t",      2, kIovecFields     }
};

const til_api_sig_t kLinuxX64Sigs[] = {
    {
        "_start", "void", 0, true,
        {}
    },
    {
        "main", "int32_t", 2, false,
        { { "int32_t", "argc" }, { "char **", "argv" } }
    },
    {
        "sys_read", "int64_t", 3, false,
        { { "int32_t", "fd" }, { "void *", "buf" }, { "uint64_t", "count" } }
    },
    {
        "sys_write", "int64_t", 3, false,
        { { "int32_t", "fd" }, { "const void *", "buf" }, { "uint64_t", "count" } }
    },
    {
        "sys_open", "int32_t", 3, false,
        { { "const char *", "path" }, { "int32_t", "flags" }, { "uint32_t", "mode" } }
    },
    {
        "sys_close", "int32_t", 1, false,
        { { "int32_t", "fd" } }
    },
    {
        "sys_mmap", "void *", 4, false,
        { { "void *", "addr" }, { "uint64_t", "len" }, { "int32_t", "prot" }, { "int32_t", "flags" } }
    },
    {
        "sys_mprotect", "int32_t", 3, false,
        { { "void *", "addr" }, { "uint64_t", "len" }, { "int32_t", "prot" } }
    },
    {
        "sys_exit", "void", 1, true,
        { { "int32_t", "status" } }
    }
};

// ----------------------------------------------------------------------------
// 2. win64_pe_sdk.til (__ms_fastcall: rcx, rdx, r8, r9)
// ----------------------------------------------------------------------------

const char *const kWin64PebLiteFields[] = {
    "0:uint8_t:InheritedAddressSpace",
    "2:uint8_t:BeingDebugged",
    "16:void*:ImageBaseAddress",
    "24:void*:Ldr"
};

const til_struct_spec_t kWin64SdkStructs[] = {
    { "win64_peb_lite_t", 4, kWin64PebLiteFields }
};

const til_api_sig_t kWin64SdkSigs[] = {
    {
        "WinMainCRTStartup", "void", 0, false,
        {}
    },
    {
        "mainCRTStartup", "void", 0, false,
        {}
    },
    {
        "IsDebuggerPresent", "BOOL", 0, false,
        {}
    },
    {
        "CheckRemoteDebuggerPresent", "BOOL", 2, false,
        { { "HANDLE", "hProcess" }, { "int32_t *", "pbDebuggerPresent" } }
    },
    {
        "GetCommandLineA", "LPCSTR", 0, false,
        {}
    },
    {
        "GetStdHandle", "HANDLE", 1, false,
        { { "uint32_t", "nStdHandle" } }
    },
    {
        "WriteFile", "BOOL", 4, false,
        { { "HANDLE", "hFile" }, { "const void *", "lpBuf" }, { "uint32_t", "nBytes" }, { "uint32_t *", "lpWritten" } }
    },
    {
        "ReadFile", "BOOL", 4, false,
        { { "HANDLE", "hFile" }, { "void *", "lpBuf" }, { "uint32_t", "nBytes" }, { "uint32_t *", "lpRead" } }
    },
    {
        "VirtualAlloc", "void *", 4, false,
        { { "void *", "lpAddr" }, { "uint64_t", "dwSize" }, { "uint32_t", "flAlloc" }, { "uint32_t", "flProt" } }
    },
    {
        "VirtualFree", "BOOL", 3, false,
        { { "void *", "lpAddr" }, { "uint64_t", "dwSize" }, { "uint32_t", "dwFreeType" } }
    },
    {
        "MessageBoxA", "int32_t", 4, false,
        { { "void *", "hWnd" }, { "const char *", "lpText" }, { "const char *", "lpCaption" }, { "uint32_t", "uType" } }
    },
    {
        "OutputDebugStringA", "void", 1, false,
        { { "const char *", "lpOutputString" } }
    },
    {
        "GetModuleHandleA", "HANDLE", 1, false,
        { { "const char *", "lpModuleName" } }
    },
    {
        "GetCurrentProcess", "HANDLE", 0, false,
        {}
    },
    {
        "GetCurrentProcessId", "uint32_t", 0, false,
        {}
    },
    {
        "GetTickCount", "uint32_t", 0, false,
        {}
    },
    {
        "GetTickCount64", "uint64_t", 0, false,
        {}
    },
    {
        "QueryPerformanceCounter", "BOOL", 1, false,
        { { "uint64_t *", "lpCounter" } }
    },
    {
        "Sleep", "void", 1, false,
        { { "uint32_t", "dwMilliseconds" } }
    },
    {
        "GetLastError", "uint32_t", 0, false,
        {}
    },
    {
        "SetLastError", "void", 1, false,
        { { "uint32_t", "dwErrCode" } }
    },
    {
        "TerminateProcess", "BOOL", 2, true,
        { { "HANDLE", "hProcess" }, { "uint32_t", "uExitCode" } }
    },
    {
        "ExitProcess", "void", 1, true,
        { { "uint32_t", "uExitCode" } }
    }
};

// ----------------------------------------------------------------------------
// 3. arm64_aapcs64.til (__aarch64_pcs: x0..x5)
// ----------------------------------------------------------------------------

const char *const kArm64FrameFields[] = {
    "0:uint64_t:saved_fp_x29",
    "8:uint64_t:saved_lr_x30"
};

const til_struct_spec_t kArm64Structs[] = {
    { "arm64_frame_t", 2, kArm64FrameFields }
};

const til_api_sig_t kArm64Sigs[] = {
    {
        "_start", "void", 0, true,
        {}
    },
    {
        "main", "int32_t", 2, false,
        { { "int32_t", "argc" }, { "char **", "argv" } }
    },
    {
        "sys_read", "int64_t", 3, false,
        { { "int32_t", "fd" }, { "void *", "buf" }, { "uint64_t", "count" } }
    },
    {
        "sys_write", "int64_t", 3, false,
        { { "int32_t", "fd" }, { "const void *", "buf" }, { "uint64_t", "count" } }
    },
    {
        "sys_openat", "int32_t", 4, false,
        { { "int32_t", "dfd" }, { "const char *", "path" }, { "int32_t", "flags" }, { "uint32_t", "mode" } }
    },
    {
        "sys_mmap", "void *", 4, false,
        { { "void *", "addr" }, { "uint64_t", "len" }, { "int32_t", "prot" }, { "int32_t", "flags" } }
    },
    {
        "sys_exit", "void", 1, true,
        { { "int32_t", "status" } }
    },
    {
        "svc_read", "int64_t", 3, false,
        { { "int32_t", "fd" }, { "void *", "buf" }, { "uint64_t", "count" } }
    },
    {
        "svc_write", "int64_t", 3, false,
        { { "int32_t", "fd" }, { "const void *", "buf" }, { "uint64_t", "count" } }
    },
    {
        "svc_openat", "int32_t", 4, false,
        { { "int32_t", "dfd" }, { "const char *", "path" }, { "int32_t", "flags" }, { "uint32_t", "mode" } }
    },
    {
        "svc_exit", "void", 1, true,
        { { "int32_t", "status" } }
    },
    {
        "arm64_exit", "void", 1, true,
        { { "int32_t", "status" } }
    }
};

// ----------------------------------------------------------------------------
// 4. riscv64_lp64.til (__riscv_lp64: a0..a5)
// ----------------------------------------------------------------------------

const char *const kRv64FrameFields[] = {
    "0:uint64_t:saved_s0",
    "8:uint64_t:saved_ra"
};

const til_struct_spec_t kRv64Structs[] = {
    { "rv64_frame_t", 2, kRv64FrameFields }
};

const til_api_sig_t kRv64Sigs[] = {
    {
        "_start", "void", 0, true,
        {}
    },
    {
        "main", "int32_t", 2, false,
        { { "int32_t", "argc" }, { "char **", "argv" } }
    },
    {
        "sys_read", "int64_t", 3, false,
        { { "int32_t", "fd" }, { "void *", "buf" }, { "uint64_t", "count" } }
    },
    {
        "sys_write", "int64_t", 3, false,
        { { "int32_t", "fd" }, { "const void *", "buf" }, { "uint64_t", "count" } }
    },
    {
        "sys_openat", "int32_t", 4, false,
        { { "int32_t", "dfd" }, { "const char *", "path" }, { "int32_t", "flags" }, { "uint32_t", "mode" } }
    },
    {
        "sys_mmap", "void *", 4, false,
        { { "void *", "addr" }, { "uint64_t", "len" }, { "int32_t", "prot" }, { "int32_t", "flags" } }
    },
    {
        "sys_exit", "void", 1, true,
        { { "int32_t", "status" } }
    },
    {
        "ecall_read", "int64_t", 3, false,
        { { "int32_t", "fd" }, { "void *", "buf" }, { "uint64_t", "count" } }
    },
    {
        "ecall_write", "int64_t", 3, false,
        { { "int32_t", "fd" }, { "const void *", "buf" }, { "uint64_t", "count" } }
    },
    {
        "ecall_openat", "int32_t", 4, false,
        { { "int32_t", "dfd" }, { "const char *", "path" }, { "int32_t", "flags" }, { "uint32_t", "mode" } }
    },
    {
        "ecall_exit", "void", 1, true,
        { { "int32_t", "status" } }
    },
    {
        "rv64_exit", "void", 1, true,
        { { "int32_t", "status" } }
    }
};

// ----------------------------------------------------------------------------
// Master Built-In Commercial TIL Catalog
// ----------------------------------------------------------------------------

constexpr int TIL_CATALOG_COUNT = 4;

const til_library_t kTilCatalog[TIL_CATALOG_COUNT] = {
    {
        "linux_x64_sysv.til",
        "__sysv_amd64",
        "Linux ELF64 System V AMD64 (rdi,rsi,rdx,rcx,r8,r9)",
        TIL_ISA_X86_64_SYSV,
        6,
        kLinuxX64Sigs,
        static_cast<int>(sizeof(kLinuxX64Sigs) / sizeof(kLinuxX64Sigs[0])),
        kLinuxX64Structs,
        static_cast<int>(sizeof(kLinuxX64Structs) / sizeof(kLinuxX64Structs[0]))
    },
    {
        "win64_pe_sdk.til",
        "__ms_fastcall",
        "Windows x64 PE32+ SDK & Win32 IAT (rcx,rdx,r8,r9)",
        TIL_ISA_X86_64_MS,
        4,
        kWin64SdkSigs,
        static_cast<int>(sizeof(kWin64SdkSigs) / sizeof(kWin64SdkSigs[0])),
        kWin64SdkStructs,
        static_cast<int>(sizeof(kWin64SdkStructs) / sizeof(kWin64SdkStructs[0]))
    },
    {
        "arm64_aapcs64.til",
        "__aarch64_pcs",
        "ARM64 AArch64 AAPCS64 Linux/IoT EABI (x0..x5)",
        TIL_ISA_ARM64,
        6,
        kArm64Sigs,
        static_cast<int>(sizeof(kArm64Sigs) / sizeof(kArm64Sigs[0])),
        kArm64Structs,
        static_cast<int>(sizeof(kArm64Structs) / sizeof(kArm64Structs[0]))
    },
    {
        "riscv64_lp64.til",
        "__riscv_lp64",
        "RISC-V 64 RV64IMAC LP64 Linux/OpenSBI ABI (a0..a5)",
        TIL_ISA_RISCV64,
        6,
        kRv64Sigs,
        static_cast<int>(sizeof(kRv64Sigs) / sizeof(kRv64Sigs[0])),
        kRv64Structs,
        static_cast<int>(sizeof(kRv64Structs) / sizeof(kRv64Structs[0]))
    }
};

// ============================================================================
// Dataflow Lattice & Persistent .bss Workspace (Tiny Ring-0 Stack Footprint)
// ============================================================================

constexpr uint16_t PF_USED_32         = 1U << 0;
constexpr uint16_t PF_USED_64         = 1U << 1;
constexpr uint16_t PF_ARITH_CMP       = 1U << 2;
constexpr uint16_t PF_BYTE_READ       = 1U << 3;
constexpr uint16_t PF_BYTE_WRITE      = 1U << 4;
constexpr uint16_t PF_MEM_READ        = 1U << 5;
constexpr uint16_t PF_MEM_WRITE       = 1U << 6;
constexpr uint16_t PF_PTR_TO_CHAR_PTR = 1U << 7;
constexpr uint16_t PF_PTR_SUB_PEER    = 1U << 8;

constexpr uint8_t VAL_UNKNOWN         = 0x00U;
constexpr uint8_t VAL_BOOL01          = 0x01U;
constexpr uint8_t VAL_INT32           = 0x02U;
constexpr uint8_t VAL_CHAR_PTR        = 0x04U;
constexpr uint8_t VAL_VOID_PTR        = 0x08U;
constexpr uint8_t VAL_INT64           = 0x10U;
constexpr uint8_t VAL_DEREF_FROM_P0   = 0x40U; // Loaded QWORD pointer from param (argv[i] tracking)

constexpr int MAX_ISA_REGS            = 32;

struct dfa_block_state_t {
    bool    visited;
    uint8_t in_def;
    uint8_t out_def;
    uint8_t in_ret_kind;
    uint8_t out_ret_kind;
    int8_t  in_origin[MAX_ISA_REGS];
    int8_t  out_origin[MAX_ISA_REGS];
    uint8_t in_val_kind[MAX_ISA_REGS];
    uint8_t out_val_kind[MAX_ISA_REGS];
};

struct dfa_workspace_t {
    re_basic_block_t  blocks[RE_MAX_CFG_BLOCKS];
    dfa_block_state_t bstate[RE_MAX_CFG_BLOCKS];
    uint8_t           used_before_def_mask;
    uint16_t          param_flags[6];
    char              callee_type_hint[6][20];
    uint8_t           peer_mask[6];
    uint8_t           ret_mask_at_rets;
    bool              saw_ret;
    bool              saw_noreturn_exit;
};

bool              g_til_initialized      = false;
int               g_active_til_idx       = -1;
int               g_last_structs_added   = 0;
int               g_last_callsites_annot = 0;
til_func_proto_t  g_protos[TIL_MAX_FUNC_PROTOS];
til_func_proto_t  s_user_saved[TIL_MAX_FUNC_PROTOS];
dfa_workspace_t   s_dfa;
char              s_fmt_sig_buf[160];
char              s_cmt_buf[80];

// ============================================================================
// Low-Level String & Parsing Helpers
// ============================================================================

void copy_str_safe(char *dst, size_t cap, const char *src) {
    if (!dst || cap == 0) {
        return;
    }
    size_t i = 0;
    if (src) {
        while (i + 1 < cap && src[i] != '\0') {
            dst[i] = src[i];
            ++i;
        }
    }
    dst[i] = '\0';
}

void trim_inplace(char *s) {
    if (!s) {
        return;
    }
    char *p = s;
    while (*p && kisspace(*p)) {
        ++p;
    }
    if (p != s) {
        kmemmove(s, p, kstrlen(p) + 1U);
    }
    size_t len = kstrlen(s);
    while (len > 0 && kisspace(s[len - 1])) {
        s[--len] = '\0';
    }
}

bool str_contains_ci(const char *haystack, const char *needle) {
    if (!haystack || !needle || !needle[0]) {
        return false;
    }
    const size_t nlen = kstrlen(needle);
    for (const char *p = haystack; *p != '\0'; ++p) {
        size_t k = 0;
        while (k < nlen && p[k] != '\0' && ktolower(p[k]) == ktolower(needle[k])) {
            ++k;
        }
        if (k == nlen) {
            return true;
        }
    }
    return false;
}

bool is_ident_char(char c) {
    return (c >= 'a' && c <= 'z') ||
           (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') ||
           c == '_';
}

bool parse_imm_value(const char *tok, int64_t *out_val) {
    if (!tok || !tok[0] || !out_val) {
        return false;
    }
    const char *p = tok;
    while (*p && kisspace(*p)) {
        ++p;
    }
    if (*p == '#') {
        ++p;
    }
    if (!*p) {
        return false;
    }
    const char *endp = nullptr;
    int64_t v = kstrtoll(p, &endp, 0);
    if (endp && endp != p) {
        while (*endp && kisspace(*endp)) {
            ++endp;
        }
        if (*endp == '\0') {
            *out_val = v;
            return true;
        }
    }
    return false;
}

bool parse_vaddr_query(const char *tok, uint64_t *out_vaddr) {
    if (!tok || !tok[0] || !out_vaddr) {
        return false;
    }
    if ((kstrcmp(tok, ".") == 0 || kstrcmp(tok, "$") == 0) && g_ui.disasm_cursor != 0) {
        *out_vaddr = g_ui.disasm_cursor;
        return true;
    }
    if ((kstrncmp(tok, "sub_", 4) == 0 ||
         kstrncmp(tok, "loc_", 4) == 0 ||
         kstrncmp(tok, "fun_", 4) == 0) && tok[4] != '\0') {
        const char *endp = nullptr;
        uint64_t v = kstrtoull(tok + 4, &endp, 16);
        if (endp && *endp == '\0' && v != 0) {
            *out_vaddr = v;
            return true;
        }
    }
    const char *endp = nullptr;
    uint64_t v = kstrtoull(tok, &endp, 0);
    if (endp && *endp == '\0' && endp != tok && v != 0) {
        *out_vaddr = v;
        return true;
    }
    bool all_hex = true;
    for (size_t i = 0; tok[i] != '\0'; ++i) {
        if (!kisxdigit(tok[i])) {
            all_hex = false;
            break;
        }
    }
    if (all_hex) {
        endp = nullptr;
        v = kstrtoull(tok, &endp, 16);
        if (endp && *endp == '\0' && endp != tok && v != 0) {
            *out_vaddr = v;
            return true;
        }
    }
    return false;
}

bool is_vaddr_ascii_string(uint64_t vaddr) {
    if (!g_target.loaded || vaddr < 0x10000ULL) {
        return false;
    }
    // Check extracted string table first for fast O(N) hit
    for (int i = 0; i < g_target.string_count; ++i) {
        const re_string_t &st = g_target.strings[i];
        if (vaddr >= st.vaddr && vaddr <= st.vaddr + st.len) {
            return true;
        }
    }
    uint8_t buf[24];
    size_t  len   = 0;
    bool    has_0 = false;
    while (len < sizeof(buf)) {
        if (!re_read_vmem(vaddr + len, &buf[len], 1)) {
            break;
        }
        if (buf[len] == 0U) {
            has_0 = true;
            break;
        }
        ++len;
    }
    if (len == 0 && has_0) {
        // Empty NUL-terminated string literal "" in .rodata / .rdata
        const re_section_t *sec = re_section_for_vaddr(vaddr);
        if (sec && (kstrstr(sec->name, "rodata") != nullptr || kstrstr(sec->name, "rdata") != nullptr)) {
            return true;
        }
        return false;
    }
    if (len < 2U || (!has_0 && len < 12U)) {
        return false;
    }
    size_t printable = 0;
    for (size_t i = 0; i < len; ++i) {
        const uint8_t c = buf[i];
        if (c >= 0x20U && c <= 0x7EU) {
            ++printable;
        } else if (c != '\t' && c != '\n' && c != '\r') {
            return false;
        }
    }
    return printable >= 2U;
}

bool is_vaddr_mapped_data(uint64_t vaddr) {
    if (!g_target.loaded || vaddr < g_target.base_vaddr || vaddr >= g_target.end_vaddr) {
        return false;
    }
    return re_section_for_vaddr(vaddr) != nullptr;
}

// ============================================================================
// Platform Selection, Symbol Resolution & .til Catalog Matching
// ============================================================================

int select_active_til_index() {
    if (!g_target.loaded) {
        return 0;
    }
    if (g_target.is_pe64) {
        return 1; // win64_pe_sdk.til
    }
    if (g_target.elf_machine == NEXUS_EM_AARCH64) {
        return 2; // arm64_aapcs64.til
    }
    if (g_target.elf_machine == NEXUS_EM_RISCV) {
        return 3; // riscv64_lp64.til
    }
    return 0;     // linux_x64_sysv.til (NEXUS_EM_X86_64 & fallback)
}

void resolve_function_display_name(uint64_t func_addr, const char *fallback, char *out_name, size_t cap) {
    if (!out_name || cap == 0) {
        return;
    }
    out_name[0] = '\0';

    // Check exact symbol table entry first (reflects proj_rename_symbol overrides)
    for (int i = 0; i < g_target.symbol_count; ++i) {
        const re_symbol_t &sym = g_target.symbols[i];
        if (sym.vaddr == func_addr && sym.name[0] != '\0') {
            if (sym.name[0] == '$' && (sym.name[1] == 'x' || sym.name[1] == 'd')) {
                continue;
            }
            copy_str_safe(out_name, cap, sym.name);
            return;
        }
        if (sym.vaddr > func_addr) {
            break;
        }
    }

    if (g_target.is_pe64) {
        for (int k = 0; k < g_target.import_count; ++k) {
            if (g_target.imports[k].thunk_vaddr == func_addr ||
                g_target.imports[k].iat_vaddr   == func_addr) {
                copy_str_safe(out_name, cap, g_target.imports[k].func_name);
                return;
            }
        }
    }

    if (fallback && fallback[0] != '\0') {
        copy_str_safe(out_name, cap, fallback);
        return;
    }

    ksnprintf(out_name, cap, "sub_%llx", static_cast<unsigned long long>(func_addr));
}

// Detect Win64 PE64 1-instruction `.text` IAT jump thunk: `jmp qword ptr [rip + disp32]` -> imports[k]
int detect_pe64_iat_import_for_addr(uint64_t addr) {
    if (!g_target.loaded || !g_target.is_pe64 || addr == 0) {
        return -1;
    }
    for (int k = 0; k < g_target.import_count; ++k) {
        if (g_target.imports[k].iat_vaddr == addr ||
            g_target.imports[k].thunk_vaddr == addr) {
            return k;
        }
    }
    nexus_insn_t first_insn;
    if (re_disasm_one(addr, &first_insn) > 0) {
        if (first_insn.is_branch && !first_insn.is_cond_branch && first_insn.has_target) {
            for (int k = 0; k < g_target.import_count; ++k) {
                if (g_target.imports[k].iat_vaddr == first_insn.target_addr ||
                    g_target.imports[k].thunk_vaddr == first_insn.target_addr) {
                    return k;
                }
            }
        }
    }
    return -1;
}

bool symbol_names_match_til_entry(const char *raw_sym, const char *til_fn, bool case_insensitive) {
    if (!raw_sym || !raw_sym[0] || !til_fn || !til_fn[0]) {
        return false;
    }

    // Strip DLL prefix ("KERNEL32!WriteFile") and trailing "@plt" / "@16" suffix
    const char *bang = kstrrchr(raw_sym, '!');
    const char *base = bang ? (bang + 1) : raw_sym;

    char clean[64];
    copy_str_safe(clean, sizeof(clean), base);
    char *at = const_cast<char *>(kstrchr(clean, '@'));
    if (at && at != clean) {
        *at = '\0';
    }

    auto eq_fn = [&](const char *a, const char *b) -> bool {
        return case_insensitive ? (kstrcasecmp(a, b) == 0) : (kstrcmp(a, b) == 0);
    };

    if (eq_fn(clean, til_fn)) {
        return true;
    }

    // Common IAT / PLT / COFF thunk prefixes
    static const char *const kPrefixes[] = {
        "__imp_", "_imp_", "imp_", "j_", "thunk_", "plt_", "__wrap_"
    };
    for (size_t p = 0; p < sizeof(kPrefixes) / sizeof(kPrefixes[0]); ++p) {
        const size_t plen = kstrlen(kPrefixes[p]);
        if (kstrncmp(clean, kPrefixes[p], plen) == 0 && eq_fn(clean + plen, til_fn)) {
            return true;
        }
    }

    // Single or double leading underscore wrapper (e.g. "_WinMainCRTStartup", "__sys_write")
    if (clean[0] == '_' && til_fn[0] != '_') {
        if (eq_fn(clean + 1, til_fn)) {
            return true;
        }
        if (clean[1] == '_' && eq_fn(clean + 2, til_fn)) {
            return true;
        }
    }

    // Boundary-delimited suffix match for descriptive symbol names (len >= 5),
    // e.g. "linux_sys_write" -> "sys_write", "kernel32.ExitProcess" -> "ExitProcess"
    const size_t clen = kstrlen(clean);
    const size_t tlen = kstrlen(til_fn);
    if (tlen >= 5U && clen > tlen) {
        const char sep = clean[clen - tlen - 1U];
        if ((sep == '_' || sep == '.' || sep == ':') && eq_fn(clean + (clen - tlen), til_fn)) {
            return true;
        }
    }

    return false;
}

const til_api_sig_t *match_til_catalog_sig(const til_library_t &lib, uint64_t func_addr, const char *fn_name) {
    const bool ci = (lib.isa == TIL_ISA_X86_64_MS);

    if (fn_name && fn_name[0] != '\0') {
        for (int i = 0; i < lib.sig_count; ++i) {
            if (symbol_names_match_til_entry(fn_name, lib.sigs[i].func_name, ci)) {
                return &lib.sigs[i];
            }
        }
    }

    if (g_target.is_pe64 && func_addr != 0) {
        const int imp_idx = detect_pe64_iat_import_for_addr(func_addr);
        if (imp_idx >= 0) {
            const char *imp_name = g_target.imports[imp_idx].func_name;
            for (int i = 0; i < lib.sig_count; ++i) {
                if (symbol_names_match_til_entry(imp_name, lib.sigs[i].func_name, true)) {
                    return &lib.sigs[i];
                }
            }
        }
    }

    return nullptr;
}

// ============================================================================
// Multi-Arch ABI Register Metadata & Project DB Alias Integration
// ============================================================================

const char *abi_arg_reg64_name(til_isa_t isa, int arg_idx) {
    static const char *const kSysV[6]  = { "rdi", "rsi", "rdx", "rcx", "r8", "r9" };
    static const char *const kMsX64[6] = { "rcx", "rdx", "r8",  "r9",  "",   ""   };
    static const char *const kArm64[6] = { "x0",  "x1",  "x2",  "x3",  "x4", "x5" };
    static const char *const kRv64[6]  = { "a0",  "a1",  "a2",  "a3",  "a4", "a5" };

    if (arg_idx < 0 || arg_idx >= 6) {
        return "";
    }
    switch (isa) {
        case TIL_ISA_X86_64_MS:   return kMsX64[arg_idx];
        case TIL_ISA_ARM64:       return kArm64[arg_idx];
        case TIL_ISA_RISCV64:     return kRv64[arg_idx];
        case TIL_ISA_X86_64_SYSV:
        default:                  return kSysV[arg_idx];
    }
}

const char *abi_arg_reg32_name(til_isa_t isa, int arg_idx) {
    static const char *const kSysV32[6]  = { "edi", "esi", "edx", "ecx", "r8d", "r9d" };
    static const char *const kMsX6432[6] = { "ecx", "edx", "r8d", "r9d", "",    ""    };
    static const char *const kArm6432[6] = { "w0",  "w1",  "w2",  "w3",  "w4",  "w5"  };
    static const char *const kRv6432[6]  = { "a0",  "a1",  "a2",  "a3",  "a4",  "a5"  };

    if (arg_idx < 0 || arg_idx >= 6) {
        return "";
    }
    switch (isa) {
        case TIL_ISA_X86_64_MS:   return kMsX6432[arg_idx];
        case TIL_ISA_ARM64:       return kArm6432[arg_idx];
        case TIL_ISA_RISCV64:     return kRv6432[arg_idx];
        case TIL_ISA_X86_64_SYSV:
        default:                  return kSysV32[arg_idx];
    }
}

int abi_arg_reg_id(til_isa_t isa, int arg_idx) {
    static const int kSysVIds[6]  = { 7, 6, 2, 1, 8, 9 };
    static const int kMsIds[6]    = { 1, 2, 8, 9, -1, -1 };
    static const int kArmIds[6]   = { 0, 1, 2, 3, 4, 5 };
    static const int kRvIds[6]    = { 10, 11, 12, 13, 14, 15 };

    if (arg_idx < 0 || arg_idx >= 6) {
        return -1;
    }
    switch (isa) {
        case TIL_ISA_X86_64_MS:   return kMsIds[arg_idx];
        case TIL_ISA_ARM64:       return kArmIds[arg_idx];
        case TIL_ISA_RISCV64:     return kRvIds[arg_idx];
        case TIL_ISA_X86_64_SYSV:
        default:                  return kSysVIds[arg_idx];
    }
}

int abi_reg_id_to_arg_index(til_isa_t isa, int reg_id, int max_args) {
    for (int i = 0; i < max_args && i < 6; ++i) {
        if (abi_arg_reg_id(isa, i) == reg_id) {
            return i;
        }
    }
    return -1;
}

int abi_ret_reg_id(til_isa_t isa) {
    switch (isa) {
        case TIL_ISA_ARM64:   return 0;  // x0 / w0
        case TIL_ISA_RISCV64: return 10; // a0
        default:              return 0;  // rax / eax
    }
}

int abi_sp_reg_id(til_isa_t isa) {
    switch (isa) {
        case TIL_ISA_ARM64:   return 31; // sp
        case TIL_ISA_RISCV64: return 2;  // sp
        default:              return 4;  // rsp
    }
}

void resolve_param_name(til_isa_t isa,
                        uint64_t func_addr,
                        int arg_idx,
                        bool is_32bit,
                        const char *preferred_til_name,
                        char *out_name,
                        size_t cap) {
    const char *r64 = abi_arg_reg64_name(isa, arg_idx);
    const char *r32 = abi_arg_reg32_name(isa, arg_idx);

    char cand64[24];
    char cand32[24];
    char cand_short[16];
    ksnprintf(cand64, sizeof(cand64), "arg%d_%s", arg_idx + 1, r64);
    ksnprintf(cand32, sizeof(cand32), "arg%d_%s", arg_idx + 1, r32);
    ksnprintf(cand_short, sizeof(cand_short), "arg%d", arg_idx + 1);

    if (func_addr != 0) {
        const char *alias = nullptr;
        if (r64[0] != '\0') {
            alias = proj_lookup_var_alias(func_addr, r64);
        }
        if (!alias && cand64[0] != '\0') {
            alias = proj_lookup_var_alias(func_addr, cand64);
        }
        if (!alias && cand32[0] != '\0') {
            alias = proj_lookup_var_alias(func_addr, cand32);
        }
        if (!alias) {
            alias = proj_lookup_var_alias(func_addr, cand_short);
        }
        if (!alias && preferred_til_name && preferred_til_name[0] != '\0') {
            alias = proj_lookup_var_alias(func_addr, preferred_til_name);
        }
        if (alias && alias[0] != '\0') {
            copy_str_safe(out_name, cap, alias);
            return;
        }
    }

    if (preferred_til_name && preferred_til_name[0] != '\0') {
        copy_str_safe(out_name, cap, preferred_til_name);
        return;
    }

    if (is_32bit && r32[0] != '\0') {
        copy_str_safe(out_name, cap, cand32);
    } else if (r64[0] != '\0') {
        copy_str_safe(out_name, cap, cand64);
    } else {
        copy_str_safe(out_name, cap, cand_short);
    }
}

bool try_resolve_bound_struct_ptr_type(til_isa_t isa,
                                       uint64_t func_addr,
                                       int arg_idx,
                                       char *out_type,
                                       size_t cap) {
    if (func_addr == 0 || !out_type || cap == 0) {
        return false;
    }
    const char *r64 = abi_arg_reg64_name(isa, arg_idx);
    if (!r64 || !r64[0]) {
        return false;
    }
    const int st_cnt = proj_struct_count();
    char probe_expr[64];
    for (int i = 0; i < st_cnt; ++i) {
        const proj_struct_def_t *st = proj_struct_get(i);
        if (!st || st->field_count <= 0) {
            continue;
        }
        bool all_match = true;
        for (int f = 0; f < st->field_count && f < 2; ++f) {
            if (!proj_lookup_field_access(func_addr,
                                          r64,
                                          static_cast<int64_t>(st->fields[f].offset),
                                          probe_expr,
                                          sizeof(probe_expr))) {
                all_match = false;
                break;
            }
            char expected_sfx[32];
            ksnprintf(expected_sfx, sizeof(expected_sfx), "->%s", st->fields[f].field_name);
            if (!kstrstr(probe_expr, expected_sfx)) {
                all_match = false;
                break;
            }
        }
        if (all_match) {
            ksnprintf(out_type, cap, "%s *", st->name);
            return true;
        }
    }
    return false;
}

void populate_proto_from_til_sig(til_func_proto_t *dst,
                                 const til_library_t &lib,
                                 uint64_t func_addr,
                                 const til_api_sig_t &sig) {
    kmemset(dst, 0, sizeof(*dst));
    dst->used      = true;
    dst->func_addr = func_addr;
    copy_str_safe(dst->cc_name, sizeof(dst->cc_name), lib.cc_name);
    copy_str_safe(dst->ret_type, sizeof(dst->ret_type), sig.ret_type);
    dst->arg_count = (sig.arg_count > 6) ? 6 : ((sig.arg_count < 0) ? 0 : sig.arg_count);
    for (int j = 0; j < dst->arg_count; ++j) {
        if (!try_resolve_bound_struct_ptr_type(lib.isa, func_addr, j,
                                               dst->arg_types[j], sizeof(dst->arg_types[j]))) {
            copy_str_safe(dst->arg_types[j], sizeof(dst->arg_types[j]), sig.args[j].type);
        }
        const bool is32 = (kstrcmp(sig.args[j].type, "int32_t") == 0 ||
                           kstrcmp(sig.args[j].type, "uint32_t") == 0);
        resolve_param_name(lib.isa, func_addr, j, is32, sig.args[j].name,
                           dst->arg_names[j], sizeof(dst->arg_names[j]));
    }
    copy_str_safe(dst->source_til, sizeof(dst->source_til), lib.til_name);
}

// ============================================================================
// Multi-Arch Register & Operand Parsers for Dataflow Analysis
// ============================================================================

bool parse_x86_reg(const char *tok, int *out_reg_id, int *out_width) {
    static const char *const kR64[16] = {
        "rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi",
        "r8", "r9", "r10","r11","r12","r13","r14","r15"
    };
    static const char *const kR32[16] = {
        "eax","ecx","edx","ebx","esp","ebp","esi","edi",
        "r8d","r9d","r10d","r11d","r12d","r13d","r14d","r15d"
    };
    static const char *const kR16[16] = {
        "ax", "cx", "dx", "bx", "sp", "bp", "si", "di",
        "r8w","r9w","r10w","r11w","r12w","r13w","r14w","r15w"
    };
    static const char *const kR8[16] = {
        "al", "cl", "dl", "bl", "spl","bpl","sil","dil",
        "r8b","r9b","r10b","r11b","r12b","r13b","r14b","r15b"
    };
    static const char *const kR8H[4] = { "ah", "ch", "dh", "bh" };

    if (!tok || !tok[0]) {
        return false;
    }
    for (int i = 0; i < 16; ++i) {
        if (kstrcmp(tok, kR64[i]) == 0) { *out_reg_id = i; *out_width = 8; return true; }
        if (kstrcmp(tok, kR32[i]) == 0) { *out_reg_id = i; *out_width = 4; return true; }
        if (kstrcmp(tok, kR16[i]) == 0) { *out_reg_id = i; *out_width = 2; return true; }
        if (kstrcmp(tok, kR8[i])  == 0) { *out_reg_id = i; *out_width = 1; return true; }
    }
    for (int i = 0; i < 4; ++i) {
        if (kstrcmp(tok, kR8H[i]) == 0) { *out_reg_id = i; *out_width = 1; return true; }
    }
    return false;
}

bool parse_arm64_reg(const char *tok, int *out_reg_id, int *out_width, bool *out_is_zr) {
    if (!tok || !tok[0]) {
        return false;
    }
    *out_is_zr = false;
    if (kstrcmp(tok, "xzr") == 0) { *out_reg_id = -1; *out_width = 8; *out_is_zr = true; return true; }
    if (kstrcmp(tok, "wzr") == 0) { *out_reg_id = -1; *out_width = 4; *out_is_zr = true; return true; }
    if (kstrcmp(tok, "sp")  == 0) { *out_reg_id = 31; *out_width = 8; return true; }
    if (kstrcmp(tok, "wsp") == 0) { *out_reg_id = 31; *out_width = 4; return true; }
    if (kstrcmp(tok, "fp")  == 0) { *out_reg_id = 29; *out_width = 8; return true; }
    if (kstrcmp(tok, "lr")  == 0) { *out_reg_id = 30; *out_width = 8; return true; }

    if ((tok[0] == 'x' || tok[0] == 'w') && kisdigit(tok[1])) {
        const char *endp = nullptr;
        const uint64_t n = kstrtoull(tok + 1, &endp, 10);
        if (endp && *endp == '\0' && n <= 30ULL) {
            *out_reg_id = static_cast<int>(n);
            *out_width  = (tok[0] == 'x') ? 8 : 4;
            return true;
        }
    }
    return false;
}

bool parse_riscv64_reg(const char *tok, int *out_reg_id, bool *out_is_zero) {
    static const char *const kRvAbi[32] = {
        "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2",
        "s0",   "s1", "a0", "a1", "a2", "a3", "a4", "a5",
        "a6",   "a7", "s2", "s3", "s4", "s5", "s6", "s7",
        "s8",   "s9", "s10","s11","t3", "t4", "t5", "t6"
    };

    if (!tok || !tok[0]) {
        return false;
    }
    *out_is_zero = false;
    if (kstrcmp(tok, "zero") == 0 || kstrcmp(tok, "x0") == 0) {
        *out_reg_id  = -1;
        *out_is_zero = true;
        return true;
    }
    if (kstrcmp(tok, "fp") == 0) {
        *out_reg_id = 8;
        return true;
    }
    for (int i = 1; i < 32; ++i) {
        if (kstrcmp(tok, kRvAbi[i]) == 0) {
            *out_reg_id = i;
            return true;
        }
    }
    if (tok[0] == 'x' && kisdigit(tok[1])) {
        const char *endp = nullptr;
        const uint64_t n = kstrtoull(tok + 1, &endp, 10);
        if (endp && *endp == '\0' && n >= 1ULL && n <= 31ULL) {
            *out_reg_id = static_cast<int>(n);
            return true;
        }
    }
    return false;
}

bool parse_isa_reg_token(til_isa_t isa, const char *tok, int *out_id, int *out_width, bool *out_zero) {
    *out_zero = false;
    if (isa == TIL_ISA_ARM64) {
        return parse_arm64_reg(tok, out_id, out_width, out_zero);
    }
    if (isa == TIL_ISA_RISCV64) {
        *out_width = 8;
        return parse_riscv64_reg(tok, out_id, out_zero);
    }
    return parse_x86_reg(tok, out_id, out_width);
}

int split_insn_operands(const char *raw_operands, char ops[4][44]) {
    for (int i = 0; i < 4; ++i) {
        ops[i][0] = '\0';
    }
    if (!raw_operands || !raw_operands[0]) {
        return 0;
    }

    // Strip any trailing "; 0x..." RIP comment emitted by disasm_x86_64
    char clean[64];
    copy_str_safe(clean, sizeof(clean), raw_operands);
    char *semi = const_cast<char *>(kstrchr(clean, ';'));
    if (semi) {
        *semi = '\0';
    }
    trim_inplace(clean);
    if (!clean[0]) {
        return 0;
    }

    int  cnt   = 0;
    int  depth = 0;
    const char *seg_start = clean;
    for (const char *p = clean; ; ++p) {
        const char c = *p;
        if (c == '[' || c == '(') {
            ++depth;
        } else if ((c == ']' || c == ')') && depth > 0) {
            --depth;
        } else if ((c == ',' && depth == 0) || c == '\0') {
            if (cnt < 4) {
                size_t len = static_cast<size_t>(p - seg_start);
                if (len >= 44U) {
                    len = 43U;
                }
                kmemcpy(ops[cnt], seg_start, len);
                ops[cnt][len] = '\0';
                trim_inplace(ops[cnt]);
                if (ops[cnt][0] != '\0') {
                    ++cnt;
                }
            }
            if (c == '\0') {
                break;
            }
            seg_start = p + 1;
        }
    }
    return cnt;
}

// Extract registers referenced inside an address expression `[base + idx*scale + disp]` or `imm(base)`
int extract_regs_in_expr(til_isa_t isa,
                         const char *expr,
                         int out_regs[4],
                         int out_widths[4],
                         bool *out_first_is_base_ptr) {
    int count = 0;
    if (out_first_is_base_ptr) {
        *out_first_is_base_ptr = false;
    }
    if (!expr || !expr[0]) {
        return 0;
    }

    // Ignore x86 size prefixes ("byte ptr", "qword ptr", etc.) before '['
    const char *scan = expr;
    const char *lbr  = kstrchr(expr, '[');
    const char *lpar = kstrchr(expr, '(');
    if (lbr) {
        scan = lbr + 1;
    } else if (lpar) {
        scan = lpar + 1;
    }

    bool has_large_abs_disp = false;
    for (const char *q = scan; *q != '\0' && *q != ']' && *q != ')'; ) {
        if (q[0] == '0' && (q[1] == 'x' || q[1] == 'X')) {
            const char *endp = nullptr;
            const uint64_t disp_v = kstrtoull(q, &endp, 16);
            if (endp && endp > q) {
                if (g_target.base_vaddr >= 0x10000ULL &&
                    disp_v >= g_target.base_vaddr &&
                    disp_v < g_target.end_vaddr + 0x10000ULL) {
                    has_large_abs_disp = true;
                }
                q = endp;
                continue;
            }
        }
        ++q;
    }

    const char *p = scan;
    while (*p != '\0' && *p != ']' && *p != ')') {
        if (is_ident_char(*p) && !kisdigit(*p)) {
            char tok[20];
            size_t tlen = 0;
            while (is_ident_char(*p) && tlen + 1 < sizeof(tok)) {
                tok[tlen++] = *p++;
            }
            tok[tlen] = '\0';

            if (kstrcmp(tok, "rip") == 0 || kstrcmp(tok, "eip") == 0 ||
                kstrcmp(tok, "lsl") == 0 || kstrcmp(tok, "lsr") == 0 ||
                kstrcmp(tok, "asr") == 0 || kstrcmp(tok, "uxtw") == 0 ||
                kstrcmp(tok, "sxtw") == 0 || kstrcmp(tok, "uxtx") == 0 ||
                kstrcmp(tok, "sxtx") == 0) {
                continue;
            }

            int  rid  = -1;
            int  rwid = 8;
            bool is_z = false;
            if (parse_isa_reg_token(isa, tok, &rid, &rwid, &is_z) && !is_z && rid >= 0) {
                // Check if scaled index (`reg*2`, `reg*4`, `reg*8`)
                const char *after = p;
                while (*after == ' ') {
                    ++after;
                }
                const bool is_scaled = (*after == '*');

                if (count == 0 && out_first_is_base_ptr && !is_scaled && !has_large_abs_disp) {
                    *out_first_is_base_ptr = true;
                }
                if (count < 4) {
                    out_regs[count]   = rid;
                    out_widths[count] = rwid;
                    ++count;
                }
            }
        } else {
            ++p;
        }
    }
    return count;
}

int detect_x86_mem_access_size(const char *mem_op, int other_reg_width, const char *mnem) {
    if (kstrncmp(mnem, "movzx", 5) == 0 || kstrncmp(mnem, "movsx", 5) == 0) {
        if (kstrstr(mem_op, "byte ptr") != nullptr) return 1;
        if (kstrstr(mem_op, "word ptr") != nullptr) return 2;
    }
    if (kstrstr(mem_op, "byte ptr")  != nullptr) return 1;
    if (kstrstr(mem_op, "word ptr")  != nullptr &&
        kstrstr(mem_op, "dword ptr") == nullptr &&
        kstrstr(mem_op, "qword ptr") == nullptr) return 2;
    if (kstrstr(mem_op, "dword ptr") != nullptr) return 4;
    if (kstrstr(mem_op, "qword ptr") != nullptr) return 8;
    return (other_reg_width > 0) ? other_reg_width : 8;
}

// ============================================================================
// Callee Prototype Lookup During Dataflow Analysis
// ============================================================================

const til_func_proto_t *find_existing_proto_exact(uint64_t addr) {
    if (addr == 0) {
        return nullptr;
    }
    for (int i = 0; i < TIL_MAX_FUNC_PROTOS; ++i) {
        if (g_protos[i].used && g_protos[i].func_addr == addr) {
            return &g_protos[i];
        }
    }
    return nullptr;
}

bool query_known_callee_proto(const til_library_t &lib,
                              uint64_t target_addr,
                              bool allow_dfa_callees,
                              int *out_arg_count,
                              bool *out_is_noreturn,
                              til_func_proto_t *out_opt_proto) {
    if (target_addr == 0) {
        return false;
    }

    // 1. Win64 PE64 IAT slot or thunk lookup against win64_pe_sdk.til
    if (g_target.is_pe64) {
        const int imp_idx = detect_pe64_iat_import_for_addr(target_addr);
        if (imp_idx >= 0) {
            const til_api_sig_t *sig = match_til_catalog_sig(lib, 0, g_target.imports[imp_idx].func_name);
            if (sig) {
                if (out_arg_count)   *out_arg_count   = sig->arg_count;
                if (out_is_noreturn) *out_is_noreturn = sig->is_noreturn;
                if (out_opt_proto)   populate_proto_from_til_sig(out_opt_proto, lib, target_addr, *sig);
                return true;
            }
        }
    }

    // 2. Direct catalog signature check for target symbol
    char sym_name[48];
    sym_name[0] = '\0';
    resolve_function_display_name(target_addr, "", sym_name, sizeof(sym_name));
    const til_api_sig_t *cat_sig = match_til_catalog_sig(lib, target_addr, sym_name);
    if (cat_sig) {
        if (out_arg_count)   *out_arg_count   = cat_sig->arg_count;
        if (out_is_noreturn) *out_is_noreturn = cat_sig->is_noreturn;
        if (out_opt_proto)   populate_proto_from_til_sig(out_opt_proto, lib, target_addr, *cat_sig);
        return true;
    }

    // 3. Already-recovered or user-overridden prototype in g_protos[]
    const til_func_proto_t *ep = find_existing_proto_exact(target_addr);
    if (ep) {
        const bool is_authoritative = (kstrcmp(ep->source_til, "auto-dfa") != 0) || allow_dfa_callees;
        if (is_authoritative) {
            if (out_arg_count)   *out_arg_count   = ep->arg_count;
            if (out_is_noreturn) *out_is_noreturn = false;
            if (out_opt_proto)   *out_opt_proto   = *ep;
            return true;
        }
    }

    return false;
}

// ============================================================================
// Per-Block Forward Dataflow Transfer Function (x86_64 / ARM64 / RISC-V64)
// ============================================================================

void record_reg_use(const til_library_t &lib,
                    int reg_id,
                    int width,
                    uint8_t cur_def,
                    const int8_t cur_origin[MAX_ISA_REGS],
                    bool is_arith_or_cmp,
                    bool collect_effects) {
    if (reg_id < 0 || reg_id >= MAX_ISA_REGS) {
        return;
    }
    const int arg_idx = abi_reg_id_to_arg_index(lib.isa, reg_id, lib.max_reg_args);
    if (arg_idx >= 0 && (cur_def & (1U << arg_idx)) == 0U) {
        if (collect_effects) {
            s_dfa.used_before_def_mask |= static_cast<uint8_t>(1U << arg_idx);
            if (width <= 4) {
                s_dfa.param_flags[arg_idx] |= PF_USED_32;
            } else {
                s_dfa.param_flags[arg_idx] |= PF_USED_64;
            }
            if (is_arith_or_cmp) {
                s_dfa.param_flags[arg_idx] |= PF_ARITH_CMP;
            }
        }
        return;
    }

    if (collect_effects) {
        const int orig = cur_origin[reg_id];
        if (orig >= 0 && orig < 6) {
            if (width <= 4) {
                s_dfa.param_flags[orig] |= PF_USED_32;
            } else {
                s_dfa.param_flags[orig] |= PF_USED_64;
            }
            if (is_arith_or_cmp) {
                s_dfa.param_flags[orig] |= PF_ARITH_CMP;
            }
        }
    }
}

void record_ptr_deref(const til_library_t &lib,
                      int base_reg_id,
                      int access_bytes,
                      bool is_store,
                      const int8_t cur_origin[MAX_ISA_REGS],
                      uint8_t cur_val_kind[MAX_ISA_REGS],
                      bool collect_effects) {
    if (base_reg_id < 0 || base_reg_id >= MAX_ISA_REGS) {
        return;
    }
    if (base_reg_id == abi_sp_reg_id(lib.isa)) {
        return;
    }
    if (lib.isa == TIL_ISA_RISCV64 && (base_reg_id == 3 || base_reg_id == 4)) {
        return; // gp / tp
    }

    const int orig   = cur_origin[base_reg_id];
    const uint8_t vk = cur_val_kind[base_reg_id];

    // Tag base_reg_id itself as a proven pointer in value-kind lattice
    if (access_bytes == 1) {
        cur_val_kind[base_reg_id] = static_cast<uint8_t>((vk & ~VAL_INT64) | VAL_CHAR_PTR);
    } else if ((vk & VAL_CHAR_PTR) == 0U) {
        cur_val_kind[base_reg_id] = static_cast<uint8_t>((vk & ~VAL_INT64) | VAL_VOID_PTR);
    }

    if (!collect_effects) {
        return;
    }

    // If base_reg itself was loaded via 8-byte dereference of param P (e.g. rax = argv[1]),
    // and now base_reg is byte-dereferenced (*rax), promote param P to `char **`!
    if ((vk & VAL_DEREF_FROM_P0) != 0U && orig >= 0 && orig < 6 && access_bytes == 1) {
        s_dfa.param_flags[orig] |= PF_PTR_TO_CHAR_PTR;
        return;
    }

    if (orig >= 0 && orig < 6) {
        if (access_bytes == 1) {
            s_dfa.param_flags[orig] |= is_store ? PF_BYTE_WRITE : PF_BYTE_READ;
        } else {
            s_dfa.param_flags[orig] |= is_store ? PF_MEM_WRITE : PF_MEM_READ;
        }
    }
}

void record_reg_def(const til_library_t &lib,
                    int dst_reg,
                    int dst_width,
                    int8_t new_origin,
                    uint8_t new_val_kind,
                    uint8_t *cur_def,
                    uint8_t *cur_ret_kind,
                    int8_t cur_origin[MAX_ISA_REGS],
                    uint8_t cur_val_kind[MAX_ISA_REGS]) {
    if (dst_reg < 0 || dst_reg >= MAX_ISA_REGS) {
        return;
    }
    const int arg_idx = abi_reg_id_to_arg_index(lib.isa, dst_reg, lib.max_reg_args);
    if (arg_idx >= 0) {
        *cur_def |= static_cast<uint8_t>(1U << arg_idx);
    }

    cur_origin[dst_reg]   = new_origin;
    cur_val_kind[dst_reg] = new_val_kind;

    if (dst_reg == abi_ret_reg_id(lib.isa)) {
        uint8_t rk = new_val_kind & 0x1FU;
        if (new_origin >= 0 && new_origin < 6) {
            const uint16_t pf = s_dfa.param_flags[new_origin];
            if ((pf & (PF_BYTE_READ | PF_BYTE_WRITE)) != 0U) {
                rk = static_cast<uint8_t>((rk & ~VAL_INT64) | VAL_CHAR_PTR);
            } else if ((pf & (PF_MEM_READ | PF_MEM_WRITE | PF_PTR_TO_CHAR_PTR)) != 0U) {
                rk = static_cast<uint8_t>((rk & ~VAL_INT64) | VAL_VOID_PTR);
            }
        }
        if (rk == 0U) {
            rk = (dst_width <= 4) ? VAL_INT32 : VAL_INT64;
        }
        *cur_ret_kind = rk;
    }
}

void simulate_call_effect(const til_library_t &lib,
                          const nexus_insn_t &insn,
                          bool allow_dfa_callees,
                          bool collect_effects,
                          uint8_t *cur_def,
                          uint8_t *cur_ret_kind,
                          int8_t cur_origin[MAX_ISA_REGS],
                          uint8_t cur_val_kind[MAX_ISA_REGS]) {
    int  callee_args   = 0;
    bool callee_noret  = false;
    til_func_proto_t callee_proto;
    kmemset(&callee_proto, 0, sizeof(callee_proto));

    if (insn.has_target &&
        query_known_callee_proto(lib, insn.target_addr, allow_dfa_callees,
                                 &callee_args, &callee_noret, &callee_proto)) {
        const int lim = (callee_args < lib.max_reg_args) ? callee_args : lib.max_reg_args;
        for (int j = 0; j < lim && j < 6; ++j) {
            if ((*cur_def & (1U << j)) == 0U) {
                if (collect_effects) {
                    s_dfa.used_before_def_mask |= static_cast<uint8_t>(1U << j);
                    if (s_dfa.callee_type_hint[j][0] == '\0' && callee_proto.arg_types[j][0] != '\0') {
                        copy_str_safe(s_dfa.callee_type_hint[j],
                                      sizeof(s_dfa.callee_type_hint[j]),
                                      callee_proto.arg_types[j]);
                    }
                }
            }
        }
        if (callee_noret && collect_effects) {
            s_dfa.saw_noreturn_exit = true;
        }
    }

    // All ABI argument registers + return register are caller-saved (clobbered across calls)
    *cur_def      = 0x3FU;
    *cur_ret_kind = VAL_UNKNOWN;
    for (int j = 0; j < lib.max_reg_args && j < 6; ++j) {
        const int rid = abi_arg_reg_id(lib.isa, j);
        if (rid >= 0 && rid < MAX_ISA_REGS) {
            cur_origin[rid]   = -1;
            cur_val_kind[rid] = VAL_UNKNOWN;
        }
    }
    const int ret_rid = abi_ret_reg_id(lib.isa);
    if (ret_rid >= 0 && ret_rid < MAX_ISA_REGS) {
        cur_origin[ret_rid]   = -1;
        cur_val_kind[ret_rid] = VAL_UNKNOWN;
    }
}

void simulate_block_transfer(const til_library_t &lib,
                             const re_basic_block_t &blk,
                             const dfa_block_state_t &in_st,
                             dfa_block_state_t *out_st,
                             bool allow_dfa_callees,
                             bool collect_effects) {
    uint8_t cur_def      = in_st.in_def;
    uint8_t cur_ret_kind = in_st.in_ret_kind;
    int8_t  cur_origin[MAX_ISA_REGS];
    uint8_t cur_val_kind[MAX_ISA_REGS];
    kmemcpy(cur_origin, in_st.in_origin, sizeof(cur_origin));
    kmemcpy(cur_val_kind, in_st.in_val_kind, sizeof(cur_val_kind));

    int64_t last_sys_nr = -1;
    uint64_t pc = blk.start_addr;
    uint32_t steps = 0;

    while (pc < blk.end_addr && steps < 512U) {
        nexus_insn_t insn;
        const int len = re_disasm_one(pc, &insn);
        if (len <= 0) {
            break;
        }
        ++steps;
        pc += static_cast<uint64_t>(len);

        const char *mnem = insn.mnemonic;
        if (kstrncmp(mnem, "lock ", 5) == 0) {
            mnem += 5;
        }

        if (insn.is_ret) {
            if (collect_effects) {
                s_dfa.saw_ret = true;
                s_dfa.ret_mask_at_rets |= cur_ret_kind;
            }
            break;
        }

        char ops[4][44];
        const int op_cnt = split_insn_operands(insn.operands, ops);

        // Handle function calls (direct & indirect)
        if (insn.is_call) {
            for (int k = 0; k < op_cnt; ++k) {
                int rid = -1, rwid = 8;
                bool is_z = false;
                if (kstrchr(ops[k], '[') != nullptr || kstrchr(ops[k], '(') != nullptr) {
                    int mregs[4], mwids[4];
                    bool first_base = false;
                    const int mc = extract_regs_in_expr(lib.isa, ops[k], mregs, mwids, &first_base);
                    for (int m = 0; m < mc; ++m) {
                        record_reg_use(lib, mregs[m], mwids[m], cur_def, cur_origin, false, collect_effects);
                    }
                } else if (parse_isa_reg_token(lib.isa, ops[k], &rid, &rwid, &is_z) && !is_z && rid >= 0) {
                    record_reg_use(lib, rid, rwid, cur_def, cur_origin, false, collect_effects);
                }
            }
            simulate_call_effect(lib, insn, allow_dfa_callees, collect_effects,
                                 &cur_def, &cur_ret_kind, cur_origin, cur_val_kind);
            last_sys_nr = -1;
            continue;
        }

        // --------------------------------------------------------------------
        // ISA 1 & 2: x86_64 (SysV AMD64 & Win64 MS-x64)
        // --------------------------------------------------------------------
        if (lib.isa == TIL_ISA_X86_64_SYSV || lib.isa == TIL_ISA_X86_64_MS) {
            if (kstrcmp(mnem, "nop") == 0 || kstrcmp(mnem, "endbr64") == 0 ||
                kstrcmp(mnem, "endbr32") == 0 || kstrcmp(mnem, "ud2") == 0 ||
                kstrcmp(mnem, "hlt") == 0 || kstrcmp(mnem, "cli") == 0 ||
                kstrcmp(mnem, "sti") == 0) {
                continue;
            }

            if (kstrcmp(mnem, "syscall") == 0 || kstrcmp(mnem, "int") == 0) {
                int sys_args = 0;
                bool sys_noret = false;
                if (last_sys_nr == 0 || last_sys_nr == 1 || last_sys_nr == 2 || last_sys_nr == 10) {
                    sys_args = 3; // read / write / open / mprotect
                } else if (last_sys_nr == 3 || last_sys_nr == 60 || last_sys_nr == 231) {
                    sys_args  = 1; // close / exit / exit_group
                    sys_noret = (last_sys_nr == 60 || last_sys_nr == 231);
                } else if (last_sys_nr == 9) {
                    sys_args = 6; // mmap
                }
                for (int j = 0; j < sys_args && j < lib.max_reg_args; ++j) {
                    if ((cur_def & (1U << j)) == 0U && collect_effects) {
                        s_dfa.used_before_def_mask |= static_cast<uint8_t>(1U << j);
                    }
                }
                if (sys_noret) {
                    if (collect_effects) s_dfa.saw_noreturn_exit = true;
                    cur_ret_kind = VAL_UNKNOWN;
                } else {
                    cur_ret_kind = VAL_UNKNOWN; // Syscall consumes setup registers
                }
                continue;
            }

            // Self-zeroing idiom: `xor eax, eax` / `sub rdi, rdi` -> pure def of 0!
            if (op_cnt == 2 && (kstrcmp(mnem, "xor") == 0 || kstrcmp(mnem, "sub") == 0)) {
                int r0 = -1, w0 = 0, r1 = -1, w1 = 0;
                bool z0 = false, z1 = false;
                if (parse_isa_reg_token(lib.isa, ops[0], &r0, &w0, &z0) &&
                    parse_isa_reg_token(lib.isa, ops[1], &r1, &w1, &z1) &&
                    r0 >= 0 && r0 == r1 && w0 == w1) {
                    if (r0 == 0) {
                        last_sys_nr = 0;
                    }
                    record_reg_def(lib, r0, w0, -1, VAL_BOOL01 | ((w0 <= 4) ? VAL_INT32 : 0U),
                                   &cur_def, &cur_ret_kind, cur_origin, cur_val_kind);
                    continue;
                }
            }

            const bool is_lea = (kstrcmp(mnem, "lea") == 0);
            const bool is_read_only =
                insn.is_branch ||
                kstrcmp(mnem, "cmp") == 0 ||
                kstrcmp(mnem, "test") == 0 ||
                kstrcmp(mnem, "bt") == 0 ||
                kstrcmp(mnem, "push") == 0;

            const bool is_pure_write_op0 =
                is_lea ||
                kstrcmp(mnem, "mov") == 0 ||
                kstrcmp(mnem, "movabs") == 0 ||
                kstrcmp(mnem, "movzx") == 0 ||
                kstrcmp(mnem, "movsx") == 0 ||
                kstrcmp(mnem, "movsxd") == 0 ||
                kstrcmp(mnem, "pop") == 0 ||
                kstrncmp(mnem, "set", 3) == 0 ||
                kstrcmp(mnem, "bsf") == 0 ||
                kstrcmp(mnem, "bsr") == 0 ||
                kstrcmp(mnem, "tzcnt") == 0 ||
                kstrcmp(mnem, "lzcnt") == 0 ||
                kstrcmp(mnem, "popcnt") == 0 ||
                (kstrcmp(mnem, "imul") == 0 && op_cnt == 3);

            const bool is_arith_cmp =
                kstrcmp(mnem, "cmp") == 0 || kstrcmp(mnem, "add") == 0 ||
                kstrcmp(mnem, "sub") == 0 || kstrcmp(mnem, "imul") == 0 ||
                kstrcmp(mnem, "shl") == 0 || kstrcmp(mnem, "shr") == 0 ||
                kstrcmp(mnem, "sal") == 0 || kstrcmp(mnem, "sar") == 0 ||
                kstrcmp(mnem, "and") == 0 || kstrcmp(mnem, "or") == 0 ||
                kstrcmp(mnem, "xor") == 0 || kstrcmp(mnem, "inc") == 0 ||
                kstrcmp(mnem, "dec") == 0;

            int dst_reg   = -1;
            int dst_width = 0;
            bool dst_zero = false;
            const bool op0_is_mem = (op_cnt >= 1 && kstrchr(ops[0], '[') != nullptr);
            const bool op0_is_reg = (op_cnt >= 1 && !op0_is_mem &&
                                     parse_isa_reg_token(lib.isa, ops[0], &dst_reg, &dst_width, &dst_zero) &&
                                     dst_reg >= 0);

            int src1_reg   = -1;
            int src1_width = 0;
            bool src1_zero = false;
            const bool op1_is_mem = (op_cnt >= 2 && kstrchr(ops[1], '[') != nullptr);
            const bool op1_is_reg = (op_cnt >= 2 && !op1_is_mem &&
                                     parse_isa_reg_token(lib.isa, ops[1], &src1_reg, &src1_width, &src1_zero) &&
                                     src1_reg >= 0);

            // 1. Process all READ operands first
            for (int k = 0; k < op_cnt; ++k) {
                if (k == 0 && op0_is_reg && is_pure_write_op0) {
                    continue;
                }
                if (kstrchr(ops[k], '[') != nullptr) {
                    int mregs[4], mwids[4];
                    bool first_base = false;
                    const int mc = extract_regs_in_expr(lib.isa, ops[k], mregs, mwids, &first_base);
                    for (int m = 0; m < mc; ++m) {
                        record_reg_use(lib, mregs[m], mwids[m], cur_def, cur_origin, false, collect_effects);
                    }
                    if (!is_lea && first_base && mc > 0) {
                        const int other_w = (k == 0 && op1_is_reg) ? src1_width :
                                            ((k == 1 && op0_is_reg) ? dst_width : 0);
                        const int acc_sz  = detect_x86_mem_access_size(ops[k], other_w, mnem);
                        const bool is_st  = (k == 0 && !is_read_only);
                        record_ptr_deref(lib, mregs[0], acc_sz, is_st, cur_origin, cur_val_kind, collect_effects);
                    }
                } else {
                    int rid = -1, rwid = 0;
                    bool rz = false;
                    if (parse_isa_reg_token(lib.isa, ops[k], &rid, &rwid, &rz) && rid >= 0) {
                        // Plain `mov` / `test reg, reg` doesn't force integer-only arithmetic hint
                        bool arith_hint = is_arith_cmp;
                        if (kstrcmp(mnem, "cmp") == 0 && op_cnt == 2) {
                            int64_t cimm = -1;
                            if (k == 0 && parse_imm_value(ops[1], &cimm) && cimm == 0) {
                                arith_hint = false; // NULL check `cmp rdi, 0` can be pointer or int
                            }
                        }
                        record_reg_use(lib, rid, rwid, cur_def, cur_origin, arith_hint, collect_effects);
                    }
                }
            }

            // Detect pointer subtraction `sub regA, regB` where one originates from a param and the other from a peer param
            if (collect_effects && kstrcmp(mnem, "sub") == 0 && op0_is_reg && op1_is_reg) {
                const int o0 = cur_origin[dst_reg];
                const int o1 = cur_origin[src1_reg];
                if (o0 >= 0 && o0 < 6 && o1 >= 0 && o1 < 6 && o0 != o1) {
                    s_dfa.param_flags[o0] |= PF_PTR_SUB_PEER;
                    s_dfa.param_flags[o1] |= PF_PTR_SUB_PEER;
                    s_dfa.peer_mask[o0]   |= static_cast<uint8_t>(1U << o1);
                    s_dfa.peer_mask[o1]   |= static_cast<uint8_t>(1U << o0);
                }
            }

            // 2. Process WRITE destination if instruction modifies op[0]
            if (!is_read_only && op0_is_reg) {
                int8_t  new_orig = -1;
                uint8_t new_vk   = VAL_UNKNOWN;
                int64_t imm_val  = 0;

                if (kstrcmp(mnem, "mov") == 0 || kstrcmp(mnem, "movabs") == 0) {
                    if (op1_is_reg) {
                        if (dst_width <= 4) {
                            new_orig = -1;
                            new_vk   = ((cur_val_kind[src1_reg] & VAL_BOOL01) != 0U)
                                           ? (VAL_BOOL01 | VAL_INT32)
                                           : VAL_INT32;
                        } else {
                            new_orig = cur_origin[src1_reg];
                            new_vk   = cur_val_kind[src1_reg];
                            if (new_vk == VAL_UNKNOWN && new_orig < 0) {
                                new_vk = VAL_INT64;
                            }
                        }
                    } else if (op1_is_mem) {
                        int mregs[4], mwids[4];
                        bool first_base = false;
                        const int mc = extract_regs_in_expr(lib.isa, ops[1], mregs, mwids, &first_base);
                        const int acc_sz = detect_x86_mem_access_size(ops[1], dst_width, mnem);
                        if (first_base && mc > 0 && acc_sz == 8 && cur_origin[mregs[0]] >= 0) {
                            new_orig = cur_origin[mregs[0]];
                            new_vk   = VAL_VOID_PTR | VAL_DEREF_FROM_P0;
                        } else {
                            new_vk = (dst_width <= 4) ? VAL_INT32 : VAL_INT64;
                        }
                    } else if (op_cnt >= 2 && parse_imm_value(ops[1], &imm_val)) {
                        if (dst_reg == 0) {
                            last_sys_nr = imm_val;
                        }
                        if (imm_val == 0 || imm_val == 1) {
                            new_vk = VAL_BOOL01 | ((dst_width <= 4) ? VAL_INT32 : 0U);
                        } else if (is_vaddr_ascii_string(static_cast<uint64_t>(imm_val))) {
                            new_vk = VAL_CHAR_PTR;
                        } else if (dst_width == 8 && is_vaddr_mapped_data(static_cast<uint64_t>(imm_val))) {
                            new_vk = VAL_VOID_PTR;
                        } else {
                            new_vk = (dst_width <= 4) ? VAL_INT32 : VAL_INT64;
                        }
                    }
                } else if (is_lea) {
                    if (insn.has_target) {
                        new_vk = is_vaddr_ascii_string(insn.target_addr) ? VAL_CHAR_PTR : VAL_VOID_PTR;
                    } else if (op_cnt >= 2) {
                        int mregs[4], mwids[4];
                        bool first_base = false;
                        const int mc = extract_regs_in_expr(lib.isa, ops[1], mregs, mwids, &first_base);
                        if (first_base && mc > 0) {
                            if (mregs[0] == abi_sp_reg_id(lib.isa)) {
                                new_vk = VAL_VOID_PTR;
                            } else {
                                new_orig = cur_origin[mregs[0]];
                                new_vk   = (cur_val_kind[mregs[0]] & (VAL_CHAR_PTR | VAL_VOID_PTR));
                                if (new_vk == 0U) new_vk = VAL_VOID_PTR;
                            }
                        }
                    }
                } else if (kstrncmp(mnem, "set", 3) == 0) {
                    new_vk = VAL_BOOL01 | VAL_INT32;
                } else if (kstrcmp(mnem, "movzx") == 0 || kstrcmp(mnem, "movsx") == 0 || kstrcmp(mnem, "movsxd") == 0) {
                    if (op1_is_reg && (cur_val_kind[src1_reg] & VAL_BOOL01) != 0U) {
                        new_vk = VAL_BOOL01 | ((dst_width <= 4) ? VAL_INT32 : VAL_INT64);
                    } else {
                        new_vk = (dst_width <= 4) ? VAL_INT32 : VAL_INT64;
                    }
                } else if ((kstrcmp(mnem, "add") == 0 || kstrcmp(mnem, "inc") == 0) &&
                           dst_width == 8 &&
                           (cur_origin[dst_reg] >= 0 ||
                            (cur_val_kind[dst_reg] & (VAL_CHAR_PTR | VAL_VOID_PTR)) != 0U)) {
                    // Pointer increment (`add rsi, 1`) preserves pointer origin & kind
                    new_orig = cur_origin[dst_reg];
                    new_vk   = cur_val_kind[dst_reg];
                } else if (kstrncmp(mnem, "cmov", 4) == 0 && op1_is_reg) {
                    new_vk = (cur_val_kind[dst_reg] | cur_val_kind[src1_reg]) & 0x1FU;
                    if (cur_origin[dst_reg] >= 0) {
                        new_orig = cur_origin[dst_reg];
                    } else {
                        new_orig = cur_origin[src1_reg];
                    }
                } else {
                    new_vk = (dst_width <= 4) ? VAL_INT32 : VAL_INT64;
                }

                record_reg_def(lib, dst_reg, dst_width, new_orig, new_vk,
                               &cur_def, &cur_ret_kind, cur_origin, cur_val_kind);
                if (kstrcmp(mnem, "xchg") == 0 && op1_is_reg) {
                    record_reg_def(lib, src1_reg, src1_width, -1,
                                   (src1_width <= 4) ? VAL_INT32 : VAL_INT64,
                                   &cur_def, &cur_ret_kind, cur_origin, cur_val_kind);
                }
            }
            continue;
        }

        // --------------------------------------------------------------------
        // ISA 3: ARM64 (AArch64 AAPCS64)
        // --------------------------------------------------------------------
        if (lib.isa == TIL_ISA_ARM64) {
            if (kstrcmp(mnem, "nop") == 0 || kstrcmp(mnem, "bti") == 0 ||
                kstrcmp(mnem, "dmb") == 0 || kstrcmp(mnem, "dsb") == 0 ||
                kstrcmp(mnem, "isb") == 0) {
                continue;
            }

            if (kstrcmp(mnem, "svc") == 0) {
                int sys_args = 0;
                bool sys_noret = false;
                if (last_sys_nr == 63 || last_sys_nr == 64 || last_sys_nr == 226) {
                    sys_args = 3; // read / write / mprotect
                } else if (last_sys_nr == 56) {
                    sys_args = 4; // openat
                } else if (last_sys_nr == 222) {
                    sys_args = 6; // mmap
                } else if (last_sys_nr == 57 || last_sys_nr == 93 || last_sys_nr == 94) {
                    sys_args  = 1; // close / exit / exit_group
                    sys_noret = (last_sys_nr == 93 || last_sys_nr == 94);
                }
                for (int j = 0; j < sys_args && j < lib.max_reg_args; ++j) {
                    if ((cur_def & (1U << j)) == 0U && collect_effects) {
                        s_dfa.used_before_def_mask |= static_cast<uint8_t>(1U << j);
                    }
                }
                if (sys_noret && collect_effects) {
                    s_dfa.saw_noreturn_exit = true;
                }
                cur_def     |= 0x01U; // x0 overwritten/consumed by svc
                cur_ret_kind = VAL_UNKNOWN;
                cur_origin[0]   = -1;
                cur_val_kind[0] = VAL_UNKNOWN;
                continue;
            }

            const bool is_store =
                kstrncmp(mnem, "str", 3) == 0 ||
                kstrncmp(mnem, "stur", 4) == 0 ||
                kstrncmp(mnem, "stlr", 4) == 0 ||
                kstrcmp(mnem, "stp") == 0;

            const bool is_load =
                kstrncmp(mnem, "ldr", 3) == 0 ||
                kstrncmp(mnem, "ldur", 4) == 0 ||
                kstrncmp(mnem, "ldar", 4) == 0 ||
                kstrncmp(mnem, "ldxr", 4) == 0 ||
                kstrcmp(mnem, "ldp") == 0;

            const bool is_byte_mem =
                kstrcmp(mnem, "ldrb") == 0 || kstrcmp(mnem, "ldurb") == 0 ||
                kstrcmp(mnem, "ldrsb") == 0 || kstrcmp(mnem, "ldursb") == 0 ||
                kstrcmp(mnem, "ldarb") == 0 ||
                kstrcmp(mnem, "strb") == 0 || kstrcmp(mnem, "sturb") == 0 ||
                kstrcmp(mnem, "stlrb") == 0;

            const bool is_read_only =
                insn.is_branch || is_store ||
                kstrcmp(mnem, "cmp") == 0 ||
                kstrcmp(mnem, "cmn") == 0 ||
                kstrcmp(mnem, "tst") == 0 ||
                kstrcmp(mnem, "cbz") == 0 ||
                kstrcmp(mnem, "cbnz") == 0 ||
                kstrcmp(mnem, "tbz") == 0 ||
                kstrcmp(mnem, "tbnz") == 0;

            const bool is_ldp = (kstrcmp(mnem, "ldp") == 0);
            const bool is_movk = (kstrcmp(mnem, "movk") == 0);
            const bool is_arith =
                kstrncmp(mnem, "add", 3) == 0 || kstrncmp(mnem, "sub", 3) == 0 ||
                kstrcmp(mnem, "cmp") == 0 || kstrcmp(mnem, "and") == 0 ||
                kstrcmp(mnem, "ands") == 0 || kstrcmp(mnem, "eor") == 0 ||
                kstrcmp(mnem, "orr") == 0 || kstrcmp(mnem, "lsl") == 0 ||
                kstrcmp(mnem, "lsr") == 0 || kstrcmp(mnem, "asr") == 0 ||
                kstrcmp(mnem, "mul") == 0 || kstrcmp(mnem, "madd") == 0;

            // 1. Reads
            for (int k = 0; k < op_cnt; ++k) {
                if (!is_read_only) {
                    if (k == 0 && !is_movk) continue;
                    if (k == 1 && is_ldp)   continue;
                }
                if (kstrchr(ops[k], '[') != nullptr) {
                    int mregs[4], mwids[4];
                    bool first_base = false;
                    const int mc = extract_regs_in_expr(lib.isa, ops[k], mregs, mwids, &first_base);
                    for (int m = 0; m < mc; ++m) {
                        record_reg_use(lib, mregs[m], mwids[m], cur_def, cur_origin, false, collect_effects);
                    }
                    if ((is_load || is_store) && first_base && mc > 0) {
                        const int acc_sz = is_byte_mem ? 1 : 8;
                        record_ptr_deref(lib, mregs[0], acc_sz, is_store, cur_origin, cur_val_kind, collect_effects);
                    }
                } else {
                    int rid = -1, rwid = 8;
                    bool rz = false;
                    if (parse_isa_reg_token(lib.isa, ops[k], &rid, &rwid, &rz) && !rz && rid >= 0) {
                        const bool arith_hint = is_arith && (kstrcmp(mnem, "cbz") != 0 && kstrcmp(mnem, "cbnz") != 0);
                        record_reg_use(lib, rid, rwid, cur_def, cur_origin, arith_hint, collect_effects);
                    }
                }
            }

            // 2. Writes
            if (!is_read_only && op_cnt >= 1) {
                if (is_ldp && op_cnt >= 2) {
                    for (int d = 0; d < 2; ++d) {
                        int rid = -1, rwid = 8;
                        bool rz = false;
                        if (parse_isa_reg_token(lib.isa, ops[d], &rid, &rwid, &rz) && !rz && rid >= 0) {
                            record_reg_def(lib, rid, rwid, -1, (rwid <= 4) ? VAL_INT32 : VAL_INT64,
                                           &cur_def, &cur_ret_kind, cur_origin, cur_val_kind);
                        }
                    }
                    continue;
                }

                int dst_reg = -1, dst_wid = 8;
                bool dst_z = false;
                if (parse_isa_reg_token(lib.isa, ops[0], &dst_reg, &dst_wid, &dst_z) && !dst_z && dst_reg >= 0) {
                    int8_t  new_orig = -1;
                    uint8_t new_vk   = VAL_UNKNOWN;
                    int64_t imm_val  = 0;

                    if (kstrcmp(mnem, "mov") == 0 || kstrcmp(mnem, "movz") == 0) {
                        int sreg = -1, swid = 8;
                        bool sz = false;
                        if (op_cnt >= 2 && parse_isa_reg_token(lib.isa, ops[1], &sreg, &swid, &sz)) {
                            if (sz) {
                                if (dst_reg == 8) last_sys_nr = 0;
                                new_vk = VAL_BOOL01 | ((dst_wid <= 4) ? VAL_INT32 : 0U);
                            } else if (sreg >= 0) {
                                new_orig = cur_origin[sreg];
                                new_vk   = cur_val_kind[sreg];
                            }
                        } else if (op_cnt >= 2 && parse_imm_value(ops[1], &imm_val)) {
                            if (dst_reg == 8) {
                                last_sys_nr = imm_val;
                            }
                            if (imm_val == 0 || imm_val == 1) {
                                new_vk = VAL_BOOL01 | ((dst_wid <= 4) ? VAL_INT32 : 0U);
                            } else {
                                new_vk = (dst_wid <= 4) ? VAL_INT32 : VAL_INT64;
                            }
                        }
                    } else if (kstrcmp(mnem, "adr") == 0 || kstrcmp(mnem, "adrp") == 0) {
                        if (insn.has_target && is_vaddr_ascii_string(insn.target_addr)) {
                            new_vk = VAL_CHAR_PTR;
                        } else {
                            new_vk = VAL_VOID_PTR;
                        }
                    } else if (kstrcmp(mnem, "cset") == 0) {
                        new_vk = VAL_BOOL01 | VAL_INT32;
                    } else if (is_load && !is_byte_mem && dst_wid == 8 && op_cnt >= 2) {
                        int mregs[4], mwids[4];
                        bool first_base = false;
                        const int mc = extract_regs_in_expr(lib.isa, ops[1], mregs, mwids, &first_base);
                        if (first_base && mc > 0 && cur_origin[mregs[0]] >= 0) {
                            new_orig = cur_origin[mregs[0]];
                            new_vk   = VAL_VOID_PTR | VAL_DEREF_FROM_P0;
                        } else {
                            new_vk = VAL_INT64;
                        }
                    } else if (kstrcmp(mnem, "add") == 0 && dst_wid == 8 && op_cnt >= 2) {
                        int sreg = -1, swid = 8;
                        bool sz = false;
                        if (parse_isa_reg_token(lib.isa, ops[1], &sreg, &swid, &sz) && !sz && sreg >= 0) {
                            if (cur_origin[sreg] >= 0 || (cur_val_kind[sreg] & (VAL_CHAR_PTR | VAL_VOID_PTR)) != 0U) {
                                new_orig = cur_origin[sreg];
                                new_vk   = cur_val_kind[sreg];
                            }
                        }
                    }

                    if (new_vk == VAL_UNKNOWN && new_orig < 0) {
                        new_vk = (dst_wid <= 4) ? VAL_INT32 : VAL_INT64;
                    }
                    record_reg_def(lib, dst_reg, dst_wid, new_orig, new_vk,
                                   &cur_def, &cur_ret_kind, cur_origin, cur_val_kind);
                }
            }
            continue;
        }

        // --------------------------------------------------------------------
        // ISA 4: RISC-V 64 (RV64IMAC LP64)
        // --------------------------------------------------------------------
        if (lib.isa == TIL_ISA_RISCV64) {
            if (kstrcmp(mnem, "nop") == 0 || kstrcmp(mnem, "c.nop") == 0 ||
                kstrncmp(mnem, "fence", 5) == 0 || kstrcmp(mnem, "ebreak") == 0 ||
                kstrcmp(mnem, "c.ebreak") == 0) {
                continue;
            }

            if (kstrcmp(mnem, "ecall") == 0) {
                int sys_args = 0;
                bool sys_noret = false;
                if (last_sys_nr == 63 || last_sys_nr == 64 || last_sys_nr == 226) {
                    sys_args = 3; // read / write / mprotect
                } else if (last_sys_nr == 56) {
                    sys_args = 4; // openat
                } else if (last_sys_nr == 222) {
                    sys_args = 6; // mmap
                } else if (last_sys_nr == 57 || last_sys_nr == 93 || last_sys_nr == 94) {
                    sys_args  = 1; // close / exit / exit_group
                    sys_noret = (last_sys_nr == 93 || last_sys_nr == 94);
                }
                for (int j = 0; j < sys_args && j < lib.max_reg_args; ++j) {
                    if ((cur_def & (1U << j)) == 0U && collect_effects) {
                        s_dfa.used_before_def_mask |= static_cast<uint8_t>(1U << j);
                    }
                }
                if (sys_noret && collect_effects) {
                    s_dfa.saw_noreturn_exit = true;
                }
                cur_def     |= 0x01U; // a0 consumed/overwritten by ecall
                cur_ret_kind = VAL_UNKNOWN;
                cur_origin[10]   = -1;
                cur_val_kind[10] = VAL_UNKNOWN;
                continue;
            }

            const bool is_store =
                kstrcmp(mnem, "sb") == 0 || kstrcmp(mnem, "sh") == 0 ||
                kstrcmp(mnem, "sw") == 0 || kstrcmp(mnem, "sd") == 0 ||
                kstrcmp(mnem, "c.sw") == 0 || kstrcmp(mnem, "c.sd") == 0 ||
                kstrcmp(mnem, "c.swsp") == 0 || kstrcmp(mnem, "c.sdsp") == 0;

            const bool is_load =
                kstrcmp(mnem, "lb") == 0 || kstrcmp(mnem, "lbu") == 0 ||
                kstrcmp(mnem, "lh") == 0 || kstrcmp(mnem, "lhu") == 0 ||
                kstrcmp(mnem, "lw") == 0 || kstrcmp(mnem, "lwu") == 0 ||
                kstrcmp(mnem, "ld") == 0 || kstrcmp(mnem, "c.lw") == 0 ||
                kstrcmp(mnem, "c.ld") == 0 || kstrcmp(mnem, "c.lwsp") == 0 ||
                kstrcmp(mnem, "c.ldsp") == 0 || kstrncmp(mnem, "lr.", 3) == 0;

            const bool is_byte_mem =
                kstrcmp(mnem, "lb") == 0 || kstrcmp(mnem, "lbu") == 0 || kstrcmp(mnem, "sb") == 0;

            const bool is_read_only = insn.is_branch || is_store;

            // Compressed 2-operand RMW instructions (`c.addi rd, imm`, `c.add rd, rs2`, etc.)
            const bool is_c_rmw =
                (kstrncmp(mnem, "c.", 2) == 0) &&
                !is_load && !is_store && !insn.is_branch &&
                kstrcmp(mnem, "c.li") != 0 &&
                kstrcmp(mnem, "c.lui") != 0 &&
                kstrcmp(mnem, "c.mv") != 0;

            const size_t mlen = kstrlen(mnem);
            const bool is_word32_alu =
                (mlen >= 2U && mnem[mlen - 1] == 'w' && !is_load && !is_store) ||
                kstrncmp(mnem, "slliw", 5) == 0 ||
                kstrncmp(mnem, "srliw", 5) == 0 ||
                kstrncmp(mnem, "sraiw", 5) == 0 ||
                kstrcmp(mnem, "lw") == 0 || kstrcmp(mnem, "c.lw") == 0;

            // 1. Reads
            for (int k = 0; k < op_cnt; ++k) {
                if (k == 0 && !is_read_only && !is_c_rmw) {
                    continue;
                }
                if (kstrchr(ops[k], '(') != nullptr) {
                    int mregs[4], mwids[4];
                    bool first_base = false;
                    const int mc = extract_regs_in_expr(lib.isa, ops[k], mregs, mwids, &first_base);
                    for (int m = 0; m < mc; ++m) {
                        record_reg_use(lib, mregs[m], 8, cur_def, cur_origin, false, collect_effects);
                    }
                    if ((is_load || is_store) && first_base && mc > 0) {
                        const int acc_sz = is_byte_mem ? 1 : 8;
                        record_ptr_deref(lib, mregs[0], acc_sz, is_store, cur_origin, cur_val_kind, collect_effects);
                    }
                } else {
                    int rid = -1, rwid = 8;
                    bool rz = false;
                    if (parse_isa_reg_token(lib.isa, ops[k], &rid, &rwid, &rz) && !rz && rid >= 0) {
                        const bool arith_hint =
                            !insn.is_branch &&
                            kstrcmp(mnem, "mv") != 0 &&
                            kstrcmp(mnem, "c.mv") != 0;
                        record_reg_use(lib, rid, is_word32_alu ? 4 : 8, cur_def, cur_origin, arith_hint, collect_effects);
                    }
                }
            }

            // 2. Writes
            if (!is_read_only && op_cnt >= 1) {
                int dst_reg = -1, dst_wid = 8;
                bool dst_z = false;
                if (parse_isa_reg_token(lib.isa, ops[0], &dst_reg, &dst_wid, &dst_z) && !dst_z && dst_reg >= 0) {
                    int8_t  new_orig = -1;
                    uint8_t new_vk   = VAL_UNKNOWN;
                    int64_t imm_val  = 0;

                    if (kstrcmp(mnem, "li") == 0 || kstrcmp(mnem, "c.li") == 0) {
                        if (op_cnt >= 2 && parse_imm_value(ops[1], &imm_val)) {
                            if (dst_reg == 17) { // a7 syscall #
                                last_sys_nr = imm_val;
                            }
                            if (imm_val == 0 || imm_val == 1) {
                                new_vk = VAL_BOOL01;
                            } else {
                                new_vk = VAL_INT64;
                            }
                        }
                    } else if (kstrcmp(mnem, "mv") == 0 || kstrcmp(mnem, "c.mv") == 0) {
                        int sreg = -1, swid = 8;
                        bool sz = false;
                        if (op_cnt >= 2 && parse_isa_reg_token(lib.isa, ops[1], &sreg, &swid, &sz)) {
                            if (sz) {
                                new_vk = VAL_BOOL01;
                            } else if (sreg >= 0) {
                                new_orig = cur_origin[sreg];
                                new_vk   = cur_val_kind[sreg];
                            }
                        }
                    } else if (kstrcmp(mnem, "auipc") == 0) {
                        new_vk = VAL_VOID_PTR;
                    } else if ((kstrcmp(mnem, "add") == 0 || kstrcmp(mnem, "addi") == 0) && op_cnt >= 2) {
                        int sreg = -1, swid = 8;
                        bool sz = false;
                        if (parse_isa_reg_token(lib.isa, ops[1], &sreg, &swid, &sz) && !sz && sreg >= 0) {
                            if (cur_origin[sreg] >= 0 || (cur_val_kind[sreg] & (VAL_CHAR_PTR | VAL_VOID_PTR)) != 0U) {
                                new_orig = cur_origin[sreg];
                                new_vk   = cur_val_kind[sreg];
                            }
                        }
                    } else if ((kstrcmp(mnem, "c.add") == 0 || kstrcmp(mnem, "c.addi") == 0) &&
                               (cur_origin[dst_reg] >= 0 ||
                                (cur_val_kind[dst_reg] & (VAL_CHAR_PTR | VAL_VOID_PTR)) != 0U)) {
                        new_orig = cur_origin[dst_reg];
                        new_vk   = cur_val_kind[dst_reg];
                    } else if ((kstrcmp(mnem, "ld") == 0 || kstrcmp(mnem, "c.ld") == 0) && op_cnt >= 2) {
                        int mregs[4], mwids[4];
                        bool first_base = false;
                        const int mc = extract_regs_in_expr(lib.isa, ops[1], mregs, mwids, &first_base);
                        if (first_base && mc > 0 && cur_origin[mregs[0]] >= 0) {
                            new_orig = cur_origin[mregs[0]];
                            new_vk   = VAL_VOID_PTR | VAL_DEREF_FROM_P0;
                        } else {
                            new_vk = VAL_INT64;
                        }
                    }

                    if (new_vk == VAL_UNKNOWN && new_orig < 0) {
                        new_vk = is_word32_alu ? VAL_INT32 : VAL_INT64;
                    }
                    record_reg_def(lib, dst_reg, is_word32_alu ? 4 : 8, new_orig, new_vk,
                                   &cur_def, &cur_ret_kind, cur_origin, cur_val_kind);
                }
            }
            continue;
        }
    }

    out_st->out_def      = cur_def;
    out_st->out_ret_kind = cur_ret_kind;
    kmemcpy(out_st->out_origin, cur_origin, sizeof(cur_origin));
    kmemcpy(out_st->out_val_kind, cur_val_kind, sizeof(cur_val_kind));
}

int find_cfg_block_by_start(int block_count, uint64_t addr) {
    if (addr == 0) {
        return -1;
    }
    for (int i = 0; i < block_count; ++i) {
        if (s_dfa.blocks[i].start_addr == addr) {
            return i;
        }
    }
    return -1;
}

bool propagate_edge_to_succ(dfa_block_state_t &pred, dfa_block_state_t *succ) {
    bool changed = false;
    if (!succ->visited) {
        succ->visited     = true;
        succ->in_def      = pred.out_def;
        succ->in_ret_kind = pred.out_ret_kind;
        kmemcpy(succ->in_origin, pred.out_origin, sizeof(succ->in_origin));
        kmemcpy(succ->in_val_kind, pred.out_val_kind, sizeof(succ->in_val_kind));
        return true;
    }

    // Must-Def intersection for Live-Before-Def soundness across all control-flow paths
    const uint8_t merged_def = static_cast<uint8_t>(succ->in_def & pred.out_def);
    if (merged_def != succ->in_def) {
        succ->in_def = merged_def;
        changed = true;
    }

    // May-Reach union for return-register classification at shared epilogue blocks
    const uint8_t merged_ret = static_cast<uint8_t>(succ->in_ret_kind | pred.out_ret_kind);
    if (merged_ret != succ->in_ret_kind) {
        succ->in_ret_kind = merged_ret;
        changed = true;
    }

    for (int r = 0; r < MAX_ISA_REGS; ++r) {
        if (succ->in_origin[r] != pred.out_origin[r]) {
            if (succ->in_origin[r] == -1 && pred.out_origin[r] >= 0) {
                // Keep -1 if conflicting, except preserve non-negative only when consistent
            } else if (succ->in_origin[r] >= 0 && pred.out_origin[r] != succ->in_origin[r]) {
                succ->in_origin[r] = -1;
                changed = true;
            }
        }
        const uint8_t mv = static_cast<uint8_t>(succ->in_val_kind[r] | pred.out_val_kind[r]);
        if (mv != succ->in_val_kind[r]) {
            succ->in_val_kind[r] = mv;
            changed = true;
        }
    }
    return changed;
}

void recover_function_proto_dfa(const til_library_t &lib,
                                uint64_t func_addr,
                                uint64_t func_end,
                                bool allow_dfa_callees,
                                til_func_proto_t *out_proto) {
    kmemset(&s_dfa, 0, sizeof(s_dfa));

    int num_blocks = re_build_function_cfg(func_addr, s_dfa.blocks, RE_MAX_CFG_BLOCKS);
    if (num_blocks <= 0) {
        num_blocks = 1;
        s_dfa.blocks[0].start_addr = func_addr;
        s_dfa.blocks[0].end_addr   = (func_end > func_addr) ? func_end : (func_addr + 64ULL);
        s_dfa.blocks[0].out_true   = 0;
        s_dfa.blocks[0].out_false  = 0;
        s_dfa.blocks[0].insn_count = 0;
    }

    // Locate entry block starting at func_addr (usually block 0)
    int entry_idx = find_cfg_block_by_start(num_blocks, func_addr);
    if (entry_idx < 0) {
        entry_idx = 0;
    }

    for (int b = 0; b < num_blocks; ++b) {
        kmemset(&s_dfa.bstate[b], 0, sizeof(dfa_block_state_t));
        for (int r = 0; r < MAX_ISA_REGS; ++r) {
            s_dfa.bstate[b].in_origin[r]  = -1;
            s_dfa.bstate[b].out_origin[r] = -1;
        }
    }

    // Initialize entry block incoming ABI parameter origins
    s_dfa.bstate[entry_idx].visited     = true;
    s_dfa.bstate[entry_idx].in_def      = 0U;
    s_dfa.bstate[entry_idx].in_ret_kind = VAL_UNKNOWN;
    for (int j = 0; j < lib.max_reg_args && j < 6; ++j) {
        const int rid = abi_arg_reg_id(lib.isa, j);
        if (rid >= 0 && rid < MAX_ISA_REGS) {
            s_dfa.bstate[entry_idx].in_origin[rid] = static_cast<int8_t>(j);
        }
    }

    // Iterative forward Must-Def / Taint propagation to fixed point (<= 8 passes)
    for (int iter = 0; iter < 8; ++iter) {
        bool any_changed = false;
        for (int step = 0; step < num_blocks; ++step) {
            const int b = (entry_idx + step) % num_blocks;
            if (!s_dfa.bstate[b].visited) {
                continue;
            }
            simulate_block_transfer(lib, s_dfa.blocks[b], s_dfa.bstate[b], &s_dfa.bstate[b],
                                    allow_dfa_callees, false);

            const int succ_t = find_cfg_block_by_start(num_blocks, s_dfa.blocks[b].out_true);
            if (succ_t >= 0 && propagate_edge_to_succ(s_dfa.bstate[b], &s_dfa.bstate[succ_t])) {
                any_changed = true;
            }
            const int succ_f = find_cfg_block_by_start(num_blocks, s_dfa.blocks[b].out_false);
            if (succ_f >= 0 && propagate_edge_to_succ(s_dfa.bstate[b], &s_dfa.bstate[succ_f])) {
                any_changed = true;
            }
        }
        if (!any_changed && iter >= 1) {
            break;
        }
    }

    // Final collection pass over all reachable blocks using converged incoming states
    for (int b = 0; b < num_blocks; ++b) {
        if (!s_dfa.bstate[b].visited) {
            continue;
        }
        simulate_block_transfer(lib, s_dfa.blocks[b], s_dfa.bstate[b], &s_dfa.bstate[b],
                                allow_dfa_callees, true);
    }
    // Second collection sweep ensures return-register pointer hints reflect converged param_flags
    s_dfa.ret_mask_at_rets = 0U;
    for (int b = 0; b < num_blocks; ++b) {
        if (!s_dfa.bstate[b].visited) {
            continue;
        }
        simulate_block_transfer(lib, s_dfa.blocks[b], s_dfa.bstate[b], &s_dfa.bstate[b],
                                allow_dfa_callees, true);
    }

    // Propagate pointer-subtraction peer type (e.g. `end - start` where `end` is `const char *`)
    for (int j = 0; j < lib.max_reg_args && j < 6; ++j) {
        if ((s_dfa.param_flags[j] & PF_PTR_SUB_PEER) != 0U) {
            for (int p = 0; p < lib.max_reg_args && p < 6; ++p) {
                if ((s_dfa.peer_mask[j] & (1U << p)) != 0U) {
                    if ((s_dfa.param_flags[p] & PF_BYTE_READ) != 0U) {
                        s_dfa.param_flags[j] |= PF_BYTE_READ;
                    } else if ((s_dfa.param_flags[p] & PF_MEM_READ) != 0U) {
                        s_dfa.param_flags[j] |= PF_MEM_READ;
                    }
                }
            }
        }
    }

    // Tail-jump thunk fallback: single-block unconditional jump to known function
    if (!s_dfa.saw_ret && num_blocks == 1 && s_dfa.used_before_def_mask == 0U) {
        nexus_insn_t first_insn;
        if (re_disasm_one(func_addr, &first_insn) > 0 &&
            first_insn.is_branch && !first_insn.is_cond_branch && first_insn.has_target) {
            int c_args = 0;
            bool c_noret = false;
            til_func_proto_t c_proto;
            if (query_known_callee_proto(lib, first_insn.target_addr, allow_dfa_callees,
                                         &c_args, &c_noret, &c_proto)) {
                *out_proto           = c_proto;
                out_proto->used      = true;
                out_proto->func_addr = func_addr;
                copy_str_safe(out_proto->source_til, sizeof(out_proto->source_til), "auto-dfa");
                return;
            }
        }
    }

    // Infer arg_count from highest active argument register used before definition
    int arg_count = 0;
    for (int j = lib.max_reg_args - 1; j >= 0; --j) {
        if ((s_dfa.used_before_def_mask & (1U << j)) != 0U) {
            arg_count = j + 1;
            break;
        }
    }

    kmemset(out_proto, 0, sizeof(*out_proto));
    out_proto->used      = true;
    out_proto->func_addr = func_addr;
    copy_str_safe(out_proto->cc_name, sizeof(out_proto->cc_name), lib.cc_name);
    out_proto->arg_count = arg_count;
    copy_str_safe(out_proto->source_til, sizeof(out_proto->source_til), "auto-dfa");

    // Infer parameter types & resolve project_db variable aliases
    for (int j = 0; j < arg_count; ++j) {
        const uint16_t pf = s_dfa.param_flags[j];
        bool is_32bit_param = false;

        if (!try_resolve_bound_struct_ptr_type(lib.isa, func_addr, j,
                                               out_proto->arg_types[j], sizeof(out_proto->arg_types[j]))) {
            if ((pf & PF_PTR_TO_CHAR_PTR) != 0U) {
                copy_str_safe(out_proto->arg_types[j], sizeof(out_proto->arg_types[j]), "char **");
            } else if ((pf & PF_BYTE_WRITE) != 0U) {
                copy_str_safe(out_proto->arg_types[j], sizeof(out_proto->arg_types[j]), "char *");
            } else if ((pf & PF_BYTE_READ) != 0U) {
                copy_str_safe(out_proto->arg_types[j], sizeof(out_proto->arg_types[j]), "const char *");
            } else if ((pf & (PF_MEM_READ | PF_MEM_WRITE)) != 0U) {
                copy_str_safe(out_proto->arg_types[j], sizeof(out_proto->arg_types[j]), "void *");
            } else if (s_dfa.callee_type_hint[j][0] != '\0') {
                copy_str_safe(out_proto->arg_types[j], sizeof(out_proto->arg_types[j]), s_dfa.callee_type_hint[j]);
                is_32bit_param = (kstrcmp(s_dfa.callee_type_hint[j], "int32_t") == 0 ||
                                  kstrcmp(s_dfa.callee_type_hint[j], "uint32_t") == 0);
            } else if ((pf & PF_USED_32) != 0U && (pf & PF_USED_64) == 0U) {
                copy_str_safe(out_proto->arg_types[j], sizeof(out_proto->arg_types[j]), "int32_t");
                is_32bit_param = true;
            } else {
                copy_str_safe(out_proto->arg_types[j], sizeof(out_proto->arg_types[j]), "uint64_t");
            }
        }

        resolve_param_name(lib.isa, func_addr, j, is_32bit_param, nullptr,
                           out_proto->arg_names[j], sizeof(out_proto->arg_names[j]));
    }

    // Infer return type
    if (!s_dfa.saw_ret || s_dfa.ret_mask_at_rets == 0U) {
        copy_str_safe(out_proto->ret_type, sizeof(out_proto->ret_type), "void");
    } else if ((s_dfa.ret_mask_at_rets & VAL_CHAR_PTR) != 0U) {
        copy_str_safe(out_proto->ret_type, sizeof(out_proto->ret_type), "const char *");
    } else if ((s_dfa.ret_mask_at_rets & VAL_VOID_PTR) != 0U) {
        copy_str_safe(out_proto->ret_type, sizeof(out_proto->ret_type), "void *");
    } else if ((s_dfa.ret_mask_at_rets & (VAL_BOOL01 | VAL_INT32)) != 0U &&
               (s_dfa.ret_mask_at_rets & VAL_INT64) == 0U) {
        copy_str_safe(out_proto->ret_type, sizeof(out_proto->ret_type), "int32_t");
    } else {
        copy_str_safe(out_proto->ret_type, sizeof(out_proto->ret_type), "int64_t");
    }
}

// ============================================================================
// Signature Formatting & Callsite Prototype Comment Annotation
// ============================================================================

void format_c_signature(const til_func_proto_t &proto,
                        const char *fn_name,
                        bool include_param_names,
                        char *out_buf,
                        size_t cap) {
    if (!out_buf || cap == 0) {
        return;
    }

    char params[128];
    params[0] = '\0';

    if (proto.arg_count <= 0) {
        copy_str_safe(params, sizeof(params), "void");
    } else {
        for (int j = 0; j < proto.arg_count && j < 6; ++j) {
            if (j > 0) {
                kstrncat(params, ", ", sizeof(params) - kstrlen(params) - 1U);
            }
            const char *t = proto.arg_types[j][0] ? proto.arg_types[j] : "uint64_t";
            const char *n = proto.arg_names[j][0] ? proto.arg_names[j] : "arg";
            char one[48];
            if (!include_param_names) {
                copy_str_safe(one, sizeof(one), t);
            } else {
                const size_t tlen = kstrlen(t);
                const bool ends_star = (tlen > 0U && t[tlen - 1U] == '*');
                if (ends_star) {
                    ksnprintf(one, sizeof(one), "%s%s", t, n);
                } else {
                    ksnprintf(one, sizeof(one), "%s %s", t, n);
                }
            }
            kstrncat(params, one, sizeof(params) - kstrlen(params) - 1U);
        }
    }

    ksnprintf(out_buf, cap, "%s(%s)", fn_name ? fn_name : "sub", params);
}

void format_callsite_comment(const til_func_proto_t &proto,
                             const char *dll_or_null,
                             const char *fn_name,
                             char *out_cmt,
                             size_t cap) {
    char sig_part[120];
    format_c_signature(proto, fn_name, true, sig_part, sizeof(sig_part));

    const size_t rlen = kstrlen(proto.ret_type);
    const bool ret_star = (rlen > 0U && proto.ret_type[rlen - 1U] == '*');

    int n = 0;
    if (dll_or_null && dll_or_null[0] != '\0') {
        n = ksnprintf(out_cmt, cap, ret_star ? "TIL [%s] %s%s" : "TIL [%s] %s %s",
                      dll_or_null, proto.ret_type, sig_part);
    } else {
        n = ksnprintf(out_cmt, cap, ret_star ? "TIL: %s%s" : "TIL: %s %s",
                      proto.ret_type, sig_part);
    }

    // Switch to compact type-only parameter list if full named prototype exceeds 79 chars
    if (n < 0 || static_cast<size_t>(n) >= cap) {
        format_c_signature(proto, fn_name, false, sig_part, sizeof(sig_part));
        if (dll_or_null && dll_or_null[0] != '\0') {
            ksnprintf(out_cmt, cap, ret_star ? "TIL [%s] %s%s" : "TIL [%s] %s %s",
                      dll_or_null, proto.ret_type, sig_part);
        } else {
            ksnprintf(out_cmt, cap, ret_star ? "TIL: %s%s" : "TIL: %s %s",
                      proto.ret_type, sig_part);
        }
    }
}

int annotate_target_callsites(const til_library_t &lib) {
    if (!g_target.loaded) {
        return 0;
    }

    int annotated = 0;
    for (int f = 0; f < g_target.function_count; ++f) {
        const re_function_t &fn = g_target.functions[f];
        if (fn.end_addr <= fn.start_addr) {
            continue;
        }

        // Annotate Win64 `.text` IAT jump thunks (`jmp qword ptr [rip + ...]`) if uncommented
        if (g_target.is_pe64 && g_target.comment_count < RE_MAX_COMMENTS &&
            re_get_comment(fn.start_addr) == nullptr) {
            const int stub_imp = detect_pe64_iat_import_for_addr(fn.start_addr);
            if (stub_imp >= 0) {
                const til_func_proto_t *sp = find_existing_proto_exact(fn.start_addr);
                if (sp) {
                    format_callsite_comment(*sp,
                                            g_target.imports[stub_imp].dll_name,
                                            g_target.imports[stub_imp].func_name,
                                            s_cmt_buf, sizeof(s_cmt_buf));
                    re_add_comment(fn.start_addr, s_cmt_buf);
                    ++annotated;
                }
            }
        }

        uint64_t pc    = fn.start_addr;
        uint32_t steps = 0;
        while (pc < fn.end_addr && steps < 2048U) {
            nexus_insn_t insn;
            const int len = re_disasm_one(pc, &insn);
            if (len <= 0) {
                break;
            }
            ++steps;

            if (insn.is_call && insn.has_target &&
                g_target.comment_count < RE_MAX_COMMENTS &&
                re_get_comment(pc) == nullptr) {
                bool added = false;

                if (g_target.is_pe64) {
                    const int imp_idx = detect_pe64_iat_import_for_addr(insn.target_addr);
                    if (imp_idx >= 0) {
                        const char *imp_fn  = g_target.imports[imp_idx].func_name;
                        const char *imp_dll = g_target.imports[imp_idx].dll_name;
                        til_func_proto_t tmp_p;
                        const til_api_sig_t *sig = match_til_catalog_sig(lib, 0, imp_fn);
                        if (sig) {
                            populate_proto_from_til_sig(&tmp_p, lib, insn.target_addr, *sig);
                            format_callsite_comment(tmp_p, imp_dll, imp_fn, s_cmt_buf, sizeof(s_cmt_buf));
                        } else {
                            ksnprintf(s_cmt_buf, sizeof(s_cmt_buf), "TIL [%s] __ms_fastcall %s(...)",
                                      imp_dll, imp_fn);
                        }
                        re_add_comment(pc, s_cmt_buf);
                        ++annotated;
                        added = true;
                    }
                }

                if (!added) {
                    const til_func_proto_t *cp = find_existing_proto_exact(insn.target_addr);
                    if (cp) {
                        char callee_name[48];
                        resolve_function_display_name(insn.target_addr, "", callee_name, sizeof(callee_name));
                        format_callsite_comment(*cp, nullptr, callee_name, s_cmt_buf, sizeof(s_cmt_buf));
                        re_add_comment(pc, s_cmt_buf);
                        ++annotated;
                    }
                }
            }

            pc += static_cast<uint64_t>(len);
        }
    }

    return annotated;
}

int count_used_protos() {
    int c = 0;
    for (int i = 0; i < TIL_MAX_FUNC_PROTOS; ++i) {
        if (g_protos[i].used) {
            ++c;
        }
    }
    return c;
}

} // namespace

// ============================================================================
// Public Commercial Type Library (TIL) & Prototype Recovery C API
// ============================================================================

EXTERN_C_BEGIN

void til_init(void) {
    kmemset(g_protos, 0, sizeof(g_protos));
    g_active_til_idx       = -1;
    g_last_structs_added   = 0;
    g_last_callsites_annot = 0;
    g_til_initialized      = true;
}

void til_reset_target(void) {
    kmemset(g_protos, 0, sizeof(g_protos));
    g_active_til_idx       = -1;
    g_last_structs_added   = 0;
    g_last_callsites_annot = 0;
    g_til_initialized      = true;
}

int til_apply_auto(bool verbose) {
    if (!g_til_initialized) {
        til_init();
    }
    if (!g_target.loaded) {
        if (verbose) {
            kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                          "[TIL] Cannot apply platform type library: no target binary loaded.\n");
        }
        return 0;
    }

    if (g_target.function_count == 0) {
        re_analyze_xrefs_and_functions();
    }

    g_active_til_idx = select_active_til_index();
    const til_library_t &lib = kTilCatalog[g_active_til_idx];

    // 1. Auto-register active platform's standard C structs into project_db without overwriting user structs
    int structs_added   = 0;
    int structs_present = 0;
    for (int s = 0; s < lib.struct_count; ++s) {
        const til_struct_spec_t &st = lib.structs[s];
        if (proj_struct_find(st.name) == nullptr) {
            if (proj_struct_define(st.name, st.field_count, st.fields)) {
                ++structs_added;
                ++structs_present;
            }
        } else {
            ++structs_present;
        }
    }
    g_last_structs_added = structs_added;

    // 2. Snapshot any user-overridden prototypes so `source_til == "user"` is always preserved
    int user_saved_cnt = 0;
    for (int i = 0; i < TIL_MAX_FUNC_PROTOS; ++i) {
        if (g_protos[i].used && kstrcmp(g_protos[i].source_til, "user") == 0) {
            s_user_saved[user_saved_cnt++] = g_protos[i];
        }
    }

    kmemset(g_protos, 0, sizeof(g_protos));

    const int fn_limit = (g_target.function_count < TIL_MAX_FUNC_PROTOS)
                             ? g_target.function_count
                             : TIL_MAX_FUNC_PROTOS;

    int cnt_user = 0;
    int cnt_til  = 0;
    int cnt_dfa  = 0;

    // 3. Pass 1: Restore user overrides & match active .til catalog signatures
    for (int i = 0; i < fn_limit; ++i) {
        const re_function_t &fn = g_target.functions[i];
        til_func_proto_t    &dst = g_protos[i];

        bool restored_user = false;
        for (int u = 0; u < user_saved_cnt; ++u) {
            if (s_user_saved[u].func_addr == fn.start_addr) {
                dst = s_user_saved[u];
                // Refresh project_db variable aliases in case user renamed a param register
                for (int j = 0; j < dst.arg_count && j < 6; ++j) {
                    const bool is32 = (kstrcmp(dst.arg_types[j], "int32_t") == 0 ||
                                       kstrcmp(dst.arg_types[j], "uint32_t") == 0);
                    resolve_param_name(lib.isa, fn.start_addr, j, is32, dst.arg_names[j],
                                       dst.arg_names[j], sizeof(dst.arg_names[j]));
                }
                restored_user = true;
                ++cnt_user;
                break;
            }
        }
        if (restored_user) {
            continue;
        }

        char fn_name[48];
        resolve_function_display_name(fn.start_addr, fn.name, fn_name, sizeof(fn_name));

        const til_api_sig_t *cat_sig = match_til_catalog_sig(lib, fn.start_addr, fn_name);
        if (cat_sig) {
            populate_proto_from_til_sig(&dst, lib, fn.start_addr, *cat_sig);
            ++cnt_til;
        }
    }

    // 4. Pass 2a & 2b: Live-Before-Def ABI Register Dataflow Analysis across remaining functions
    for (int pass = 0; pass < 2; ++pass) {
        const bool allow_dfa_callees = (pass == 1);
        for (int i = 0; i < fn_limit; ++i) {
            if (g_protos[i].used &&
                (pass == 0 || kstrcmp(g_protos[i].source_til, "auto-dfa") != 0)) {
                continue;
            }
            const re_function_t &fn = g_target.functions[i];
            recover_function_proto_dfa(lib, fn.start_addr, fn.end_addr, allow_dfa_callees, &g_protos[i]);
            if (pass == 0) {
                ++cnt_dfa;
            }
        }
    }

    int slot_cursor = fn_limit;

    // Preserve any user overrides attached to synthesized thunks / addresses outside g_target.functions[]
    for (int u = 0; u < user_saved_cnt && slot_cursor < TIL_MAX_FUNC_PROTOS; ++u) {
        if (!find_existing_proto_exact(s_user_saved[u].func_addr)) {
            g_protos[slot_cursor++] = s_user_saved[u];
            ++cnt_user;
        }
    }

    // On Win64 PE64, also populate synthesized IAT thunks that lacked a `.text` FF 25 jump stub
    if (g_target.is_pe64) {
        for (int k = 0; k < g_target.import_count && slot_cursor < TIL_MAX_FUNC_PROTOS; ++k) {
            const uint64_t thunk_va = g_target.imports[k].thunk_vaddr;
            if (thunk_va == 0 || find_existing_proto_exact(thunk_va) != nullptr) {
                continue;
            }
            bool covered_by_text_stub = false;
            for (int i = 0; i < fn_limit; ++i) {
                if (detect_pe64_iat_import_for_addr(g_target.functions[i].start_addr) == k) {
                    covered_by_text_stub = true;
                    break;
                }
            }
            if (covered_by_text_stub) {
                continue;
            }
            const til_api_sig_t *sig = match_til_catalog_sig(lib, 0, g_target.imports[k].func_name);
            if (sig) {
                populate_proto_from_til_sig(&g_protos[slot_cursor++], lib, thunk_va, *sig);
                ++cnt_til;
            }
        }
    }

    // 5. Annotate imported Win32 IAT callsites & internal call instructions
    g_last_callsites_annot = annotate_target_callsites(lib);
    g_ui.dirty             = true;

    const int total_recovered = count_used_protos();

    if (verbose) {
        kprintf_color(COLOR_NEON_CYAN, "\x1b[96m",
                      "=== NEXUS-RE v6.0 ZENITH // Commercial TIL & Prototype Recovery ===\n");
        kprintf_color(COLOR_FG_PRIMARY, "\x1b[37m",
                      "  Active TIL      : %s (%s)\n",
                      lib.til_name, lib.cc_name);
        kprintf_color(COLOR_FG_PRIMARY, "\x1b[37m",
                      "  Target Binary   : %s [%s]\n",
                      g_target.filepath,
                      cross_arch_name(g_target.elf_machine, g_target.is_pe64));
        kprintf_color(COLOR_NEON_GREEN, "\x1b[92m",
                      "  C Structs (DB)  : %d active from TIL (+%d newly imported) | Total DB Structs: %d\n",
                      structs_present, structs_added, proj_struct_count());
        kprintf_color(COLOR_NEON_GREEN, "\x1b[92m",
                      "  Prototypes      : %d recovered [TIL:%d | Auto-DFA:%d | User:%d] | Callsites:+%d\n",
                      total_recovered, cnt_til, cnt_dfa, cnt_user, g_last_callsites_annot);

        if (lib.struct_count > 0) {
            kprintf_color(COLOR_NEON_YELLOW, "\x1b[93m", "  [Imported Platform Structs]");
            for (int s = 0; s < lib.struct_count; ++s) {
                const proj_struct_def_t *def = proj_struct_find(lib.structs[s].name);
                if (def) {
                    kprintf(" %s(%uB,%df)", def->name,
                            static_cast<unsigned>(def->total_size),
                            def->field_count);
                } else {
                    kprintf(" %s", lib.structs[s].name);
                }
            }
            kprintf("\n");
        }

        til_print_signatures(nullptr);
    }

    return total_recovered;
}

void til_print_libraries(void) {
    if (!g_til_initialized) {
        til_init();
    }
    const int active_idx = g_target.loaded ? select_active_til_index() : -1;

    kprintf_color(COLOR_NEON_CYAN, "\x1b[96m",
                  "=== NEXUS-RE v6.0 Commercial Platform Type Libraries (.til Catalog) ===\n");
    kprintf_color(COLOR_NEON_YELLOW, "\x1b[93m",
                  "  STATE    | TIL LIBRARY          | CALLING CONV   | APIS | STRUCTS | ABI & PLATFORM COVERAGE\n");
    kprintf_color(COLOR_FG_DIM, "\x1b[90m",
                  "  ---------+----------------------+----------------+------+---------+-----------------------------------------------------\n");

    int total_apis    = 0;
    int total_structs = 0;

    for (int i = 0; i < TIL_CATALOG_COUNT; ++i) {
        const til_library_t &lib = kTilCatalog[i];
        const bool is_act = (i == active_idx);
        total_apis    += lib.sig_count;
        total_structs += lib.struct_count;

        int loaded_st = 0;
        for (int s = 0; s < lib.struct_count; ++s) {
            if (proj_struct_find(lib.structs[s].name) != nullptr) {
                ++loaded_st;
            }
        }

        const uint32_t row_col = is_act ? COLOR_NEON_GREEN : COLOR_FG_PRIMARY;
        const char    *ansi    = is_act ? "\x1b[92m" : "\x1b[37m";

        kprintf_color(row_col, ansi,
                      "  %-8s | %-20s | %-14s | %4d |  %d/%-4d | %s\n",
                      is_act ? "[ACTIVE]" : "READY",
                      lib.til_name,
                      lib.cc_name,
                      lib.sig_count,
                      loaded_st,
                      lib.struct_count,
                      lib.arch_desc);
    }

    kprintf_color(COLOR_FG_DIM, "\x1b[90m",
                  "  ---------+----------------------+----------------+------+---------+-----------------------------------------------------\n");
    kprintf_color(COLOR_NEON_CYAN, "\x1b[96m",
                  "  Catalog Totals: %d TIL packs | %d API/Syscall signatures | %d C structs (DB loaded: %d, Target protos: %d)\n",
                  TIL_CATALOG_COUNT, total_apis, total_structs, proj_struct_count(), count_used_protos());
}

void til_print_signatures(const char *filter_or_null) {
    if (!g_til_initialized) {
        til_init();
    }
    if (!g_target.loaded) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[TIL] No target binary loaded.\n");
        return;
    }

    if (count_used_protos() == 0) {
        til_apply_auto(false);
    }

    char filt[48];
    filt[0] = '\0';
    if (filter_or_null && filter_or_null[0] != '\0') {
        copy_str_safe(filt, sizeof(filt), filter_or_null);
        trim_inplace(filt);
        if (kstrcmp(filt, "*") == 0 || kstrcasecmp(filt, "all") == 0) {
            filt[0] = '\0';
        }
    }

    kprintf_color(COLOR_NEON_YELLOW, "\x1b[93m",
                  "  ADDRESS    | CC             | RETURN TYPE    | FUNCTION SIGNATURE                                   | SOURCE TIL\n");
    kprintf_color(COLOR_FG_DIM, "\x1b[90m",
                  "  -----------+----------------+----------------+------------------------------------------------------+-------------------\n");

    int shown = 0;
    for (int i = 0; i < TIL_MAX_FUNC_PROTOS; ++i) {
        const til_func_proto_t &p = g_protos[i];
        if (!p.used) {
            continue;
        }

        const char *fallback_name = "";
        for (int f = 0; f < g_target.function_count; ++f) {
            if (g_target.functions[f].start_addr == p.func_addr) {
                fallback_name = g_target.functions[f].name;
                break;
            }
        }

        char fn_name[48];
        resolve_function_display_name(p.func_addr, fallback_name, fn_name, sizeof(fn_name));
        format_c_signature(p, fn_name, true, s_fmt_sig_buf, sizeof(s_fmt_sig_buf));

        if (filt[0] != '\0') {
            char addr_hex[24];
            ksnprintf(addr_hex, sizeof(addr_hex), "0x%08llx", static_cast<unsigned long long>(p.func_addr));
            const bool hit =
                str_contains_ci(fn_name, filt) ||
                str_contains_ci(s_fmt_sig_buf, filt) ||
                str_contains_ci(p.cc_name, filt) ||
                str_contains_ci(p.ret_type, filt) ||
                str_contains_ci(p.source_til, filt) ||
                str_contains_ci(addr_hex, filt);
            if (!hit) {
                continue;
            }
        }

        uint32_t    col  = COLOR_FG_PRIMARY;
        const char *ansi = "\x1b[37m";
        if (kstrcmp(p.source_til, "user") == 0) {
            col  = COLOR_NEON_MAGENTA;
            ansi = "\x1b[95m";
        } else if (kstrcmp(p.source_til, "auto-dfa") != 0) {
            col  = COLOR_NEON_GREEN;
            ansi = "\x1b[92m";
        } else {
            col  = COLOR_NEON_CYAN;
            ansi = "\x1b[96m";
        }

        kprintf_color(col, ansi,
                      "  0x%08llx | %-14s | %-14s | %-52s | %s\n",
                      static_cast<unsigned long long>(p.func_addr),
                      p.cc_name,
                      p.ret_type,
                      s_fmt_sig_buf,
                      p.source_til);
        ++shown;
    }

    if (shown == 0) {
        kprintf_color(COLOR_NEON_AMBER, "\x1b[93m",
                      "  (No recovered function prototypes matched filter '%s')\n",
                      filt[0] ? filt : "*");
    } else {
        kprintf_color(COLOR_FG_DIM, "\x1b[90m",
                      "  -----------+----------------+----------------+------------------------------------------------------+-------------------\n");
        kprintf_color(COLOR_FG_PRIMARY, "\x1b[37m",
                      "  Displayed %d / %d function prototype(s)%s%s%s\n",
                      shown, count_used_protos(),
                      filt[0] ? " [filter: '" : "",
                      filt[0] ? filt : "",
                      filt[0] ? "']" : "");
    }
}

bool til_set_user_proto(const char *sym_or_addr, const char *ret_type, int arg_count) {
    if (!g_til_initialized) {
        til_init();
    }
    if (!g_target.loaded) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[TIL] Cannot set user prototype: no target binary loaded.\n");
        return false;
    }
    if (!sym_or_addr || !ret_type) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[TIL] Usage: til_set_user_proto(<sym|vaddr>, <ret_type>, <arg_count 0..6>)\n");
        return false;
    }
    if (arg_count < 0 || arg_count > 6) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[TIL] Invalid arg_count %d (supported register arity: 0..6).\n",
                      arg_count);
        return false;
    }

    char clean_sym[48];
    char clean_ret[20];
    copy_str_safe(clean_sym, sizeof(clean_sym), sym_or_addr);
    copy_str_safe(clean_ret, sizeof(clean_ret), ret_type);
    trim_inplace(clean_sym);
    trim_inplace(clean_ret);

    if (!clean_sym[0] || !clean_ret[0]) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[TIL] Function symbol/address and return type must be non-empty.\n");
        return false;
    }

    if (g_target.function_count == 0) {
        re_analyze_xrefs_and_functions();
    }
    if (count_used_protos() == 0) {
        til_apply_auto(false);
    }

    uint64_t target_addr = 0;

    // 1. Exact or case-insensitive function table lookup
    for (int i = 0; i < g_target.function_count; ++i) {
        if (kstrcmp(g_target.functions[i].name, clean_sym) == 0) {
            target_addr = g_target.functions[i].start_addr;
            break;
        }
    }
    if (target_addr == 0) {
        for (int i = 0; i < g_target.function_count; ++i) {
            if (kstrcasecmp(g_target.functions[i].name, clean_sym) == 0) {
                target_addr = g_target.functions[i].start_addr;
                break;
            }
        }
    }

    // 2. Symbol table lookup
    if (target_addr == 0 && !re_find_symbol(clean_sym, &target_addr)) {
        target_addr = 0;
    }

    // 3. Win64 PE64 import table lookup
    if (target_addr == 0 && g_target.is_pe64) {
        for (int k = 0; k < g_target.import_count; ++k) {
            if (symbol_names_match_til_entry(clean_sym, g_target.imports[k].func_name, true)) {
                target_addr = g_target.imports[k].thunk_vaddr;
                for (int i = 0; i < g_target.function_count; ++i) {
                    if (detect_pe64_iat_import_for_addr(g_target.functions[i].start_addr) == k) {
                        target_addr = g_target.functions[i].start_addr;
                        break;
                    }
                }
                break;
            }
        }
    }

    // 4. Hex / numeric address token lookup
    if (target_addr == 0) {
        if (!parse_vaddr_query(clean_sym, &target_addr)) {
            kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                          "[TIL] Unknown function symbol or address: '%s'\n",
                          clean_sym);
            return false;
        }
    }

    // Snap interior instruction address to containing function start if inside one
    uint64_t fn_end = target_addr + 64ULL;
    for (int i = 0; i < g_target.function_count; ++i) {
        const re_function_t &fn = g_target.functions[i];
        if (target_addr == fn.start_addr ||
            (target_addr > fn.start_addr && target_addr < fn.end_addr)) {
            target_addr = fn.start_addr;
            fn_end      = fn.end_addr;
            break;
        }
    }

    const int til_idx = select_active_til_index();
    const til_library_t &lib = kTilCatalog[til_idx];

    til_func_proto_t *slot = nullptr;
    for (int i = 0; i < TIL_MAX_FUNC_PROTOS; ++i) {
        if (g_protos[i].used && g_protos[i].func_addr == target_addr) {
            slot = &g_protos[i];
            break;
        }
    }
    if (!slot) {
        for (int i = 0; i < TIL_MAX_FUNC_PROTOS; ++i) {
            if (!g_protos[i].used) {
                slot = &g_protos[i];
                break;
            }
        }
    }
    if (!slot) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[TIL] Prototype table full (TIL_MAX_FUNC_PROTOS=%d).\n",
                      TIL_MAX_FUNC_PROTOS);
        return false;
    }

    // If creating a fresh slot, seed parameter type hints from DFA first
    if (!slot->used) {
        recover_function_proto_dfa(lib, target_addr, fn_end, true, slot);
    }

    slot->used      = true;
    slot->func_addr = target_addr;
    copy_str_safe(slot->cc_name, sizeof(slot->cc_name), lib.cc_name);
    copy_str_safe(slot->ret_type, sizeof(slot->ret_type), clean_ret);
    slot->arg_count = arg_count;
    copy_str_safe(slot->source_til, sizeof(slot->source_til), "user");

    for (int j = 0; j < 6; ++j) {
        if (j < arg_count) {
            if (slot->arg_types[j][0] == '\0') {
                if (!try_resolve_bound_struct_ptr_type(lib.isa, target_addr, j,
                                                       slot->arg_types[j], sizeof(slot->arg_types[j]))) {
                    copy_str_safe(slot->arg_types[j], sizeof(slot->arg_types[j]), "uint64_t");
                }
            }
            const bool is32 = (kstrcmp(slot->arg_types[j], "int32_t") == 0 ||
                               kstrcmp(slot->arg_types[j], "uint32_t") == 0);
            resolve_param_name(lib.isa, target_addr, j, is32,
                               slot->arg_names[j][0] ? slot->arg_names[j] : nullptr,
                               slot->arg_names[j], sizeof(slot->arg_names[j]));
        } else {
            slot->arg_types[j][0] = '\0';
            slot->arg_names[j][0] = '\0';
        }
    }

    g_ui.dirty = true;

    char fn_name[48];
    resolve_function_display_name(target_addr, clean_sym, fn_name, sizeof(fn_name));
    format_c_signature(*slot, fn_name, true, s_fmt_sig_buf, sizeof(s_fmt_sig_buf));

    kprintf_color(COLOR_NEON_MAGENTA, "\x1b[95m",
                  "[TIL] User prototype override @ 0x%08llx: %s %s %s [source: user]\n",
                  static_cast<unsigned long long>(target_addr),
                  slot->cc_name,
                  slot->ret_type,
                  s_fmt_sig_buf);
    return true;
}

const til_func_proto_t *til_lookup_proto(uint64_t func_addr) {
    if (!g_til_initialized || !g_target.loaded || func_addr == 0) {
        return nullptr;
    }

    for (int i = 0; i < TIL_MAX_FUNC_PROTOS; ++i) {
        if (g_protos[i].used && g_protos[i].func_addr == func_addr) {
            return &g_protos[i];
        }
    }

    // Win64 PE64 convenience: allow querying by IAT slot or synthesized thunk vaddr interchangeably
    if (g_target.is_pe64) {
        const int imp_idx = detect_pe64_iat_import_for_addr(func_addr);
        if (imp_idx >= 0) {
            const uint64_t th_va = g_target.imports[imp_idx].thunk_vaddr;
            if (th_va != 0) {
                for (int i = 0; i < TIL_MAX_FUNC_PROTOS; ++i) {
                    if (g_protos[i].used && g_protos[i].func_addr == th_va) {
                        return &g_protos[i];
                    }
                }
            }
            for (int f = 0; f < g_target.function_count; ++f) {
                if (detect_pe64_iat_import_for_addr(g_target.functions[f].start_addr) == imp_idx) {
                    return find_existing_proto_exact(g_target.functions[f].start_addr);
                }
            }
        }
    }

    return nullptr;
}

EXTERN_C_END
