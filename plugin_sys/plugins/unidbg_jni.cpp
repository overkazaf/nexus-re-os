/*
 * NEXUS-RE OS v10.0 APEX // Ring-0 Dynamic Plugin: unidbg_jni.rpl
 * Unidbg-Style Cross-Arch Android Bionic, Raw SVC ProcFS & Zero-Mock JNI Concolic Sandbox
 *
 * Commands:
 *   jnirun   [method_or_sym] [payload_str]
 *            - Map ELF64 .so @ 0x04000000, link Bionic PLT/GOT, run DT_INIT_ARRAY +
 *              JNI_OnLoad + RegisterNatives / Java_* target in Zero-Mock mode
 *   jnitrace [method_or_sym] [payload_str]
 *            - Verbose execution with live [REGISTER-NATIVES], [JNI-CALL], [BIONIC],
 *              [RAW-SVC], [ARM64-VTIMER], [ARM64-SMC], [LAZY-PROXY], [JNISNAP], & [UC-SMT]
 *   jnisolve [method_or_sym] [payload_str]
 *            - 2-Pass Concolic Honeypot / Decoy Signature Detector & Coupled 32/64-Bit
 *              Algebraic JNI Guard Solver (XOR / ADD / SUB / MUL / ROR modular inversion)
 *   jnivfs   [status|cat <path>|set <pkg|pid|uid> <val>|reset]
 *            - Inspect/configure synthetic 3-way consistent Android /proc/self VFS
 *   jnisnap  [hydrate <hex_addr> <hex_bytes> | status | reset]
 *            - Zero-code Memory Snapshot Page Hydration store for on-demand virtual
 *              memory hydration at arbitrary addresses during execution
 *
 * Freestanding Ring-0 constraints:
 *   - Only includes <nexus_plugin.h>
 *   - Zero floating-point (no float/double, -mno-sse -mno-mmx)
 *   - All emulator state, virtual RAM/heap/stack, JNI tables & taint stores
 *     allocated dynamically via g_api->malloc / g_api->free (< 512B stack frames)
 */

#include <nexus_plugin.h>

namespace {

// ============================================================================
// Console Palette & Architectural Constants
// ============================================================================

constexpr uint32_t COL_CYAN    = 0xFF00F0FFU;
constexpr uint32_t COL_GREEN   = 0xFF00FF9CU;
constexpr uint32_t COL_AMBER   = 0xFFFFB000U;
constexpr uint32_t COL_MAGENTA = 0xFFFF2A85U;
constexpr uint32_t COL_PRIMARY = 0xFFD8E4F0U;
constexpr uint32_t COL_DIM     = 0xFF637B96U;
constexpr uint32_t COL_RED     = 0xFFFF3B3BU;

constexpr uint16_t EM_X86_64_ID  = 62U;
constexpr uint16_t EM_AARCH64_ID = 183U;

constexpr uint16_t ELF_ET_DYN    = 3U;
constexpr uint32_t ELF_PT_LOAD   = 1U;
constexpr uint32_t ELF_PT_DYNAMIC= 2U;
constexpr uint32_t ELF_SHT_DYNSYM= 11U;
constexpr uint32_t ELF_SHT_SYMTAB= 2U;

// Dynamic section tags (Elf64_Dyn.d_tag)
constexpr int64_t DT_NULL_TAG        = 0;
constexpr int64_t DT_PLTRELSZ_TAG    = 2;
constexpr int64_t DT_HASH_TAG        = 4;
constexpr int64_t DT_STRTAB_TAG      = 5;
constexpr int64_t DT_SYMTAB_TAG      = 6;
constexpr int64_t DT_RELA_TAG        = 7;
constexpr int64_t DT_RELASZ_TAG      = 8;
constexpr int64_t DT_STRSZ_TAG       = 10;
constexpr int64_t DT_INIT_TAG        = 12;
constexpr int64_t DT_SONAME_TAG      = 14;
constexpr int64_t DT_REL_TAG         = 17;
constexpr int64_t DT_RELSZ_TAG       = 18;
constexpr int64_t DT_PLTREL_TAG      = 20;
constexpr int64_t DT_JMPREL_TAG      = 23;
constexpr int64_t DT_INIT_ARRAY_TAG  = 25;
constexpr int64_t DT_INIT_ARRAYSZ_TAG= 27;
constexpr int64_t DT_GNU_HASH_TAG    = 0x6FFFFEF5LL;

// AArch64 & x86_64 ELF64 Dynamic Relocation Codes
constexpr uint32_t R_AARCH64_ABS64_CODE     = 257U;
constexpr uint32_t R_AARCH64_GLOB_DAT_CODE  = 1025U;
constexpr uint32_t R_AARCH64_JUMP_SLOT_CODE = 1026U;
constexpr uint32_t R_AARCH64_RELATIVE_CODE  = 1027U;

constexpr uint32_t R_X86_64_64_CODE         = 1U;
constexpr uint32_t R_X86_64_GLOB_DAT_CODE   = 6U;
constexpr uint32_t R_X86_64_JUMP_SLOT_CODE  = 7U;
constexpr uint32_t R_X86_64_RELATIVE_CODE   = 8U;

// Isolated Unidbg Virtual Address Space Layout
constexpr uint64_t VIMG_BASE          = 0x04000000ULL;
constexpr uint64_t VIMG_MAX_SIZE      = 0x00100000ULL; // Up to 1 MiB mapped .so span

constexpr uint64_t VHEAP_BASE         = 0x20000000ULL;
constexpr uint64_t VHEAP_SIZE         = 0x00020000ULL; // 128 KiB Bionic & JNI Proxy Heap
constexpr uint64_t VHEAP_LIMIT        = VHEAP_BASE + VHEAP_SIZE;

constexpr uint64_t VTLS_BASE          = 0x60000000ULL;
constexpr uint64_t VTLS_SIZE          = 0x00001000ULL; // 4 KiB TPIDR_EL0 TLS block
constexpr uint64_t VTLS_LIMIT         = VTLS_BASE + VTLS_SIZE;
constexpr uint64_t VTLS_CANARY_VAL    = 0x4E58554E49444247ULL;

constexpr uint64_t VJNI_BASE          = 0x70000000ULL;
constexpr uint64_t VJNI_SIZE          = 0x00002000ULL; // 8 KiB JavaVM + 236-slot JNIEnv tables
constexpr uint64_t VJNI_LIMIT         = VJNI_BASE + VJNI_SIZE;

constexpr uint64_t VM_OBJ_ADDR        = 0x70000000ULL;
constexpr uint64_t VM_VTABLE_ADDR     = 0x70000010ULL;
constexpr uint32_t VM_VTABLE_SLOTS    = 10U;

constexpr uint64_t ENV_OBJ_ADDR       = 0x70000100ULL;
constexpr uint64_t ENV_VTABLE_ADDR    = 0x70000110ULL;
constexpr uint32_t ENV_VTABLE_SLOTS   = 236U;

// Magic Trap Trampolines [0x71000000 .. 0x71004000)
constexpr uint64_t VTRAP_BASE         = 0x71000000ULL;
constexpr uint64_t VTRAP_VM_BASE      = 0x71000000ULL; // + slot * 4 (0..9)
constexpr uint64_t VTRAP_VM_LIMIT     = VTRAP_VM_BASE + VM_VTABLE_SLOTS * 4ULL;
constexpr uint64_t VTRAP_ENV_BASE     = 0x71001000ULL; // + slot * 4 (0..235)
constexpr uint64_t VTRAP_ENV_LIMIT    = VTRAP_ENV_BASE + ENV_VTABLE_SLOTS * 4ULL;
constexpr uint64_t VTRAP_BIONIC_BASE  = 0x71002000ULL; // + sym_idx * 4
constexpr uint64_t VTRAP_BIONIC_LIMIT = 0x71003F00ULL;
constexpr uint64_t TRAP_FINISH_RET    = 0x71003FF0ULL;
constexpr uint64_t VTRAP_LIMIT        = 0x71004000ULL;

// 64 KiB 16-byte aligned ARM64 Virtual Stack [0x7FFF0000 .. 0x80000000)
constexpr uint64_t VSTACK_BASE        = 0x7FFF0000ULL;
constexpr uint64_t VSTACK_SIZE        = 0x00010000ULL;
constexpr uint64_t VSTACK_TOP         = VSTACK_BASE + VSTACK_SIZE;
constexpr uint64_t VSTACK_INIT_SP     = 0x7FFFFC00ULL;

// Indirect JNI Reference Cookie Base
constexpr uint64_t JNI_HANDLE_BASE    = 0x4A4E0000ULL;
constexpr uint32_t JNI_VERSION_1_6_ID = 0x00010006U;

constexpr uint32_t MAX_HANDLES        = 128U;
constexpr uint32_t MAX_REG_NATIVES    = 32U;
constexpr uint32_t MAX_ENV_SOLUTIONS  = 32U;
constexpr uint32_t MAX_TAINT_BUFS     = 16U;
constexpr uint32_t MAX_DYN_SYMS       = 256U;
constexpr uint32_t MAX_BIONIC_IMPORTS = 64U;
constexpr uint32_t MAX_AUDIT_EVENTS   = 128U;
constexpr uint32_t MAX_SNAP_PATCHES   = 32U;
constexpr uint32_t MAX_HYDRATED_PAGES = 16U;
constexpr uint32_t MAX_CALL_STEPS     = 100000U;

constexpr uint32_t MAX_VFS_FDS        = 16U;
constexpr int32_t  VFS_FD_BASE        = 100;
constexpr uint32_t DEFAULT_VFS_PID    = 4821U;
constexpr uint32_t DEFAULT_VFS_UID    = 10247U;
constexpr uint32_t DEFAULT_CNTVCT_STEP= 16U;

constexpr uint8_t  ALG_OP_XOR         = 1U;
constexpr uint8_t  ALG_OP_ADD         = 2U;
constexpr uint8_t  ALG_OP_SUB         = 3U;
constexpr uint8_t  ALG_OP_MUL         = 4U;
constexpr uint8_t  ALG_OP_RSB         = 5U;
constexpr uint8_t  ALG_OP_ROR         = 6U;
constexpr uint32_t MAX_ALG_STEPS      = 8U;
constexpr uint32_t MAX_ALG_SPILLS     = 8U;

// Minimal global state (24 bytes total in .bss)
const nexus_api_t *g_api = nullptr;

// ============================================================================
// Wire-Format ELF64 Structures
// ============================================================================

struct __attribute__((packed)) Elf64Ehdr {
    uint8_t  e_ident[16];
    uint16_t e_type;
    uint16_t e_machine;
    uint32_t e_version;
    uint64_t e_entry;
    uint64_t e_phoff;
    uint64_t e_shoff;
    uint32_t e_flags;
    uint16_t e_ehsize;
    uint16_t e_phentsize;
    uint16_t e_phnum;
    uint16_t e_shentsize;
    uint16_t e_shnum;
    uint16_t e_shstrndx;
};

struct __attribute__((packed)) Elf64Phdr {
    uint32_t p_type;
    uint32_t p_flags;
    uint64_t p_offset;
    uint64_t p_vaddr;
    uint64_t p_paddr;
    uint64_t p_filesz;
    uint64_t p_memsz;
    uint64_t p_align;
};

struct __attribute__((packed)) Elf64Shdr {
    uint32_t sh_name;
    uint32_t sh_type;
    uint64_t sh_flags;
    uint64_t sh_addr;
    uint64_t sh_offset;
    uint64_t sh_size;
    uint32_t sh_link;
    uint32_t sh_info;
    uint64_t sh_addralign;
    uint64_t sh_entsize;
};

struct __attribute__((packed)) Elf64Dyn {
    int64_t  d_tag;
    uint64_t d_val;
};

struct __attribute__((packed)) Elf64Sym {
    uint32_t st_name;
    uint8_t  st_info;
    uint8_t  st_other;
    uint16_t st_shndx;
    uint64_t st_value;
    uint64_t st_size;
};

struct __attribute__((packed)) Elf64Rela {
    uint64_t r_offset;
    uint64_t r_info;
    int64_t  r_addend;
};

struct __attribute__((packed)) Elf64Rel {
    uint64_t r_offset;
    uint64_t r_info;
};

// ============================================================================
// Persistent Memory Snapshot Page Hydration Store (jnisnap) & ProcFS Config (jnivfs)
// ============================================================================

struct SnapPatch {
    bool     used;
    uint64_t addr;
    uint32_t len;
    uint32_t hits;
    uint8_t  data[256];
};

struct JniSnapshotStore {
    uint32_t  count;
    SnapPatch patches[MAX_SNAP_PATCHES];
};

struct JniVfsConfig {
    char     pkg_override[64];
    char     last_solved_pkg[64];
    char     last_soname[64];
    uint64_t last_img_base;
    uint64_t last_img_vend;
    uint32_t pid;
    uint32_t uid;
    uint32_t cntvct_step;
    char     cat_buf[800];
};

JniSnapshotStore *g_snap_store = nullptr;
JniVfsConfig     *g_vfs_cfg    = nullptr;

// ============================================================================
// Sandbox Handle Graph, Taint, UC-SymExec & CPU Context Structures
// ============================================================================

enum StopReason : uint8_t {
    STOP_NONE        = 0,
    STOP_FN_RETURNED = 1,
    STOP_EXITED      = 2,
    STOP_BREAKPOINT  = 3,
    STOP_MAX_STEPS   = 4,
    STOP_MEM_FAULT   = 5,
    STOP_ILLEGAL_INS = 6
};

enum HandleKind : uint8_t {
    HANDLE_NONE         = 0,
    HANDLE_CLASS        = 1,
    HANDLE_METHOD       = 2,
    HANDLE_FIELD        = 3,
    HANDLE_STRING       = 4,
    HANDLE_BYTE_ARRAY   = 5,
    HANDLE_OBJECT_PROXY = 6
};

struct JniHandle {
    HandleKind kind;
    bool       is_static;
    bool       is_tainted_env;
    char       class_name[64];
    char       member_name[48];
    char       sig[64];
    char       env_key[88];
    uint64_t   data_vaddr;
    uint32_t   data_len;
};

struct RegisteredNative {
    char     class_name[64];
    char     method_name[48];
    char     sig[64];
    uint64_t fn_vaddr;
};

struct EnvSolution {
    bool    used;
    bool    solved;
    bool    is_int;
    int64_t int_val;
    int64_t cmp_rhs;
    char    op_str[8];
    char    key[88];
    char    str_val[80];
};

struct TaintedBuf {
    bool     active;
    uint64_t vaddr;
    uint32_t len;
    int      sol_idx;
    char     key[88];
};

struct DynSymEntry {
    char     name[64];
    uint64_t value;
    uint16_t shndx;
    uint8_t  info;
};

struct BionicImportSlot {
    uint32_t sym_idx;
    uint64_t got_vaddr;
    uint64_t tramp_vaddr;
    char     name[64];
};

struct AuditEvent {
    char tag[20];
    char detail[110];
};

struct HydratedPage {
    bool     used;
    uint64_t page_base; // 4-KiB aligned virtual page base
    uint8_t *data;      // 4096-byte heap buffer
};

struct VfsOpenFd {
    bool     used;
    uint32_t pos;
    uint32_t len;
    char     path[64];
    char     content[768];
};

struct AlgStep {
    uint8_t  op;
    uint64_t k;
};

struct ParamAlgTrack {
    bool    active;
    uint8_t width_bits; // 32 or 64
    uint8_t step_cnt;
    AlgStep steps[MAX_ALG_STEPS];
};

struct AlgSpillSlot {
    bool          used;
    uint64_t      addr;
    ParamAlgTrack trk;
};

struct RegTaintMeta {
    int16_t  int_sol_idx;     // >= 0 if register holds unsolved symbolic integer
    int16_t  ldrb_tbuf_idx;   // >= 0 if register holds byte from active TaintedBuf
    uint32_t ldrb_tbuf_off;   // byte offset inside TaintedBuf
    uint64_t ldrb_const_addr; // non-zero if register holds byte loaded from constant memory
};

struct AArch64Cpu {
    uint64_t      x[31]; // X0..X30 (X29=FP, X30=LR)
    uint64_t      sp;
    uint64_t      pc;
    uint64_t      tpidr_el0;
    bool          n;
    bool          z;
    bool          c;
    bool          v;
    RegTaintMeta  meta[31];
    ParamAlgTrack alg[31];
};

struct X86MiniCpu {
    uint64_t r[16]; // RAX,RCX,RDX,RBX,RSP,RBP,RSI,RDI,R8..R15
    uint64_t rip;
    bool     zf;
    bool     sf;
    bool     cf;
    bool     of;
};

constexpr uint32_t MAX_CODE_TRACE = 96U;
constexpr uint32_t MAX_MEM_TRACE  = 320U;

struct CodeTraceEntry {
    uint32_t step_no;
    uint64_t pc;
    uint32_t opcode;
    uint8_t  raw_x86[8];
    uint8_t  raw_len;
    char     sym_off[44];
    char     mnem[48];
    char     delta[68];
};

struct MemTraceEntry {
    uint32_t step_no;
    uint8_t  is_write; // 0 = traceRead, 1 = traceWrite
    uint8_t  width;    // 1, 2, 4, or 8 bytes
    uint64_t pc;
    uint64_t addr;
    uint64_t val;
};

struct JniTraceStore {
    bool           in_target_insn;
    uint64_t       cur_insn_pc;
    uint32_t       code_count;
    uint32_t       code_total;
    uint32_t       mem_count;
    uint32_t       mem_reads_total;
    uint32_t       mem_writes_total;
    AArch64Cpu     prev_a64;
    X86MiniCpu     prev_x64;
    nexus_insn_t   tmp_insn;
    char           sym_buf[48];
    char           hex_buf[28];
    char           stream_buf[96];
    CodeTraceEntry code_log[MAX_CODE_TRACE];
    MemTraceEntry  mem_log[MAX_MEM_TRACE];
};

struct JniSandboxCtx {
    uint16_t       e_machine;
    uint16_t       e_type;
    const uint8_t *raw_elf;
    size_t         raw_sz;
    uint64_t       load_bias;
    uint64_t       img_base;
    uint64_t       img_size;
    uint64_t       img_vbase;
    uint64_t       img_vend;

    // Heap-backed Virtual Address Space Regions
    uint8_t       *img_ram;
    uint8_t       *heap_ram;
    uint8_t       *tls_ram;
    uint8_t       *jni_ram;
    uint8_t       *stack_ram;
    uint64_t       heap_cur;

    // On-demand hydrated snapshot 4-KiB pages
    HydratedPage   hydrated_pages[MAX_HYDRATED_PAGES];
    uint32_t       hydrated_page_count;
    uint32_t       pre_hydrated_patches;

    // Dynamic Linking & Symbol Metadata
    char           soname[64];
    uint64_t       dt_init_vaddr;
    uint64_t       dt_init_array_vaddr;
    uint64_t       dt_init_array_sz;
    uint32_t       reloc_applied_count;

    uint32_t       dynsym_count;
    DynSymEntry    dynsyms[MAX_DYN_SYMS];

    uint32_t         import_count;
    BionicImportSlot imports[MAX_BIONIC_IMPORTS];

    // JNI Handle Graph & RegisterNatives Table
    uint32_t         handle_count; // slot 0 unused; valid indices 1..handle_count
    JniHandle        handles[MAX_HANDLES];

    uint32_t         reg_native_count;
    RegisteredNative reg_natives[MAX_REG_NATIVES];

    // Tier 3 UC-SymExec Environment Constraint Solver & Taint Buffers
    uint32_t       solution_count;
    EnvSolution    solutions[MAX_ENV_SOLUTIONS];

    uint32_t       taint_buf_count;
    TaintedBuf     taint_bufs[MAX_TAINT_BUFS];

    // Execution Trace & Audit Log
    bool           verbose_trace;
    bool           active_target_trace;
    JniTraceStore *trace_store;
    uint32_t       audit_count;
    uint32_t       audit_total;
    AuditEvent     audit_log[MAX_AUDIT_EVENTS];

    uint32_t       jni_call_count;
    uint32_t       bionic_call_count;
    uint32_t       lazy_proxy_count;

    // v10.0 APEX: Raw ARM64 SVC #0 Syscall Dispatcher & Dynamic 3-Way Consistent ProcFS
    uint32_t       vfs_pid;
    uint32_t       vfs_uid;
    uint32_t       cntvct_step;
    uint64_t       virtual_cntvct;
    uint64_t       virtual_nsec;
    uint32_t       svc_call_count;
    uint32_t       vfs_open_count;
    uint32_t       cntvct_trap_count;
    uint32_t       smc_event_count;
    char           active_pkg_name[64];
    char           vfs_path_scratch[96];
    VfsOpenFd      vfs_fds[MAX_VFS_FDS];

    // v10.0 APEX: Concolic Honeypot Detector & Coupled 32/64-bit Algebraic Guard Solver
    bool           has_override_int_arg;
    uint64_t       override_int_arg;
    bool           enable_jnisolve_pass1;
    bool           alg_track_active;
    int8_t         alg_param_reg;
    uint8_t        alg_param_width;
    bool           alg_captured_cmp;
    uint8_t        alg_captured_width;
    uint64_t       alg_cmp_target;
    uint64_t       alg_solved_val;
    uint64_t       alg_cmp_pc;
    ParamAlgTrack  alg_captured_chain;
    ParamAlgTrack  alg_tmp[4];
    AlgSpillSlot   alg_spills[MAX_ALG_SPILLS];

    // Emulated CPUs & Run Telemetry
    AArch64Cpu     a64;
    X86MiniCpu     x64;

    StopReason     stop;
    uint64_t       fault_addr;
    uint32_t       fault_opcode;
    uint32_t       call_steps;
    uint32_t       total_steps;

    // Scratch formatting & invocation buffers on heap (keeps Ring-0 stack frames < 512B!)
    char           scratch_a[160];
    char           scratch_b[160];
    char           scratch_c[160];
    char           target_cls[64];
    char           target_name[48];
    char           target_sig[64];
    char           out_utf[144];
    uint64_t       call_args[8];
};

// ============================================================================
// Freestanding Memory & String Helpers (No libc / No SSE / No FPU)
// ============================================================================

void mem_zero(void *dst, size_t n) {
    uint8_t *p = static_cast<uint8_t *>(dst);
    for (size_t i = 0; i < n; ++i) {
        p[i] = 0;
    }
}

void mem_copy(void *dst, const void *src, size_t n) {
    uint8_t       *d = static_cast<uint8_t *>(dst);
    const uint8_t *s = static_cast<const uint8_t *>(src);
    for (size_t i = 0; i < n; ++i) {
        d[i] = s[i];
    }
}

size_t str_len(const char *s) {
    if (!s) return 0;
    size_t n = 0;
    while (s[n] != '\0') {
        ++n;
    }
    return n;
}

bool str_eq(const char *a, const char *b) {
    if (!a || !b) return false;
    size_t i = 0;
    while (a[i] != '\0' && b[i] != '\0') {
        if (a[i] != b[i]) return false;
        ++i;
    }
    return a[i] == b[i];
}

bool str_starts_with(const char *s, const char *pfx) {
    if (!s || !pfx) return false;
    size_t i = 0;
    while (pfx[i] != '\0') {
        if (s[i] != pfx[i]) return false;
        ++i;
    }
    return true;
}

bool str_ends_with(const char *s, const char *sfx) {
    if (!s || !sfx) return false;
    const size_t sl = str_len(s);
    const size_t xl = str_len(sfx);
    if (xl > sl) return false;
    for (size_t i = 0; i < xl; ++i) {
        if (s[sl - xl + i] != sfx[i]) return false;
    }
    return true;
}

bool str_contains_char(const char *s, char c) {
    if (!s) return false;
    for (size_t i = 0; s[i] != '\0'; ++i) {
        if (s[i] == c) return true;
    }
    return false;
}

const char *str_last_char(const char *s, char c) {
    if (!s) return nullptr;
    const char *last = nullptr;
    for (size_t i = 0; s[i] != '\0'; ++i) {
        if (s[i] == c) last = &s[i];
    }
    return last;
}

void str_copy(char *dst, size_t cap, const char *src) {
    if (!dst || cap == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t i = 0;
    while (i + 1 < cap && src[i] != '\0') {
        dst[i] = src[i];
        ++i;
    }
    dst[i] = '\0';
}

void str_append(char *dst, size_t cap, const char *src) {
    if (!dst || cap == 0 || !src) return;
    size_t p = str_len(dst);
    for (size_t i = 0; src[i] != '\0' && p + 1 < cap; ++i) {
        dst[p++] = src[i];
    }
    dst[p] = '\0';
}

void str_append_u64_hex(char *dst, size_t cap, uint64_t val) {
    static const char HEX[] = "0123456789abcdef";
    str_append(dst, cap, "0x");
    size_t p = str_len(dst);
    if (val == 0ULL) {
        if (p + 1 < cap) {
            dst[p++] = '0';
            dst[p]   = '\0';
        }
        return;
    }
    char rev[16];
    int  n = 0;
    while (val != 0ULL && n < 16) {
        rev[n++] = HEX[val & 0xFULL];
        val >>= 4U;
    }
    while (n > 0 && p + 1 < cap) {
        dst[p++] = rev[--n];
    }
    dst[p] = '\0';
}

void str_append_i64(char *dst, size_t cap, int64_t val) {
    size_t p = str_len(dst);
    uint64_t mag = 0;
    if (val < 0) {
        if (p + 1 < cap) dst[p++] = '-';
        mag = (uint64_t)(-(val + 1LL)) + 1ULL;
    } else {
        mag = (uint64_t)val;
    }
    if (mag == 0ULL) {
        if (p + 1 < cap) dst[p++] = '0';
        dst[p] = '\0';
        return;
    }
    char rev[24];
    int  n = 0;
    while (mag != 0ULL && n < 22) {
        rev[n++] = (char)('0' + (mag % 10ULL));
        mag /= 10ULL;
    }
    while (n > 0 && p + 1 < cap) {
        dst[p++] = rev[--n];
    }
    dst[p] = '\0';
}

int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

bool parse_hex_u64(const char *s, uint64_t *out) {
    if (!s || s[0] == '\0') return false;
    size_t i = 0;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        i = 2;
    }
    if (s[i] == '\0') return false;
    uint64_t acc = 0;
    for (; s[i] != '\0'; ++i) {
        if (s[i] == '_') continue;
        const int nib = hex_nibble(s[i]);
        if (nib < 0) return false;
        acc = (acc << 4U) | (uint64_t)nib;
    }
    if (out) *out = acc;
    return true;
}

int64_t parse_int_or_zero(const char *s) {
    if (!s || s[0] == '\0') return 0;
    uint64_t hx = 0;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X') && parse_hex_u64(s, &hx)) {
        return (int64_t)hx;
    }
    bool neg = false;
    size_t i = 0;
    if (s[0] == '-') {
        neg = true;
        i = 1;
    }
    int64_t v = 0;
    for (; s[i] >= '0' && s[i] <= '9'; ++i) {
        v = v * 10LL + (int64_t)(s[i] - '0');
    }
    return neg ? -v : v;
}

int64_t sign_ext(uint64_t val, unsigned bits) {
    if (bits == 0U || bits >= 64U) return (int64_t)val;
    const uint64_t mask = (1ULL << bits) - 1ULL;
    val &= mask;
    if (val & (1ULL << (bits - 1U))) {
        val |= ~mask;
    }
    return (int64_t)val;
}

char to_lower_ascii(char c) {
    return (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : c;
}

bool str_contains(const char *hay, const char *needle) {
    if (!hay || !needle) return false;
    if (needle[0] == '\0') return true;
    for (size_t i = 0; hay[i] != '\0'; ++i) {
        size_t j = 0;
        while (needle[j] != '\0' && hay[i + j] == needle[j]) {
            ++j;
        }
        if (needle[j] == '\0') return true;
    }
    return false;
}

bool str_contains_ci(const char *hay, const char *needle) {
    if (!hay || !needle) return false;
    if (needle[0] == '\0') return true;
    for (size_t i = 0; hay[i] != '\0'; ++i) {
        size_t j = 0;
        while (needle[j] != '\0' &&
               to_lower_ascii(hay[i + j]) == to_lower_ascii(needle[j])) {
            ++j;
        }
        if (needle[j] == '\0') return true;
    }
    return false;
}

void str_append_hex_fixed(char *dst, size_t cap, uint64_t val, unsigned digits) {
    if (!dst || cap == 0 || digits == 0U || digits > 16U) return;
    static const char HEX[] = "0123456789abcdef";
    size_t p = str_len(dst);
    for (unsigned i = 0; i < digits && p + 1 < cap; ++i) {
        const unsigned sh = (digits - 1U - i) * 4U;
        dst[p++] = HEX[(val >> sh) & 0xFULL];
    }
    dst[p] = '\0';
}

const char *path_basename(const char *p) {
    if (!p || p[0] == '\0') return "libjni_target.so";
    const char *sl = str_last_char(p, '/');
    return (sl && sl[1] != '\0') ? (sl + 1) : p;
}

JniSnapshotStore *ensure_snap_store() {
    if (!g_snap_store && g_api) {
        g_snap_store = static_cast<JniSnapshotStore *>(g_api->malloc(sizeof(JniSnapshotStore)));
        if (g_snap_store) {
            mem_zero(g_snap_store, sizeof(JniSnapshotStore));
        }
    }
    return g_snap_store;
}

void reset_vfs_cfg_defaults(JniVfsConfig *cfg) {
    if (!cfg) return;
    mem_zero(cfg, sizeof(JniVfsConfig));
    cfg->pid           = DEFAULT_VFS_PID;
    cfg->uid           = DEFAULT_VFS_UID;
    cfg->cntvct_step   = DEFAULT_CNTVCT_STEP;
    cfg->last_img_base = VIMG_BASE;
    cfg->last_img_vend = VIMG_BASE + 0x10000ULL;
    str_copy(cfg->last_soname, sizeof(cfg->last_soname), "libnexus_anti_unidbg.so");
}

JniVfsConfig *ensure_vfs_cfg() {
    if (!g_vfs_cfg && g_api) {
        g_vfs_cfg = static_cast<JniVfsConfig *>(g_api->malloc(sizeof(JniVfsConfig)));
        if (g_vfs_cfg) {
            reset_vfs_cfg_defaults(g_vfs_cfg);
        }
    }
    return g_vfs_cfg;
}

const char *effective_vfs_pkg(const JniVfsConfig *cfg) {
    if (cfg) {
        if (cfg->last_solved_pkg[0] != '\0') return cfg->last_solved_pkg;
        if (cfg->pkg_override[0] != '\0')    return cfg->pkg_override;
    }
    return "com.nexus.enterprise";
}

bool is_anti_root_or_hook_path(const char *path) {
    if (!path || path[0] == '\0') return false;
    return str_contains_ci(path, "/su") ||
           str_contains_ci(path, "magisk") ||
           str_contains_ci(path, "frida") ||
           str_contains_ci(path, "xposed") ||
           str_contains_ci(path, "substrate");
}

bool synthesize_vfs_file(const char *path, const char *pkg_name, const char *soname,
                         uint64_t img_base, uint64_t img_vend,
                         uint32_t pid, uint32_t uid,
                         char *out_buf, size_t out_cap, uint32_t *out_len) {
    if (!path || !out_buf || out_cap < 16U || !out_len) return false;
    mem_zero(out_buf, out_cap);
    *out_len = 0U;

    const char *pkg = (pkg_name && pkg_name[0] != '\0') ? pkg_name : "com.nexus.enterprise";
    const char *lib = path_basename(soname);

    if (str_eq(path, "/proc/self/status") || str_eq(path, "/proc/thread-self/status")) {
        str_append(out_buf, out_cap, "Name:\tapp_process64\nState:\tR (running)\nPid:\t");
        str_append_i64(out_buf, out_cap, (int64_t)pid);
        str_append(out_buf, out_cap, "\nPPid:\t912\nTracerPid:\t0\nUid:\t");
        str_append_i64(out_buf, out_cap, (int64_t)uid);
        str_append(out_buf, out_cap, "\t");
        str_append_i64(out_buf, out_cap, (int64_t)uid);
        str_append(out_buf, out_cap, "\t");
        str_append_i64(out_buf, out_cap, (int64_t)uid);
        str_append(out_buf, out_cap, "\t");
        str_append_i64(out_buf, out_cap, (int64_t)uid);
        str_append(out_buf, out_cap, "\n");
        *out_len = (uint32_t)str_len(out_buf);
        return true;
    }

    if (str_eq(path, "/proc/self/maps") || str_eq(path, "/proc/thread-self/maps")) {
        const uint64_t b0 = (img_base != 0ULL) ? img_base : VIMG_BASE;
        const uint64_t b1 = (img_vend > b0)    ? img_vend : (b0 + 0x10000ULL);
        str_append_hex_fixed(out_buf, out_cap, b0, 8U);
        str_append(out_buf, out_cap, "-");
        str_append_hex_fixed(out_buf, out_cap, b1, 8U);
        str_append(out_buf, out_cap, " r-xp 00000000 fe:01 2048 /data/app/~~nx==/");
        str_append(out_buf, out_cap, pkg);
        str_append(out_buf, out_cap, "-1/lib/arm64/");
        str_append(out_buf, out_cap, lib);
        str_append(out_buf, out_cap,
            "\n20000000-20020000 rw-p 00000000 00:00 0 [anon:libc_malloc]\n"
            "70000000-70002000 r-xp 00000000 fe:01 1024 /apex/com.android.art/lib64/libart.so\n"
            "7fff0000-80000000 rw-p 00000000 00:00 0 [stack]\n");
        *out_len = (uint32_t)str_len(out_buf);
        return true;
    }

    if (str_eq(path, "/proc/self/cmdline") || str_eq(path, "/proc/thread-self/cmdline")) {
        str_copy(out_buf, out_cap, pkg);
        const uint32_t sl = (uint32_t)str_len(out_buf);
        *out_len = (sl + 1U < (uint32_t)out_cap) ? (sl + 1U) : sl;
        return true;
    }

    if (str_eq(path, "/proc/cpuinfo")) {
        str_copy(out_buf, out_cap,
            "Processor\t: AArch64 Processor rev 1 (aarch64)\n"
            "Hardware\t: Qualcomm Technologies, Inc SM8650\n"
            "Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32\n");
        *out_len = (uint32_t)str_len(out_buf);
        return true;
    }

    if (str_eq(path, "/system/build.prop")) {
        str_copy(out_buf, out_cap,
            "ro.build.tags=release-keys\n"
            "ro.build.type=user\n"
            "ro.debuggable=0\n"
            "ro.secure=1\n");
        *out_len = (uint32_t)str_len(out_buf);
        return true;
    }

    return false;
}

void record_audit(JniSandboxCtx *ctx, const char *tag, const char *detail,
                  uint32_t fg_col, const char *ansi) {
    ctx->audit_total++;
    if (ctx->audit_count < MAX_AUDIT_EVENTS) {
        AuditEvent &ev = ctx->audit_log[ctx->audit_count++];
        str_copy(ev.tag, sizeof(ev.tag), tag);
        str_copy(ev.detail, sizeof(ev.detail), detail);
    }
    if (ctx->verbose_trace && g_api) {
        g_api->printf_color(fg_col, ansi, "  [%s] %s\n", tag, detail);
    }
}

// ============================================================================
// Virtual Memory Engine + On-Demand Snapshot Page Hydration
// ============================================================================

uint8_t *find_or_hydrate_snap_page(JniSandboxCtx *ctx, uint64_t vaddr) {
    const uint64_t page_base = vaddr & ~0xFFFULL;
    for (uint32_t i = 0; i < ctx->hydrated_page_count; ++i) {
        if (ctx->hydrated_pages[i].used && ctx->hydrated_pages[i].page_base == page_base) {
            return ctx->hydrated_pages[i].data;
        }
    }
    if (!g_snap_store || g_snap_store->count == 0U) {
        return nullptr;
    }

    // Check if any user jnisnap patch overlaps [page_base .. page_base + 0x1000)
    bool overlaps = false;
    for (uint32_t i = 0; i < MAX_SNAP_PATCHES; ++i) {
        const SnapPatch &sp = g_snap_store->patches[i];
        if (!sp.used || sp.len == 0U) continue;
        const uint64_t sp_end = sp.addr + (uint64_t)sp.len;
        if (sp_end > page_base && sp.addr < page_base + 0x1000ULL) {
            overlaps = true;
            break;
        }
    }
    if (!overlaps || ctx->hydrated_page_count >= MAX_HYDRATED_PAGES) {
        return nullptr;
    }

    uint8_t *page_buf = static_cast<uint8_t *>(g_api->malloc(4096U));
    if (!page_buf) return nullptr;
    mem_zero(page_buf, 4096U);

    uint32_t patched_bytes = 0;
    for (uint32_t i = 0; i < MAX_SNAP_PATCHES; ++i) {
        SnapPatch &sp = g_snap_store->patches[i];
        if (!sp.used || sp.len == 0U) continue;
        for (uint32_t k = 0; k < sp.len; ++k) {
            const uint64_t ba = sp.addr + (uint64_t)k;
            if (ba >= page_base && ba < page_base + 0x1000ULL) {
                page_buf[ba - page_base] = sp.data[k];
                patched_bytes++;
            }
        }
        const uint64_t sp_end = sp.addr + (uint64_t)sp.len;
        if (sp_end > page_base && sp.addr < page_base + 0x1000ULL) {
            sp.hits++;
        }
    }

    HydratedPage &hp = ctx->hydrated_pages[ctx->hydrated_page_count++];
    hp.used      = true;
    hp.page_base = page_base;
    hp.data      = page_buf;

    ctx->scratch_a[0] = '\0';
    str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "On-demand hydrated 4-KiB page @ ");
    str_append_u64_hex(ctx->scratch_a, sizeof(ctx->scratch_a), page_base);
    str_append(ctx->scratch_a, sizeof(ctx->scratch_a), " (");
    str_append_i64(ctx->scratch_a, sizeof(ctx->scratch_a), (int64_t)patched_bytes);
    str_append(ctx->scratch_a, sizeof(ctx->scratch_a), " snapshot bytes)");
    record_audit(ctx, "JNISNAP", ctx->scratch_a, COL_MAGENTA, "\x1b[95m");

    return page_buf;
}

bool vmem_read8(JniSandboxCtx *ctx, uint64_t vaddr, uint8_t *out) {
    if (vaddr >= ctx->img_base && vaddr < ctx->img_base + ctx->img_size) {
        *out = ctx->img_ram[vaddr - ctx->img_base];
        return true;
    }
    if (vaddr >= VSTACK_BASE && vaddr < VSTACK_TOP) {
        *out = ctx->stack_ram[vaddr - VSTACK_BASE];
        return true;
    }
    if (vaddr >= VHEAP_BASE && vaddr < VHEAP_LIMIT) {
        *out = ctx->heap_ram[vaddr - VHEAP_BASE];
        return true;
    }
    if (vaddr >= VJNI_BASE && vaddr < VJNI_LIMIT) {
        *out = ctx->jni_ram[vaddr - VJNI_BASE];
        return true;
    }
    if (vaddr >= VTLS_BASE && vaddr < VTLS_LIMIT) {
        *out = ctx->tls_ram[vaddr - VTLS_BASE];
        return true;
    }
    if (vaddr >= VTRAP_BASE && vaddr < VTRAP_LIMIT) {
        // Synthetic ARM64 RET (0xD65F03C0) if function pointer bytes are inspected
        const uint32_t ret_op = 0xD65F03C0U;
        *out = (uint8_t)((ret_op >> ((vaddr & 3ULL) * 8ULL)) & 0xFFU);
        return true;
    }
    uint8_t *snap_page = find_or_hydrate_snap_page(ctx, vaddr);
    if (snap_page) {
        *out = snap_page[vaddr & 0xFFFULL];
        return true;
    }
    return false;
}

bool vmem_write8(JniSandboxCtx *ctx, uint64_t vaddr, uint8_t val) {
    if (vaddr >= ctx->img_base && vaddr < ctx->img_base + ctx->img_size) {
        ctx->img_ram[vaddr - ctx->img_base] = val;
        return true;
    }
    if (vaddr >= VSTACK_BASE && vaddr < VSTACK_TOP) {
        ctx->stack_ram[vaddr - VSTACK_BASE] = val;
        return true;
    }
    if (vaddr >= VHEAP_BASE && vaddr < VHEAP_LIMIT) {
        ctx->heap_ram[vaddr - VHEAP_BASE] = val;
        return true;
    }
    if (vaddr >= VJNI_BASE && vaddr < VJNI_LIMIT) {
        ctx->jni_ram[vaddr - VJNI_BASE] = val;
        return true;
    }
    if (vaddr >= VTLS_BASE && vaddr < VTLS_LIMIT) {
        ctx->tls_ram[vaddr - VTLS_BASE] = val;
        return true;
    }
    uint8_t *snap_page = find_or_hydrate_snap_page(ctx, vaddr);
    if (snap_page) {
        snap_page[vaddr & 0xFFFULL] = val;
        return true;
    }
    return false;
}

bool vmem_read16(JniSandboxCtx *ctx, uint64_t vaddr, uint16_t *out) {
    uint8_t b0 = 0, b1 = 0;
    if (!vmem_read8(ctx, vaddr, &b0) || !vmem_read8(ctx, vaddr + 1ULL, &b1)) return false;
    *out = (uint16_t)b0 | ((uint16_t)b1 << 8U);
    return true;
}

bool vmem_read32(JniSandboxCtx *ctx, uint64_t vaddr, uint32_t *out) {
    if (vaddr >= ctx->img_base && vaddr + 4ULL <= ctx->img_base + ctx->img_size) {
        const size_t o = (size_t)(vaddr - ctx->img_base);
        *out = (uint32_t)ctx->img_ram[o] |
               ((uint32_t)ctx->img_ram[o + 1] << 8U) |
               ((uint32_t)ctx->img_ram[o + 2] << 16U) |
               ((uint32_t)ctx->img_ram[o + 3] << 24U);
        return true;
    }
    if (vaddr >= VSTACK_BASE && vaddr + 4ULL <= VSTACK_TOP) {
        const size_t o = (size_t)(vaddr - VSTACK_BASE);
        *out = (uint32_t)ctx->stack_ram[o] |
               ((uint32_t)ctx->stack_ram[o + 1] << 8U) |
               ((uint32_t)ctx->stack_ram[o + 2] << 16U) |
               ((uint32_t)ctx->stack_ram[o + 3] << 24U);
        return true;
    }
    uint32_t acc = 0;
    for (unsigned i = 0; i < 4U; ++i) {
        uint8_t b = 0;
        if (!vmem_read8(ctx, vaddr + i, &b)) return false;
        acc |= ((uint32_t)b << (i * 8U));
    }
    *out = acc;
    return true;
}

bool vmem_read64(JniSandboxCtx *ctx, uint64_t vaddr, uint64_t *out) {
    uint64_t acc = 0;
    for (unsigned i = 0; i < 8U; ++i) {
        uint8_t b = 0;
        if (!vmem_read8(ctx, vaddr + i, &b)) return false;
        acc |= ((uint64_t)b << (i * 8U));
    }
    *out = acc;
    return true;
}

bool vmem_write16(JniSandboxCtx *ctx, uint64_t vaddr, uint16_t val) {
    return vmem_write8(ctx, vaddr, (uint8_t)(val & 0xFFU)) &&
           vmem_write8(ctx, vaddr + 1ULL, (uint8_t)((val >> 8U) & 0xFFU));
}

bool vmem_write32(JniSandboxCtx *ctx, uint64_t vaddr, uint32_t val) {
    for (unsigned i = 0; i < 4U; ++i) {
        if (!vmem_write8(ctx, vaddr + i, (uint8_t)((val >> (i * 8U)) & 0xFFU))) return false;
    }
    return true;
}

bool vmem_write64(JniSandboxCtx *ctx, uint64_t vaddr, uint64_t val) {
    for (unsigned i = 0; i < 8U; ++i) {
        if (!vmem_write8(ctx, vaddr + i, (uint8_t)((val >> (i * 8U)) & 0xFFU))) return false;
    }
    return true;
}

size_t vmem_read_cstr(JniSandboxCtx *ctx, uint64_t vaddr, char *out, size_t cap) {
    if (!out || cap == 0) return 0;
    out[0] = '\0';
    if (vaddr == 0ULL) return 0;
    size_t n = 0;
    while (n + 1 < cap) {
        uint8_t ch = 0;
        if (!vmem_read8(ctx, vaddr + n, &ch) || ch == 0U) break;
        out[n++] = (char)ch;
    }
    out[n] = '\0';
    return n;
}

bool vmem_write_bytes(JniSandboxCtx *ctx, uint64_t vaddr, const void *src, size_t len) {
    const uint8_t *p = static_cast<const uint8_t *>(src);
    for (size_t i = 0; i < len; ++i) {
        if (!vmem_write8(ctx, vaddr + i, p[i])) return false;
    }
    return true;
}

uint64_t vheap_alloc(JniSandboxCtx *ctx, size_t size) {
    if (size == 0U) size = 16U;
    const uint64_t aligned = ((uint64_t)size + 15ULL) & ~15ULL;
    if (ctx->heap_cur + aligned > VHEAP_LIMIT) {
        return 0ULL;
    }
    const uint64_t addr = ctx->heap_cur;
    ctx->heap_cur += aligned;
    mem_zero(ctx->heap_ram + (addr - VHEAP_BASE), (size_t)aligned);
    return addr;
}

// ============================================================================
// Tier 3 UC-SymExec Environment Solution Store & Taint Registration
// ============================================================================

int find_or_create_env_solution(JniSandboxCtx *ctx, const char *key, bool is_int) {
    for (uint32_t i = 0; i < ctx->solution_count; ++i) {
        if (ctx->solutions[i].used && str_eq(ctx->solutions[i].key, key)) {
            return (int)i;
        }
    }
    if (ctx->solution_count >= MAX_ENV_SOLUTIONS) {
        return -1;
    }
    const int idx = (int)ctx->solution_count++;
    EnvSolution &sol = ctx->solutions[idx];
    mem_zero(&sol, sizeof(sol));
    sol.used   = true;
    sol.solved = false;
    sol.is_int = is_int;
    str_copy(sol.op_str, sizeof(sol.op_str), "==");
    str_copy(sol.key, sizeof(sol.key), key);
    return idx;
}

int register_tainted_buffer(JniSandboxCtx *ctx, uint64_t vaddr, uint32_t len, const char *key) {
    const int sol_idx = find_or_create_env_solution(ctx, key, false);
    if (sol_idx < 0) return -1;

    // Update existing buffer descriptor if same address was re-used
    for (uint32_t i = 0; i < ctx->taint_buf_count; ++i) {
        if (ctx->taint_bufs[i].vaddr == vaddr) {
            ctx->taint_bufs[i].active  = true;
            ctx->taint_bufs[i].len     = len;
            ctx->taint_bufs[i].sol_idx = sol_idx;
            str_copy(ctx->taint_bufs[i].key, sizeof(ctx->taint_bufs[i].key), key);
            return (int)i;
        }
    }
    if (ctx->taint_buf_count >= MAX_TAINT_BUFS) return -1;
    const int idx = (int)ctx->taint_buf_count++;
    TaintedBuf &tb = ctx->taint_bufs[idx];
    tb.active  = true;
    tb.vaddr   = vaddr;
    tb.len     = len;
    tb.sol_idx = sol_idx;
    str_copy(tb.key, sizeof(tb.key), key);
    return idx;
}

int find_tainted_buffer_at(const JniSandboxCtx *ctx, uint64_t vaddr) {
    for (uint32_t i = 0; i < ctx->taint_buf_count; ++i) {
        const TaintedBuf &tb = ctx->taint_bufs[i];
        if (!tb.active) continue;
        if (vaddr >= tb.vaddr && vaddr < tb.vaddr + (uint64_t)tb.len) {
            return (int)i;
        }
    }
    return -1;
}

bool uc_solve_string_from_const_addr(JniSandboxCtx *ctx, int tbuf_idx, uint64_t const_str_vaddr) {
    if (tbuf_idx < 0 || (uint32_t)tbuf_idx >= ctx->taint_buf_count) return false;
    TaintedBuf &tb = ctx->taint_bufs[tbuf_idx];
    if (!tb.active || tb.sol_idx < 0 || (uint32_t)tb.sol_idx >= ctx->solution_count) return false;

    char candidate[72];
    mem_zero(candidate, sizeof(candidate));
    size_t n = 0;
    while (n + 1 < sizeof(candidate) && n + 1 < (size_t)tb.len) {
        uint8_t ch = 0;
        if (!vmem_read8(ctx, const_str_vaddr + n, &ch)) return false;
        if (ch == 0U) break;
        if (ch < 0x20U || ch > 0x7EU) return false; // Must be printable ASCII
        candidate[n++] = (char)ch;
    }
    candidate[n] = '\0';
    if (n == 0U) return false;

    EnvSolution &sol = ctx->solutions[tb.sol_idx];
    sol.solved = true;
    sol.is_int = false;
    str_copy(sol.op_str, sizeof(sol.op_str), "==");
    str_copy(sol.str_val, sizeof(sol.str_val), candidate);

    // Backfill live tainted virtual memory buffer immediately so single-pass streq succeeds!
    for (size_t i = 0; i <= n && i < (size_t)tb.len; ++i) {
        vmem_write8(ctx, tb.vaddr + i, (uint8_t)candidate[i]);
    }
    tb.active = false;

    // 3-Way Consistent ProcFS Auto-Sync: keep /proc/self/cmdline & /proc/self/maps synced with JNI package!
    if (str_contains(sol.key, "currentPackageName") ||
        str_contains(sol.key, "PackageName") ||
        str_contains(sol.key, "packageName")) {
        str_copy(ctx->active_pkg_name, sizeof(ctx->active_pkg_name), sol.str_val);
        JniVfsConfig *vcfg = ensure_vfs_cfg();
        if (vcfg) {
            str_copy(vcfg->last_solved_pkg, sizeof(vcfg->last_solved_pkg), sol.str_val);
        }
    }

    ctx->scratch_a[0] = '\0';
    str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "Auto-solved string constraint: ");
    str_append(ctx->scratch_a, sizeof(ctx->scratch_a), sol.key);
    str_append(ctx->scratch_a, sizeof(ctx->scratch_a), " == \"");
    str_append(ctx->scratch_a, sizeof(ctx->scratch_a), sol.str_val);
    str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "\"");
    record_audit(ctx, "UC-SMT", ctx->scratch_a, COL_MAGENTA, "\x1b[95m");
    return true;
}

// ============================================================================
// Tier 1 & Tier 2: JNI Handle Graph & Fault-Driven Lazy Proxy Helpers
// ============================================================================

uint64_t mint_handle(JniSandboxCtx *ctx, HandleKind kind,
                     const char *cls, const char *member, const char *sig,
                     bool is_static) {
    if (ctx->handle_count + 1U >= MAX_HANDLES) {
        return JNI_HANDLE_BASE + 1ULL;
    }
    const uint32_t idx = ++ctx->handle_count;
    JniHandle &h = ctx->handles[idx];
    mem_zero(&h, sizeof(h));
    h.kind      = kind;
    h.is_static = is_static;
    str_copy(h.class_name, sizeof(h.class_name), cls ? cls : "java/lang/Object");
    str_copy(h.member_name, sizeof(h.member_name), member ? member : "");
    str_copy(h.sig, sizeof(h.sig), sig ? sig : "");
    return JNI_HANDLE_BASE + (uint64_t)idx;
}

JniHandle *lookup_handle(JniSandboxCtx *ctx, uint64_t hval) {
    if (hval <= JNI_HANDLE_BASE) return nullptr;
    const uint64_t idx = hval - JNI_HANDLE_BASE;
    if (idx == 0ULL || idx > ctx->handle_count || idx >= MAX_HANDLES) return nullptr;
    return &ctx->handles[idx];
}

uint64_t mint_concrete_jstring(JniSandboxCtx *ctx, const char *utf) {
    const char  *s   = utf ? utf : "";
    const size_t len = str_len(s);
    const uint64_t buf_vaddr = vheap_alloc(ctx, len + 16U);
    if (buf_vaddr != 0ULL) {
        vmem_write_bytes(ctx, buf_vaddr, s, len + 1U);
    }
    const uint64_t hid = mint_handle(ctx, HANDLE_STRING, "java/lang/String", "", "Ljava/lang/String;", false);
    JniHandle *h = lookup_handle(ctx, hid);
    if (h) {
        h->data_vaddr     = buf_vaddr;
        h->data_len       = (uint32_t)len;
        h->is_tainted_env = false;
    }
    return hid;
}

uint64_t mint_symbolic_jstring(JniSandboxCtx *ctx, const char *env_key) {
    const int sol_idx = find_or_create_env_solution(ctx, env_key, false);
    if (sol_idx >= 0 && ctx->solutions[sol_idx].solved) {
        return mint_concrete_jstring(ctx, ctx->solutions[sol_idx].str_val);
    }
    const uint64_t buf_vaddr = vheap_alloc(ctx, 64U);
    const uint64_t hid = mint_handle(ctx, HANDLE_STRING, "java/lang/String", "", "Ljava/lang/String;", false);
    JniHandle *h = lookup_handle(ctx, hid);
    if (h) {
        h->data_vaddr     = buf_vaddr;
        h->data_len       = 63U;
        h->is_tainted_env = true;
        str_copy(h->env_key, sizeof(h->env_key), env_key);
    }
    return hid;
}

uint64_t mint_byte_array(JniSandboxCtx *ctx, uint32_t len, const uint8_t *init_bytes) {
    const uint32_t safe_len  = (len > 16384U) ? 16384U : len;
    const uint64_t buf_vaddr = vheap_alloc(ctx, (size_t)safe_len + 16U);
    if (buf_vaddr != 0ULL && init_bytes && safe_len > 0U) {
        vmem_write_bytes(ctx, buf_vaddr, init_bytes, safe_len);
    }
    const uint64_t hid = mint_handle(ctx, HANDLE_BYTE_ARRAY, "[B", "", "[B", false);
    JniHandle *h = lookup_handle(ctx, hid);
    if (h) {
        h->data_vaddr = buf_vaddr;
        h->data_len   = safe_len;
    }
    return hid;
}

const char *extract_ret_sig(const char *sig) {
    if (!sig) return "";
    const char *rp = str_last_char(sig, ')');
    return rp ? (rp + 1) : sig;
}

void format_jni_env_key(char *out, size_t cap, const char *cls, const char *member) {
    out[0] = '\0';
    str_append(out, cap, "jni:");
    str_append(out, cap, (cls && cls[0] != '\0') ? cls : "UnknownClass");
    str_append(out, cap, ".");
    str_append(out, cap, (member && member[0] != '\0') ? member : "unknown");
}

// ============================================================================
// Dynamic ELF64 Mapper, PT_DYNAMIC Relocator & Bionic Import Binder
// ============================================================================

uint64_t rebase_dyn_vaddr(const JniSandboxCtx *ctx, uint64_t d_val) {
    if (d_val == 0ULL) return 0ULL;
    if (d_val >= ctx->img_base && d_val < ctx->img_base + ctx->img_size) {
        return d_val;
    }
    return ctx->load_bias + d_val;
}

void record_bionic_import(JniSandboxCtx *ctx, uint32_t sym_idx, uint64_t got_vaddr, uint64_t tramp_vaddr) {
    const char *sname = (sym_idx < ctx->dynsym_count) ? ctx->dynsyms[sym_idx].name : "ext_import";
    for (uint32_t i = 0; i < ctx->import_count; ++i) {
        if (ctx->imports[i].sym_idx == sym_idx && ctx->imports[i].got_vaddr == got_vaddr) {
            return;
        }
    }
    if (ctx->import_count >= MAX_BIONIC_IMPORTS) return;
    BionicImportSlot &imp = ctx->imports[ctx->import_count++];
    imp.sym_idx     = sym_idx;
    imp.got_vaddr   = got_vaddr;
    imp.tramp_vaddr = tramp_vaddr;
    str_copy(imp.name, sizeof(imp.name), sname[0] ? sname : "bionic_unk");
}

void apply_one_reloc(JniSandboxCtx *ctx, uint64_t r_offset, uint64_t r_info, int64_t r_addend, bool has_addend) {
    const uint32_t sym_idx = (uint32_t)(r_info >> 32U);
    const uint32_t r_type  = (uint32_t)(r_info & 0xFFFFFFFFULL);
    const uint64_t target  = rebase_dyn_vaddr(ctx, r_offset);

    int64_t addend = r_addend;
    if (!has_addend) {
        uint64_t implicit_val = 0;
        vmem_read64(ctx, target, &implicit_val);
        addend = (int64_t)implicit_val;
    }

    const bool is_rel =
        (ctx->e_machine == EM_AARCH64_ID && r_type == R_AARCH64_RELATIVE_CODE) ||
        (ctx->e_machine == EM_X86_64_ID  && r_type == R_X86_64_RELATIVE_CODE);

    if (is_rel) {
        const uint64_t val = (uint64_t)((int64_t)ctx->load_bias + addend);
        vmem_write64(ctx, target, val);
        ctx->reloc_applied_count++;
        return;
    }

    const bool is_sym_slot =
        (ctx->e_machine == EM_AARCH64_ID &&
         (r_type == R_AARCH64_JUMP_SLOT_CODE || r_type == R_AARCH64_GLOB_DAT_CODE || r_type == R_AARCH64_ABS64_CODE)) ||
        (ctx->e_machine == EM_X86_64_ID &&
         (r_type == R_X86_64_JUMP_SLOT_CODE || r_type == R_X86_64_GLOB_DAT_CODE || r_type == R_X86_64_64_CODE));

    if (!is_sym_slot) return;

    if (sym_idx != 0U && sym_idx < ctx->dynsym_count && ctx->dynsyms[sym_idx].shndx != 0U) {
        const uint64_t def_vaddr = ctx->load_bias + ctx->dynsyms[sym_idx].value;
        const uint64_t val       = (uint64_t)((int64_t)def_vaddr + addend);
        vmem_write64(ctx, target, val);
        ctx->reloc_applied_count++;
    } else {
        const uint64_t tramp = VTRAP_BIONIC_BASE + (uint64_t)sym_idx * 4ULL;
        vmem_write64(ctx, target, tramp);
        record_bionic_import(ctx, sym_idx, target, tramp);
        ctx->reloc_applied_count++;
    }
}

uint32_t estimate_gnu_hash_sym_count(JniSandboxCtx *ctx, uint64_t gnu_hash_vaddr) {
    uint32_t nbuckets = 0, symoffset = 0, bloom_size = 0, bloom_shift = 0;
    if (!vmem_read32(ctx, gnu_hash_vaddr, &nbuckets) ||
        !vmem_read32(ctx, gnu_hash_vaddr + 4ULL, &symoffset) ||
        !vmem_read32(ctx, gnu_hash_vaddr + 8ULL, &bloom_size) ||
        !vmem_read32(ctx, gnu_hash_vaddr + 12ULL, &bloom_shift)) {
        return 0U;
    }
    if (nbuckets == 0U || nbuckets > 4096U || bloom_size > 4096U) return 0U;

    const uint64_t buckets_v = gnu_hash_vaddr + 16ULL + (uint64_t)bloom_size * 8ULL;
    uint32_t max_sym = 0U;
    for (uint32_t b = 0; b < nbuckets; ++b) {
        uint32_t bval = 0;
        if (!vmem_read32(ctx, buckets_v + (uint64_t)b * 4ULL, &bval)) return 0U;
        if (bval > max_sym) max_sym = bval;
    }
    if (max_sym < symoffset) {
        return symoffset;
    }
    const uint64_t chains_v = buckets_v + (uint64_t)nbuckets * 4ULL;
    uint32_t idx = max_sym;
    for (uint32_t guard = 0; guard < MAX_DYN_SYMS; ++guard) {
        uint32_t cval = 0;
        if (!vmem_read32(ctx, chains_v + (uint64_t)(idx - symoffset) * 4ULL, &cval)) break;
        idx++;
        if ((cval & 1U) != 0U) break;
    }
    return idx;
}

bool map_and_link_elf64_so(JniSandboxCtx *ctx) {
    if (!ctx->raw_elf || ctx->raw_sz < sizeof(Elf64Ehdr)) return false;
    const Elf64Ehdr *eh = reinterpret_cast<const Elf64Ehdr *>(ctx->raw_elf);
    if (eh->e_ident[0] != 0x7FU || eh->e_ident[1] != 'E' ||
        eh->e_ident[2] != 'L'   || eh->e_ident[3] != 'F' ||
        eh->e_ident[4] != 2U) {
        return false;
    }
    if (eh->e_phentsize < sizeof(Elf64Phdr) || eh->e_phnum == 0U) return false;

    ctx->e_machine = eh->e_machine;
    ctx->e_type    = eh->e_type;

    uint64_t min_v = ~0ULL;
    uint64_t max_v = 0ULL;
    uint64_t dyn_off = 0ULL;
    uint64_t dyn_sz  = 0ULL;

    for (uint16_t i = 0; i < eh->e_phnum; ++i) {
        const uint64_t off = eh->e_phoff + (uint64_t)i * (uint64_t)eh->e_phentsize;
        if (off > ctx->raw_sz || ctx->raw_sz - off < sizeof(Elf64Phdr)) break;
        const Elf64Phdr *ph = reinterpret_cast<const Elf64Phdr *>(ctx->raw_elf + off);
        if (ph->p_type == ELF_PT_LOAD && ph->p_memsz > 0ULL) {
            if (ph->p_vaddr < min_v) min_v = ph->p_vaddr;
            if (ph->p_vaddr + ph->p_memsz > max_v) max_v = ph->p_vaddr + ph->p_memsz;
        } else if (ph->p_type == ELF_PT_DYNAMIC) {
            dyn_off = ph->p_offset;
            dyn_sz  = ph->p_filesz;
        }
    }
    if (min_v == ~0ULL || max_v <= min_v) return false;

    if (eh->e_type == ELF_ET_DYN || min_v < VIMG_BASE) {
        ctx->load_bias = VIMG_BASE;
        ctx->img_base  = VIMG_BASE;
        uint64_t span  = (max_v + 0xFFFULL) & ~0xFFFULL;
        if (span < 0x10000ULL) span = 0x10000ULL;
        if (span > VIMG_MAX_SIZE) return false;
        ctx->img_size  = span;
    } else {
        ctx->load_bias = 0ULL;
        ctx->img_base  = min_v & ~0xFFFULL;
        uint64_t span  = ((max_v - ctx->img_base) + 0xFFFULL) & ~0xFFFULL;
        if (span < 0x10000ULL) span = 0x10000ULL;
        if (span > VIMG_MAX_SIZE) return false;
        ctx->img_size  = span;
    }
    ctx->img_vbase = ctx->img_base;
    ctx->img_vend  = ctx->img_base + ctx->img_size;

    ctx->img_ram = static_cast<uint8_t *>(g_api->malloc((size_t)ctx->img_size));
    if (!ctx->img_ram) return false;
    mem_zero(ctx->img_ram, (size_t)ctx->img_size);

    // Map all PT_LOAD segments into writable heap overlay
    for (uint16_t i = 0; i < eh->e_phnum; ++i) {
        const uint64_t off = eh->e_phoff + (uint64_t)i * (uint64_t)eh->e_phentsize;
        if (off > ctx->raw_sz || ctx->raw_sz - off < sizeof(Elf64Phdr)) break;
        const Elf64Phdr *ph = reinterpret_cast<const Elf64Phdr *>(ctx->raw_elf + off);
        if (ph->p_type != ELF_PT_LOAD || ph->p_memsz == 0ULL) continue;

        const uint64_t seg_v = ctx->load_bias + ph->p_vaddr;
        if (seg_v < ctx->img_base || seg_v >= ctx->img_base + ctx->img_size) continue;
        const uint64_t max_copy = (ctx->img_base + ctx->img_size) - seg_v;
        uint64_t copy_len = ph->p_filesz;
        if (copy_len > max_copy) copy_len = max_copy;
        if (ph->p_offset <= ctx->raw_sz) {
            if (copy_len > ctx->raw_sz - ph->p_offset) {
                copy_len = ctx->raw_sz - ph->p_offset;
            }
            mem_copy(ctx->img_ram + (seg_v - ctx->img_base),
                     ctx->raw_elf + ph->p_offset,
                     (size_t)copy_len);
        }
    }

    // Parse PT_DYNAMIC without relying on Elf64_Shdr
    uint64_t dt_strtab   = 0ULL, dt_strsz   = 0ULL;
    uint64_t dt_symtab   = 0ULL, dt_hash    = 0ULL, dt_gnu_hash = 0ULL;
    uint64_t dt_rela     = 0ULL, dt_relasz  = 0ULL;
    uint64_t dt_rel      = 0ULL, dt_relsz   = 0ULL;
    uint64_t dt_jmprel   = 0ULL, dt_pltrelsz= 0ULL, dt_pltrel   = DT_RELA_TAG;
    uint64_t soname_off  = 0ULL;
    bool     has_soname  = false;

    if (dyn_off > 0ULL && dyn_off < ctx->raw_sz && dyn_sz >= sizeof(Elf64Dyn)) {
        const size_t max_entries = (size_t)((ctx->raw_sz - dyn_off) / sizeof(Elf64Dyn));
        const size_t cnt_entries = (size_t)(dyn_sz / sizeof(Elf64Dyn));
        const size_t n_dyn       = (cnt_entries < max_entries) ? cnt_entries : max_entries;
        const Elf64Dyn *dyns     = reinterpret_cast<const Elf64Dyn *>(ctx->raw_elf + dyn_off);

        for (size_t i = 0; i < n_dyn; ++i) {
            const int64_t  tag = dyns[i].d_tag;
            const uint64_t val = dyns[i].d_val;
            if (tag == DT_NULL_TAG) break;
            switch (tag) {
                case DT_STRTAB_TAG:       dt_strtab    = rebase_dyn_vaddr(ctx, val); break;
                case DT_STRSZ_TAG:        dt_strsz     = val; break;
                case DT_SYMTAB_TAG:       dt_symtab    = rebase_dyn_vaddr(ctx, val); break;
                case DT_HASH_TAG:         dt_hash      = rebase_dyn_vaddr(ctx, val); break;
                case DT_GNU_HASH_TAG:     dt_gnu_hash  = rebase_dyn_vaddr(ctx, val); break;
                case DT_RELA_TAG:         dt_rela      = rebase_dyn_vaddr(ctx, val); break;
                case DT_RELASZ_TAG:       dt_relasz    = val; break;
                case DT_REL_TAG:          dt_rel       = rebase_dyn_vaddr(ctx, val); break;
                case DT_RELSZ_TAG:        dt_relsz     = val; break;
                case DT_JMPREL_TAG:       dt_jmprel    = rebase_dyn_vaddr(ctx, val); break;
                case DT_PLTRELSZ_TAG:     dt_pltrelsz  = val; break;
                case DT_PLTREL_TAG:       dt_pltrel    = val; break;
                case DT_INIT_TAG:         ctx->dt_init_vaddr       = rebase_dyn_vaddr(ctx, val); break;
                case DT_INIT_ARRAY_TAG:   ctx->dt_init_array_vaddr = rebase_dyn_vaddr(ctx, val); break;
                case DT_INIT_ARRAYSZ_TAG: ctx->dt_init_array_sz    = val; break;
                case DT_SONAME_TAG:       soname_off = val; has_soname = true; break;
                default: break;
            }
        }
    }

    if (has_soname && dt_strtab != 0ULL) {
        vmem_read_cstr(ctx, dt_strtab + soname_off, ctx->soname, sizeof(ctx->soname));
    }
    if (ctx->soname[0] == '\0' && g_api && g_api->target_name) {
        str_copy(ctx->soname, sizeof(ctx->soname), g_api->target_name());
    }

    // Determine .dynsym count via DT_HASH -> DT_GNU_HASH -> valid SHT_DYNSYM -> STRTAB delta
    uint32_t sym_cnt = 0U;
    if (dt_hash != 0ULL) {
        uint32_t nchain = 0U;
        if (vmem_read32(ctx, dt_hash + 4ULL, &nchain) && nchain <= 4096U) {
            sym_cnt = nchain;
        }
    }
    if (sym_cnt == 0U && dt_gnu_hash != 0ULL) {
        sym_cnt = estimate_gnu_hash_sym_count(ctx, dt_gnu_hash);
    }
    if (sym_cnt == 0U && eh->e_shoff > 0ULL && eh->e_shentsize >= sizeof(Elf64Shdr) && eh->e_shnum < 128U) {
        for (uint16_t s = 0; s < eh->e_shnum; ++s) {
            const uint64_t sh_off = eh->e_shoff + (uint64_t)s * (uint64_t)eh->e_shentsize;
            if (sh_off > ctx->raw_sz || ctx->raw_sz - sh_off < sizeof(Elf64Shdr)) break;
            const Elf64Shdr *sh = reinterpret_cast<const Elf64Shdr *>(ctx->raw_elf + sh_off);
            if (sh->sh_type == ELF_SHT_DYNSYM && sh->sh_entsize == sizeof(Elf64Sym)) {
                sym_cnt = (uint32_t)(sh->sh_size / sizeof(Elf64Sym));
                break;
            }
        }
    }
    if (sym_cnt == 0U && dt_symtab != 0ULL && dt_strtab > dt_symtab) {
        sym_cnt = (uint32_t)((dt_strtab - dt_symtab) / sizeof(Elf64Sym));
    }
    if (sym_cnt > MAX_DYN_SYMS) sym_cnt = MAX_DYN_SYMS;

    if (dt_symtab != 0ULL && sym_cnt > 0U) {
        ctx->dynsym_count = sym_cnt;
        for (uint32_t i = 0; i < sym_cnt; ++i) {
            const uint64_t sv = dt_symtab + (uint64_t)i * sizeof(Elf64Sym);
            Elf64Sym raw_sym;
            mem_zero(&raw_sym, sizeof(raw_sym));
            bool ok = true;
            for (size_t b = 0; b < sizeof(Elf64Sym); ++b) {
                uint8_t byte_val = 0;
                if (!vmem_read8(ctx, sv + b, &byte_val)) { ok = false; break; }
                reinterpret_cast<uint8_t *>(&raw_sym)[b] = byte_val;
            }
            if (!ok) break;
            ctx->dynsyms[i].value = raw_sym.st_value;
            ctx->dynsyms[i].shndx = raw_sym.st_shndx;
            ctx->dynsyms[i].info  = raw_sym.st_info;
            if (dt_strtab != 0ULL && raw_sym.st_name != 0U &&
                (dt_strsz == 0ULL || raw_sym.st_name < dt_strsz)) {
                vmem_read_cstr(ctx, dt_strtab + raw_sym.st_name,
                               ctx->dynsyms[i].name, sizeof(ctx->dynsyms[i].name));
            }
        }
    }

    // Apply DT_RELA
    if (dt_rela != 0ULL && dt_relasz >= sizeof(Elf64Rela)) {
        const uint32_t n = (uint32_t)(dt_relasz / sizeof(Elf64Rela));
        for (uint32_t i = 0; i < n && i < 4096U; ++i) {
            Elf64Rela r;
            mem_zero(&r, sizeof(r));
            const uint64_t rv = dt_rela + (uint64_t)i * sizeof(Elf64Rela);
            for (size_t b = 0; b < sizeof(Elf64Rela); ++b) {
                vmem_read8(ctx, rv + b, reinterpret_cast<uint8_t *>(&r) + b);
            }
            apply_one_reloc(ctx, r.r_offset, r.r_info, r.r_addend, true);
        }
    }

    // Apply DT_REL
    if (dt_rel != 0ULL && dt_relsz >= sizeof(Elf64Rel)) {
        const uint32_t n = (uint32_t)(dt_relsz / sizeof(Elf64Rel));
        for (uint32_t i = 0; i < n && i < 4096U; ++i) {
            Elf64Rel r;
            mem_zero(&r, sizeof(r));
            const uint64_t rv = dt_rel + (uint64_t)i * sizeof(Elf64Rel);
            for (size_t b = 0; b < sizeof(Elf64Rel); ++b) {
                vmem_read8(ctx, rv + b, reinterpret_cast<uint8_t *>(&r) + b);
            }
            apply_one_reloc(ctx, r.r_offset, r.r_info, 0, false);
        }
    }

    // Apply DT_JMPREL (PLT/GOT relocations -> Bionic trampolines)
    if (dt_jmprel != 0ULL && dt_pltrelsz > 0ULL) {
        if (dt_pltrel == DT_REL_TAG) {
            const uint32_t n = (uint32_t)(dt_pltrelsz / sizeof(Elf64Rel));
            for (uint32_t i = 0; i < n && i < 4096U; ++i) {
                Elf64Rel r;
                mem_zero(&r, sizeof(r));
                const uint64_t rv = dt_jmprel + (uint64_t)i * sizeof(Elf64Rel);
                for (size_t b = 0; b < sizeof(Elf64Rel); ++b) {
                    vmem_read8(ctx, rv + b, reinterpret_cast<uint8_t *>(&r) + b);
                }
                apply_one_reloc(ctx, r.r_offset, r.r_info, 0, false);
            }
        } else {
            const uint32_t n = (uint32_t)(dt_pltrelsz / sizeof(Elf64Rela));
            for (uint32_t i = 0; i < n && i < 4096U; ++i) {
                Elf64Rela r;
                mem_zero(&r, sizeof(r));
                const uint64_t rv = dt_jmprel + (uint64_t)i * sizeof(Elf64Rela);
                for (size_t b = 0; b < sizeof(Elf64Rela); ++b) {
                    vmem_read8(ctx, rv + b, reinterpret_cast<uint8_t *>(&r) + b);
                }
                apply_one_reloc(ctx, r.r_offset, r.r_info, r.r_addend, true);
            }
        }
    }

    // Pre-hydrate any jnisnap snapshot patches that fall inside pre-allocated regions
    if (g_snap_store && g_snap_store->count > 0U) {
        for (uint32_t i = 0; i < MAX_SNAP_PATCHES; ++i) {
            SnapPatch &sp = g_snap_store->patches[i];
            if (!sp.used || sp.len == 0U) continue;
            const bool in_fixed =
                (sp.addr >= ctx->img_base && sp.addr < ctx->img_base + ctx->img_size) ||
                (sp.addr >= VHEAP_BASE    && sp.addr < VHEAP_LIMIT) ||
                (sp.addr >= VTLS_BASE     && sp.addr < VTLS_LIMIT)  ||
                (sp.addr >= VJNI_BASE     && sp.addr < VJNI_LIMIT)  ||
                (sp.addr >= VSTACK_BASE   && sp.addr < VSTACK_TOP);
            if (in_fixed) {
                vmem_write_bytes(ctx, sp.addr, sp.data, sp.len);
                sp.hits++;
                ctx->pre_hydrated_patches++;
            }
        }
    }

    JniVfsConfig *vcfg = ensure_vfs_cfg();
    if (vcfg) {
        if (ctx->soname[0] != '\0') {
            str_copy(vcfg->last_soname, sizeof(vcfg->last_soname), path_basename(ctx->soname));
        }
        vcfg->last_img_base = ctx->img_base;
        vcfg->last_img_vend = ctx->img_vend;
    }

    return true;
}

void init_jni_and_tls_tables(JniSandboxCtx *ctx) {
    // Populate Android TPIDR_EL0 TLS block @ 0x60000000 (TID @ +0x08, stack canary @ +0x28)
    vmem_write64(ctx, VTLS_BASE + 0x00ULL, VTLS_BASE);
    vmem_write64(ctx, VTLS_BASE + 0x08ULL, (uint64_t)ctx->vfs_pid);
    vmem_write64(ctx, VTLS_BASE + 0x28ULL, VTLS_CANARY_VAL);

    // Populate JavaVM* @ 0x70000000 -> JNIInvokeInterface vtable @ 0x70000010 (10 slots)
    vmem_write64(ctx, VM_OBJ_ADDR, VM_VTABLE_ADDR);
    for (uint32_t i = 0; i < VM_VTABLE_SLOTS; ++i) {
        vmem_write64(ctx, VM_VTABLE_ADDR + (uint64_t)i * 8ULL,
                     VTRAP_VM_BASE + (uint64_t)i * 4ULL);
    }

    // Populate JNIEnv* @ 0x70000100 -> JNINativeInterface vtable @ 0x70000110 (236 slots)
    vmem_write64(ctx, ENV_OBJ_ADDR, ENV_VTABLE_ADDR);
    for (uint32_t s = 0; s < ENV_VTABLE_SLOTS; ++s) {
        vmem_write64(ctx, ENV_VTABLE_ADDR + (uint64_t)s * 8ULL,
                     VTRAP_ENV_BASE + (uint64_t)s * 4ULL);
    }
}

// ============================================================================
// Trap Dispatchers: JavaVM (10 slots), JNIEnv (236 slots), Bionic libc Imports
// ============================================================================

void set_ret_val(JniSandboxCtx *ctx, uint64_t val, int int_taint_sol_idx = -1) {
    if (ctx->e_machine == EM_AARCH64_ID) {
        ctx->a64.x[0] = val;
        ctx->a64.meta[0].int_sol_idx     = (int16_t)int_taint_sol_idx;
        ctx->a64.meta[0].ldrb_tbuf_idx   = -1;
        ctx->a64.meta[0].ldrb_tbuf_off   = 0U;
        ctx->a64.meta[0].ldrb_const_addr = 0ULL;
        ctx->a64.alg[0].active           = false;
        ctx->a64.alg[0].step_cnt         = 0U;
    } else {
        ctx->x64.r[0] = val; // RAX
    }
}

uint64_t get_abi_arg(const JniSandboxCtx *ctx, unsigned idx) {
    if (ctx->e_machine == EM_AARCH64_ID) {
        return (idx < 8U) ? ctx->a64.x[idx] : 0ULL;
    }
    // x86_64 SysV ABI: RDI(7), RSI(6), RDX(2), RCX(1), R8(8), R9(9)
    static const uint8_t SYSV_REGS[6] = { 7U, 6U, 2U, 1U, 8U, 9U };
    return (idx < 6U) ? ctx->x64.r[SYSV_REGS[idx]] : 0ULL;
}

void handle_javavm_trap(JniSandboxCtx *ctx, uint32_t slot) {
    ctx->jni_call_count++;
    const uint64_t a1 = get_abi_arg(ctx, 1); // void **penv
    const uint64_t a2 = get_abi_arg(ctx, 2); // version / args

    switch (slot) {
        case 4U: // AttachCurrentThread
        case 7U: // AttachCurrentThreadAsDaemon
            if (a1 != 0ULL) vmem_write64(ctx, a1, ENV_OBJ_ADDR);
            ctx->scratch_a[0] = '\0';
            str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "JavaVM::AttachCurrentThread(penv=");
            str_append_u64_hex(ctx->scratch_a, sizeof(ctx->scratch_a), a1);
            str_append(ctx->scratch_a, sizeof(ctx->scratch_a), ") -> JNIEnv*=0x70000100 (JNI_OK)");
            record_audit(ctx, "JAVAVM", ctx->scratch_a, COL_CYAN, "\x1b[96m");
            set_ret_val(ctx, 0ULL);
            return;

        case 6U: // GetEnv(JavaVM *vm, void **penv, jint version)
            if (a1 != 0ULL) vmem_write64(ctx, a1, ENV_OBJ_ADDR);
            ctx->scratch_a[0] = '\0';
            str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "JavaVM::GetEnv(penv=");
            str_append_u64_hex(ctx->scratch_a, sizeof(ctx->scratch_a), a1);
            str_append(ctx->scratch_a, sizeof(ctx->scratch_a), ", ver=");
            str_append_u64_hex(ctx->scratch_a, sizeof(ctx->scratch_a), a2);
            str_append(ctx->scratch_a, sizeof(ctx->scratch_a), ") -> *penv=0x70000100 (JNI_OK)");
            record_audit(ctx, "JAVAVM", ctx->scratch_a, COL_CYAN, "\x1b[96m");
            set_ret_val(ctx, 0ULL);
            return;

        default:
            ctx->scratch_a[0] = '\0';
            str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "JavaVM::slot[");
            str_append_i64(ctx->scratch_a, sizeof(ctx->scratch_a), (int64_t)slot);
            str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "]() -> 0 (JNI_OK)");
            record_audit(ctx, "JAVAVM", ctx->scratch_a, COL_CYAN, "\x1b[96m");
            set_ret_val(ctx, 0ULL);
            return;
    }
}

void dispatch_lazy_method_call(JniSandboxCtx *ctx, uint32_t slot,
                               uint64_t recv_or_cls_h, uint64_t method_h,
                               bool is_static_call, int ret_kind) {
    // ret_kind: 0=Object, 1=Bool, 2=Int/Short/Byte/Char, 3=Long, 4=Void
    ctx->lazy_proxy_count++;
    const JniHandle *mh = lookup_handle(ctx, method_h);
    const JniHandle *ch = lookup_handle(ctx, recv_or_cls_h);

    const char *cls_name = (mh && mh->class_name[0]) ? mh->class_name
                         : ((ch && ch->class_name[0]) ? ch->class_name : "android/app/LazyProxy");
    const char *m_name   = (mh && mh->member_name[0]) ? mh->member_name : "unknownMethod";
    const char *sig      = (mh && mh->sig[0]) ? mh->sig : "()Ljava/lang/Object;";
    const char *ret_sig  = extract_ret_sig(sig);

    format_jni_env_key(ctx->scratch_b, sizeof(ctx->scratch_b), cls_name, m_name);

    if (ret_kind == 4 || ret_sig[0] == 'V') {
        ctx->scratch_a[0] = '\0';
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a),
                   is_static_call ? "CallStaticVoidMethod(" : "CallVoidMethod(");
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), ctx->scratch_b + 4);
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), ") -> void");
        record_audit(ctx, "LAZY-PROXY", ctx->scratch_a, COL_AMBER, "\x1b[93m");
        set_ret_val(ctx, 0ULL);
        return;
    }

    if (ret_kind == 0) {
        uint64_t ret_h = 0ULL;
        if (str_starts_with(ret_sig, "Ljava/lang/String;")) {
            ret_h = mint_symbolic_jstring(ctx, ctx->scratch_b);
        } else if (str_starts_with(ret_sig, "[B")) {
            ret_h = mint_byte_array(ctx, 32U, nullptr);
        } else {
            // Strip leading 'L' and trailing ';' if object class signature
            char proxy_cls[64];
            mem_zero(proxy_cls, sizeof(proxy_cls));
            if (ret_sig[0] == 'L') {
                size_t k = 0;
                for (size_t i = 1; ret_sig[i] != '\0' && ret_sig[i] != ';' && k + 1 < sizeof(proxy_cls); ++i) {
                    proxy_cls[k++] = ret_sig[i];
                }
            } else {
                str_copy(proxy_cls, sizeof(proxy_cls), "java/lang/Object");
            }
            ret_h = mint_handle(ctx, HANDLE_OBJECT_PROXY, proxy_cls, m_name, ret_sig, false);
        }

        ctx->scratch_a[0] = '\0';
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a),
                   is_static_call ? "CallStaticObjectMethod(" : "CallObjectMethod(");
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), ctx->scratch_b + 4);
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), sig);
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), ") -> ");
        str_append_u64_hex(ctx->scratch_a, sizeof(ctx->scratch_a), ret_h);
        record_audit(ctx, "LAZY-PROXY", ctx->scratch_a, COL_AMBER, "\x1b[93m");
        set_ret_val(ctx, ret_h);
        return;
    }

    // Boolean / Integer / Long symbolic return
    const int sol_idx = find_or_create_env_solution(ctx, ctx->scratch_b, true);
    if (sol_idx >= 0 && ctx->solutions[sol_idx].solved) {
        const uint64_t val = (uint64_t)ctx->solutions[sol_idx].int_val;
        ctx->scratch_a[0] = '\0';
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "CallInt/Bool[slot=");
        str_append_i64(ctx->scratch_a, sizeof(ctx->scratch_a), (int64_t)slot);
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "](");
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), ctx->scratch_b + 4);
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), ") -> ");
        str_append_i64(ctx->scratch_a, sizeof(ctx->scratch_a), ctx->solutions[sol_idx].int_val);
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), " [UC-SOLVED]");
        record_audit(ctx, "LAZY-PROXY", ctx->scratch_a, COL_AMBER, "\x1b[93m");
        set_ret_val(ctx, val, -1);
    } else {
        const uint64_t def_val = (ret_kind == 1) ? 1ULL : 0ULL;
        ctx->scratch_a[0] = '\0';
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "CallSymbolicInt[slot=");
        str_append_i64(ctx->scratch_a, sizeof(ctx->scratch_a), (int64_t)slot);
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "](");
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), ctx->scratch_b + 4);
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), ") -> sym_int(taint)");
        record_audit(ctx, "LAZY-PROXY", ctx->scratch_a, COL_AMBER, "\x1b[93m");
        set_ret_val(ctx, def_val, sol_idx);
    }
}

void dispatch_lazy_field_get(JniSandboxCtx *ctx, uint32_t slot,
                             uint64_t obj_or_cls_h, uint64_t field_h,
                             bool is_static_field, bool force_object) {
    ctx->lazy_proxy_count++;
    const JniHandle *fh = lookup_handle(ctx, field_h);
    const JniHandle *ch = lookup_handle(ctx, obj_or_cls_h);

    const char *cls_name = (fh && fh->class_name[0]) ? fh->class_name
                         : ((ch && ch->class_name[0]) ? ch->class_name : "android/os/Build");
    const char *f_name   = (fh && fh->member_name[0]) ? fh->member_name : "UNKNOWN_FIELD";
    const char *sig      = (fh && fh->sig[0]) ? fh->sig : "I";

    format_jni_env_key(ctx->scratch_b, sizeof(ctx->scratch_b), cls_name, f_name);

    if (force_object || sig[0] == 'L' || sig[0] == '[') {
        uint64_t ret_h = 0ULL;
        if (str_starts_with(sig, "Ljava/lang/String;")) {
            ret_h = mint_symbolic_jstring(ctx, ctx->scratch_b);
        } else if (str_starts_with(sig, "[B")) {
            ret_h = mint_byte_array(ctx, 32U, nullptr);
        } else {
            ret_h = mint_handle(ctx, HANDLE_OBJECT_PROXY, cls_name, f_name, sig, is_static_field);
        }
        ctx->scratch_a[0] = '\0';
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a),
                   is_static_field ? "GetStaticObjectField(" : "GetObjectField(");
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), ctx->scratch_b + 4);
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), ") -> ");
        str_append_u64_hex(ctx->scratch_a, sizeof(ctx->scratch_a), ret_h);
        record_audit(ctx, "LAZY-PROXY", ctx->scratch_a, COL_AMBER, "\x1b[93m");
        set_ret_val(ctx, ret_h);
        return;
    }

    // Primitive / Integer / Long field -> check UC-SMT solved store or mint symbolic integer taint!
    const int sol_idx = find_or_create_env_solution(ctx, ctx->scratch_b, true);
    if (sol_idx >= 0 && ctx->solutions[sol_idx].solved) {
        const uint64_t val = (uint64_t)ctx->solutions[sol_idx].int_val;
        ctx->scratch_a[0] = '\0';
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a),
                   is_static_field ? "GetStaticIntField(" : "GetIntField(");
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), ctx->scratch_b + 4);
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), ") -> ");
        str_append_i64(ctx->scratch_a, sizeof(ctx->scratch_a), ctx->solutions[sol_idx].int_val);
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), " [UC-SOLVED]");
        record_audit(ctx, "JNI-CALL", ctx->scratch_a, COL_CYAN, "\x1b[96m");
        set_ret_val(ctx, val, -1);
    } else {
        ctx->scratch_a[0] = '\0';
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a),
                   is_static_field ? "GetStaticIntField[slot=" : "GetIntField[slot=");
        str_append_i64(ctx->scratch_a, sizeof(ctx->scratch_a), (int64_t)slot);
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "](");
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), ctx->scratch_b + 4);
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), ") -> sym_int(taint)");
        record_audit(ctx, "LAZY-PROXY", ctx->scratch_a, COL_AMBER, "\x1b[93m");
        set_ret_val(ctx, 0ULL, sol_idx);
    }
}

int classify_method_slot_ret(uint32_t offset_from_base) {
    // 30-slot block: 10 return types x 3 call styles (plain, V, A)
    const uint32_t grp = offset_from_base / 3U;
    if (grp == 0U) return 0; // Object
    if (grp == 1U) return 1; // Boolean
    if (grp >= 2U && grp <= 5U) return 2; // Byte, Char, Short, Int
    if (grp == 6U) return 3; // Long
    if (grp == 9U) return 4; // Void
    return 2; // Float/Double fallback -> integer 0 in integer-only ABI
}

void handle_jnienv_trap(JniSandboxCtx *ctx, uint32_t slot) {
    ctx->jni_call_count++;
    const uint64_t a1 = get_abi_arg(ctx, 1);
    const uint64_t a2 = get_abi_arg(ctx, 2);
    const uint64_t a3 = get_abi_arg(ctx, 3);
    const uint64_t a4 = get_abi_arg(ctx, 4);

    // 1. Version & Class Lookup
    if (slot == 4U) { // GetVersion
        record_audit(ctx, "JNI-CALL", "GetVersion() -> 0x00010006 (JNI_VERSION_1_6)", COL_CYAN, "\x1b[96m");
        set_ret_val(ctx, JNI_VERSION_1_6_ID);
        return;
    }
    if (slot == 5U || slot == 6U) { // DefineClass / FindClass(env, name)
        char cls_name[64];
        vmem_read_cstr(ctx, (slot == 6U) ? a1 : a1, cls_name, sizeof(cls_name));
        const uint64_t h = mint_handle(ctx, HANDLE_CLASS, cls_name, "", "", true);
        ctx->scratch_a[0] = '\0';
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "FindClass(\"");
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), cls_name);
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "\") -> ");
        str_append_u64_hex(ctx->scratch_a, sizeof(ctx->scratch_a), h);
        record_audit(ctx, "JNI-CALL", ctx->scratch_a, COL_CYAN, "\x1b[96m");
        set_ret_val(ctx, h);
        return;
    }
    if (slot == 10U) { // GetSuperclass
        const uint64_t h = mint_handle(ctx, HANDLE_CLASS, "java/lang/Object", "", "", true);
        set_ret_val(ctx, h);
        return;
    }
    if (slot == 11U || slot == 32U) { // IsAssignableFrom / IsInstanceOf
        set_ret_val(ctx, 1ULL);
        return;
    }
    if (slot >= 13U && slot <= 17U) { // Throw/ExceptionOccurred/Describe/Clear
        set_ret_val(ctx, 0ULL);
        return;
    }
    if (slot == 19U || slot == 22U || slot == 23U || slot == 26U || slot == 227U || slot == 228U) {
        // PushLocalFrame / DeleteGlobalRef / DeleteLocalRef / EnsureLocalCapacity / ExceptionCheck -> 0
        set_ret_val(ctx, 0ULL);
        return;
    }
    if (slot == 20U || slot == 21U || slot == 25U || slot == 226U) {
        // PopLocalFrame / NewGlobalRef / NewLocalRef / NewWeakGlobalRef -> pass-through handle
        set_ret_val(ctx, a1);
        return;
    }
    if (slot == 24U) { // IsSameObject
        set_ret_val(ctx, (a1 == a2) ? 1ULL : 0ULL);
        return;
    }
    if (slot >= 27U && slot <= 30U) { // AllocObject / NewObject{,V,A}
        const JniHandle *ch = lookup_handle(ctx, a1);
        const char *cname = (ch && ch->class_name[0]) ? ch->class_name : "java/lang/Object";
        const uint64_t h = mint_handle(ctx, HANDLE_OBJECT_PROXY, cname, "<init>", "", false);
        ctx->scratch_a[0] = '\0';
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "NewObject(");
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), cname);
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), ") -> ");
        str_append_u64_hex(ctx->scratch_a, sizeof(ctx->scratch_a), h);
        record_audit(ctx, "LAZY-PROXY", ctx->scratch_a, COL_AMBER, "\x1b[93m");
        set_ret_val(ctx, h);
        return;
    }
    if (slot == 31U) { // GetObjectClass(env, obj)
        const JniHandle *oh = lookup_handle(ctx, a1);
        const char *cname = (oh && oh->class_name[0]) ? oh->class_name : "java/lang/Object";
        const uint64_t h = mint_handle(ctx, HANDLE_CLASS, cname, "", "", true);
        ctx->scratch_a[0] = '\0';
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "GetObjectClass(");
        str_append_u64_hex(ctx->scratch_a, sizeof(ctx->scratch_a), a1);
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), ") -> ");
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), cname);
        record_audit(ctx, "JNI-CALL", ctx->scratch_a, COL_CYAN, "\x1b[96m");
        set_ret_val(ctx, h);
        return;
    }

    // 2. Method & Field IDs + Instance / Nonvirtual / Static Invocations
    if (slot == 33U || slot == 113U) { // GetMethodID (33) / GetStaticMethodID (113)
        const bool is_st = (slot == 113U);
        const JniHandle *ch = lookup_handle(ctx, a1);
        const char *cname = (ch && ch->class_name[0]) ? ch->class_name : "java/lang/Object";
        char mname[48], msig[64];
        vmem_read_cstr(ctx, a2, mname, sizeof(mname));
        vmem_read_cstr(ctx, a3, msig, sizeof(msig));
        const uint64_t h = mint_handle(ctx, HANDLE_METHOD, cname, mname, msig, is_st);

        ctx->scratch_a[0] = '\0';
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a),
                   is_st ? "GetStaticMethodID(" : "GetMethodID(");
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), cname);
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), ".");
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), mname);
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), msig);
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), ") -> ");
        str_append_u64_hex(ctx->scratch_a, sizeof(ctx->scratch_a), h);
        record_audit(ctx, "JNI-CALL", ctx->scratch_a, COL_CYAN, "\x1b[96m");
        set_ret_val(ctx, h);
        return;
    }

    if (slot >= 34U && slot <= 63U) { // Call<Type>Method{,V,A}(env, obj, methodID, ...)
        dispatch_lazy_method_call(ctx, slot, a1, a2, false, classify_method_slot_ret(slot - 34U));
        return;
    }
    if (slot >= 64U && slot <= 93U) { // CallNonvirtual<Type>Method{,V,A}(env, obj, clazz, methodID, ...)
        dispatch_lazy_method_call(ctx, slot, a1, a3, false, classify_method_slot_ret(slot - 64U));
        return;
    }
    if (slot == 94U || slot == 144U) { // GetFieldID (94) / GetStaticFieldID (144)
        const bool is_st = (slot == 144U);
        const JniHandle *ch = lookup_handle(ctx, a1);
        const char *cname = (ch && ch->class_name[0]) ? ch->class_name : "java/lang/Object";
        char fname[48], fsig[64];
        vmem_read_cstr(ctx, a2, fname, sizeof(fname));
        vmem_read_cstr(ctx, a3, fsig, sizeof(fsig));
        const uint64_t h = mint_handle(ctx, HANDLE_FIELD, cname, fname, fsig, is_st);

        ctx->scratch_a[0] = '\0';
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a),
                   is_st ? "GetStaticFieldID(" : "GetFieldID(");
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), cname);
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), ".");
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), fname);
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), ":");
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), fsig);
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), ") -> ");
        str_append_u64_hex(ctx->scratch_a, sizeof(ctx->scratch_a), h);
        record_audit(ctx, "JNI-CALL", ctx->scratch_a, COL_CYAN, "\x1b[96m");
        set_ret_val(ctx, h);
        return;
    }
    if (slot >= 95U && slot <= 103U) { // Get<Type>Field(env, obj, fieldID)
        dispatch_lazy_field_get(ctx, slot, a1, a2, false, slot == 95U);
        return;
    }
    if (slot >= 104U && slot <= 112U) { // Set<Type>Field
        set_ret_val(ctx, 0ULL);
        return;
    }
    if (slot >= 114U && slot <= 143U) { // CallStatic<Type>Method{,V,A}(env, clazz, methodID, ...)
        dispatch_lazy_method_call(ctx, slot, a1, a2, true, classify_method_slot_ret(slot - 114U));
        return;
    }
    if (slot >= 145U && slot <= 155U) {
        // GetStaticObjectField (145), NDK GetStatic<Prim>Field (146..153),
        // plus explicit slots 154 (GetStaticIntField) & 155 (GetStaticLongField)
        const JniHandle *fh = lookup_handle(ctx, a2);
        if ((slot == 154U || slot == 155U) && fh && (fh->sig[0] == 'L' || fh->sig[0] == '[') && a3 != 0ULL) {
            // SetStaticObjectField(env, clazz, fieldID, value) fallback if 4th arg is object
            set_ret_val(ctx, 0ULL);
            return;
        }
        dispatch_lazy_field_get(ctx, slot, a1, a2, true, slot == 145U);
        return;
    }
    if (slot >= 156U && slot <= 162U) { // SetStatic<Prim>Field
        set_ret_val(ctx, 0ULL);
        return;
    }

    // 3. String Operations (UTF-8 & UTF-16)
    if (slot == 163U || slot == 167U) { // NewString / NewStringUTF(env, const char *utf)
        char str_buf[128];
        vmem_read_cstr(ctx, a1, str_buf, sizeof(str_buf));
        const uint64_t h = mint_concrete_jstring(ctx, str_buf);

        ctx->scratch_a[0] = '\0';
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "NewStringUTF(\"");
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), str_buf);
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "\") -> ");
        str_append_u64_hex(ctx->scratch_a, sizeof(ctx->scratch_a), h);
        record_audit(ctx, "JNI-CALL", ctx->scratch_a, COL_GREEN, "\x1b[92m");
        set_ret_val(ctx, h);
        return;
    }
    if (slot == 164U || slot == 168U) { // GetStringLength / GetStringUTFLength(env, jstring)
        const JniHandle *sh = lookup_handle(ctx, a1);
        uint32_t slen = 0U;
        if (sh && sh->data_vaddr != 0ULL) {
            char tmp[128];
            slen = (uint32_t)vmem_read_cstr(ctx, sh->data_vaddr, tmp, sizeof(tmp));
        }
        set_ret_val(ctx, (uint64_t)slen);
        return;
    }
    if (slot == 165U || slot == 169U || slot == 224U) { // GetStringUTFChars(env, jstring, jboolean *isCopy)
        if (a2 != 0ULL && slot != 224U) {
            vmem_write8(ctx, a2, 0U); // *isCopy = JNI_FALSE
        }
        JniHandle *sh = lookup_handle(ctx, a1);
        if (!sh) {
            // Synthesize empty string buffer rather than returning NULL
            const uint64_t empty_h = mint_concrete_jstring(ctx, "");
            sh = lookup_handle(ctx, empty_h);
        }
        if (sh && sh->is_tainted_env) {
            const int sol_idx = find_or_create_env_solution(ctx, sh->env_key, false);
            if (sol_idx >= 0 && ctx->solutions[sol_idx].solved) {
                const char *sv = ctx->solutions[sol_idx].str_val;
                vmem_write_bytes(ctx, sh->data_vaddr, sv, str_len(sv) + 1U);
                sh->is_tainted_env = false;
            } else {
                register_tainted_buffer(ctx, sh->data_vaddr, 64U, sh->env_key);
            }
        }
        const uint64_t ptr = sh ? sh->data_vaddr : 0ULL;
        char preview[48];
        vmem_read_cstr(ctx, ptr, preview, sizeof(preview));

        ctx->scratch_a[0] = '\0';
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "GetStringUTFChars(");
        str_append_u64_hex(ctx->scratch_a, sizeof(ctx->scratch_a), a1);
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), ") -> ");
        str_append_u64_hex(ctx->scratch_a, sizeof(ctx->scratch_a), ptr);
        if (sh && sh->is_tainted_env) {
            str_append(ctx->scratch_a, sizeof(ctx->scratch_a), " [SYM:");
            str_append(ctx->scratch_a, sizeof(ctx->scratch_a), sh->env_key);
            str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "]");
        } else {
            str_append(ctx->scratch_a, sizeof(ctx->scratch_a), " (\"");
            str_append(ctx->scratch_a, sizeof(ctx->scratch_a), preview);
            str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "\")");
        }
        record_audit(ctx, "JNI-CALL", ctx->scratch_a, COL_CYAN, "\x1b[96m");
        set_ret_val(ctx, ptr);
        return;
    }
    if (slot == 166U || slot == 170U || slot == 225U) { // ReleaseStringUTFChars
        set_ret_val(ctx, 0ULL);
        return;
    }

    // 4. Array Operations (GetArrayLength, NewByteArray, Get/ReleaseByteArrayElements, Region)
    if (slot == 171U) { // GetArrayLength(env, jarray)
        const JniHandle *ah = lookup_handle(ctx, a1);
        set_ret_val(ctx, ah ? (uint64_t)ah->data_len : 0ULL);
        return;
    }
    if (slot == 172U) { // NewObjectArray(env, len, elemClass, initElem)
        const uint64_t h = mint_byte_array(ctx, (uint32_t)(a1 * 8ULL), nullptr);
        JniHandle *ah = lookup_handle(ctx, h);
        if (ah) ah->data_len = (uint32_t)a1;
        set_ret_val(ctx, h);
        return;
    }
    if (slot == 173U) { // GetObjectArrayElement(env, array, index)
        const uint64_t h = mint_handle(ctx, HANDLE_OBJECT_PROXY, "java/lang/Object", "elem", "", false);
        set_ret_val(ctx, h);
        return;
    }
    if (slot == 174U) { // SetObjectArrayElement
        set_ret_val(ctx, 0ULL);
        return;
    }
    if (slot >= 175U && slot <= 182U) { // New<Prim>Array (176 = NewByteArray)
        const uint32_t count = (uint32_t)(a1 & 0xFFFFULL);
        const uint32_t scale = (slot == 175U || slot == 176U) ? 1U
                             : ((slot == 177U || slot == 178U) ? 2U
                             : ((slot == 179U || slot == 181U) ? 4U : 8U));
        const uint64_t h = mint_byte_array(ctx, count * scale, nullptr);
        JniHandle *ah = lookup_handle(ctx, h);
        if (ah) ah->data_len = count;
        ctx->scratch_a[0] = '\0';
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "NewByteArray(len=");
        str_append_i64(ctx->scratch_a, sizeof(ctx->scratch_a), (int64_t)count);
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), ") -> ");
        str_append_u64_hex(ctx->scratch_a, sizeof(ctx->scratch_a), h);
        record_audit(ctx, "JNI-CALL", ctx->scratch_a, COL_CYAN, "\x1b[96m");
        set_ret_val(ctx, h);
        return;
    }
    if ((slot >= 183U && slot <= 190U) || slot == 222U) { // GetByteArrayElements (184) / Critical (222)
        if (a2 != 0ULL) vmem_write8(ctx, a2, 0U);
        const JniHandle *ah = lookup_handle(ctx, a1);
        const uint64_t ptr = (ah && ah->data_vaddr != 0ULL) ? ah->data_vaddr : vheap_alloc(ctx, 64U);
        set_ret_val(ctx, ptr);
        return;
    }
    if ((slot >= 191U && slot <= 198U) || slot == 223U) { // ReleaseByteArrayElements (192)
        set_ret_val(ctx, 0ULL);
        return;
    }
    if (slot >= 199U && slot <= 206U) { // GetByteArrayRegion(env, arr, start, len, buf) (200)
        const JniHandle *ah = lookup_handle(ctx, a1);
        const uint32_t start = (uint32_t)a2;
        const uint32_t len   = (uint32_t)a3;
        if (ah && ah->data_vaddr != 0ULL && a4 != 0ULL) {
            for (uint32_t i = 0; i < len && (start + i) < ah->data_len; ++i) {
                uint8_t b = 0;
                if (vmem_read8(ctx, ah->data_vaddr + start + i, &b)) {
                    vmem_write8(ctx, a4 + i, b);
                }
            }
        }
        set_ret_val(ctx, 0ULL);
        return;
    }
    if (slot >= 207U && slot <= 214U) { // SetByteArrayRegion(env, arr, start, len, buf) (208)
        const JniHandle *ah = lookup_handle(ctx, a1);
        const uint32_t start = (uint32_t)a2;
        const uint32_t len   = (uint32_t)a3;
        if (ah && ah->data_vaddr != 0ULL && a4 != 0ULL) {
            for (uint32_t i = 0; i < len && (start + i) < ah->data_len; ++i) {
                uint8_t b = 0;
                if (vmem_read8(ctx, a4 + i, &b)) {
                    vmem_write8(ctx, ah->data_vaddr + start + i, b);
                }
            }
        }
        set_ret_val(ctx, 0ULL);
        return;
    }

    // 5. Slot 215: RegisterNatives(env, jclass clazz, const JNINativeMethod *methods, jint nMethods)
    if (slot == 215U) {
        const JniHandle *ch = lookup_handle(ctx, a1);
        const char *cname = (ch && ch->class_name[0]) ? ch->class_name : "UnknownJniClass";
        const uint32_t n_methods = (uint32_t)(a3 & 0xFFULL);

        for (uint32_t i = 0; i < n_methods && ctx->reg_native_count < MAX_REG_NATIVES; ++i) {
            const uint64_t entry_v = a2 + (uint64_t)i * 24ULL;
            uint64_t name_ptr = 0ULL, sig_ptr = 0ULL, fn_ptr = 0ULL;
            if (!vmem_read64(ctx, entry_v, &name_ptr) ||
                !vmem_read64(ctx, entry_v + 8ULL, &sig_ptr) ||
                !vmem_read64(ctx, entry_v + 16ULL, &fn_ptr)) {
                break;
            }
            RegisteredNative &rn = ctx->reg_natives[ctx->reg_native_count++];
            str_copy(rn.class_name, sizeof(rn.class_name), cname);
            vmem_read_cstr(ctx, name_ptr, rn.method_name, sizeof(rn.method_name));
            vmem_read_cstr(ctx, sig_ptr, rn.sig, sizeof(rn.sig));
            rn.fn_vaddr = fn_ptr;

            ctx->scratch_a[0] = '\0';
            str_append(ctx->scratch_a, sizeof(ctx->scratch_a), cname);
            str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "::");
            str_append(ctx->scratch_a, sizeof(ctx->scratch_a), rn.method_name);
            str_append(ctx->scratch_a, sizeof(ctx->scratch_a), rn.sig);
            str_append(ctx->scratch_a, sizeof(ctx->scratch_a), " -> fn=");
            str_append_u64_hex(ctx->scratch_a, sizeof(ctx->scratch_a), rn.fn_vaddr);
            record_audit(ctx, "REGISTER-NATIVES", ctx->scratch_a, COL_GREEN, "\x1b[92m");
        }
        set_ret_val(ctx, 0ULL); // JNI_OK
        return;
    }

    if (slot == 219U) { // GetJavaVM(env, JavaVM **vm)
        if (a1 != 0ULL) vmem_write64(ctx, a1, VM_OBJ_ADDR);
        record_audit(ctx, "JNI-CALL", "GetJavaVM() -> 0x70000000 (JNI_OK)", COL_CYAN, "\x1b[96m");
        set_ret_val(ctx, 0ULL);
        return;
    }

    if (slot == 232U) { // GetObjectRefType
        set_ret_val(ctx, 1ULL); // JNILocalRefType
        return;
    }

    // Generic Fault-Driven Lazy Proxy fallback for any remaining JNI slot (0..235)
    ctx->lazy_proxy_count++;
    const uint64_t proxy_h = mint_handle(ctx, HANDLE_OBJECT_PROXY, "android/jni/LazySlotProxy", "slot", "", false);
    ctx->scratch_a[0] = '\0';
    str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "JNIEnv::slot[");
    str_append_i64(ctx->scratch_a, sizeof(ctx->scratch_a), (int64_t)slot);
    str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "]() -> proxy=");
    str_append_u64_hex(ctx->scratch_a, sizeof(ctx->scratch_a), proxy_h);
    record_audit(ctx, "LAZY-PROXY", ctx->scratch_a, COL_AMBER, "\x1b[93m");
    set_ret_val(ctx, proxy_h);
}

void handle_bionic_import_trap(JniSandboxCtx *ctx, uint32_t sym_idx) {
    ctx->bionic_call_count++;
    const char *sname = (sym_idx < ctx->dynsym_count && ctx->dynsyms[sym_idx].name[0])
                        ? ctx->dynsyms[sym_idx].name
                        : "bionic_unknown";
    const uint64_t a0 = get_abi_arg(ctx, 0);
    const uint64_t a1 = get_abi_arg(ctx, 1);
    const uint64_t a2 = get_abi_arg(ctx, 2);

    // 1. __system_property_get(const char *name, char *value)
    if (str_eq(sname, "__system_property_get")) {
        char prop_name[64];
        vmem_read_cstr(ctx, a0, prop_name, sizeof(prop_name));

        char prop_key[88];
        prop_key[0] = '\0';
        str_append(prop_key, sizeof(prop_key), "prop:");
        str_append(prop_key, sizeof(prop_key), prop_name);

        const int sol_idx = find_or_create_env_solution(ctx, prop_key, false);
        if (sol_idx >= 0 && ctx->solutions[sol_idx].solved) {
            const char  *sv  = ctx->solutions[sol_idx].str_val;
            const size_t len = str_len(sv);
            if (a1 != 0ULL) {
                vmem_write_bytes(ctx, a1, sv, len + 1U);
            }
            ctx->scratch_a[0] = '\0';
            str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "__system_property_get(\"");
            str_append(ctx->scratch_a, sizeof(ctx->scratch_a), prop_name);
            str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "\") -> \"");
            str_append(ctx->scratch_a, sizeof(ctx->scratch_a), sv);
            str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "\" [UC-SOLVED]");
            record_audit(ctx, "BIONIC", ctx->scratch_a, COL_AMBER, "\x1b[93m");
            set_ret_val(ctx, (uint64_t)len);
            return;
        }

        // Unsolved property -> clear 64-byte buffer & attach UC-SymExec taint tag!
        if (a1 != 0ULL) {
            for (uint32_t i = 0; i < 64U; ++i) vmem_write8(ctx, a1 + i, 0U);
            register_tainted_buffer(ctx, a1, 64U, prop_key);
        }
        ctx->scratch_a[0] = '\0';
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "__system_property_get(\"");
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), prop_name);
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "\", buf=");
        str_append_u64_hex(ctx->scratch_a, sizeof(ctx->scratch_a), a1);
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), ") -> [SYM:");
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), prop_key);
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "]");
        record_audit(ctx, "BIONIC", ctx->scratch_a, COL_AMBER, "\x1b[93m");
        set_ret_val(ctx, 1ULL);
        return;
    }

    // 2. Bionic Heap Allocators: malloc / calloc / realloc / free
    if (str_eq(sname, "malloc")) {
        const uint64_t p = vheap_alloc(ctx, (size_t)(a0 & 0xFFFFULL));
        set_ret_val(ctx, p);
        return;
    }
    if (str_eq(sname, "calloc")) {
        const uint64_t p = vheap_alloc(ctx, (size_t)((a0 * a1) & 0xFFFFULL));
        set_ret_val(ctx, p);
        return;
    }
    if (str_eq(sname, "realloc")) {
        const size_t nsz = (size_t)(a1 & 0xFFFFULL);
        const uint64_t p = vheap_alloc(ctx, nsz);
        if (a0 != 0ULL && p != 0ULL) {
            for (size_t i = 0; i < nsz; ++i) {
                uint8_t b = 0;
                if (!vmem_read8(ctx, a0 + i, &b)) break;
                vmem_write8(ctx, p + i, b);
            }
        }
        set_ret_val(ctx, p);
        return;
    }
    if (str_eq(sname, "free") || str_eq(sname, "__cxa_atexit") || str_eq(sname, "__cxa_finalize")) {
        set_ret_val(ctx, 0ULL);
        return;
    }

    // 3. Bionic String & Memory Primitives (with UC-SymExec string solving on strcmp/strncmp!)
    if (str_eq(sname, "strlen")) {
        char buf[256];
        const size_t n = vmem_read_cstr(ctx, a0, buf, sizeof(buf));
        set_ret_val(ctx, (uint64_t)n);
        return;
    }
    if (str_eq(sname, "strcmp") || str_eq(sname, "strncmp")) {
        const int tb0 = find_tainted_buffer_at(ctx, a0);
        const int tb1 = find_tainted_buffer_at(ctx, a1);
        if (tb0 >= 0 && tb1 < 0 && uc_solve_string_from_const_addr(ctx, tb0, a1)) {
            set_ret_val(ctx, 0ULL);
            return;
        }
        if (tb1 >= 0 && tb0 < 0 && uc_solve_string_from_const_addr(ctx, tb1, a0)) {
            set_ret_val(ctx, 0ULL);
            return;
        }
        const size_t limit = str_eq(sname, "strncmp") ? (size_t)(a2 & 0xFFFULL) : 256U;
        int diff = 0;
        for (size_t i = 0; i < limit; ++i) {
            uint8_t c0 = 0, c1 = 0;
            vmem_read8(ctx, a0 + i, &c0);
            vmem_read8(ctx, a1 + i, &c1);
            if (c0 != c1) { diff = (int)c0 - (int)c1; break; }
            if (c0 == 0U) break;
        }
        set_ret_val(ctx, (uint64_t)(int64_t)diff);
        return;
    }
    if (str_eq(sname, "memcpy") || str_eq(sname, "memmove")) {
        const size_t n = (size_t)(a2 & 0xFFFFULL);
        if (a0 <= a1) {
            for (size_t i = 0; i < n; ++i) {
                uint8_t b = 0;
                if (vmem_read8(ctx, a1 + i, &b)) vmem_write8(ctx, a0 + i, b);
            }
        } else {
            for (size_t i = n; i > 0; --i) {
                uint8_t b = 0;
                if (vmem_read8(ctx, a1 + i - 1U, &b)) vmem_write8(ctx, a0 + i - 1U, b);
            }
        }
        set_ret_val(ctx, a0);
        return;
    }
    if (str_eq(sname, "memset")) {
        const size_t  n   = (size_t)(a2 & 0xFFFFULL);
        const uint8_t val = (uint8_t)(a1 & 0xFFULL);
        for (size_t i = 0; i < n; ++i) vmem_write8(ctx, a0 + i, val);
        set_ret_val(ctx, a0);
        return;
    }
    if (str_eq(sname, "memcmp")) {
        const size_t n = (size_t)(a2 & 0xFFFFULL);
        int diff = 0;
        for (size_t i = 0; i < n; ++i) {
            uint8_t c0 = 0, c1 = 0;
            vmem_read8(ctx, a0 + i, &c0);
            vmem_read8(ctx, a1 + i, &c1);
            if (c0 != c1) { diff = (int)c0 - (int)c1; break; }
        }
        set_ret_val(ctx, (uint64_t)(int64_t)diff);
        return;
    }
    if (str_eq(sname, "strcpy") || str_eq(sname, "strncpy")) {
        const size_t max_n = str_eq(sname, "strncpy") ? (size_t)(a2 & 0xFFFFULL) : 256U;
        size_t i = 0;
        for (; i < max_n; ++i) {
            uint8_t b = 0;
            vmem_read8(ctx, a1 + i, &b);
            vmem_write8(ctx, a0 + i, b);
            if (b == 0U) break;
        }
        set_ret_val(ctx, a0);
        return;
    }
    if (str_eq(sname, "snprintf") || str_eq(sname, "sprintf")) {
        const bool has_cap = str_eq(sname, "snprintf");
        const uint64_t dst = a0;
        const size_t   cap = has_cap ? (size_t)(a1 & 0xFFFULL) : 256U;
        const uint64_t fmt = has_cap ? a2 : a1;
        char fbuf[128];
        const size_t flen = vmem_read_cstr(ctx, fmt, fbuf, sizeof(fbuf));
        const size_t wlen = (cap > 0U && flen >= cap) ? (cap - 1U) : flen;
        if (cap > 0U && dst != 0ULL) {
            vmem_write_bytes(ctx, dst, fbuf, wlen);
            vmem_write8(ctx, dst + wlen, 0U);
        }
        set_ret_val(ctx, (uint64_t)wlen);
        return;
    }
    if (str_eq(sname, "__android_log_print") || str_eq(sname, "__android_log_write")) {
        char tag[32], msg[80];
        vmem_read_cstr(ctx, a1, tag, sizeof(tag));
        vmem_read_cstr(ctx, a2, msg, sizeof(msg));
        ctx->scratch_a[0] = '\0';
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "logcat[");
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), tag);
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "]: ");
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), msg);
        record_audit(ctx, "BIONIC", ctx->scratch_a, COL_AMBER, "\x1b[93m");
        set_ret_val(ctx, 0ULL);
        return;
    }
    if (str_eq(sname, "clock_gettime") || str_eq(sname, "gettimeofday")) {
        const uint64_t tp = str_eq(sname, "clock_gettime") ? a1 : a0;
        if (tp != 0ULL) {
            vmem_write64(ctx, tp, 1735300000ULL);
            vmem_write64(ctx, tp + 8ULL, ctx->virtual_nsec);
        }
        ctx->virtual_nsec += 160ULL;
        set_ret_val(ctx, 0ULL);
        return;
    }
    if (str_eq(sname, "getpid") || str_eq(sname, "gettid")) {
        set_ret_val(ctx, (uint64_t)ctx->vfs_pid);
        return;
    }
    if (str_eq(sname, "getuid") || str_eq(sname, "geteuid")) {
        set_ret_val(ctx, (uint64_t)ctx->vfs_uid);
        return;
    }

    ctx->scratch_a[0] = '\0';
    str_append(ctx->scratch_a, sizeof(ctx->scratch_a), sname);
    str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "(");
    str_append_u64_hex(ctx->scratch_a, sizeof(ctx->scratch_a), a0);
    str_append(ctx->scratch_a, sizeof(ctx->scratch_a), ") -> 0 [bionic-shim]");
    record_audit(ctx, "BIONIC", ctx->scratch_a, COL_AMBER, "\x1b[93m");
    set_ret_val(ctx, 0ULL);
}

// ============================================================================
// ARM64 (AArch64 A64) CPU Engine + Instruction-Level UC-SymExec & Alg-Solver
// ============================================================================

void a64_clear_meta(AArch64Cpu &c, uint32_t r) {
    if (r < 31U) {
        c.meta[r].int_sol_idx     = -1;
        c.meta[r].ldrb_tbuf_idx   = -1;
        c.meta[r].ldrb_tbuf_off   = 0U;
        c.meta[r].ldrb_const_addr = 0ULL;
        c.alg[r].active           = false;
        c.alg[r].step_cnt         = 0U;
    }
}

uint64_t a64_get_x(const AArch64Cpu &c, uint32_t r) {
    return (r < 31U) ? c.x[r] : 0ULL;
}

uint32_t a64_get_w(const AArch64Cpu &c, uint32_t r) {
    return (uint32_t)a64_get_x(c, r);
}

uint64_t a64_get_x_sp(const AArch64Cpu &c, uint32_t r) {
    return (r == 31U) ? c.sp : c.x[r];
}

uint32_t a64_get_w_sp(const AArch64Cpu &c, uint32_t r) {
    return (uint32_t)a64_get_x_sp(c, r);
}

void a64_set_x(AArch64Cpu &c, uint32_t r, uint64_t val) {
    if (r < 31U) {
        c.x[r] = val;
        a64_clear_meta(c, r);
    }
}

void a64_set_w(AArch64Cpu &c, uint32_t r, uint32_t val) {
    if (r < 31U) {
        c.x[r] = (uint64_t)val;
        a64_clear_meta(c, r);
    }
}

void a64_set_x_sp(AArch64Cpu &c, uint32_t r, uint64_t val) {
    if (r == 31U) c.sp = val;
    else a64_set_x(c, r, val);
}

void a64_set_w_sp(AArch64Cpu &c, uint32_t r, uint32_t val) {
    if (r == 31U) c.sp = (uint64_t)val;
    else a64_set_w(c, r, val);
}

// ----------------------------------------------------------------------------
// v10.0 APEX: 32/64-Bit Bijective Affine-XOR-Mul-Rot Algebraic Guard Tracker
// ----------------------------------------------------------------------------

void alg_stash_reg(JniSandboxCtx *ctx, uint32_t slot, uint32_t reg) {
    if (slot >= 4U) return;
    if (ctx->alg_track_active && reg < 31U && ctx->a64.alg[reg].active) {
        ctx->alg_tmp[slot] = ctx->a64.alg[reg];
    } else {
        ctx->alg_tmp[slot].active   = false;
        ctx->alg_tmp[slot].step_cnt = 0U;
    }
}

__attribute__((noinline))
void alg_write_step(ParamAlgTrack *dst, const ParamAlgTrack &base, uint8_t op, uint64_t k, bool sf) {
    if (!dst) return;
    if (!base.active || base.step_cnt >= MAX_ALG_STEPS) {
        dst->active   = false;
        dst->step_cnt = 0U;
        return;
    }
    if (dst != &base) {
        *dst = base;
    }
    if (!sf) dst->width_bits = 32U;
    else if (dst->width_bits != 32U && dst->width_bits != 64U) dst->width_bits = 64U;
    const uint64_t mask = (dst->width_bits == 32U) ? 0xFFFFFFFFULL : ~0ULL;
    dst->steps[dst->step_cnt].op = op;
    dst->steps[dst->step_cnt].k  = k & mask;
    dst->step_cnt++;
}

bool alg_invert_chain(const ParamAlgTrack &trk, uint64_t cmp_target, uint64_t *out_solved) {
    if (!trk.active || !out_solved) return false;
    const uint8_t  wbits = (trk.width_bits == 64U) ? 64U : 32U;
    const uint64_t mask  = (wbits == 32U) ? 0xFFFFFFFFULL : ~0ULL;
    uint64_t val = cmp_target & mask;

    for (int i = (int)trk.step_cnt - 1; i >= 0; --i) {
        const uint8_t  op = trk.steps[i].op;
        const uint64_t k  = trk.steps[i].k & mask;
        switch (op) {
            case ALG_OP_XOR:
                val = (val ^ k) & mask;
                break;
            case ALG_OP_ADD:
                val = (val - k) & mask;
                break;
            case ALG_OP_SUB:
                val = (val + k) & mask;
                break;
            case ALG_OP_RSB:
                val = (k - val) & mask;
                break;
            case ALG_OP_MUL: {
                if ((k & 1ULL) == 0ULL) return false; // Non-invertible even multiplier
                // 6-step Newton-Raphson modular inverse mod 2^64 (also valid mod 2^32)
                uint64_t inv = k;
                for (int s = 0; s < 6; ++s) {
                    inv *= (2ULL - k * inv);
                }
                val = (val * inv) & mask;
                break;
            }
            case ALG_OP_ROR: {
                if (wbits == 32U) {
                    const uint32_t s = (uint32_t)(k & 31ULL);
                    const uint32_t v = (uint32_t)val;
                    val = (s == 0U) ? (uint64_t)v : (uint64_t)(((v << s) | (v >> (32U - s))) & 0xFFFFFFFFU);
                } else {
                    const uint32_t s = (uint32_t)(k & 63ULL);
                    val = (s == 0U) ? val : ((val << s) | (val >> (64U - s)));
                }
                break;
            }
            default:
                return false;
        }
    }
    *out_solved = val & mask;
    return true;
}

__attribute__((noinline))
void alg_try_capture_cmp(JniSandboxCtx *ctx, uint64_t pc, const ParamAlgTrack &trk,
                         uint64_t cmp_target, bool sf) {
    if (!ctx->alg_track_active || ctx->alg_captured_cmp || !trk.active) return;
    ctx->alg_tmp[3] = trk;
    if (!sf) ctx->alg_tmp[3].width_bits = 32U;
    uint64_t solved = 0ULL;
    if (!alg_invert_chain(ctx->alg_tmp[3], cmp_target, &solved)) return;
    if (solved == 0ULL && ctx->alg_tmp[3].step_cnt == 0U) return; // Pass 1 already tests arg=0

    const uint64_t mask      = (ctx->alg_tmp[3].width_bits == 32U) ? 0xFFFFFFFFULL : ~0ULL;
    ctx->alg_captured_cmp    = true;
    ctx->alg_captured_width  = ctx->alg_tmp[3].width_bits;
    ctx->alg_cmp_target      = cmp_target & mask;
    ctx->alg_solved_val      = solved;
    ctx->alg_cmp_pc          = pc;
    ctx->alg_captured_chain  = ctx->alg_tmp[3];

    ctx->scratch_a[0] = '\0';
    str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "Inverted ");
    str_append_i64(ctx->scratch_a, sizeof(ctx->scratch_a), (int64_t)ctx->alg_tmp[3].step_cnt);
    str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "-step bitvector guard @ ");
    str_append_u64_hex(ctx->scratch_a, sizeof(ctx->scratch_a), pc);
    str_append(ctx->scratch_a, sizeof(ctx->scratch_a), " (target=");
    str_append_u64_hex(ctx->scratch_a, sizeof(ctx->scratch_a), ctx->alg_cmp_target);
    str_append(ctx->scratch_a, sizeof(ctx->scratch_a), " => witness=");
    str_append_u64_hex(ctx->scratch_a, sizeof(ctx->scratch_a), solved);
    str_append(ctx->scratch_a, sizeof(ctx->scratch_a), ")");
    record_audit(ctx, "JNISOLVE-ALG", ctx->scratch_a, COL_MAGENTA, "\x1b[95m");
}

void alg_record_stack_store(JniSandboxCtx *ctx, uint64_t addr, uint32_t rt) {
    if (!ctx->alg_track_active || addr < VSTACK_BASE || addr >= VSTACK_TOP) return;
    const bool has_alg = (rt < 31U && ctx->a64.alg[rt].active);
    for (uint32_t i = 0; i < MAX_ALG_SPILLS; ++i) {
        if (ctx->alg_spills[i].used && ctx->alg_spills[i].addr == addr) {
            if (has_alg) {
                ctx->alg_spills[i].trk = ctx->a64.alg[rt];
            } else {
                ctx->alg_spills[i].used = false;
            }
            return;
        }
    }
    if (!has_alg) return;
    for (uint32_t i = 0; i < MAX_ALG_SPILLS; ++i) {
        if (!ctx->alg_spills[i].used) {
            ctx->alg_spills[i].used = true;
            ctx->alg_spills[i].addr = addr;
            ctx->alg_spills[i].trk  = ctx->a64.alg[rt];
            return;
        }
    }
}

void alg_restore_stack_load(JniSandboxCtx *ctx, uint64_t addr, uint32_t rt, bool is_32bit) {
    if (!ctx->alg_track_active || rt >= 31U || addr < VSTACK_BASE || addr >= VSTACK_TOP) return;
    for (uint32_t i = 0; i < MAX_ALG_SPILLS; ++i) {
        if (ctx->alg_spills[i].used && ctx->alg_spills[i].addr == addr) {
            ctx->a64.alg[rt] = ctx->alg_spills[i].trk;
            if (is_32bit) ctx->a64.alg[rt].width_bits = 32U;
            return;
        }
    }
}

// ----------------------------------------------------------------------------
// v10.0 APEX: Full Raw ARM64 `SVC #0` Linux AArch64 Syscall Dispatcher
// ----------------------------------------------------------------------------

__attribute__((noinline))
void handle_a64_svc(JniSandboxCtx *ctx) {
    AArch64Cpu &cpu = ctx->a64;
    ctx->svc_call_count++;

    const uint64_t sysno = cpu.x[8];
    const uint64_t a0    = cpu.x[0];
    const uint64_t a1    = cpu.x[1];
    const uint64_t a2    = cpu.x[2];

    if (sysno == 93ULL || sysno == 94ULL) { // __NR_exit / __NR_exit_group
        record_audit(ctx, "RAW-SVC", "exit_group() -> STOP_EXITED", COL_CYAN, "\x1b[96m");
        ctx->stop = STOP_EXITED;
        return;
    }

    if (sysno == 56ULL) { // __NR_openat(dfd=x0, path_va=x1, flags=x2)
        vmem_read_cstr(ctx, a1, ctx->vfs_path_scratch, sizeof(ctx->vfs_path_scratch));
        if (is_anti_root_or_hook_path(ctx->vfs_path_scratch)) {
            ctx->scratch_a[0] = '\0';
            str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "openat(\"");
            str_append(ctx->scratch_a, sizeof(ctx->scratch_a), ctx->vfs_path_scratch);
            str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "\") -> -ENOENT (clean anti-root/anti-frida)");
            record_audit(ctx, "RAW-SVC", ctx->scratch_a, COL_GREEN, "\x1b[92m");
            a64_set_x(cpu, 0U, (uint64_t)(int64_t)-2LL);
            return;
        }

        uint32_t slot = 0U;
        bool found_slot = false;
        for (uint32_t i = 0; i < MAX_VFS_FDS; ++i) {
            if (!ctx->vfs_fds[i].used) {
                slot = i;
                found_slot = true;
                break;
            }
        }
        if (!found_slot) slot = 0U;

        VfsOpenFd &vfd = ctx->vfs_fds[slot];
        uint32_t   flen = 0U;
        if (synthesize_vfs_file(ctx->vfs_path_scratch, ctx->active_pkg_name, ctx->soname,
                                ctx->img_base, ctx->img_vend, ctx->vfs_pid, ctx->vfs_uid,
                                vfd.content, sizeof(vfd.content), &flen)) {
            vfd.used = true;
            vfd.pos  = 0U;
            vfd.len  = flen;
            str_copy(vfd.path, sizeof(vfd.path), ctx->vfs_path_scratch);
            ctx->vfs_open_count++;

            const int32_t fd = VFS_FD_BASE + (int32_t)slot;
            ctx->scratch_a[0] = '\0';
            str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "openat(\"");
            str_append(ctx->scratch_a, sizeof(ctx->scratch_a), ctx->vfs_path_scratch);
            str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "\") -> fd=");
            str_append_i64(ctx->scratch_a, sizeof(ctx->scratch_a), (int64_t)fd);
            str_append(ctx->scratch_a, sizeof(ctx->scratch_a), " [Consistent ProcFS]");
            record_audit(ctx, "RAW-SVC", ctx->scratch_a, COL_CYAN, "\x1b[96m");
            a64_set_x(cpu, 0U, (uint64_t)(int64_t)fd);
            return;
        }

        ctx->scratch_a[0] = '\0';
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "openat(\"");
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), ctx->vfs_path_scratch);
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "\") -> -ENOENT");
        record_audit(ctx, "RAW-SVC", ctx->scratch_a, COL_CYAN, "\x1b[96m");
        a64_set_x(cpu, 0U, (uint64_t)(int64_t)-2LL);
        return;
    }

    if (sysno == 63ULL) { // __NR_read(fd=x0, buf_va=x1, count=x2)
        const int64_t fd = (int64_t)a0;
        if (fd >= VFS_FD_BASE && fd < VFS_FD_BASE + (int64_t)MAX_VFS_FDS) {
            VfsOpenFd &vfd = ctx->vfs_fds[fd - VFS_FD_BASE];
            if (vfd.used) {
                const uint32_t avail = (vfd.pos < vfd.len) ? (vfd.len - vfd.pos) : 0U;
                const uint32_t n     = (a2 < (uint64_t)avail) ? (uint32_t)a2 : avail;
                if (n > 0U && a1 != 0ULL) {
                    vmem_write_bytes(ctx, a1, vfd.content + vfd.pos, n);
                }
                vfd.pos += n;
                ctx->scratch_a[0] = '\0';
                str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "read(fd=");
                str_append_i64(ctx->scratch_a, sizeof(ctx->scratch_a), fd);
                str_append(ctx->scratch_a, sizeof(ctx->scratch_a), ", \"");
                str_append(ctx->scratch_a, sizeof(ctx->scratch_a), vfd.path);
                str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "\") -> ");
                str_append_i64(ctx->scratch_a, sizeof(ctx->scratch_a), (int64_t)n);
                str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "B");
                record_audit(ctx, "RAW-SVC", ctx->scratch_a, COL_CYAN, "\x1b[96m");
                a64_set_x(cpu, 0U, (uint64_t)n);
                return;
            }
        }
        a64_set_x(cpu, 0U, (uint64_t)(int64_t)-9LL); // -EBADF
        return;
    }

    if (sysno == 62ULL) { // __NR_lseek(fd=x0, off=x1, whence=x2)
        const int64_t fd = (int64_t)a0;
        if (fd >= VFS_FD_BASE && fd < VFS_FD_BASE + (int64_t)MAX_VFS_FDS) {
            VfsOpenFd &vfd = ctx->vfs_fds[fd - VFS_FD_BASE];
            if (vfd.used) {
                int64_t np = 0;
                if (a2 == 0ULL)      np = (int64_t)a1;
                else if (a2 == 1ULL) np = (int64_t)vfd.pos + (int64_t)a1;
                else if (a2 == 2ULL) np = (int64_t)vfd.len + (int64_t)a1;
                else { a64_set_x(cpu, 0U, (uint64_t)(int64_t)-22LL); return; }
                if (np < 0) np = 0;
                if (np > (int64_t)vfd.len) np = (int64_t)vfd.len;
                vfd.pos = (uint32_t)np;
                ctx->scratch_a[0] = '\0';
                str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "lseek(fd=");
                str_append_i64(ctx->scratch_a, sizeof(ctx->scratch_a), fd);
                str_append(ctx->scratch_a, sizeof(ctx->scratch_a), ") -> ");
                str_append_i64(ctx->scratch_a, sizeof(ctx->scratch_a), np);
                record_audit(ctx, "RAW-SVC", ctx->scratch_a, COL_CYAN, "\x1b[96m");
                a64_set_x(cpu, 0U, (uint64_t)vfd.pos);
                return;
            }
        }
        a64_set_x(cpu, 0U, (uint64_t)(int64_t)-9LL);
        return;
    }

    if (sysno == 57ULL) { // __NR_close(fd=x0)
        const int64_t fd = (int64_t)a0;
        if (fd >= VFS_FD_BASE && fd < VFS_FD_BASE + (int64_t)MAX_VFS_FDS) {
            ctx->vfs_fds[fd - VFS_FD_BASE].used = false;
        }
        ctx->scratch_a[0] = '\0';
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "close(fd=");
        str_append_i64(ctx->scratch_a, sizeof(ctx->scratch_a), fd);
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), ") -> 0");
        record_audit(ctx, "RAW-SVC", ctx->scratch_a, COL_CYAN, "\x1b[96m");
        a64_set_x(cpu, 0U, 0ULL);
        return;
    }

    if (sysno == 48ULL) { // __NR_faccessat(dfd=x0, path_va=x1)
        vmem_read_cstr(ctx, a1, ctx->vfs_path_scratch, sizeof(ctx->vfs_path_scratch));
        if (is_anti_root_or_hook_path(ctx->vfs_path_scratch)) {
            ctx->scratch_a[0] = '\0';
            str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "faccessat(\"");
            str_append(ctx->scratch_a, sizeof(ctx->scratch_a), ctx->vfs_path_scratch);
            str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "\") -> -ENOENT (clean anti-root/anti-frida)");
            record_audit(ctx, "RAW-SVC", ctx->scratch_a, COL_GREEN, "\x1b[92m");
            a64_set_x(cpu, 0U, (uint64_t)(int64_t)-2LL);
            return;
        }
        if (str_starts_with(ctx->vfs_path_scratch, "/proc/") ||
            str_starts_with(ctx->vfs_path_scratch, "/system/")) {
            ctx->scratch_a[0] = '\0';
            str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "faccessat(\"");
            str_append(ctx->scratch_a, sizeof(ctx->scratch_a), ctx->vfs_path_scratch);
            str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "\") -> 0");
            record_audit(ctx, "RAW-SVC", ctx->scratch_a, COL_CYAN, "\x1b[96m");
            a64_set_x(cpu, 0U, 0ULL);
            return;
        }
        a64_set_x(cpu, 0U, (uint64_t)(int64_t)-2LL);
        return;
    }

    if (sysno == 172ULL || sysno == 178ULL) { // __NR_getpid / __NR_gettid
        ctx->scratch_a[0] = '\0';
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a),
                   (sysno == 172ULL) ? "getpid() -> " : "gettid() -> ");
        str_append_i64(ctx->scratch_a, sizeof(ctx->scratch_a), (int64_t)ctx->vfs_pid);
        record_audit(ctx, "RAW-SVC", ctx->scratch_a, COL_CYAN, "\x1b[96m");
        a64_set_x(cpu, 0U, (uint64_t)ctx->vfs_pid);
        return;
    }

    if (sysno == 174ULL || sysno == 175ULL) { // __NR_getuid / __NR_geteuid
        ctx->scratch_a[0] = '\0';
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a),
                   (sysno == 174ULL) ? "getuid() -> " : "geteuid() -> ");
        str_append_i64(ctx->scratch_a, sizeof(ctx->scratch_a), (int64_t)ctx->vfs_uid);
        record_audit(ctx, "RAW-SVC", ctx->scratch_a, COL_CYAN, "\x1b[96m");
        a64_set_x(cpu, 0U, (uint64_t)ctx->vfs_uid);
        return;
    }

    if (sysno == 160ULL) { // __NR_uname(buf_va=x0)
        if (a0 != 0ULL) {
            for (uint32_t i = 0; i < 390U; ++i) vmem_write8(ctx, a0 + i, 0U);
            vmem_write_bytes(ctx, a0 + 0ULL,   "Linux", 6U);
            vmem_write_bytes(ctx, a0 + 65ULL,  "localhost", 10U);
            vmem_write_bytes(ctx, a0 + 130ULL, "6.1.75-android14-11", 20U);
            vmem_write_bytes(ctx, a0 + 195ULL, "#1 SMP PREEMPT", 15U);
            vmem_write_bytes(ctx, a0 + 260ULL, "aarch64", 8U);
        }
        record_audit(ctx, "RAW-SVC", "uname() -> Linux 6.1.75-android14-11 aarch64",
                     COL_CYAN, "\x1b[96m");
        a64_set_x(cpu, 0U, 0ULL);
        return;
    }

    if (sysno == 113ULL) { // __NR_clock_gettime(clk_id=x0, ts_va=x1)
        const uint64_t ns = ctx->virtual_nsec;
        if (a1 != 0ULL) {
            vmem_write64(ctx, a1, 1735300000ULL);
            vmem_write64(ctx, a1 + 8ULL, ns);
        }
        ctx->virtual_nsec += 160ULL;
        ctx->scratch_a[0] = '\0';
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "clock_gettime(clk=");
        str_append_i64(ctx->scratch_a, sizeof(ctx->scratch_a), (int64_t)a0);
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), ") -> {1735300000, ");
        str_append_i64(ctx->scratch_a, sizeof(ctx->scratch_a), (int64_t)ns);
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "}");
        record_audit(ctx, "RAW-SVC", ctx->scratch_a, COL_CYAN, "\x1b[96m");
        a64_set_x(cpu, 0U, 0ULL);
        return;
    }

    if (sysno == 226ULL) { // __NR_mprotect(addr=x0, len=x1, prot=x2)
        ctx->smc_event_count++;
        ctx->scratch_a[0] = '\0';
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "SVC mprotect(");
        str_append_u64_hex(ctx->scratch_a, sizeof(ctx->scratch_a), a0);
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), ", len=");
        str_append_u64_hex(ctx->scratch_a, sizeof(ctx->scratch_a), a1);
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a),
                   ((a2 & 7ULL) == 7ULL) ? ", prot=RWX)" : ", prot=mprotect)");
        record_audit(ctx, "ARM64-SMC", ctx->scratch_a, COL_MAGENTA, "\x1b[95m");
        a64_set_x(cpu, 0U, 0ULL);
        return;
    }

    if (sysno == 278ULL) { // __NR_getrandom(buf_va=x0, len=x1, flags=x2)
        const uint64_t fill_n = (a1 > 256ULL) ? 256ULL : a1;
        if (a0 != 0ULL) {
            for (uint64_t i = 0; i < fill_n; ++i) {
                const uint8_t b = (uint8_t)(0xA5U ^ (uint8_t)(i * 0x37U + 0x5DU));
                vmem_write8(ctx, a0 + i, b);
            }
        }
        ctx->scratch_a[0] = '\0';
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "getrandom(len=");
        str_append_i64(ctx->scratch_a, sizeof(ctx->scratch_a), (int64_t)fill_n);
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), ") -> deterministic stream");
        record_audit(ctx, "RAW-SVC", ctx->scratch_a, COL_CYAN, "\x1b[96m");
        a64_set_x(cpu, 0U, fill_n);
        return;
    }

    ctx->scratch_a[0] = '\0';
    str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "syscall(nr=");
    str_append_i64(ctx->scratch_a, sizeof(ctx->scratch_a), (int64_t)sysno);
    str_append(ctx->scratch_a, sizeof(ctx->scratch_a), ") -> 0");
    record_audit(ctx, "RAW-SVC", ctx->scratch_a, COL_CYAN, "\x1b[96m");
    a64_set_x(cpu, 0U, 0ULL);
}

bool a64_eval_cond(const AArch64Cpu &c, uint32_t cond) {
    switch (cond & 0xFU) {
        case 0x0U: return c.z;                         // EQ
        case 0x1U: return !c.z;                        // NE
        case 0x2U: return c.c;                         // CS / HS
        case 0x3U: return !c.c;                        // CC / LO
        case 0x4U: return c.n;                         // MI
        case 0x5U: return !c.n;                        // PL
        case 0x6U: return c.v;                         // VS
        case 0x7U: return !c.v;                        // VC
        case 0x8U: return c.c && !c.z;                 // HI
        case 0x9U: return !c.c || c.z;                 // LS
        case 0xAU: return c.n == c.v;                  // GE
        case 0xBU: return c.n != c.v;                  // LT
        case 0xCU: return !c.z && (c.n == c.v);        // GT
        case 0xDU: return c.z || (c.n != c.v);         // LE
        default:   return true;                        // AL / NV
    }
}

uint64_t a64_add_sub_flags(AArch64Cpu &cpu, uint64_t a, uint64_t b,
                           bool is_sub, bool set_flags, bool sf) {
    if (sf) {
        const uint64_t res = is_sub ? (a - b) : (a + b);
        if (set_flags) {
            cpu.n = ((res >> 63U) & 1ULL) != 0ULL;
            cpu.z = (res == 0ULL);
            if (is_sub) {
                cpu.c = (a >= b); // ARM64 carry = NOT borrow
                cpu.v = (((a ^ b) & (a ^ res)) >> 63U) != 0ULL;
            } else {
                cpu.c = (res < a);
                cpu.v = (((~(a ^ b)) & (a ^ res)) >> 63U) != 0ULL;
            }
        }
        return res;
    } else {
        const uint32_t a32 = (uint32_t)a;
        const uint32_t b32 = (uint32_t)b;
        const uint32_t res = is_sub ? (a32 - b32) : (a32 + b32);
        if (set_flags) {
            cpu.n = ((res >> 31U) & 1U) != 0U;
            cpu.z = (res == 0U);
            if (is_sub) {
                cpu.c = (a32 >= b32);
                cpu.v = (((a32 ^ b32) & (a32 ^ res)) >> 31U) != 0U;
            } else {
                cpu.c = (res < a32);
                cpu.v = (((~(a32 ^ b32)) & (a32 ^ res)) >> 31U) != 0U;
            }
        }
        return (uint64_t)res;
    }
}

uint64_t a64_shift_val(uint64_t val, uint32_t shift_type, uint32_t amt, bool sf) {
    if (sf) {
        amt &= 63U;
        if (amt == 0U) return val;
        switch (shift_type & 3U) {
            case 0U: return val << amt;
            case 1U: return val >> amt;
            case 2U: return (uint64_t)((int64_t)val >> amt);
            default: return (val >> amt) | (val << (64U - amt));
        }
    } else {
        const uint32_t v32 = (uint32_t)val;
        amt &= 31U;
        if (amt == 0U) return (uint64_t)v32;
        switch (shift_type & 3U) {
            case 0U: return (uint64_t)(v32 << amt);
            case 1U: return (uint64_t)(v32 >> amt);
            case 2U: return (uint64_t)(uint32_t)((int32_t)v32 >> amt);
            default: return (uint64_t)((v32 >> amt) | (v32 << (32U - amt)));
        }
    }
}

uint64_t a64_extend_reg(uint64_t val, uint32_t option, uint32_t shift) {
    uint64_t ext = 0;
    switch (option & 7U) {
        case 0U: ext = val & 0xFFULL; break;                                     // UXTB
        case 1U: ext = val & 0xFFFFULL; break;                                   // UXTH
        case 2U: ext = val & 0xFFFFFFFFULL; break;                               // UXTW
        case 3U: ext = val; break;                                               // UXTX / LSL
        case 4U: ext = (uint64_t)(int64_t)(int8_t)(val & 0xFFULL); break;        // SXTB
        case 5U: ext = (uint64_t)(int64_t)(int16_t)(val & 0xFFFFULL); break;     // SXTH
        case 6U: ext = (uint64_t)(int64_t)(int32_t)(val & 0xFFFFFFFFULL); break; // SXTW
        default: ext = val; break;                                               // SXTX
    }
    return ext << (shift & 7U);
}

bool decode_a64_bitmask(uint32_t N, uint32_t imms, uint32_t immr, bool sf, uint64_t *out_imm) {
    const uint32_t comb = ((N & 1U) << 6U) | ((~imms) & 0x3FU);
    int len = -1;
    for (int b = 6; b >= 0; --b) {
        if ((comb >> b) & 1U) {
            len = b;
            break;
        }
    }
    if (len < 1) return false;

    const uint32_t levels = (1U << len) - 1U;
    const uint32_t S = imms & levels;
    const uint32_t R = immr & levels;
    if (S == levels) return false;

    const uint32_t esize = 1U << len;
    if (!sf && esize > 32U) return false;

    uint64_t welem = (S + 1U == 64U) ? ~0ULL : ((1ULL << (S + 1U)) - 1ULL);
    const uint32_t r = R & (esize - 1U);
    if (r != 0U) {
        const uint64_t emask = (esize == 64U) ? ~0ULL : ((1ULL << esize) - 1ULL);
        welem = ((welem >> r) | (welem << (esize - r))) & emask;
    }

    uint64_t wmask = welem;
    for (uint32_t cur = esize; cur < 64U; cur <<= 1U) {
        wmask |= (wmask << cur);
    }
    if (!sf) wmask &= 0xFFFFFFFFULL;
    *out_imm = wmask;
    return true;
}

void a64_tag_ldrb_result(JniSandboxCtx *ctx, uint32_t rt, uint64_t addr) {
    if (rt >= 31U) return;
    const int tbuf_idx = find_tainted_buffer_at(ctx, addr);
    if (tbuf_idx >= 0) {
        ctx->a64.meta[rt].ldrb_tbuf_idx   = (int16_t)tbuf_idx;
        ctx->a64.meta[rt].ldrb_tbuf_off   = (uint32_t)(addr - ctx->taint_bufs[tbuf_idx].vaddr);
        ctx->a64.meta[rt].ldrb_const_addr = 0ULL;
    } else {
        ctx->a64.meta[rt].ldrb_tbuf_idx   = -1;
        ctx->a64.meta[rt].ldrb_tbuf_off   = 0U;
        ctx->a64.meta[rt].ldrb_const_addr = addr;
    }
}

void record_unidbg_mem_access(JniSandboxCtx *ctx, bool is_write, uint8_t width,
                              uint64_t addr, uint64_t val) {
    if (!ctx->active_target_trace || !ctx->trace_store || !ctx->trace_store->in_target_insn) {
        return;
    }
    // Omit synthetic JNIEnv/JavaVM vtable slot pointer fetches from dataflow watch
    if (addr >= VJNI_BASE && addr < VJNI_LIMIT) {
        return;
    }
    JniTraceStore *ts = ctx->trace_store;
    if (is_write) ts->mem_writes_total++;
    else          ts->mem_reads_total++;

    if (ts->mem_count < MAX_MEM_TRACE) {
        MemTraceEntry &me = ts->mem_log[ts->mem_count++];
        me.step_no  = ts->code_total + 1U;
        me.is_write = is_write ? 1U : 0U;
        me.width    = width;
        me.pc       = ts->cur_insn_pc;
        me.addr     = addr;
        me.val      = val;
    }
}

bool a64_exec_load_store_single(JniSandboxCtx *ctx, uint32_t size, uint32_t opc,
                                uint32_t rt, uint64_t addr) {
    AArch64Cpu &cpu = ctx->a64;
    if (opc == 0U) { // Store: STRB, STRH, STR W, STR X
        bool ok = false;
        uint64_t wval = 0ULL;
        switch (size) {
            case 0U: wval = (uint8_t)a64_get_w(cpu, rt);  ok = vmem_write8(ctx, addr, (uint8_t)wval); break;
            case 1U: wval = (uint16_t)a64_get_w(cpu, rt); ok = vmem_write16(ctx, addr, (uint16_t)wval); break;
            case 2U: wval = a64_get_w(cpu, rt);           ok = vmem_write32(ctx, addr, (uint32_t)wval); break;
            default: wval = a64_get_x(cpu, rt);           ok = vmem_write64(ctx, addr, wval); break;
        }
        if (!ok) {
            ctx->stop = STOP_MEM_FAULT;
            ctx->fault_addr = addr;
            return false;
        }
        if (size >= 2U) {
            alg_record_stack_store(ctx, addr, rt);
        }
        record_unidbg_mem_access(ctx, true, (uint8_t)(1U << (size & 3U)), addr, wval);
        return true;
    }

    if (opc == 1U) { // Zero-extending load: LDRB, LDRH, LDR W, LDR X
        switch (size) {
            case 0U: {
                uint8_t v = 0;
                if (!vmem_read8(ctx, addr, &v)) { ctx->stop = STOP_MEM_FAULT; ctx->fault_addr = addr; return false; }
                record_unidbg_mem_access(ctx, false, 1U, addr, (uint64_t)v);
                a64_set_w(cpu, rt, (uint32_t)v);
                a64_tag_ldrb_result(ctx, rt, addr);
                return true;
            }
            case 1U: {
                uint16_t v = 0;
                if (!vmem_read16(ctx, addr, &v)) { ctx->stop = STOP_MEM_FAULT; ctx->fault_addr = addr; return false; }
                record_unidbg_mem_access(ctx, false, 2U, addr, (uint64_t)v);
                a64_set_w(cpu, rt, (uint32_t)v);
                return true;
            }
            case 2U: {
                uint32_t v = 0;
                if (!vmem_read32(ctx, addr, &v)) { ctx->stop = STOP_MEM_FAULT; ctx->fault_addr = addr; return false; }
                record_unidbg_mem_access(ctx, false, 4U, addr, (uint64_t)v);
                a64_set_w(cpu, rt, v);
                alg_restore_stack_load(ctx, addr, rt, true);
                return true;
            }
            default: {
                uint64_t v = 0;
                if (!vmem_read64(ctx, addr, &v)) { ctx->stop = STOP_MEM_FAULT; ctx->fault_addr = addr; return false; }
                record_unidbg_mem_access(ctx, false, 8U, addr, v);
                a64_set_x(cpu, rt, v);
                alg_restore_stack_load(ctx, addr, rt, false);
                return true;
            }
        }
    }

    if (opc == 2U) { // Sign-extending load to 64-bit Xt (LDRSB X, LDRSH X, LDRSW X)
        switch (size) {
            case 0U: {
                uint8_t v = 0;
                if (!vmem_read8(ctx, addr, &v)) { ctx->stop = STOP_MEM_FAULT; ctx->fault_addr = addr; return false; }
                record_unidbg_mem_access(ctx, false, 1U, addr, (uint64_t)v);
                a64_set_x(cpu, rt, (uint64_t)(int64_t)(int8_t)v);
                a64_tag_ldrb_result(ctx, rt, addr);
                return true;
            }
            case 1U: {
                uint16_t v = 0;
                if (!vmem_read16(ctx, addr, &v)) { ctx->stop = STOP_MEM_FAULT; ctx->fault_addr = addr; return false; }
                record_unidbg_mem_access(ctx, false, 2U, addr, (uint64_t)v);
                a64_set_x(cpu, rt, (uint64_t)(int64_t)(int16_t)v);
                return true;
            }
            case 2U: {
                uint32_t v = 0;
                if (!vmem_read32(ctx, addr, &v)) { ctx->stop = STOP_MEM_FAULT; ctx->fault_addr = addr; return false; }
                record_unidbg_mem_access(ctx, false, 4U, addr, (uint64_t)v);
                a64_set_x(cpu, rt, (uint64_t)(int64_t)(int32_t)v);
                alg_restore_stack_load(ctx, addr, rt, true);
                return true;
            }
            default:
                return true; // PRFM hint
        }
    }

    if (opc == 3U) { // Sign-extending load to 32-bit Wt (LDRSB W, LDRSH W)
        switch (size) {
            case 0U: {
                uint8_t v = 0;
                if (!vmem_read8(ctx, addr, &v)) { ctx->stop = STOP_MEM_FAULT; ctx->fault_addr = addr; return false; }
                record_unidbg_mem_access(ctx, false, 1U, addr, (uint64_t)v);
                a64_set_w(cpu, rt, (uint32_t)(int32_t)(int8_t)v);
                a64_tag_ldrb_result(ctx, rt, addr);
                return true;
            }
            case 1U: {
                uint16_t v = 0;
                if (!vmem_read16(ctx, addr, &v)) { ctx->stop = STOP_MEM_FAULT; ctx->fault_addr = addr; return false; }
                record_unidbg_mem_access(ctx, false, 2U, addr, (uint64_t)v);
                a64_set_w(cpu, rt, (uint32_t)(int32_t)(int16_t)v);
                return true;
            }
            default:
                return false;
        }
    }
    return false;
}

void uc_try_solve_int_cmp_imm(JniSandboxCtx *ctx, uint64_t pc, uint32_t rn, uint64_t imm, bool sf) {
    if (rn >= 31U) return;
    const int sol_idx = ctx->a64.meta[rn].int_sol_idx;
    if (sol_idx < 0 || (uint32_t)sol_idx >= ctx->solution_count) return;

    EnvSolution &sol = ctx->solutions[sol_idx];
    if (sol.solved) {
        ctx->a64.meta[rn].int_sol_idx = -1;
        return;
    }

    // Look ahead 1 instruction at PC + 4 for B.cond to deduce relational constraint
    uint32_t next_insn = 0U;
    uint32_t fail_cond = 0x1U; // Default: NE (require val == imm)
    if (vmem_read32(ctx, pc + 4ULL, &next_insn) && ((next_insn & 0xFF000010U) == 0x54000000U)) {
        fail_cond = next_insn & 0xFU;
        const int64_t boff = sign_ext((uint64_t)((next_insn >> 5U) & 0x7FFFFU), 19U) << 2;
        uint32_t after_b = 0U;
        if (boff == 8LL && vmem_read32(ctx, pc + 8ULL, &after_b) &&
            ((after_b & 0xFC000000U) == 0x14000000U)) {
            // Pattern: b.<pass_cond> +8; b fail -> invert condition to get fail_cond
            fail_cond ^= 1U;
        }
    }

    const int64_t rhs = (int64_t)imm;
    int64_t solved_val = rhs;
    const char *op_str = "==";

    switch (fail_cond) {
        case 0xBU: // B.LT fail -> require >= rhs
        case 0x3U: // B.LO fail -> require >= rhs
            solved_val = rhs;
            op_str     = ">=";
            break;
        case 0xDU: // B.LE fail -> require > rhs
        case 0x9U: // B.LS fail -> require > rhs
            solved_val = rhs + 1LL;
            op_str     = ">";
            break;
        case 0x1U: // B.NE fail -> require == rhs
            solved_val = rhs;
            op_str     = "==";
            break;
        case 0x0U: // B.EQ fail -> require != rhs
            solved_val = (rhs == 0LL) ? 1LL : (rhs + 1LL);
            op_str     = "!=";
            break;
        case 0xCU: // B.GT fail -> require <= rhs
        case 0x8U: // B.HI fail -> require <= rhs
            solved_val = rhs;
            op_str     = "<=";
            break;
        case 0xAU: // B.GE fail -> require < rhs
        case 0x2U: // B.HS fail -> require < rhs
            solved_val = (rhs > 0LL) ? (rhs - 1LL) : -1LL;
            op_str     = "<";
            break;
        default:
            solved_val = rhs;
            op_str     = "==";
            break;
    }

    sol.solved  = true;
    sol.is_int  = true;
    sol.int_val = solved_val;
    sol.cmp_rhs = rhs;
    str_copy(sol.op_str, sizeof(sol.op_str), op_str);

    if (sf) a64_set_x(ctx->a64, rn, (uint64_t)solved_val);
    else    a64_set_w(ctx->a64, rn, (uint32_t)solved_val);

    ctx->scratch_a[0] = '\0';
    str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "Auto-backfilled int constraint: ");
    str_append(ctx->scratch_a, sizeof(ctx->scratch_a), sol.key);
    str_append(ctx->scratch_a, sizeof(ctx->scratch_a), " ");
    str_append(ctx->scratch_a, sizeof(ctx->scratch_a), op_str);
    str_append(ctx->scratch_a, sizeof(ctx->scratch_a), " ");
    str_append_i64(ctx->scratch_a, sizeof(ctx->scratch_a), rhs);
    str_append(ctx->scratch_a, sizeof(ctx->scratch_a), " -> ");
    str_append_i64(ctx->scratch_a, sizeof(ctx->scratch_a), solved_val);
    record_audit(ctx, "UC-SMT", ctx->scratch_a, COL_MAGENTA, "\x1b[95m");
}

void uc_try_solve_str_cmp_regs(JniSandboxCtx *ctx, uint32_t rn, uint32_t rm) {
    if (rn >= 31U || rm >= 31U) return;
    AArch64Cpu &cpu = ctx->a64;

    int      t_reg = -1;
    int      c_reg = -1;
    if (cpu.meta[rn].ldrb_tbuf_idx >= 0 && cpu.meta[rm].ldrb_const_addr != 0ULL) {
        t_reg = (int)rn;
        c_reg = (int)rm;
    } else if (cpu.meta[rm].ldrb_tbuf_idx >= 0 && cpu.meta[rn].ldrb_const_addr != 0ULL) {
        t_reg = (int)rm;
        c_reg = (int)rn;
    }
    if (t_reg < 0) return;

    const int      tbuf_idx = cpu.meta[t_reg].ldrb_tbuf_idx;
    const uint32_t tbuf_off = cpu.meta[t_reg].ldrb_tbuf_off;
    const uint64_t c_addr   = cpu.meta[c_reg].ldrb_const_addr;
    if (c_addr < (uint64_t)tbuf_off) return;

    const uint64_t const_str_base = c_addr - (uint64_t)tbuf_off;
    const uint64_t t_vaddr        = ctx->taint_bufs[tbuf_idx].vaddr + (uint64_t)tbuf_off;

    if (uc_solve_string_from_const_addr(ctx, tbuf_idx, const_str_base)) {
        uint8_t refreshed = 0;
        if (vmem_read8(ctx, t_vaddr, &refreshed)) {
            a64_set_w(cpu, (uint32_t)t_reg, (uint32_t)refreshed);
        }
    }
}

void step_arm64(JniSandboxCtx *ctx) {
    AArch64Cpu &cpu = ctx->a64;
    const uint64_t pc = cpu.pc;

    // 0. Intercept Trap Trampolines [0x71000000 .. 0x71004000) BEFORE instruction fetch!
    if (pc >= VTRAP_BASE && pc < VTRAP_LIMIT) {
        if (pc == TRAP_FINISH_RET) {
            ctx->stop = STOP_FN_RETURNED;
            return;
        }
        if (pc >= VTRAP_VM_BASE && pc < VTRAP_VM_LIMIT) {
            handle_javavm_trap(ctx, (uint32_t)((pc - VTRAP_VM_BASE) / 4ULL));
            cpu.pc = cpu.x[30];
            return;
        }
        if (pc >= VTRAP_ENV_BASE && pc < VTRAP_ENV_LIMIT) {
            handle_jnienv_trap(ctx, (uint32_t)((pc - VTRAP_ENV_BASE) / 4ULL));
            cpu.pc = cpu.x[30];
            return;
        }
        if (pc >= VTRAP_BIONIC_BASE && pc < VTRAP_BIONIC_LIMIT) {
            handle_bionic_import_trap(ctx, (uint32_t)((pc - VTRAP_BIONIC_BASE) / 4ULL));
            cpu.pc = cpu.x[30];
            return;
        }
        ctx->stop = STOP_ILLEGAL_INS;
        ctx->fault_addr = pc;
        return;
    }

    uint32_t insn = 0;
    if (!vmem_read32(ctx, pc, &insn)) {
        ctx->stop = STOP_MEM_FAULT;
        ctx->fault_addr = pc;
        return;
    }

    uint64_t next_pc = pc + 4ULL;

    // 1. PC-rel addressing: ADR / ADRP
    if ((insn & 0x1F000000U) == 0x10000000U) {
        const uint32_t op    = (insn >> 31U) & 1U;
        const uint32_t immlo = (insn >> 29U) & 3U;
        const uint32_t immhi = (insn >> 5U) & 0x7FFFFU;
        const uint32_t rd    = insn & 0x1FU;
        const int64_t  imm21 = sign_ext(((uint64_t)immhi << 2U) | (uint64_t)immlo, 21U);
        if (op == 0U) {
            a64_set_x(cpu, rd, (uint64_t)((int64_t)pc + imm21));
        } else {
            const uint64_t page = pc & ~0xFFFULL;
            a64_set_x(cpu, rd, (uint64_t)((int64_t)page + (imm21 << 12)));
        }
        cpu.pc = next_pc;
        return;
    }

    // 2. Add/Sub (immediate): ADD, ADDS, SUB, SUBS, CMP, CMN, MOV (to/from SP)
    if ((insn & 0x1F000000U) == 0x11000000U) {
        const bool     sf     = ((insn >> 31U) & 1U) != 0U;
        const bool     is_sub = ((insn >> 30U) & 1U) != 0U;
        const bool     S      = ((insn >> 29U) & 1U) != 0U;
        const uint32_t sh     = (insn >> 22U) & 3U;
        const uint32_t imm12  = (insn >> 10U) & 0xFFFU;
        const uint32_t rn     = (insn >> 5U) & 0x1FU;
        const uint32_t rd     = insn & 0x1FU;
        if (sh > 1U) { ctx->stop = STOP_ILLEGAL_INS; ctx->fault_opcode = insn; return; }

        const uint64_t imm = (sh == 1U) ? ((uint64_t)imm12 << 12U) : (uint64_t)imm12;

        // UC-SymExec Integer Constraint Hook on CMP reg, #imm (SUBS wzr/xzr, rn, #imm)
        if (is_sub && S && rd == 31U && rn < 31U && cpu.meta[rn].int_sol_idx >= 0) {
            uc_try_solve_int_cmp_imm(ctx, pc, rn, imm, sf);
        }

        // Algebraic Guard Solver Hook on CMP/CMN reg, #imm
        if (S && rd == 31U && rn < 31U && cpu.alg[rn].active) {
            const uint64_t target_c = is_sub ? imm : (0ULL - imm);
            alg_try_capture_cmp(ctx, pc, cpu.alg[rn], target_c, sf);
        }

        const RegTaintMeta saved_rn_meta = (rn < 31U) ? cpu.meta[rn] : RegTaintMeta{-1, -1, 0U, 0ULL};
        alg_stash_reg(ctx, 0U, rn);
        const uint64_t op1 = sf ? a64_get_x_sp(cpu, rn) : (uint64_t)a64_get_w_sp(cpu, rn);
        const uint64_t res = a64_add_sub_flags(cpu, op1, imm, is_sub, S, sf);
        if (S) {
            if (sf) a64_set_x(cpu, rd, res);
            else    a64_set_w(cpu, rd, (uint32_t)res);
        } else {
            if (sf) a64_set_x_sp(cpu, rd, res);
            else    a64_set_w_sp(cpu, rd, (uint32_t)res);
            if (imm == 0ULL && rn < 31U && rd < 31U) {
                cpu.meta[rd] = saved_rn_meta; // Propagate taint across MOV via ADD #0
            }
        }
        if (ctx->alg_track_active && rd < 31U && ctx->alg_tmp[0].active) {
            if (imm == 0ULL && !is_sub) {
                cpu.alg[rd] = ctx->alg_tmp[0];
                if (!sf) cpu.alg[rd].width_bits = 32U;
            } else {
                alg_write_step(&cpu.alg[rd], ctx->alg_tmp[0], is_sub ? ALG_OP_SUB : ALG_OP_ADD, imm, sf);
            }
        }
        cpu.pc = next_pc;
        return;
    }

    // 3. Logical (immediate): AND, ORR, EOR, ANDS / TST
    if ((insn & 0x1F800000U) == 0x12000000U) {
        const bool     sf   = ((insn >> 31U) & 1U) != 0U;
        const uint32_t opc  = (insn >> 29U) & 3U;
        const uint32_t N    = (insn >> 22U) & 1U;
        const uint32_t immr = (insn >> 16U) & 0x3FU;
        const uint32_t imms = (insn >> 10U) & 0x3FU;
        const uint32_t rn   = (insn >> 5U) & 0x1FU;
        const uint32_t rd   = insn & 0x1FU;

        uint64_t imm = 0;
        if (!decode_a64_bitmask(N, imms, immr, sf, &imm)) {
            ctx->stop = STOP_ILLEGAL_INS;
            ctx->fault_opcode = insn;
            return;
        }
        alg_stash_reg(ctx, 0U, rn);
        const uint64_t lhs = sf ? a64_get_x(cpu, rn) : (uint64_t)a64_get_w(cpu, rn);
        uint64_t res = 0;
        switch (opc) {
            case 0U: res = lhs & imm; break;
            case 1U: res = lhs | imm; break;
            case 2U: res = lhs ^ imm; break;
            default: res = lhs & imm; break;
        }
        if (!sf) res &= 0xFFFFFFFFULL;
        if (opc == 3U) {
            cpu.n = sf ? (((res >> 63U) & 1ULL) != 0ULL) : (((res >> 31U) & 1ULL) != 0ULL);
            cpu.z = (res == 0ULL);
            cpu.c = false;
            cpu.v = false;
            if (sf) a64_set_x(cpu, rd, res);
            else    a64_set_w(cpu, rd, (uint32_t)res);
        } else {
            if (sf) a64_set_x_sp(cpu, rd, res);
            else    a64_set_w_sp(cpu, rd, (uint32_t)res);
        }
        if (ctx->alg_track_active && opc == 2U && rd < 31U && ctx->alg_tmp[0].active) {
            alg_write_step(&cpu.alg[rd], ctx->alg_tmp[0], ALG_OP_XOR, imm, sf);
        }
        cpu.pc = next_pc;
        return;
    }

    // 4. Move Wide (immediate): MOVN, MOVZ, MOVK
    if ((insn & 0x1F800000U) == 0x12800000U) {
        const bool     sf    = ((insn >> 31U) & 1U) != 0U;
        const uint32_t opc   = (insn >> 29U) & 3U;
        const uint32_t hw    = (insn >> 21U) & 3U;
        const uint64_t imm16 = (insn >> 5U) & 0xFFFFU;
        const uint32_t rd    = insn & 0x1FU;
        if (!sf && hw >= 2U) { ctx->stop = STOP_ILLEGAL_INS; ctx->fault_opcode = insn; return; }

        const uint32_t shift = hw * 16U;
        uint64_t val = 0;
        if (opc == 0U) {
            val = ~(imm16 << shift);
        } else if (opc == 2U) {
            val = (imm16 << shift);
        } else if (opc == 3U) {
            const uint64_t cur = sf ? a64_get_x(cpu, rd) : (uint64_t)a64_get_w(cpu, rd);
            val = (cur & ~(0xFFFFULL << shift)) | (imm16 << shift);
        } else {
            ctx->stop = STOP_ILLEGAL_INS;
            ctx->fault_opcode = insn;
            return;
        }
        if (sf) a64_set_x(cpu, rd, val);
        else    a64_set_w(cpu, rd, (uint32_t)val);
        cpu.pc = next_pc;
        return;
    }

    // 5. Bitfield: SBFM, BFM, UBFM (LSL/LSR/ASR/SXTB/SXTH/SXTW/UXTB/UXTH/UBFX)
    if ((insn & 0x1F800000U) == 0x13000000U) {
        const bool     sf    = ((insn >> 31U) & 1U) != 0U;
        const uint32_t opc   = (insn >> 29U) & 3U;
        const uint32_t immr  = (insn >> 16U) & 0x3FU;
        const uint32_t imms  = (insn >> 10U) & 0x3FU;
        const uint32_t rn    = (insn >> 5U) & 0x1FU;
        const uint32_t rd    = insn & 0x1FU;
        const uint32_t width = sf ? 64U : 32U;
        if (opc > 2U || immr >= width || imms >= width) {
            ctx->stop = STOP_ILLEGAL_INS;
            ctx->fault_opcode = insn;
            return;
        }
        const int16_t saved_int_taint = (rn < 31U) ? cpu.meta[rn].int_sol_idx : -1;
        alg_stash_reg(ctx, 0U, rn);
        const uint64_t src = sf ? a64_get_x(cpu, rn) : (uint64_t)a64_get_w(cpu, rn);
        const uint64_t dst = sf ? a64_get_x(cpu, rd) : (uint64_t)a64_get_w(cpu, rd);
        uint64_t res = 0;

        if (imms >= immr) {
            const uint32_t len  = imms - immr + 1U;
            const uint64_t mask = (len == 64U) ? ~0ULL : ((1ULL << len) - 1ULL);
            uint64_t bits       = (src >> immr) & mask;
            if (opc == 0U) {
                if ((bits >> (len - 1U)) & 1ULL) bits |= ~mask;
                res = bits;
            } else if (opc == 1U) {
                res = (dst & ~mask) | bits;
            } else {
                res = bits;
            }
        } else {
            const uint32_t lshift   = width - immr;
            const uint32_t len      = imms + 1U;
            const uint64_t low_mask = (1ULL << len) - 1ULL;
            const uint64_t dst_mask = low_mask << lshift;
            uint64_t bits           = (src & low_mask) << lshift;
            if (opc == 0U) {
                const uint32_t top = lshift + len - 1U;
                if ((bits >> top) & 1ULL) {
                    const uint64_t ext = (top >= 63U) ? 0ULL : (~0ULL << (top + 1U));
                    bits |= ext;
                }
                res = bits;
            } else if (opc == 1U) {
                res = (dst & ~dst_mask) | bits;
            } else {
                res = bits;
            }
        }
        if (sf) a64_set_x(cpu, rd, res);
        else    a64_set_w(cpu, rd, (uint32_t)res);
        // Preserve integer taint & 32-bit algebraic tracker across SXTW / UXTW
        if (immr == 0U && imms == 31U && rd < 31U) {
            if (saved_int_taint >= 0) {
                cpu.meta[rd].int_sol_idx = saved_int_taint;
            }
            if (ctx->alg_track_active && (opc == 0U || opc == 2U) && ctx->alg_tmp[0].active) {
                cpu.alg[rd] = ctx->alg_tmp[0];
                cpu.alg[rd].width_bits = 32U;
            }
        }
        cpu.pc = next_pc;
        return;
    }

    // 6. Extract: EXTR / ROR (immediate)
    if ((insn & 0x1F800000U) == 0x13800000U) {
        const bool     sf   = ((insn >> 31U) & 1U) != 0U;
        const uint32_t rm   = (insn >> 16U) & 0x1FU;
        const uint32_t imms = (insn >> 10U) & 0x3FU;
        const uint32_t rn   = (insn >> 5U) & 0x1FU;
        const uint32_t rd   = insn & 0x1FU;
        alg_stash_reg(ctx, 0U, (rn == rm) ? rn : 31U);
        if (sf) {
            const uint64_t hi = a64_get_x(cpu, rn);
            const uint64_t lo = a64_get_x(cpu, rm);
            const uint64_t res = (imms == 0U) ? lo : ((lo >> imms) | (hi << (64U - imms)));
            a64_set_x(cpu, rd, res);
        } else {
            const uint32_t hi = a64_get_w(cpu, rn);
            const uint32_t lo = a64_get_w(cpu, rm);
            const uint32_t s  = imms & 31U;
            const uint32_t res = (s == 0U) ? lo : ((lo >> s) | (hi << (32U - s)));
            a64_set_w(cpu, rd, res);
        }
        if (ctx->alg_track_active && rn == rm && rd < 31U && ctx->alg_tmp[0].active) {
            alg_write_step(&cpu.alg[rd], ctx->alg_tmp[0], ALG_OP_ROR, (uint64_t)imms, sf);
        }
        cpu.pc = next_pc;
        return;
    }

    // 7. Unconditional Branch (immediate): B / BL
    if ((insn & 0x7C000000U) == 0x14000000U) {
        const bool    is_bl = ((insn >> 31U) & 1U) != 0U;
        const int64_t off   = sign_ext((uint64_t)(insn & 0x03FFFFFFU), 26U) << 2;
        if (is_bl) a64_set_x(cpu, 30U, pc + 4ULL);
        cpu.pc = (uint64_t)((int64_t)pc + off);
        return;
    }

    // 8. Compare & Branch: CBZ / CBNZ
    if ((insn & 0x7E000000U) == 0x34000000U) {
        const bool     sf    = ((insn >> 31U) & 1U) != 0U;
        const bool     is_nz = ((insn >> 24U) & 1U) != 0U;
        const int64_t  off   = sign_ext((uint64_t)((insn >> 5U) & 0x7FFFFU), 19U) << 2;
        const uint32_t rt    = insn & 0x1FU;
        if (rt < 31U && cpu.meta[rt].int_sol_idx >= 0 && off > 0LL) {
            const int sol_idx = cpu.meta[rt].int_sol_idx;
            if ((uint32_t)sol_idx < ctx->solution_count && !ctx->solutions[sol_idx].solved) {
                EnvSolution &sol = ctx->solutions[sol_idx];
                sol.solved  = true;
                sol.is_int  = true;
                sol.int_val = is_nz ? 0LL : 1LL;
                sol.cmp_rhs = 0LL;
                str_copy(sol.op_str, sizeof(sol.op_str), is_nz ? "==" : "!=");
                a64_set_x(cpu, rt, (uint64_t)sol.int_val);
            }
        }
        if (rt < 31U && cpu.alg[rt].active) {
            alg_try_capture_cmp(ctx, pc, cpu.alg[rt], 0ULL, sf);
        }
        const uint64_t val = sf ? a64_get_x(cpu, rt) : (uint64_t)a64_get_w(cpu, rt);
        if (is_nz ? (val != 0ULL) : (val == 0ULL)) {
            next_pc = (uint64_t)((int64_t)pc + off);
        }
        cpu.pc = next_pc;
        return;
    }

    // 9. Test Bit & Branch: TBZ / TBNZ
    if ((insn & 0x7E000000U) == 0x36000000U) {
        const uint32_t bit   = (((insn >> 31U) & 1U) << 5U) | ((insn >> 19U) & 0x1FU);
        const bool     is_nz = ((insn >> 24U) & 1U) != 0U;
        const int64_t  off   = sign_ext((uint64_t)((insn >> 5U) & 0x3FFFU), 14U) << 2;
        const uint32_t rt    = insn & 0x1FU;
        const bool     set   = ((a64_get_x(cpu, rt) >> bit) & 1ULL) != 0ULL;
        if (is_nz ? set : !set) {
            next_pc = (uint64_t)((int64_t)pc + off);
        }
        cpu.pc = next_pc;
        return;
    }

    // 10. Conditional Branch: B.cond
    if ((insn & 0xFF000010U) == 0x54000000U) {
        const uint32_t cond = insn & 0xFU;
        const int64_t  off  = sign_ext((uint64_t)((insn >> 5U) & 0x7FFFFU), 19U) << 2;
        if (a64_eval_cond(cpu, cond)) {
            next_pc = (uint64_t)((int64_t)pc + off);
        }
        cpu.pc = next_pc;
        return;
    }

    // 11. System / SVC #0 / CNTVCT_EL0 / IC IVAU & DC CVAU SMC / MRS & MSR TPIDR_EL0 / BR / BLR / RET
    if ((insn & 0xFF000000U) == 0xD4000000U) {
        if ((insn & 0xFFE0001FU) == 0xD4000001U) { // SVC #0 full Linux AArch64 syscall dispatcher
            handle_a64_svc(ctx);
            if (ctx->stop == STOP_NONE) {
                cpu.pc = next_pc;
            }
            return;
        }
        if ((insn & 0xFFE0001FU) == 0xD4200000U || (insn & 0xFFE0001FU) == 0xD4400000U) {
            ctx->stop = STOP_BREAKPOINT;
            return;
        }
    }

    if ((insn & 0xFFC00000U) == 0xD5000000U) {
        const uint32_t sys_op = insn & 0xFFFFFFE0U;
        const uint32_t rt     = insn & 0x1FU;
        if (sys_op == 0xD53BD040U) { // MRS Xt, TPIDR_EL0
            a64_set_x(cpu, rt, cpu.tpidr_el0);
        } else if (sys_op == 0xD51BD040U) { // MSR TPIDR_EL0, Xt
            cpu.tpidr_el0 = a64_get_x(cpu, rt);
        } else if (sys_op == 0xD53BE040U || sys_op == 0xD53BE020U) { // MRS Xt, CNTVCT_EL0 / CNTPCT_EL0
            a64_set_x(cpu, rt, ctx->virtual_cntvct);
            ctx->virtual_cntvct += (uint64_t)ctx->cntvct_step;
            ctx->cntvct_trap_count++;
            if (ctx->cntvct_trap_count == 1U) {
                ctx->scratch_a[0] = '\0';
                str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "MRS CNTVCT_EL0 spoofed (+");
                str_append_i64(ctx->scratch_a, sizeof(ctx->scratch_a), (int64_t)ctx->cntvct_step);
                str_append(ctx->scratch_a, sizeof(ctx->scratch_a), " ticks/read)");
                record_audit(ctx, "ARM64-VTIMER", ctx->scratch_a, COL_CYAN, "\x1b[96m");
            }
        } else if (sys_op == 0xD53BE000U) { // MRS Xt, CNTFRQ_EL0 (19.2 MHz)
            a64_set_x(cpu, rt, 19200000ULL);
        } else if (sys_op == 0xD50B7520U || sys_op == 0xD50B7B20U) { // IC IVAU, Xt / DC CVAU, Xt
            const uint64_t sync_va = a64_get_x(cpu, rt);
            ctx->smc_event_count++;
            ctx->scratch_a[0] = '\0';
            str_append(ctx->scratch_a, sizeof(ctx->scratch_a),
                       "Self-modifying code I/D-cache sync @ ");
            str_append_u64_hex(ctx->scratch_a, sizeof(ctx->scratch_a), sync_va);
            record_audit(ctx, "ARM64-SMC", ctx->scratch_a, COL_MAGENTA, "\x1b[95m");
        }
        cpu.pc = next_pc;
        return;
    }

    if ((insn & 0xFE1FFC1FU) == 0xD61F0000U) { // BR / BLR / RET
        const uint32_t opc    = (insn >> 21U) & 0xFU;
        const uint32_t rn     = (insn >> 5U) & 0x1FU;
        const uint64_t target = a64_get_x(cpu, rn);
        if (opc == 0U) {
            cpu.pc = target;
            return;
        } else if (opc == 1U) {
            a64_set_x(cpu, 30U, pc + 4ULL);
            cpu.pc = target;
            return;
        } else if (opc == 2U) {
            if (target == 0ULL || target == TRAP_FINISH_RET) {
                ctx->stop = STOP_FN_RETURNED;
                return;
            }
            cpu.pc = target;
            return;
        }
    }

    // 12. Load Register (literal, PC-relative): LDR Wt/Xt, LDRSW Xt
    if ((insn & 0x3B000000U) == 0x18000000U && ((insn & 0x04000000U) == 0U)) {
        const uint32_t opc  = (insn >> 30U) & 3U;
        const int64_t  off  = sign_ext((uint64_t)((insn >> 5U) & 0x7FFFFU), 19U) << 2;
        const uint32_t rt   = insn & 0x1FU;
        const uint64_t addr = (uint64_t)((int64_t)pc + off);
        if (opc == 0U) {
            uint32_t v = 0;
            if (!vmem_read32(ctx, addr, &v)) { ctx->stop = STOP_MEM_FAULT; ctx->fault_addr = addr; return; }
            record_unidbg_mem_access(ctx, false, 4U, addr, (uint64_t)v);
            a64_set_w(cpu, rt, v);
        } else if (opc == 1U) {
            uint64_t v = 0;
            if (!vmem_read64(ctx, addr, &v)) { ctx->stop = STOP_MEM_FAULT; ctx->fault_addr = addr; return; }
            record_unidbg_mem_access(ctx, false, 8U, addr, v);
            a64_set_x(cpu, rt, v);
        } else if (opc == 2U) {
            uint32_t v = 0;
            if (!vmem_read32(ctx, addr, &v)) { ctx->stop = STOP_MEM_FAULT; ctx->fault_addr = addr; return; }
            record_unidbg_mem_access(ctx, false, 4U, addr, (uint64_t)v);
            a64_set_x(cpu, rt, (uint64_t)(int64_t)(int32_t)v);
        }
        cpu.pc = next_pc;
        return;
    }

    // 13. Load/Store Pair: STP / LDP / LDPSW
    if ((insn & 0x3E000000U) == 0x28000000U) {
        const uint32_t opc   = (insn >> 30U) & 3U;
        const uint32_t mode  = (insn >> 23U) & 3U;
        const bool     is_ld = ((insn >> 22U) & 1U) != 0U;
        const int64_t  imm7  = sign_ext((uint64_t)((insn >> 15U) & 0x7FU), 7U);
        const uint32_t rt2   = (insn >> 10U) & 0x1FU;
        const uint32_t rn    = (insn >> 5U) & 0x1FU;
        const uint32_t rt    = insn & 0x1FU;

        const int64_t  scale = (opc == 2U) ? 8LL : 4LL;
        const int64_t  off   = imm7 * scale;
        const uint64_t base  = a64_get_x_sp(cpu, rn);
        const uint64_t addr  = (mode == 1U) ? base : (uint64_t)((int64_t)base + off);

        if (!is_ld) {
            bool ok = false;
            if (opc == 2U) {
                const uint64_t v1 = a64_get_x(cpu, rt);
                const uint64_t v2 = a64_get_x(cpu, rt2);
                ok = vmem_write64(ctx, addr, v1) && vmem_write64(ctx, addr + 8ULL, v2);
                if (ok) {
                    alg_record_stack_store(ctx, addr, rt);
                    alg_record_stack_store(ctx, addr + 8ULL, rt2);
                    record_unidbg_mem_access(ctx, true, 8U, addr, v1);
                }
            } else {
                const uint32_t v1 = a64_get_w(cpu, rt);
                const uint32_t v2 = a64_get_w(cpu, rt2);
                ok = vmem_write32(ctx, addr, v1) && vmem_write32(ctx, addr + 4ULL, v2);
                if (ok) {
                    alg_record_stack_store(ctx, addr, rt);
                    alg_record_stack_store(ctx, addr + 4ULL, rt2);
                    record_unidbg_mem_access(ctx, true, 4U, addr, (uint64_t)v1);
                }
            }
            if (!ok) { ctx->stop = STOP_MEM_FAULT; ctx->fault_addr = addr; return; }
        } else {
            if (opc == 2U) {
                uint64_t v1 = 0, v2 = 0;
                if (!vmem_read64(ctx, addr, &v1) || !vmem_read64(ctx, addr + 8ULL, &v2)) {
                    ctx->stop = STOP_MEM_FAULT; ctx->fault_addr = addr; return;
                }
                record_unidbg_mem_access(ctx, false, 8U, addr, v1);
                a64_set_x(cpu, rt, v1);
                a64_set_x(cpu, rt2, v2);
                alg_restore_stack_load(ctx, addr, rt, false);
                alg_restore_stack_load(ctx, addr + 8ULL, rt2, false);
            } else if (opc == 1U) {
                uint32_t v1 = 0, v2 = 0;
                if (!vmem_read32(ctx, addr, &v1) || !vmem_read32(ctx, addr + 4ULL, &v2)) {
                    ctx->stop = STOP_MEM_FAULT; ctx->fault_addr = addr; return;
                }
                record_unidbg_mem_access(ctx, false, 4U, addr, (uint64_t)v1);
                a64_set_x(cpu, rt, (uint64_t)(int64_t)(int32_t)v1);
                a64_set_x(cpu, rt2, (uint64_t)(int64_t)(int32_t)v2);
                alg_restore_stack_load(ctx, addr, rt, true);
                alg_restore_stack_load(ctx, addr + 4ULL, rt2, true);
            } else {
                uint32_t v1 = 0, v2 = 0;
                if (!vmem_read32(ctx, addr, &v1) || !vmem_read32(ctx, addr + 4ULL, &v2)) {
                    ctx->stop = STOP_MEM_FAULT; ctx->fault_addr = addr; return;
                }
                record_unidbg_mem_access(ctx, false, 4U, addr, (uint64_t)v1);
                a64_set_w(cpu, rt, v1);
                a64_set_w(cpu, rt2, v2);
                alg_restore_stack_load(ctx, addr, rt, true);
                alg_restore_stack_load(ctx, addr + 4ULL, rt2, true);
            }
        }
        if (mode == 1U || mode == 3U) {
            a64_set_x_sp(cpu, rn, (uint64_t)((int64_t)base + off));
        }
        cpu.pc = next_pc;
        return;
    }

    // 14. Load/Store Register (unsigned immediate)
    if ((insn & 0x3B000000U) == 0x39000000U && ((insn & 0x04000000U) == 0U)) {
        const uint32_t size  = (insn >> 30U) & 3U;
        const uint32_t opc   = (insn >> 22U) & 3U;
        const uint32_t imm12 = (insn >> 10U) & 0xFFFU;
        const uint32_t rn    = (insn >> 5U) & 0x1FU;
        const uint32_t rt    = insn & 0x1FU;
        const uint64_t addr  = a64_get_x_sp(cpu, rn) + ((uint64_t)imm12 << size);
        if (!a64_exec_load_store_single(ctx, size, opc, rt, addr)) {
            if (ctx->stop == STOP_NONE) { ctx->stop = STOP_ILLEGAL_INS; ctx->fault_opcode = insn; }
            return;
        }
        cpu.pc = next_pc;
        return;
    }

    // 15. Load/Store Register (unscaled imm / post-idx / pre-idx / register offset)
    if ((insn & 0x3B000000U) == 0x38000000U && ((insn & 0x04000000U) == 0U)) {
        const uint32_t size = (insn >> 30U) & 3U;
        const uint32_t opc  = (insn >> 22U) & 3U;
        const uint32_t rn   = (insn >> 5U) & 0x1FU;
        const uint32_t rt   = insn & 0x1FU;

        if (((insn >> 21U) & 1U) == 1U && ((insn >> 10U) & 3U) == 2U) {
            const uint32_t rm     = (insn >> 16U) & 0x1FU;
            const uint32_t option = (insn >> 13U) & 7U;
            const uint32_t S      = (insn >> 12U) & 1U;
            const uint32_t sh     = (S != 0U) ? size : 0U;
            const uint64_t off    = a64_extend_reg(a64_get_x(cpu, rm), option, sh);
            const uint64_t addr   = a64_get_x_sp(cpu, rn) + off;
            if (!a64_exec_load_store_single(ctx, size, opc, rt, addr)) {
                if (ctx->stop == STOP_NONE) { ctx->stop = STOP_ILLEGAL_INS; ctx->fault_opcode = insn; }
                return;
            }
            cpu.pc = next_pc;
            return;
        } else if (((insn >> 21U) & 1U) == 0U) {
            const uint32_t mode = (insn >> 10U) & 3U;
            const int64_t  imm9 = sign_ext((uint64_t)((insn >> 12U) & 0x1FFU), 9U);
            const uint64_t base = a64_get_x_sp(cpu, rn);
            const uint64_t addr = (mode == 1U) ? base : (uint64_t)((int64_t)base + imm9);
            if (!a64_exec_load_store_single(ctx, size, opc, rt, addr)) {
                if (ctx->stop == STOP_NONE) { ctx->stop = STOP_ILLEGAL_INS; ctx->fault_opcode = insn; }
                return;
            }
            if (mode == 1U || mode == 3U) {
                a64_set_x_sp(cpu, rn, (uint64_t)((int64_t)base + imm9));
            }
            cpu.pc = next_pc;
            return;
        }
    }

    // 16. Exclusive / Ordered Load & Store: LDXR/STXR/LDAXR/STLXR/LDAR/STLR
    if ((insn & 0x3F000000U) == 0x08000000U) {
        const uint32_t size  = (insn >> 30U) & 3U;
        const bool     is_ld = ((insn >> 22U) & 1U) != 0U;
        const bool     o2    = ((insn >> 23U) & 1U) != 0U;
        const uint32_t rs    = (insn >> 16U) & 0x1FU;
        const uint32_t rn    = (insn >> 5U) & 0x1FU;
        const uint32_t rt    = insn & 0x1FU;
        const uint64_t addr  = a64_get_x_sp(cpu, rn);
        if (!a64_exec_load_store_single(ctx, size, is_ld ? 1U : 0U, rt, addr)) return;
        if (!is_ld && !o2) a64_set_w(cpu, rs, 0U);
        cpu.pc = next_pc;
        return;
    }

    // 17. Logical (shifted register): AND, BIC, ORR (MOV), ORN, EOR, EON, ANDS, BICS
    if ((insn & 0x1F000000U) == 0x0A000000U) {
        const bool     sf    = ((insn >> 31U) & 1U) != 0U;
        const uint32_t opc   = (insn >> 29U) & 3U;
        const uint32_t shift = (insn >> 22U) & 3U;
        const bool     inv   = ((insn >> 21U) & 1U) != 0U;
        const uint32_t rm    = (insn >> 16U) & 0x1FU;
        const uint32_t imm6  = (insn >> 10U) & 0x3FU;
        const uint32_t rn    = (insn >> 5U) & 0x1FU;
        const uint32_t rd    = insn & 0x1FU;

        const bool is_plain_mov = (opc == 1U && !inv && rn == 31U && shift == 0U && imm6 == 0U && rm < 31U);
        const RegTaintMeta saved_rm_meta = is_plain_mov ? cpu.meta[rm] : RegTaintMeta{-1, -1, 0U, 0ULL};
        alg_stash_reg(ctx, 0U, rn);
        alg_stash_reg(ctx, 1U, rm);

        const uint64_t lhs = sf ? a64_get_x(cpu, rn) : (uint64_t)a64_get_w(cpu, rn);
        const uint64_t raw = sf ? a64_get_x(cpu, rm) : (uint64_t)a64_get_w(cpu, rm);
        uint64_t rhs = a64_shift_val(raw, shift, imm6, sf);
        if (inv) rhs = ~rhs;

        uint64_t res = 0;
        switch (opc) {
            case 0U: res = lhs & rhs; break;
            case 1U: res = lhs | rhs; break;
            case 2U: res = lhs ^ rhs; break;
            default: res = lhs & rhs; break;
        }
        if (!sf) res &= 0xFFFFFFFFULL;
        if (opc == 3U) {
            cpu.n = sf ? (((res >> 63U) & 1ULL) != 0ULL) : (((res >> 31U) & 1ULL) != 0ULL);
            cpu.z = (res == 0ULL);
            cpu.c = false;
            cpu.v = false;
        }
        if (sf) a64_set_x(cpu, rd, res);
        else    a64_set_w(cpu, rd, (uint32_t)res);
        if (is_plain_mov && rd < 31U) {
            cpu.meta[rd] = saved_rm_meta; // Propagate register taint across MOV Xd/Wd, Xm/Wm
            if (ctx->alg_track_active && ctx->alg_tmp[1].active) {
                cpu.alg[rd] = ctx->alg_tmp[1];
                if (!sf) cpu.alg[rd].width_bits = 32U;
            }
        } else if (ctx->alg_track_active && opc == 2U && rd < 31U) { // EOR / EON
            if (ctx->alg_tmp[0].active && !ctx->alg_tmp[1].active) {
                alg_write_step(&cpu.alg[rd], ctx->alg_tmp[0], ALG_OP_XOR, rhs, sf);
            } else if (!inv && shift == 0U && imm6 == 0U && ctx->alg_tmp[1].active && !ctx->alg_tmp[0].active) {
                alg_write_step(&cpu.alg[rd], ctx->alg_tmp[1], ALG_OP_XOR, lhs, sf);
            }
        }
        cpu.pc = next_pc;
        return;
    }

    // 18. Add/Sub (shifted register): ADD, ADDS, SUB, SUBS, CMP, CMN, NEG, NEGS
    if ((insn & 0x1F200000U) == 0x0B000000U) {
        const bool     sf     = ((insn >> 31U) & 1U) != 0U;
        const bool     is_sub = ((insn >> 30U) & 1U) != 0U;
        const bool     S      = ((insn >> 29U) & 1U) != 0U;
        const uint32_t shift  = (insn >> 22U) & 3U;
        const uint32_t rm     = (insn >> 16U) & 0x1FU;
        const uint32_t imm6   = (insn >> 10U) & 0x3FU;
        const uint32_t rn     = (insn >> 5U) & 0x1FU;
        const uint32_t rd     = insn & 0x1FU;
        if (shift == 3U) { ctx->stop = STOP_ILLEGAL_INS; ctx->fault_opcode = insn; return; }

        // UC-SymExec String Constraint Hook on CMP wA, wB (SUBS wzr/xzr, rn, rm)
        if (is_sub && S && rd == 31U && shift == 0U && imm6 == 0U) {
            uc_try_solve_str_cmp_regs(ctx, rn, rm);
        }

        alg_stash_reg(ctx, 0U, rn);
        alg_stash_reg(ctx, 1U, rm);

        const uint64_t lhs = sf ? a64_get_x(cpu, rn) : (uint64_t)a64_get_w(cpu, rn);
        const uint64_t raw = sf ? a64_get_x(cpu, rm) : (uint64_t)a64_get_w(cpu, rm);
        const uint64_t rhs = a64_shift_val(raw, shift, imm6, sf);

        // Algebraic Guard Solver Hook on CMP/CMN wA, wB
        if (S && rd == 31U) {
            if (ctx->alg_tmp[0].active && !ctx->alg_tmp[1].active) {
                alg_try_capture_cmp(ctx, pc, ctx->alg_tmp[0], is_sub ? rhs : (0ULL - rhs), sf);
            } else if (shift == 0U && imm6 == 0U && ctx->alg_tmp[1].active && !ctx->alg_tmp[0].active) {
                alg_try_capture_cmp(ctx, pc, ctx->alg_tmp[1], is_sub ? lhs : (0ULL - lhs), sf);
            }
        }

        const uint64_t res = a64_add_sub_flags(cpu, lhs, rhs, is_sub, S, sf);
        if (sf) a64_set_x(cpu, rd, res);
        else    a64_set_w(cpu, rd, (uint32_t)res);
        if (ctx->alg_track_active && rd < 31U) {
            if (ctx->alg_tmp[0].active && !ctx->alg_tmp[1].active) {
                alg_write_step(&cpu.alg[rd], ctx->alg_tmp[0], is_sub ? ALG_OP_SUB : ALG_OP_ADD, rhs, sf);
            } else if (shift == 0U && imm6 == 0U && ctx->alg_tmp[1].active && !ctx->alg_tmp[0].active) {
                alg_write_step(&cpu.alg[rd], ctx->alg_tmp[1], is_sub ? ALG_OP_RSB : ALG_OP_ADD, lhs, sf);
            }
        }
        cpu.pc = next_pc;
        return;
    }

    // 19. Add/Sub (extended register)
    if ((insn & 0x1F200000U) == 0x0B200000U) {
        const bool     sf     = ((insn >> 31U) & 1U) != 0U;
        const bool     is_sub = ((insn >> 30U) & 1U) != 0U;
        const bool     S      = ((insn >> 29U) & 1U) != 0U;
        const uint32_t rm     = (insn >> 16U) & 0x1FU;
        const uint32_t option = (insn >> 13U) & 7U;
        const uint32_t imm3   = (insn >> 10U) & 7U;
        const uint32_t rn     = (insn >> 5U) & 0x1FU;
        const uint32_t rd     = insn & 0x1FU;

        if (is_sub && S && rd == 31U && imm3 == 0U) {
            uc_try_solve_str_cmp_regs(ctx, rn, rm);
        }

        alg_stash_reg(ctx, 0U, rn);
        alg_stash_reg(ctx, 1U, rm);

        const uint64_t lhs = sf ? a64_get_x_sp(cpu, rn) : (uint64_t)a64_get_w_sp(cpu, rn);
        const uint64_t rhs = a64_extend_reg(a64_get_x(cpu, rm), option, imm3);

        if (S && rd == 31U) {
            if (ctx->alg_tmp[0].active && !ctx->alg_tmp[1].active) {
                alg_try_capture_cmp(ctx, pc, ctx->alg_tmp[0], is_sub ? rhs : (0ULL - rhs), sf);
            } else if (imm3 == 0U && (option == 2U || option == 3U || option == 6U || option == 7U) &&
                       ctx->alg_tmp[1].active && !ctx->alg_tmp[0].active) {
                alg_try_capture_cmp(ctx, pc, ctx->alg_tmp[1], is_sub ? lhs : (0ULL - lhs), sf);
            }
        }

        const uint64_t res = a64_add_sub_flags(cpu, lhs, rhs, is_sub, S, sf);
        if (S) {
            if (sf) a64_set_x(cpu, rd, res);
            else    a64_set_w(cpu, rd, (uint32_t)res);
        } else {
            if (sf) a64_set_x_sp(cpu, rd, res);
            else    a64_set_w_sp(cpu, rd, (uint32_t)res);
        }
        if (ctx->alg_track_active && rd < 31U && ctx->alg_tmp[0].active && !ctx->alg_tmp[1].active) {
            alg_write_step(&cpu.alg[rd], ctx->alg_tmp[0], is_sub ? ALG_OP_SUB : ALG_OP_ADD, rhs, sf);
        }
        cpu.pc = next_pc;
        return;
    }

    // 20. Add/Sub with Carry: ADC, ADCS, SBC, SBCS
    if ((insn & 0x1FE00000U) == 0x1A000000U) {
        const bool     sf     = ((insn >> 31U) & 1U) != 0U;
        const bool     is_sub = ((insn >> 30U) & 1U) != 0U;
        const bool     S      = ((insn >> 29U) & 1U) != 0U;
        const uint32_t rm     = (insn >> 16U) & 0x1FU;
        const uint32_t rn     = (insn >> 5U) & 0x1FU;
        const uint32_t rd     = insn & 0x1FU;
        const uint64_t cin    = cpu.c ? 1ULL : 0ULL;
        if (sf) {
            const uint64_t a = a64_get_x(cpu, rn);
            const uint64_t b = is_sub ? ~a64_get_x(cpu, rm) : a64_get_x(cpu, rm);
            const unsigned __int128 sum = (unsigned __int128)a + (unsigned __int128)b + cin;
            const uint64_t res = (uint64_t)sum;
            if (S) {
                cpu.n = ((res >> 63U) & 1ULL) != 0ULL;
                cpu.z = (res == 0ULL);
                cpu.c = (sum >> 64U) != 0U;
                cpu.v = (((~(a ^ b)) & (a ^ res)) >> 63U) != 0ULL;
            }
            a64_set_x(cpu, rd, res);
        } else {
            const uint64_t a = (uint64_t)a64_get_w(cpu, rn);
            const uint64_t b = is_sub ? (uint64_t)(~a64_get_w(cpu, rm)) : (uint64_t)a64_get_w(cpu, rm);
            const uint64_t sum = a + b + cin;
            const uint32_t res = (uint32_t)sum;
            if (S) {
                cpu.n = ((res >> 31U) & 1U) != 0U;
                cpu.z = (res == 0U);
                cpu.c = (sum >> 32U) != 0ULL;
                cpu.v = (((~((uint32_t)a ^ (uint32_t)b)) & ((uint32_t)a ^ res)) >> 31U) != 0U;
            }
            a64_set_w(cpu, rd, res);
        }
        cpu.pc = next_pc;
        return;
    }

    // 21. Conditional Compare: CCMN / CCMP
    if ((insn & 0x1FE00000U) == 0x1A400000U) {
        const bool     sf     = ((insn >> 31U) & 1U) != 0U;
        const bool     is_sub = ((insn >> 30U) & 1U) != 0U;
        const uint32_t cond   = (insn >> 12U) & 0xFU;
        const bool     is_imm = ((insn >> 11U) & 1U) != 0U;
        const uint32_t rm_imm = (insn >> 16U) & 0x1FU;
        const uint32_t rn     = (insn >> 5U) & 0x1FU;
        const uint32_t nzcv   = insn & 0xFU;
        if (a64_eval_cond(cpu, cond)) {
            const uint64_t a = sf ? a64_get_x(cpu, rn) : (uint64_t)a64_get_w(cpu, rn);
            const uint64_t b = is_imm ? (uint64_t)rm_imm
                                      : (sf ? a64_get_x(cpu, rm_imm) : (uint64_t)a64_get_w(cpu, rm_imm));
            (void)a64_add_sub_flags(cpu, a, b, is_sub, true, sf);
        } else {
            cpu.n = ((nzcv >> 3U) & 1U) != 0U;
            cpu.z = ((nzcv >> 2U) & 1U) != 0U;
            cpu.c = ((nzcv >> 1U) & 1U) != 0U;
            cpu.v = (nzcv & 1U) != 0U;
        }
        cpu.pc = next_pc;
        return;
    }

    // 22. Conditional Select: CSEL, CSINC, CSINV, CSNEG
    if ((insn & 0x1FE00000U) == 0x1A800000U) {
        const bool     sf   = ((insn >> 31U) & 1U) != 0U;
        const bool     op   = ((insn >> 30U) & 1U) != 0U;
        const uint32_t rm   = (insn >> 16U) & 0x1FU;
        const uint32_t cond = (insn >> 12U) & 0xFU;
        const bool     o2   = ((insn >> 10U) & 1U) != 0U;
        const uint32_t rn   = (insn >> 5U) & 0x1FU;
        const uint32_t rd   = insn & 0x1FU;

        uint64_t res = 0;
        if (a64_eval_cond(cpu, cond)) {
            res = sf ? a64_get_x(cpu, rn) : (uint64_t)a64_get_w(cpu, rn);
        } else {
            res = sf ? a64_get_x(cpu, rm) : (uint64_t)a64_get_w(cpu, rm);
            if (op) res = ~res;
            if (o2) res += 1ULL;
        }
        if (sf) a64_set_x(cpu, rd, res);
        else    a64_set_w(cpu, rd, (uint32_t)res);
        cpu.pc = next_pc;
        return;
    }

    // 23. Data-Processing (2 source): UDIV, SDIV, LSLV, LSRV, ASRV, RORV
    if ((insn & 0x1FE00000U) == 0x1AC00000U) {
        const bool     sf  = ((insn >> 31U) & 1U) != 0U;
        const uint32_t rm  = (insn >> 16U) & 0x1FU;
        const uint32_t opc = (insn >> 10U) & 0x3FU;
        const uint32_t rn  = (insn >> 5U) & 0x1FU;
        const uint32_t rd  = insn & 0x1FU;

        const uint64_t a = sf ? a64_get_x(cpu, rn) : (uint64_t)a64_get_w(cpu, rn);
        const uint64_t b = sf ? a64_get_x(cpu, rm) : (uint64_t)a64_get_w(cpu, rm);
        uint64_t res = 0;
        if (opc == 0x02U) {
            res = (b == 0ULL) ? 0ULL : (a / b);
        } else if (opc == 0x03U) {
            if (b == 0ULL) {
                res = 0ULL;
            } else if (sf) {
                const int64_t sa = (int64_t)a, sb = (int64_t)b;
                res = (sa == (int64_t)0x8000000000000000ULL && sb == -1LL)
                      ? 0x8000000000000000ULL
                      : (uint64_t)(sa / sb);
            } else {
                const int32_t sa = (int32_t)a, sb = (int32_t)b;
                res = (sa == (int32_t)0x80000000U && sb == -1)
                      ? 0x80000000ULL
                      : (uint64_t)(uint32_t)(sa / sb);
            }
        } else if (opc >= 0x08U && opc <= 0x0BU) {
            res = a64_shift_val(a, opc - 0x08U, (uint32_t)b, sf);
        } else {
            ctx->stop = STOP_ILLEGAL_INS;
            ctx->fault_opcode = insn;
            return;
        }
        if (sf) a64_set_x(cpu, rd, res);
        else    a64_set_w(cpu, rd, (uint32_t)res);
        cpu.pc = next_pc;
        return;
    }

    // 24. Data-Processing (1 source): REV16, REV32, REV, CLZ
    if ((insn & 0x5FE00000U) == 0x5AC00000U) {
        const bool     sf  = ((insn >> 31U) & 1U) != 0U;
        const uint32_t opc = (insn >> 10U) & 0x3FU;
        const uint32_t rn  = (insn >> 5U) & 0x1FU;
        const uint32_t rd  = insn & 0x1FU;
        const uint64_t src = sf ? a64_get_x(cpu, rn) : (uint64_t)a64_get_w(cpu, rn);
        uint64_t res = 0;
        if (opc == 4U) {
            const int width = sf ? 64 : 32;
            int cnt = 0;
            for (int b = width - 1; b >= 0; --b) {
                if ((src >> b) & 1ULL) break;
                cnt++;
            }
            res = (uint64_t)cnt;
        } else if (opc == 2U && !sf) {
            const uint32_t v = (uint32_t)src;
            res = ((v >> 24U) & 0xFFU) | ((v >> 8U) & 0xFF00U) |
                  ((v << 8U) & 0xFF0000U) | ((v << 24U) & 0xFF000000U);
        } else if (opc == 3U && sf) {
            uint64_t v = src;
            for (int i = 0; i < 8; ++i) {
                res = (res << 8U) | (v & 0xFFULL);
                v >>= 8U;
            }
        } else if (opc == 1U) {
            uint64_t v = src;
            for (int i = 0; i < (sf ? 4 : 2); ++i) {
                const uint64_t h = (v >> (i * 16)) & 0xFFFFULL;
                res |= (((h >> 8U) | ((h & 0xFFULL) << 8U)) << (i * 16));
            }
        } else {
            ctx->stop = STOP_ILLEGAL_INS;
            ctx->fault_opcode = insn;
            return;
        }
        if (sf) a64_set_x(cpu, rd, res);
        else    a64_set_w(cpu, rd, (uint32_t)res);
        cpu.pc = next_pc;
        return;
    }

    // 25. Data-Processing (3 source): MADD (MUL), MSUB, SMADDL, SMSUBL, SMULH, UMADDL, UMSUBL, UMULH
    if ((insn & 0x1F000000U) == 0x1B000000U) {
        const bool     sf   = ((insn >> 31U) & 1U) != 0U;
        const uint32_t op31 = (insn >> 21U) & 7U;
        const uint32_t rm   = (insn >> 16U) & 0x1FU;
        const bool     o0   = ((insn >> 15U) & 1U) != 0U;
        const uint32_t ra   = (insn >> 10U) & 0x1FU;
        const uint32_t rn   = (insn >> 5U) & 0x1FU;
        const uint32_t rd   = insn & 0x1FU;

        if (op31 == 0U) {
            alg_stash_reg(ctx, 0U, rn);
            alg_stash_reg(ctx, 1U, rm);
            alg_stash_reg(ctx, 2U, ra);
            const uint64_t rn_v = sf ? a64_get_x(cpu, rn) : (uint64_t)a64_get_w(cpu, rn);
            const uint64_t rm_v = sf ? a64_get_x(cpu, rm) : (uint64_t)a64_get_w(cpu, rm);
            const uint64_t ra_v = sf ? a64_get_x(cpu, ra) : (uint64_t)a64_get_w(cpu, ra);

            if (sf) {
                const uint64_t prod = rn_v * rm_v;
                a64_set_x(cpu, rd, o0 ? (ra_v - prod) : (ra_v + prod));
            } else {
                const uint32_t prod = (uint32_t)rn_v * (uint32_t)rm_v;
                a64_set_w(cpu, rd, o0 ? ((uint32_t)ra_v - prod) : ((uint32_t)ra_v + prod));
            }
            if (ctx->alg_track_active && rd < 31U && !ctx->alg_tmp[2].active) {
                if (ctx->alg_tmp[0].active && !ctx->alg_tmp[1].active && (rm_v & 1ULL) != 0ULL) {
                    alg_write_step(&cpu.alg[rd], ctx->alg_tmp[0], ALG_OP_MUL, rm_v, sf);
                } else if (ctx->alg_tmp[1].active && !ctx->alg_tmp[0].active && (rn_v & 1ULL) != 0ULL) {
                    alg_write_step(&cpu.alg[rd], ctx->alg_tmp[1], ALG_OP_MUL, rn_v, sf);
                }
                if (cpu.alg[rd].active) {
                    if (o0) {
                        alg_write_step(&cpu.alg[rd], cpu.alg[rd], ALG_OP_RSB, ra_v, sf);
                    } else if (ra != 31U && ra_v != 0ULL) {
                        alg_write_step(&cpu.alg[rd], cpu.alg[rd], ALG_OP_ADD, ra_v, sf);
                    }
                }
            }
            cpu.pc = next_pc;
            return;
        } else if (op31 == 1U && sf) {
            const int64_t prod = (int64_t)(int32_t)a64_get_w(cpu, rn) *
                                 (int64_t)(int32_t)a64_get_w(cpu, rm);
            const int64_t acc  = (int64_t)a64_get_x(cpu, ra);
            a64_set_x(cpu, rd, (uint64_t)(o0 ? (acc - prod) : (acc + prod)));
            cpu.pc = next_pc;
            return;
        } else if (op31 == 2U && sf && !o0) {
            const __int128 prod = (__int128)(int64_t)a64_get_x(cpu, rn) *
                                  (__int128)(int64_t)a64_get_x(cpu, rm);
            a64_set_x(cpu, rd, (uint64_t)(prod >> 64));
            cpu.pc = next_pc;
            return;
        } else if (op31 == 5U && sf) {
            const uint64_t prod = (uint64_t)a64_get_w(cpu, rn) * (uint64_t)a64_get_w(cpu, rm);
            const uint64_t acc  = a64_get_x(cpu, ra);
            a64_set_x(cpu, rd, o0 ? (acc - prod) : (acc + prod));
            cpu.pc = next_pc;
            return;
        } else if (op31 == 6U && sf && !o0) {
            const unsigned __int128 prod = (unsigned __int128)a64_get_x(cpu, rn) *
                                           (unsigned __int128)a64_get_x(cpu, rm);
            a64_set_x(cpu, rd, (uint64_t)(prod >> 64U));
            cpu.pc = next_pc;
            return;
        }
    }

    ctx->stop = STOP_ILLEGAL_INS;
    ctx->fault_opcode = insn;
}

// ============================================================================
// Compact x86_64 Mini-Interpreter Thunk (for EM_X86_64 .so DT_INIT_ARRAY / JNI)
// ============================================================================

void step_x86_64_mini(JniSandboxCtx *ctx) {
    X86MiniCpu &cpu = ctx->x64;
    const uint64_t pc = cpu.rip;

    if (pc >= VTRAP_BASE && pc < VTRAP_LIMIT) {
        uint64_t ret_rip = 0ULL;
        vmem_read64(ctx, cpu.r[4], &ret_rip);
        cpu.r[4] += 8ULL;
        if (pc == TRAP_FINISH_RET) {
            ctx->stop = STOP_FN_RETURNED;
            return;
        }
        if (pc >= VTRAP_VM_BASE && pc < VTRAP_VM_LIMIT) {
            handle_javavm_trap(ctx, (uint32_t)((pc - VTRAP_VM_BASE) / 4ULL));
        } else if (pc >= VTRAP_ENV_BASE && pc < VTRAP_ENV_LIMIT) {
            handle_jnienv_trap(ctx, (uint32_t)((pc - VTRAP_ENV_BASE) / 4ULL));
        } else if (pc >= VTRAP_BIONIC_BASE && pc < VTRAP_BIONIC_LIMIT) {
            handle_bionic_import_trap(ctx, (uint32_t)((pc - VTRAP_BIONIC_BASE) / 4ULL));
        }
        cpu.rip = ret_rip;
        return;
    }

    uint8_t b[15];
    mem_zero(b, sizeof(b));
    if (!vmem_read8(ctx, pc, &b[0])) {
        ctx->stop = STOP_MEM_FAULT;
        ctx->fault_addr = pc;
        return;
    }
    for (unsigned i = 1; i < 15U; ++i) vmem_read8(ctx, pc + i, &b[i]);

    // ENDBR64 (F3 0F 1E FA) or NOP (90)
    if (b[0] == 0xF3U && b[1] == 0x0FU && b[2] == 0x1EU && b[3] == 0xFAU) {
        cpu.rip = pc + 4ULL;
        return;
    }
    if (b[0] == 0x90U) {
        cpu.rip = pc + 1ULL;
        return;
    }
    if (b[0] == 0xC3U) { // RET
        uint64_t ret_rip = 0ULL;
        const uint64_t sp_addr = cpu.r[4];
        if (!vmem_read64(ctx, sp_addr, &ret_rip)) { ctx->stop = STOP_MEM_FAULT; ctx->fault_addr = sp_addr; return; }
        record_unidbg_mem_access(ctx, false, 8U, sp_addr, ret_rip);
        cpu.r[4] += 8ULL;
        if (ret_rip == TRAP_FINISH_RET || ret_rip == 0ULL) {
            ctx->stop = STOP_FN_RETURNED;
            return;
        }
        cpu.rip = ret_rip;
        return;
    }

    uint8_t rex = 0U;
    size_t  p   = 0U;
    if ((b[p] & 0xF0U) == 0x40U) {
        rex = b[p++];
    }
    const uint8_t op = b[p++];
    const uint32_t rex_b = (rex & 1U) ? 8U : 0U;
    const uint32_t rex_r = (rex & 4U) ? 8U : 0U;

    if (op >= 0x50U && op <= 0x57U) { // PUSH r64
        const uint32_t r = (op - 0x50U) + rex_b;
        cpu.r[4] -= 8ULL;
        vmem_write64(ctx, cpu.r[4], cpu.r[r]);
        record_unidbg_mem_access(ctx, true, 8U, cpu.r[4], cpu.r[r]);
        cpu.rip = pc + p;
        return;
    }
    if (op >= 0x58U && op <= 0x5FU) { // POP r64
        const uint32_t r = (op - 0x58U) + rex_b;
        uint64_t v = 0;
        const uint64_t sp_addr = cpu.r[4];
        vmem_read64(ctx, sp_addr, &v);
        record_unidbg_mem_access(ctx, false, 8U, sp_addr, v);
        cpu.r[4] += 8ULL;
        cpu.r[r] = v;
        cpu.rip = pc + p;
        return;
    }
    if (op >= 0xB8U && op <= 0xBFU) { // MOV r32/r64, imm
        const uint32_t r = (op - 0xB8U) + rex_b;
        if (rex & 8U) {
            uint64_t imm = 0;
            for (unsigned i = 0; i < 8U; ++i) imm |= ((uint64_t)b[p + i] << (i * 8U));
            cpu.r[r] = imm;
            cpu.rip = pc + p + 8ULL;
        } else {
            uint32_t imm = (uint32_t)b[p] | ((uint32_t)b[p + 1] << 8U) |
                           ((uint32_t)b[p + 2] << 16U) | ((uint32_t)b[p + 3] << 24U);
            cpu.r[r] = (uint64_t)imm;
            cpu.rip = pc + p + 4ULL;
        }
        return;
    }
    if (op == 0x89U || op == 0x8BU || op == 0x31U) { // MOV / XOR reg, reg (mod==3)
        const uint8_t modrm = b[p++];
        if ((modrm >> 6U) == 3U) {
            const uint32_t reg = ((modrm >> 3U) & 7U) + rex_r;
            const uint32_t rm  = (modrm & 7U) + rex_b;
            if (op == 0x89U) cpu.r[rm] = (rex & 8U) ? cpu.r[reg] : (uint64_t)(uint32_t)cpu.r[reg];
            else if (op == 0x8BU) cpu.r[reg] = (rex & 8U) ? cpu.r[rm] : (uint64_t)(uint32_t)cpu.r[rm];
            else {
                cpu.r[rm] = (rex & 8U) ? (cpu.r[rm] ^ cpu.r[reg]) : (uint64_t)((uint32_t)cpu.r[rm] ^ (uint32_t)cpu.r[reg]);
                cpu.zf = (cpu.r[rm] == 0ULL);
            }
            cpu.rip = pc + p;
            return;
        }
    }
    if (op == 0xE8U || op == 0xE9U) { // CALL / JMP rel32
        const int32_t rel = (int32_t)((uint32_t)b[p] | ((uint32_t)b[p + 1] << 8U) |
                                      ((uint32_t)b[p + 2] << 16U) | ((uint32_t)b[p + 3] << 24U));
        const uint64_t next_rip = pc + p + 4ULL;
        if (op == 0xE8U) {
            cpu.r[4] -= 8ULL;
            vmem_write64(ctx, cpu.r[4], next_rip);
            record_unidbg_mem_access(ctx, true, 8U, cpu.r[4], next_rip);
        }
        cpu.rip = (uint64_t)((int64_t)next_rip + (int64_t)rel);
        return;
    }

    ctx->stop = STOP_ILLEGAL_INS;
    ctx->fault_opcode = op;
}

// ============================================================================
// Unidbg emulator.traceCode() Symbol, Mnemonic & Register Delta Formatters
// ============================================================================

void format_trace_sym_off(JniSandboxCtx *ctx, uint64_t pc, char *out, size_t cap) {
    out[0] = '\0';
    JniTraceStore *ts = ctx->trace_store;
    if (g_api && g_api->symbol_at && ts) {
        uint64_t delta = 0ULL;
        if (g_api->symbol_at(pc, ts->sym_buf, sizeof(ts->sym_buf), &delta) &&
            ts->sym_buf[0] != '\0') {
            str_append(out, cap, ts->sym_buf);
            str_append(out, cap, "+");
            str_append_u64_hex(out, cap, delta);
            return;
        }
    }

    const char *best_name = nullptr;
    uint64_t    best_base = 0ULL;
    for (uint32_t i = 0; i < ctx->reg_native_count; ++i) {
        const uint64_t fn = ctx->reg_natives[i].fn_vaddr;
        if (fn <= pc && fn >= best_base) {
            best_base = fn;
            best_name = ctx->reg_natives[i].method_name;
        }
    }
    for (uint32_t i = 1; i < ctx->dynsym_count; ++i) {
        if (ctx->dynsyms[i].shndx == 0U || ctx->dynsyms[i].value == 0ULL) continue;
        const uint64_t fn = ctx->load_bias + ctx->dynsyms[i].value;
        if (fn <= pc && fn >= best_base && ctx->dynsyms[i].name[0] != '\0') {
            best_base = fn;
            best_name = ctx->dynsyms[i].name;
        }
    }
    if (best_name && (pc - best_base) < 0x4000ULL) {
        str_append(out, cap, best_name);
        str_append(out, cap, "+");
        str_append_u64_hex(out, cap, pc - best_base);
        return;
    }

    str_append(out, cap, ".so+");
    str_append_u64_hex(out, cap, (pc >= ctx->img_vbase) ? (pc - ctx->img_vbase) : pc);
}

const char *classify_a64_fallback_mnem(uint32_t w) {
    if ((w & 0xFFE0001FU) == 0xD4000001U) return "svc #0";
    if ((w & 0xFFC00000U) == 0xD5000000U) {
        const uint32_t sop = w & 0xFFFFFFE0U;
        if (sop == 0xD53BD040U) return "mrs tpidr_el0";
        if (sop == 0xD53BE040U) return "mrs cntvct_el0";
        if (sop == 0xD53BE020U) return "mrs cntpct_el0";
        if (sop == 0xD53BE000U) return "mrs cntfrq_el0";
        if (sop == 0xD50B7520U) return "ic ivau";
        if (sop == 0xD50B7B20U) return "dc cvau";
        return "dmb/dsb/isb";
    }
    if ((w & 0x1F000000U) == 0x10000000U) return ((w >> 31U) & 1U) ? "adrp" : "adr";
    if ((w & 0x1F000000U) == 0x11000000U) {
        const bool is_sub = ((w >> 30U) & 1U) != 0U;
        const bool S      = ((w >> 29U) & 1U) != 0U;
        if (S && (w & 0x1FU) == 31U) return is_sub ? "cmp" : "cmn";
        return is_sub ? (S ? "subs" : "sub") : (S ? "adds" : "add");
    }
    if ((w & 0x1F800000U) == 0x12000000U) return "logic.imm";
    if ((w & 0x1F800000U) == 0x12800000U) {
        const uint32_t opc = (w >> 29U) & 3U;
        return (opc == 3U) ? "movk" : ((opc == 0U) ? "movn" : "movz");
    }
    if ((w & 0x1F800000U) == 0x13000000U) return "ubfm/shift";
    if ((w & 0x1F800000U) == 0x13800000U) return "ror/extr";
    if ((w & 0x7C000000U) == 0x14000000U) return ((w >> 31U) & 1U) ? "bl" : "b";
    if ((w & 0x7E000000U) == 0x34000000U) return ((w >> 24U) & 1U) ? "cbnz" : "cbz";
    if ((w & 0x7E000000U) == 0x36000000U) return ((w >> 24U) & 1U) ? "tbnz" : "tbz";
    if ((w & 0xFF000010U) == 0x54000000U) return "b.cond";
    if ((w & 0xFE1FFC1FU) == 0xD61F0000U) {
        const uint32_t opc = (w >> 21U) & 0xFU;
        return (opc == 2U) ? "ret" : ((opc == 1U) ? "blr" : "br");
    }
    if ((w & 0x3E000000U) == 0x28000000U) return ((w >> 22U) & 1U) ? "ldp" : "stp";
    if ((w & 0x3A000000U) == 0x38000000U) {
        const uint32_t sz  = (w >> 30U) & 3U;
        const uint32_t opc = (w >> 22U) & 3U;
        if (opc == 0U) return (sz == 0U) ? "strb" : "str";
        return (sz == 0U) ? "ldrb" : "ldr";
    }
    if ((w & 0x1F000000U) == 0x0A000000U) {
        const uint32_t opc = (w >> 29U) & 3U;
        return (opc == 2U) ? "eor" : ((opc == 1U) ? "mov/orr" : "and");
    }
    if ((w & 0x1F000000U) == 0x0B000000U) return ((w >> 30U) & 1U) ? "sub/cmp" : "add";
    if ((w & 0x1F000000U) == 0x1B000000U) return "mul/madd";
    return "a64.op";
}

void record_a64_code_step(JniSandboxCtx *ctx, uint64_t pc, uint32_t insn_word) {
    JniTraceStore *ts = ctx->trace_store;
    if (!ts) return;
    ts->code_total++;
    if (ts->code_count >= MAX_CODE_TRACE) return;

    CodeTraceEntry &ce = ts->code_log[ts->code_count++];
    mem_zero(&ce, sizeof(ce));
    ce.step_no = ts->code_total;
    ce.pc      = pc;
    ce.opcode  = insn_word;
    ce.raw_len = 4U;

    format_trace_sym_off(ctx, pc, ce.sym_off, sizeof(ce.sym_off));

    if (g_api && g_api->disasm_one && g_api->disasm_one(pc, &ts->tmp_insn) > 0 &&
        ts->tmp_insn.mnemonic[0] != '\0') {
        str_append(ce.mnem, sizeof(ce.mnem), ts->tmp_insn.mnemonic);
        if (ts->tmp_insn.operands[0] != '\0') {
            str_append(ce.mnem, sizeof(ce.mnem), " ");
            str_append(ce.mnem, sizeof(ce.mnem), ts->tmp_insn.operands);
        }
    } else {
        str_copy(ce.mnem, sizeof(ce.mnem), classify_a64_fallback_mnem(insn_word));
    }

    const AArch64Cpu &prev = ts->prev_a64;
    const AArch64Cpu &cur  = ctx->a64;
    for (uint32_t r = 0; r < 31U; ++r) {
        if (prev.x[r] != cur.x[r]) {
            if (ce.delta[0] != '\0') str_append(ce.delta, sizeof(ce.delta), ", ");
            str_append(ce.delta, sizeof(ce.delta), "X");
            str_append_i64(ce.delta, sizeof(ce.delta), (int64_t)r);
            str_append(ce.delta, sizeof(ce.delta), ": ");
            str_append_u64_hex(ce.delta, sizeof(ce.delta), prev.x[r]);
            str_append(ce.delta, sizeof(ce.delta), " -> ");
            str_append_u64_hex(ce.delta, sizeof(ce.delta), cur.x[r]);
            if (str_len(ce.delta) + 18U >= sizeof(ce.delta)) break;
        }
    }
    if (prev.sp != cur.sp && str_len(ce.delta) + 18U < sizeof(ce.delta)) {
        if (ce.delta[0] != '\0') str_append(ce.delta, sizeof(ce.delta), ", ");
        str_append(ce.delta, sizeof(ce.delta), "SP: ");
        str_append_u64_hex(ce.delta, sizeof(ce.delta), prev.sp);
        str_append(ce.delta, sizeof(ce.delta), " -> ");
        str_append_u64_hex(ce.delta, sizeof(ce.delta), cur.sp);
    }
    if (ce.delta[0] == '\0' &&
        (prev.n != cur.n || prev.z != cur.z || prev.c != cur.c || prev.v != cur.v)) {
        str_append(ce.delta, sizeof(ce.delta), "NZCV: Z=");
        str_append_i64(ce.delta, sizeof(ce.delta), cur.z ? 1 : 0);
        str_append(ce.delta, sizeof(ce.delta), " C=");
        str_append_i64(ce.delta, sizeof(ce.delta), cur.c ? 1 : 0);
    }
}

void record_x64_code_step(JniSandboxCtx *ctx, uint64_t pc) {
    JniTraceStore *ts = ctx->trace_store;
    if (!ts) return;
    ts->code_total++;
    if (ts->code_count >= MAX_CODE_TRACE) return;

    CodeTraceEntry &ce = ts->code_log[ts->code_count++];
    mem_zero(&ce, sizeof(ce));
    ce.step_no = ts->code_total;
    ce.pc      = pc;

    for (uint8_t i = 0; i < 8U; ++i) {
        vmem_read8(ctx, pc + i, &ce.raw_x86[i]);
    }
    ce.raw_len = 4U;
    format_trace_sym_off(ctx, pc, ce.sym_off, sizeof(ce.sym_off));

    if (g_api && g_api->disasm_one && g_api->disasm_one(pc, &ts->tmp_insn) > 0 &&
        ts->tmp_insn.mnemonic[0] != '\0') {
        ce.raw_len = (ts->tmp_insn.len > 0U && ts->tmp_insn.len <= 8U) ? ts->tmp_insn.len : 4U;
        str_append(ce.mnem, sizeof(ce.mnem), ts->tmp_insn.mnemonic);
        if (ts->tmp_insn.operands[0] != '\0') {
            str_append(ce.mnem, sizeof(ce.mnem), " ");
            str_append(ce.mnem, sizeof(ce.mnem), ts->tmp_insn.operands);
        }
    } else {
        str_copy(ce.mnem, sizeof(ce.mnem), "x64.insn");
    }

    static const char *const X64_NAMES[16] = {
        "RAX","RCX","RDX","RBX","RSP","RBP","RSI","RDI",
        "R8","R9","R10","R11","R12","R13","R14","R15"
    };
    for (uint32_t r = 0; r < 16U; ++r) {
        if (ts->prev_x64.r[r] != ctx->x64.r[r]) {
            if (ce.delta[0] != '\0') str_append(ce.delta, sizeof(ce.delta), ", ");
            str_append(ce.delta, sizeof(ce.delta), X64_NAMES[r]);
            str_append(ce.delta, sizeof(ce.delta), ": ");
            str_append_u64_hex(ce.delta, sizeof(ce.delta), ts->prev_x64.r[r]);
            str_append(ce.delta, sizeof(ce.delta), " -> ");
            str_append_u64_hex(ce.delta, sizeof(ce.delta), ctx->x64.r[r]);
            if (str_len(ce.delta) + 18U >= sizeof(ce.delta)) break;
        }
    }
}

// ============================================================================
// Function Invocation Runner (DT_INIT_ARRAY -> JNI_OnLoad -> Target JNI Method)
// ============================================================================

bool execute_virtual_call(JniSandboxCtx *ctx, uint64_t fn_vaddr,
                          const uint64_t *args, uint32_t n_args,
                          uint64_t *out_ret) {
    ctx->stop         = STOP_NONE;
    ctx->fault_addr   = 0ULL;
    ctx->fault_opcode = 0U;
    ctx->call_steps   = 0U;

    if (ctx->e_machine == EM_AARCH64_ID) {
        mem_zero(&ctx->a64, sizeof(ctx->a64));
        for (uint32_t r = 0; r < 31U; ++r) {
            a64_clear_meta(ctx->a64, r);
        }
        for (uint32_t i = 0; i < n_args && i < 8U; ++i) {
            ctx->a64.x[i] = args[i];
        }
        if (ctx->alg_track_active && ctx->alg_param_reg >= 0 && ctx->alg_param_reg < 8) {
            mem_zero(ctx->alg_spills, sizeof(ctx->alg_spills));
            ParamAlgTrack &pt = ctx->a64.alg[(uint32_t)ctx->alg_param_reg];
            pt.active     = true;
            pt.width_bits = (ctx->alg_param_width == 64U) ? 64U : 32U;
            pt.step_cnt   = 0U;
        }
        ctx->a64.sp        = VSTACK_INIT_SP;
        ctx->a64.x[29]     = VSTACK_INIT_SP;
        ctx->a64.x[30]     = TRAP_FINISH_RET;
        ctx->a64.pc        = fn_vaddr;
        ctx->a64.tpidr_el0 = VTLS_BASE;

        while (ctx->stop == STOP_NONE) {
            if (ctx->call_steps >= MAX_CALL_STEPS) {
                ctx->stop = STOP_MAX_STEPS;
                break;
            }
            ctx->call_steps++;
            ctx->total_steps++;

            const uint64_t pc = ctx->a64.pc;
            const bool trace_this =
                (ctx->active_target_trace && ctx->trace_store != nullptr &&
                 pc >= ctx->img_vbase && pc < ctx->img_vend);
            if (trace_this) {
                uint32_t insn_word = 0U;
                vmem_read32(ctx, pc, &insn_word);
                ctx->trace_store->prev_a64       = ctx->a64;
                ctx->trace_store->cur_insn_pc    = pc;
                ctx->trace_store->in_target_insn = true;
                step_arm64(ctx);
                ctx->trace_store->in_target_insn = false;
                record_a64_code_step(ctx, pc, insn_word);
            } else {
                step_arm64(ctx);
            }
        }
        if (out_ret) *out_ret = ctx->a64.x[0];
        return (ctx->stop == STOP_FN_RETURNED || ctx->stop == STOP_EXITED);
    }

    if (ctx->e_machine == EM_X86_64_ID) {
        mem_zero(&ctx->x64, sizeof(ctx->x64));
        static const uint8_t SYSV_REGS[6] = { 7U, 6U, 2U, 1U, 8U, 9U };
        for (uint32_t i = 0; i < n_args && i < 6U; ++i) {
            ctx->x64.r[SYSV_REGS[i]] = args[i];
        }
        ctx->x64.r[4] = VSTACK_INIT_SP - 8ULL;
        vmem_write64(ctx, ctx->x64.r[4], TRAP_FINISH_RET);
        ctx->x64.rip = fn_vaddr;

        while (ctx->stop == STOP_NONE) {
            if (ctx->call_steps >= MAX_CALL_STEPS) {
                ctx->stop = STOP_MAX_STEPS;
                break;
            }
            ctx->call_steps++;
            ctx->total_steps++;

            const uint64_t pc = ctx->x64.rip;
            const bool trace_this =
                (ctx->active_target_trace && ctx->trace_store != nullptr &&
                 pc >= ctx->img_vbase && pc < ctx->img_vend);
            if (trace_this) {
                ctx->trace_store->prev_x64       = ctx->x64;
                ctx->trace_store->cur_insn_pc    = pc;
                ctx->trace_store->in_target_insn = true;
                step_x86_64_mini(ctx);
                ctx->trace_store->in_target_insn = false;
                record_x64_code_step(ctx, pc);
            } else {
                step_x86_64_mini(ctx);
            }
        }
        if (out_ret) *out_ret = ctx->x64.r[0];
        return (ctx->stop == STOP_FN_RETURNED || ctx->stop == STOP_EXITED);
    }

    return false;
}

uint64_t find_dynsym_vaddr(const JniSandboxCtx *ctx, const char *name) {
    for (uint32_t i = 1; i < ctx->dynsym_count; ++i) {
        if (ctx->dynsyms[i].shndx != 0U && ctx->dynsyms[i].value != 0ULL &&
            str_eq(ctx->dynsyms[i].name, name)) {
            return ctx->load_bias + ctx->dynsyms[i].value;
        }
    }
    if (g_api && g_api->find_symbol) {
        uint64_t sym_v = 0ULL;
        if (g_api->find_symbol(name, &sym_v) && sym_v != 0ULL) {
            return (sym_v < ctx->img_base) ? (ctx->load_bias + sym_v) : sym_v;
        }
    }
    return 0ULL;
}

bool resolve_target_jni_function(const JniSandboxCtx *ctx, const char *requested,
                                 uint64_t *out_vaddr,
                                 char *out_cls, size_t cls_cap,
                                 char *out_name, size_t name_cap,
                                 char *out_sig, size_t sig_cap) {
    out_cls[0]  = '\0';
    out_name[0] = '\0';
    out_sig[0]  = '\0';

    const bool auto_pick = (!requested || requested[0] == '\0' ||
                            str_eq(requested, "auto") || str_eq(requested, "*"));

    // 1. Search dynamically captured RegisterNatives bindings first
    if (auto_pick && ctx->reg_native_count > 0U) {
        const RegisteredNative &rn = ctx->reg_natives[0];
        *out_vaddr = rn.fn_vaddr;
        str_copy(out_cls, cls_cap, rn.class_name);
        str_copy(out_name, name_cap, rn.method_name);
        str_copy(out_sig, sig_cap, rn.sig);
        return true;
    }

    if (!auto_pick) {
        for (uint32_t i = 0; i < ctx->reg_native_count; ++i) {
            const RegisteredNative &rn = ctx->reg_natives[i];
            if (str_eq(rn.method_name, requested) || str_ends_with(requested, rn.method_name)) {
                *out_vaddr = rn.fn_vaddr;
                str_copy(out_cls, cls_cap, rn.class_name);
                str_copy(out_name, name_cap, rn.method_name);
                str_copy(out_sig, sig_cap, rn.sig);
                return true;
            }
        }
    }

    // 2. Search exported Java_* or exact symbol in .dynsym
    for (uint32_t i = 1; i < ctx->dynsym_count; ++i) {
        const DynSymEntry &ds = ctx->dynsyms[i];
        if (ds.shndx == 0U || ds.value == 0ULL || ds.name[0] == '\0') continue;
        if (str_eq(ds.name, "JNI_OnLoad") || str_eq(ds.name, "JNI_OnUnload")) continue;

        if (auto_pick) {
            if (str_starts_with(ds.name, "Java_")) {
                *out_vaddr = ctx->load_bias + ds.value;
                str_copy(out_cls, cls_cap, "jni/ExportedClass");
                str_copy(out_name, name_cap, ds.name);
                str_copy(out_sig, sig_cap, "(Ljava/lang/String;)Ljava/lang/String;");
                return true;
            }
        } else if (str_eq(ds.name, requested) ||
                   (str_starts_with(ds.name, "Java_") && str_ends_with(ds.name, requested))) {
            *out_vaddr = ctx->load_bias + ds.value;
            str_copy(out_cls, cls_cap, "jni/ExportedClass");
            str_copy(out_name, name_cap, ds.name);
            str_copy(out_sig, sig_cap, "(Ljava/lang/String;)Ljava/lang/String;");
            return true;
        }
    }

    // 3. Fallback: any non-JNI_OnLoad exported function if auto_pick, or g_api->find_symbol / raw hex VA
    if (auto_pick) {
        for (uint32_t i = 1; i < ctx->dynsym_count; ++i) {
            const DynSymEntry &ds = ctx->dynsyms[i];
            if (ds.shndx != 0U && ds.value != 0ULL &&
                !str_eq(ds.name, "JNI_OnLoad") && !str_eq(ds.name, "JNI_OnUnload")) {
                *out_vaddr = ctx->load_bias + ds.value;
                str_copy(out_cls, cls_cap, "elf/ExportedTarget");
                str_copy(out_name, name_cap, ds.name);
                str_copy(out_sig, sig_cap, "(Ljava/lang/String;)Ljava/lang/String;");
                return true;
            }
        }
    } else {
        const uint64_t sym_v = find_dynsym_vaddr(ctx, requested);
        if (sym_v != 0ULL) {
            *out_vaddr = sym_v;
            str_copy(out_cls, cls_cap, "elf/SymbolTarget");
            str_copy(out_name, name_cap, requested);
            str_copy(out_sig, sig_cap, "(Ljava/lang/String;)Ljava/lang/String;");
            return true;
        }
        uint64_t hex_v = 0ULL;
        if (requested[0] == '0' && (requested[1] == 'x' || requested[1] == 'X') &&
            parse_hex_u64(requested, &hex_v) && hex_v != 0ULL) {
            *out_vaddr = (hex_v < ctx->img_base) ? (ctx->load_bias + hex_v) : hex_v;
            str_copy(out_cls, cls_cap, "raw/VirtualAddr");
            str_copy(out_name, name_cap, requested);
            str_copy(out_sig, sig_cap, "(Ljava/lang/String;)Ljava/lang/String;");
            return true;
        }
    }

    return false;
}

uint32_t prepare_jni_call_args(JniSandboxCtx *ctx, const char *target_cls,
                               const char *target_sig, const char *payload_str,
                               uint64_t out_args[8]) {
    ctx->alg_param_reg   = -1;
    ctx->alg_param_width = 32U;
    for (uint32_t i = 0; i < 8U; ++i) out_args[i] = 0ULL;
    out_args[0] = ENV_OBJ_ADDR; // X0 = JNIEnv*
    out_args[1] = mint_handle(ctx, HANDLE_OBJECT_PROXY,
                              target_cls[0] ? target_cls : "com/nexus/security/SignBridge",
                              "thiz", "", false);

    uint32_t n_args = 2U;
    if (!target_sig || target_sig[0] != '(') {
        out_args[n_args++] = mint_concrete_jstring(ctx, payload_str);
        return n_args;
    }

    size_t p = 1U;
    while (target_sig[p] != '\0' && target_sig[p] != ')' && n_args < 8U) {
        const char c = target_sig[p];
        if (c == 'L') {
            size_t start = p;
            while (target_sig[p] != '\0' && target_sig[p] != ';') ++p;
            if (target_sig[p] == ';') ++p;
            if (str_starts_with(target_sig + start, "Ljava/lang/String;")) {
                out_args[n_args++] = mint_concrete_jstring(ctx, payload_str);
            } else {
                out_args[n_args++] = mint_handle(ctx, HANDLE_OBJECT_PROXY, "java/lang/Object", "arg", "", false);
            }
        } else if (c == '[') {
            ++p;
            if (target_sig[p] == 'B') {
                ++p;
                out_args[n_args++] = mint_byte_array(ctx, (uint32_t)str_len(payload_str),
                                                     reinterpret_cast<const uint8_t *>(payload_str));
            } else {
                if (target_sig[p] == 'L') {
                    while (target_sig[p] != '\0' && target_sig[p] != ';') ++p;
                }
                if (target_sig[p] != '\0') ++p;
                out_args[n_args++] = mint_byte_array(ctx, 16U, nullptr);
            }
        } else if (c == 'I' || c == 'J' || c == 'S' || c == 'B' || c == 'Z' || c == 'C') {
            ++p;
            if (ctx->alg_param_reg < 0) {
                ctx->alg_param_reg   = (int8_t)n_args;
                ctx->alg_param_width = (c == 'J') ? 64U : 32U;
            }
            uint64_t prim_v = 0ULL;
            if (ctx->has_override_int_arg) {
                prim_v = (c == 'J') ? ctx->override_int_arg : (ctx->override_int_arg & 0xFFFFFFFFULL);
            } else if (n_args == 2U) {
                prim_v = (uint64_t)parse_int_or_zero(payload_str);
            }
            out_args[n_args++] = prim_v;
        } else {
            ++p;
            out_args[n_args++] = 0ULL;
        }
    }
    return n_args;
}

void free_sandbox_ctx(JniSandboxCtx *ctx) {
    if (!ctx || !g_api) return;
    for (uint32_t i = 0; i < ctx->hydrated_page_count; ++i) {
        if (ctx->hydrated_pages[i].data) {
            g_api->free(ctx->hydrated_pages[i].data);
        }
    }
    if (ctx->trace_store) g_api->free(ctx->trace_store);
    if (ctx->img_ram)     g_api->free(ctx->img_ram);
    if (ctx->heap_ram)    g_api->free(ctx->heap_ram);
    if (ctx->tls_ram)     g_api->free(ctx->tls_ram);
    if (ctx->jni_ram)     g_api->free(ctx->jni_ram);
    if (ctx->stack_ram)   g_api->free(ctx->stack_ram);
    g_api->free(ctx);
}

void print_one_mem_watch_row(JniTraceStore *ts, const MemTraceEntry &me) {
    const char *op_lbl = me.is_write ? "WR" : "RD";
    const char *arrow  = me.is_write ? "<=" : "=>";
    const uint32_t col = me.is_write ? COL_MAGENTA : COL_AMBER;
    const char *ansi   = me.is_write ? "\x1b[95m" : "\x1b[93m";

    if (me.width <= 1U) {
        const uint8_t b  = (uint8_t)(me.val & 0xFFULL);
        const char    ch = (b >= 0x20U && b <= 0x7EU) ? (char)b : '.';
        g_api->printf_color(col, ansi,
            "  [MEM-%s 1B] PC=0x%08llx @ 0x%08llx %s 0x%02llx ('%c')\n",
            op_lbl,
            (unsigned long long)me.pc,
            (unsigned long long)me.addr,
            arrow,
            (unsigned long long)b,
            ch);
    } else {
        const uint8_t w = (me.width <= 8U) ? me.width : 8U;
        for (uint8_t i = 0; i < w; ++i) {
            const uint8_t b = (uint8_t)((me.val >> (i * 8U)) & 0xFFULL);
            ts->hex_buf[i]  = (b >= 0x20U && b <= 0x7EU) ? (char)b : '.';
        }
        ts->hex_buf[w] = '\0';
        g_api->printf_color(col, ansi,
            "  [MEM-%s %uB] PC=0x%08llx @ 0x%08llx %s 0x%llx (\"%s\")\n",
            op_lbl,
            (unsigned)w,
            (unsigned long long)me.pc,
            (unsigned long long)me.addr,
            arrow,
            (unsigned long long)me.val,
            ts->hex_buf);
    }
}

__attribute__((noinline))
void print_unidbg_code_and_mem_trace(JniSandboxCtx *ctx) {
    JniTraceStore *ts = ctx->trace_store;
    if (!ts || !g_api) return;

    // 1. [TRACE-CODE] Unidbg emulator.traceCode() section
    const uint32_t show_code = (ts->code_count > 24U) ? 24U : ts->code_count;
    g_api->printf_color(COL_CYAN, "\x1b[96m",
        "\n[TRACE-CODE] Unidbg emulator.traceCode() Instruction & Register Delta Log (%u/%u target .so insns):\n",
        (unsigned)show_code, (unsigned)ts->code_total);

    if (show_code == 0U) {
        g_api->printf_color(COL_DIM, "\x1b[90m",
            "  (No instructions executed inside target .so range [0x%08llx..0x%08llx))\n",
            (unsigned long long)ctx->img_vbase, (unsigned long long)ctx->img_vend);
    } else {
        static const char HEX[] = "0123456789abcdef";
        for (uint32_t i = 0; i < show_code; ++i) {
            const CodeTraceEntry &ce = ts->code_log[i];
            if (ctx->e_machine == EM_AARCH64_ID) {
                if (ce.delta[0] != '\0') {
                    g_api->printf_color(COL_PRIMARY, "\x1b[37m",
                        "  [%04u] 0x%08llx (%-26s)  %08x  %-28s | \xce\x94 %s\n",
                        (unsigned)ce.step_no,
                        (unsigned long long)ce.pc,
                        ce.sym_off,
                        (unsigned)ce.opcode,
                        ce.mnem,
                        ce.delta);
                } else {
                    g_api->printf_color(COL_DIM, "\x1b[90m",
                        "  [%04u] 0x%08llx (%-26s)  %08x  %s\n",
                        (unsigned)ce.step_no,
                        (unsigned long long)ce.pc,
                        ce.sym_off,
                        (unsigned)ce.opcode,
                        ce.mnem);
                }
            } else {
                size_t hp = 0U;
                const uint8_t show_b = (ce.raw_len > 6U) ? 6U : ce.raw_len;
                for (uint8_t b = 0; b < show_b && hp + 3U < sizeof(ts->hex_buf); ++b) {
                    if (b > 0U) ts->hex_buf[hp++] = ' ';
                    ts->hex_buf[hp++] = HEX[(ce.raw_x86[b] >> 4U) & 0xFU];
                    ts->hex_buf[hp++] = HEX[ce.raw_x86[b] & 0xFU];
                }
                ts->hex_buf[hp] = '\0';
                if (ce.delta[0] != '\0') {
                    g_api->printf_color(COL_PRIMARY, "\x1b[37m",
                        "  [%04u] 0x%08llx (%-26s)  %-17s %-26s | \xce\x94 %s\n",
                        (unsigned)ce.step_no,
                        (unsigned long long)ce.pc,
                        ce.sym_off,
                        ts->hex_buf,
                        ce.mnem,
                        ce.delta);
                } else {
                    g_api->printf_color(COL_DIM, "\x1b[90m",
                        "  [%04u] 0x%08llx (%-26s)  %-17s %s\n",
                        (unsigned)ce.step_no,
                        (unsigned long long)ce.pc,
                        ce.sym_off,
                        ts->hex_buf,
                        ce.mnem);
                }
            }
        }
        if (ts->code_total > show_code) {
            g_api->printf_color(COL_DIM, "\x1b[90m",
                "  ... (%u additional target .so instructions traced in [0x%08llx..0x%08llx)) ...\n",
                (unsigned)(ts->code_total - show_code),
                (unsigned long long)ctx->img_vbase,
                (unsigned long long)ctx->img_vend);
        }
    }

    // 2. [TRACE-MEM] Unidbg emulator.traceRead() / traceWrite() Dataflow Watch
    g_api->printf_color(COL_CYAN, "\x1b[96m",
        "\n[TRACE-MEM] Unidbg emulator.traceRead() / traceWrite() Dataflow Watch (RD=%u, WR=%u):\n",
        (unsigned)ts->mem_reads_total, (unsigned)ts->mem_writes_total);

    if (ts->mem_count == 0U) {
        g_api->printf_color(COL_DIM, "\x1b[90m",
            "  (No memory read/write operations captured inside target .so execution)\n");
        return;
    }

    // Pass A: Reconstruct contiguous printable ASCII read & write streams (>= 4 bytes)
    for (uint8_t dir = 0U; dir <= 1U; ++dir) {
        uint64_t run_base = 0ULL;
        uint64_t run_last = 0ULL;
        uint32_t run_len  = 0U;

        for (uint32_t i = 0; i <= ts->mem_count; ++i) {
            bool extend = false;
            char ch     = '\0';
            uint64_t a  = 0ULL;

            if (i < ts->mem_count) {
                const MemTraceEntry &me = ts->mem_log[i];
                if (me.is_write != dir || me.width != 1U) {
                    continue;
                }
                const uint8_t b = (uint8_t)(me.val & 0xFFULL);
                a = me.addr;
                if (b >= 0x20U && b <= 0x7EU) {
                    ch = (char)b;
                    if (run_len > 0U && a == run_last + 1ULL && run_len + 1U < sizeof(ts->stream_buf)) {
                        extend = true;
                    }
                }
            }

            if (extend) {
                ts->stream_buf[run_len++] = ch;
                ts->stream_buf[run_len]   = '\0';
                run_last                  = a;
            } else {
                if (run_len >= 4U) {
                    g_api->printf_color(dir ? COL_GREEN : COL_CYAN, dir ? "\x1b[92m" : "\x1b[96m",
                        "  [STREAM-%s] @ 0x%08llx (%2uB) %s \"%s\"\n",
                        dir ? "WR" : "RD",
                        (unsigned long long)run_base,
                        (unsigned)run_len,
                        dir ? "<=" : "=>",
                        ts->stream_buf);
                }
                if (ch != '\0') {
                    run_base          = a;
                    run_last          = a;
                    run_len           = 1U;
                    ts->stream_buf[0] = ch;
                    ts->stream_buf[1] = '\0';
                } else {
                    run_len = 0U;
                }
            }
        }
    }

    // Pass B: Emit crisp per-instruction traceRead() & traceWrite() watch rows
    // Prioritize heap payload reads (@ 0x20000000+) & byte-level signature buffer writes
    uint32_t rd_shown = 0U;
    for (uint32_t i = 0; i < ts->mem_count && rd_shown < 16U; ++i) {
        const MemTraceEntry &me = ts->mem_log[i];
        if (me.is_write == 0U && me.addr >= VHEAP_BASE && me.addr < VHEAP_LIMIT) {
            print_one_mem_watch_row(ts, me);
            rd_shown++;
        }
    }
    for (uint32_t i = 0; i < ts->mem_count && rd_shown < 16U; ++i) {
        const MemTraceEntry &me = ts->mem_log[i];
        if (me.is_write == 0U && !(me.addr >= VHEAP_BASE && me.addr < VHEAP_LIMIT)) {
            print_one_mem_watch_row(ts, me);
            rd_shown++;
        }
    }

    uint32_t wr_shown = 0U;
    for (uint32_t i = 0; i < ts->mem_count && wr_shown < 16U; ++i) {
        const MemTraceEntry &me = ts->mem_log[i];
        if (me.is_write == 1U && me.width <= 4U) {
            print_one_mem_watch_row(ts, me);
            wr_shown++;
        }
    }
    for (uint32_t i = 0; i < ts->mem_count && wr_shown < 16U; ++i) {
        const MemTraceEntry &me = ts->mem_log[i];
        if (me.is_write == 1U && me.width > 4U) {
            print_one_mem_watch_row(ts, me);
            wr_shown++;
        }
    }
}

const char *short_jni_class(const char *cls) {
    if (!cls || cls[0] == '\0') return "JniClass";
    const char *sl = str_last_char(cls, '/');
    return (sl && sl[1] != '\0') ? (sl + 1) : cls;
}

const char *short_uc_key(const char *key) {
    if (!key || key[0] == '\0') return "env";
    if (str_starts_with(key, "prop:")) {
        return key + 5;
    }
    if (str_starts_with(key, "jni:")) {
        const char *rest = key + 4;
        const char *sl   = str_last_char(rest, '/');
        return (sl && sl[1] != '\0') ? (sl + 1) : rest;
    }
    return key;
}

void annotate_jni_contracts(JniSandboxCtx *ctx, uint64_t target_vaddr, bool has_str_result) {
    if (!ctx || !g_api || !g_api->add_comment) return;
    const uint64_t tbase = g_api->target_base ? g_api->target_base() : ctx->img_base;
    if (tbase == 0ULL) return;

    constexpr size_t kMaxCmtCap = 76U; // strictly < 76 chars (+ NUL terminator)
    bool annotated_target = false;

    for (uint32_t i = 0; i < ctx->reg_native_count; ++i) {
        const RegisteredNative &rn = ctx->reg_natives[i];
        uint64_t fn_va = rn.fn_vaddr;
        if (fn_va >= ctx->img_base && fn_va < ctx->img_vend) {
            fn_va = tbase + (fn_va - ctx->img_base);
        }
        if (rn.fn_vaddr == target_vaddr) {
            annotated_target = true;
        }
        ctx->scratch_a[0] = '\0';
        str_append(ctx->scratch_a, kMaxCmtCap, "JNI_REG:");
        str_append(ctx->scratch_a, kMaxCmtCap, short_jni_class(rn.class_name));
        str_append(ctx->scratch_a, kMaxCmtCap, ".");
        str_append(ctx->scratch_a, kMaxCmtCap, rn.method_name);
        str_append(ctx->scratch_a, kMaxCmtCap, rn.sig);
        g_api->add_comment(fn_va, ctx->scratch_a);
    }

    if (!annotated_target && target_vaddr != 0ULL && ctx->target_name[0] != '\0') {
        uint64_t fn_va = target_vaddr;
        if (fn_va >= ctx->img_base && fn_va < ctx->img_vend) {
            fn_va = tbase + (fn_va - ctx->img_base);
        }
        ctx->scratch_a[0] = '\0';
        str_append(ctx->scratch_a, kMaxCmtCap, "JNI_REG:");
        str_append(ctx->scratch_a, kMaxCmtCap, short_jni_class(ctx->target_cls));
        str_append(ctx->scratch_a, kMaxCmtCap, ".");
        str_append(ctx->scratch_a, kMaxCmtCap, ctx->target_name);
        str_append(ctx->scratch_a, kMaxCmtCap, ctx->target_sig);
        g_api->add_comment(fn_va, ctx->scratch_a);
    }

    uint32_t uc_idx = 0U;
    for (uint32_t i = 0; i < ctx->solution_count; ++i) {
        const EnvSolution &sol = ctx->solutions[i];
        if (!sol.used || !sol.solved) continue;
        ctx->scratch_a[0] = '\0';
        str_append(ctx->scratch_a, kMaxCmtCap, "UC_SMT:");
        str_append(ctx->scratch_a, kMaxCmtCap, short_uc_key(sol.key));
        str_append(ctx->scratch_a, kMaxCmtCap, "=");
        if (sol.is_int) {
            str_append_i64(ctx->scratch_a, kMaxCmtCap, sol.int_val);
        } else {
            str_append(ctx->scratch_a, kMaxCmtCap, sol.str_val);
        }
        g_api->add_comment(tbase + 0x10ULL + (uint64_t)uc_idx, ctx->scratch_a);
        uc_idx++;
    }

    if (ctx->has_override_int_arg) {
        ctx->scratch_a[0] = '\0';
        str_append(ctx->scratch_a, kMaxCmtCap, "UC_SMT:jni_guard_factor=");
        str_append_u64_hex(ctx->scratch_a, kMaxCmtCap, ctx->override_int_arg);
        g_api->add_comment(tbase + 0x10ULL + (uint64_t)uc_idx, ctx->scratch_a);
        uc_idx++;
    }

    if (has_str_result && ctx->out_utf[0] != '\0') {
        ctx->scratch_a[0] = '\0';
        str_append(ctx->scratch_a, kMaxCmtCap, "JNI_OUT:");
        str_append(ctx->scratch_a, kMaxCmtCap, ctx->out_utf);
        g_api->add_comment(tbase, ctx->scratch_a);
    }
}

struct JniPassOutcome {
    bool     has_str_ret;
    uint32_t init_ctors_run;
    uint64_t onload_vaddr;
    uint64_t onload_ret;
    uint64_t target_vaddr;
    uint64_t jni_ret;
    uint64_t ret_data_vaddr;
    uint32_t ret_data_len;
    uint8_t  ret_kind;
    char     payload_used[160];
};

void print_sandbox_header(const JniSandboxCtx *ctx) {
    const char *arch_label = (ctx->e_machine == EM_AARCH64_ID) ? "ARM64 (AArch64)" : "x86_64";
    g_api->printf_color(COL_CYAN, "\x1b[96m",
        "\n=== [UNIDBG-JNI] Zero-Mock Android Bionic + 236-Slot JNIEnv + UC-SymExec Sandbox ===\n");
    g_api->printf_color(COL_PRIMARY, "\x1b[37m",
        "  SONAME / Image : %s | Arch: %s | Bias: 0x%08llx | Span: %llu KiB\n",
        ctx->soname[0] ? ctx->soname : "(anonymous .so)",
        arch_label,
        (unsigned long long)ctx->load_bias,
        (unsigned long long)(ctx->img_size / 1024ULL));
    g_api->printf_color(COL_DIM, "\x1b[90m",
        "  Memory Map     : .so=[0x%08llx..0x%08llx) Heap=[0x20000000..0x20020000) TLS=0x60000000\n"
        "                   JavaVM*=0x70000000 JNIEnv*=0x70000100 (236 slots) Stack=[0x7fff0000..0x80000000)\n"
        "  Dynamic Linker : %u relocs applied | %u .dynsym entries | %u Bionic PLT/GOT trampolines\n",
        (unsigned long long)ctx->img_base,
        (unsigned long long)(ctx->img_base + ctx->img_size),
        (unsigned)ctx->reloc_applied_count,
        (unsigned)ctx->dynsym_count,
        (unsigned)ctx->import_count);
}

void print_reg_natives_and_uc_tables(const JniSandboxCtx *ctx, const JniPassOutcome &out) {
    g_api->printf_color(COL_CYAN, "\x1b[96m",
        "\n[REGISTER-NATIVES] Dynamic JNI_OnLoad Native Bindings (%u captured",
        (unsigned)ctx->reg_native_count);
    if (out.onload_vaddr != 0ULL) {
        g_api->printf_color(COL_CYAN, "\x1b[96m",
            " | JNI_OnLoad=0x%08llx -> 0x%08llx | ctors=%u):\n",
            (unsigned long long)out.onload_vaddr,
            (unsigned long long)(out.onload_ret & 0xFFFFFFFFULL),
            (unsigned)out.init_ctors_run);
    } else {
        g_api->printf_color(COL_CYAN, "\x1b[96m", " | no JNI_OnLoad export | ctors=%u):\n",
            (unsigned)out.init_ctors_run);
    }

    if (ctx->reg_native_count == 0U) {
        g_api->printf_color(COL_DIM, "\x1b[90m",
            "  (No RegisterNatives calls observed — invoked exported symbol directly)\n");
    } else {
        g_api->printf_color(COL_DIM, "\x1b[90m",
            "  #  | JAVA CLASS                       | METHOD             | SIGNATURE                              | HIDDEN NATIVE VA\n");
        for (uint32_t i = 0; i < ctx->reg_native_count; ++i) {
            const RegisteredNative &rn = ctx->reg_natives[i];
            g_api->printf_color(COL_GREEN, "\x1b[92m",
                "  %-2u | %-32s | %-18s | %-38s | 0x%08llx\n",
                (unsigned)i, rn.class_name, rn.method_name, rn.sig,
                (unsigned long long)rn.fn_vaddr);
        }
    }

    uint32_t solved_cnt = 0U;
    for (uint32_t i = 0; i < ctx->solution_count; ++i) {
        if (ctx->solutions[i].used && ctx->solutions[i].solved) solved_cnt++;
    }
    g_api->printf_color(COL_MAGENTA, "\x1b[95m",
        "\n[UC-SMT] Under-Constrained Symbolic Environment Solver (%u auto-solved constraints):\n",
        (unsigned)solved_cnt);
    if (solved_cnt == 0U) {
        g_api->printf_color(COL_DIM, "\x1b[90m",
            "  (No symbolic Android property / JNI environment guards encountered)\n");
    } else {
        for (uint32_t i = 0; i < ctx->solution_count; ++i) {
            const EnvSolution &sol = ctx->solutions[i];
            if (!sol.used || !sol.solved) continue;
            if (sol.is_int) {
                g_api->printf_color(COL_PRIMARY, "\x1b[37m",
                    "  + %-52s %s %lld  =>  backfilled %lld\n",
                    sol.key, sol.op_str,
                    (long long)sol.cmp_rhs, (long long)sol.int_val);
            } else {
                g_api->printf_color(COL_PRIMARY, "\x1b[37m",
                    "  + %-52s %s \"%s\"\n",
                    sol.key, sol.op_str, sol.str_val);
            }
        }
    }
}

JniSandboxCtx *exec_jni_sandbox_pass(const char *req_method, const char *req_payload,
                                     bool verbose, bool show_banner,
                                     bool enable_alg_solve,
                                     bool has_override_int, uint64_t override_int,
                                     JniPassOutcome *out) {
    if (!g_api || !g_api->has_target()) {
        if (g_api) {
            g_api->printf_color(COL_RED, "\x1b[91m",
                "[UNIDBG-JNI] No target loaded. Run `load samples/arm64_jni_sign_demo.so` first.\n");
        }
        return nullptr;
    }

    size_t raw_sz = 0U;
    const uint8_t *raw_elf = g_api->raw_image ? g_api->raw_image(&raw_sz) : nullptr;
    if (!raw_elf || raw_sz < sizeof(Elf64Ehdr)) {
        g_api->printf_color(COL_RED, "\x1b[91m",
            "[UNIDBG-JNI] Raw ELF64 image unavailable or truncated.\n");
        return nullptr;
    }

    JniSandboxCtx *ctx = static_cast<JniSandboxCtx *>(g_api->malloc(sizeof(JniSandboxCtx)));
    if (!ctx) {
        g_api->printf_color(COL_RED, "\x1b[91m", "[UNIDBG-JNI] Out of heap memory for JniSandboxCtx.\n");
        return nullptr;
    }
    mem_zero(ctx, sizeof(JniSandboxCtx));
    mem_zero(out, sizeof(JniPassOutcome));

    JniVfsConfig *vcfg = ensure_vfs_cfg();
    ctx->raw_elf               = raw_elf;
    ctx->raw_sz                = raw_sz;
    ctx->verbose_trace         = verbose;
    ctx->heap_cur              = VHEAP_BASE + 0x10ULL;
    ctx->vfs_pid               = (vcfg && vcfg->pid > 0U) ? vcfg->pid : DEFAULT_VFS_PID;
    ctx->vfs_uid               = vcfg ? vcfg->uid : DEFAULT_VFS_UID;
    ctx->cntvct_step           = (vcfg && vcfg->cntvct_step > 0U) ? vcfg->cntvct_step : DEFAULT_CNTVCT_STEP;
    ctx->virtual_cntvct        = 0x0000012000001000ULL;
    ctx->virtual_nsec          = 123456000ULL;
    ctx->has_override_int_arg  = has_override_int;
    ctx->override_int_arg      = override_int;
    ctx->enable_jnisolve_pass1 = enable_alg_solve;
    ctx->alg_param_reg         = -1;
    ctx->alg_param_width       = 32U;

    if (vcfg && vcfg->pkg_override[0] != '\0') {
        str_copy(ctx->active_pkg_name, sizeof(ctx->active_pkg_name), vcfg->pkg_override);
    } else {
        str_copy(ctx->active_pkg_name, sizeof(ctx->active_pkg_name), "com.nexus.enterprise");
    }

    if (verbose) {
        ctx->trace_store = static_cast<JniTraceStore *>(g_api->malloc(sizeof(JniTraceStore)));
        if (ctx->trace_store) {
            mem_zero(ctx->trace_store, sizeof(JniTraceStore));
        }
    }

    ctx->heap_ram  = static_cast<uint8_t *>(g_api->malloc((size_t)VHEAP_SIZE));
    ctx->tls_ram   = static_cast<uint8_t *>(g_api->malloc((size_t)VTLS_SIZE));
    ctx->jni_ram   = static_cast<uint8_t *>(g_api->malloc((size_t)VJNI_SIZE));
    ctx->stack_ram = static_cast<uint8_t *>(g_api->malloc((size_t)VSTACK_SIZE));

    if (!ctx->heap_ram || !ctx->tls_ram || !ctx->jni_ram || !ctx->stack_ram) {
        g_api->printf_color(COL_RED, "\x1b[91m", "[UNIDBG-JNI] Failed to allocate virtual RAM regions.\n");
        free_sandbox_ctx(ctx);
        return nullptr;
    }

    mem_zero(ctx->heap_ram,  (size_t)VHEAP_SIZE);
    mem_zero(ctx->tls_ram,   (size_t)VTLS_SIZE);
    mem_zero(ctx->jni_ram,   (size_t)VJNI_SIZE);
    mem_zero(ctx->stack_ram, (size_t)VSTACK_SIZE);

    if (!map_and_link_elf64_so(ctx)) {
        g_api->printf_color(COL_RED, "\x1b[91m",
            "[UNIDBG-JNI] Target is not a valid 64-bit ELF shared object / executable.\n");
        free_sandbox_ctx(ctx);
        return nullptr;
    }

    if (ctx->e_machine != EM_AARCH64_ID && ctx->e_machine != EM_X86_64_ID) {
        g_api->printf_color(COL_RED, "\x1b[91m",
            "[UNIDBG-JNI] Unsupported ELF e_machine=%u (expected EM_AARCH64=183 or EM_X86_64=62).\n",
            (unsigned)ctx->e_machine);
        free_sandbox_ctx(ctx);
        return nullptr;
    }

    init_jni_and_tls_tables(ctx);

    if (show_banner) {
        print_sandbox_header(ctx);
        if (verbose) {
            g_api->printf_color(COL_AMBER, "\x1b[93m", "\n--- [LIVE EXECUTION & TAINT TRACE] ---\n");
        }
    }

    // Step 2: Execute DT_INIT and DT_INIT_ARRAY constructors if present
    if (ctx->dt_init_vaddr != 0ULL) {
        uint64_t dummy_ret = 0ULL;
        ctx->scratch_a[0] = '\0';
        str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "Running DT_INIT constructor @ ");
        str_append_u64_hex(ctx->scratch_a, sizeof(ctx->scratch_a), ctx->dt_init_vaddr);
        record_audit(ctx, "INIT-ARRAY", ctx->scratch_a, COL_CYAN, "\x1b[96m");
        if (execute_virtual_call(ctx, ctx->dt_init_vaddr, nullptr, 0U, &dummy_ret)) {
            out->init_ctors_run++;
        }
    }
    if (ctx->dt_init_array_vaddr != 0ULL && ctx->dt_init_array_sz >= 8ULL) {
        const uint32_t n_ctors = (uint32_t)(ctx->dt_init_array_sz / 8ULL);
        for (uint32_t i = 0; i < n_ctors && i < 32U; ++i) {
            uint64_t fn_ptr = 0ULL;
            if (!vmem_read64(ctx, ctx->dt_init_array_vaddr + (uint64_t)i * 8ULL, &fn_ptr)) break;
            if (fn_ptr == 0ULL || fn_ptr == ~0ULL) continue;
            if (fn_ptr < ctx->img_base) fn_ptr += ctx->load_bias;

            ctx->scratch_a[0] = '\0';
            str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "Running DT_INIT_ARRAY[");
            str_append_i64(ctx->scratch_a, sizeof(ctx->scratch_a), (int64_t)i);
            str_append(ctx->scratch_a, sizeof(ctx->scratch_a), "] @ ");
            str_append_u64_hex(ctx->scratch_a, sizeof(ctx->scratch_a), fn_ptr);
            record_audit(ctx, "INIT-ARRAY", ctx->scratch_a, COL_CYAN, "\x1b[96m");

            uint64_t dummy_ret = 0ULL;
            if (!execute_virtual_call(ctx, fn_ptr, nullptr, 0U, &dummy_ret)) {
                g_api->printf_color(COL_RED, "\x1b[91m",
                    "[UNIDBG-JNI] DT_INIT_ARRAY[%u] faulted (stop=%u, addr=0x%llx, op=0x%08x)\n",
                    (unsigned)i, (unsigned)ctx->stop,
                    (unsigned long long)ctx->fault_addr, (unsigned)ctx->fault_opcode);
                free_sandbox_ctx(ctx);
                return nullptr;
            }
            out->init_ctors_run++;
        }
    }

    // Step 3: Locate & Execute JNI_OnLoad(JavaVM *vm = 0x70000000, void *reserved = 0)
    out->onload_vaddr = find_dynsym_vaddr(ctx, "JNI_OnLoad");
    if (out->onload_vaddr != 0ULL) {
        const uint64_t onload_args[2] = { VM_OBJ_ADDR, 0ULL };
        if (!execute_virtual_call(ctx, out->onload_vaddr, onload_args, 2U, &out->onload_ret)) {
            g_api->printf_color(COL_RED, "\x1b[91m",
                "[UNIDBG-JNI] JNI_OnLoad @ 0x%08llx faulted (stop=%u, fault_addr=0x%llx, op=0x%08x)!\n",
                (unsigned long long)out->onload_vaddr, (unsigned)ctx->stop,
                (unsigned long long)ctx->fault_addr, (unsigned)ctx->fault_opcode);
            free_sandbox_ctx(ctx);
            return nullptr;
        }
    }

    // Step 4: Resolve Requested Target JNI Function & Payload
    const char *method_query = req_method;
    const char *payload_str  = (req_payload && req_payload[0] != '\0')
                               ? req_payload
                               : "order_id=9527&amt=100";

    if (!resolve_target_jni_function(ctx, method_query, &out->target_vaddr,
                                     ctx->target_cls, sizeof(ctx->target_cls),
                                     ctx->target_name, sizeof(ctx->target_name),
                                     ctx->target_sig, sizeof(ctx->target_sig))) {
        if (method_query && method_query[0] != '\0' &&
            (!req_payload || req_payload[0] == '\0') &&
            (str_contains_char(method_query, '=') || str_contains_char(method_query, '&')) &&
            resolve_target_jni_function(ctx, nullptr, &out->target_vaddr,
                                        ctx->target_cls, sizeof(ctx->target_cls),
                                        ctx->target_name, sizeof(ctx->target_name),
                                        ctx->target_sig, sizeof(ctx->target_sig))) {
            payload_str = method_query;
        } else {
            g_api->printf_color(COL_RED, "\x1b[91m",
                "[UNIDBG-JNI] Target JNI method or symbol '%s' not found.\n",
                (method_query && method_query[0]) ? method_query : "(auto)");
            free_sandbox_ctx(ctx);
            return nullptr;
        }
    }

    str_copy(out->payload_used, sizeof(out->payload_used), payload_str);
    const uint32_t n_call_args = prepare_jni_call_args(ctx, ctx->target_cls, ctx->target_sig,
                                                       payload_str, ctx->call_args);

    ctx->alg_track_active    = enable_alg_solve;
    ctx->active_target_trace = (verbose && ctx->trace_store != nullptr);
    const bool call_ok = execute_virtual_call(ctx, out->target_vaddr, ctx->call_args,
                                              n_call_args, &out->jni_ret);
    ctx->active_target_trace = false;
    ctx->alg_track_active    = false;

    if (!call_ok) {
        const uint64_t err_pc = (ctx->e_machine == EM_AARCH64_ID) ? ctx->a64.pc : ctx->x64.rip;
        g_api->printf_color(COL_RED, "\x1b[91m",
            "[UNIDBG-JNI] Target '%s' @ 0x%08llx halted early (stop=%u, PC=0x%08llx, fault=0x%llx, op=0x%08x)\n",
            ctx->target_name, (unsigned long long)out->target_vaddr, (unsigned)ctx->stop,
            (unsigned long long)err_pc, (unsigned long long)ctx->fault_addr,
            (unsigned)ctx->fault_opcode);
        free_sandbox_ctx(ctx);
        return nullptr;
    }

    const JniHandle *ret_h = lookup_handle(ctx, out->jni_ret);
    if (ret_h) {
        out->ret_kind       = (uint8_t)ret_h->kind;
        out->ret_data_vaddr = ret_h->data_vaddr;
        out->ret_data_len   = ret_h->data_len;
        if (ret_h->kind == HANDLE_STRING) {
            out->has_str_ret = true;
            vmem_read_cstr(ctx, ret_h->data_vaddr, ctx->out_utf, sizeof(ctx->out_utf));
        }
    }

    return ctx;
}

int run_unidbg_jni_sandbox(const char *req_method, const char *req_payload, bool verbose) {
    if (!g_api) return 1;
    JniPassOutcome *out = static_cast<JniPassOutcome *>(g_api->malloc(sizeof(JniPassOutcome)));
    if (!out) return 1;

    JniSandboxCtx *ctx = exec_jni_sandbox_pass(req_method, req_payload, verbose, true,
                                               false, false, 0ULL, out);
    if (!ctx) {
        g_api->free(out);
        return 1;
    }

    print_reg_natives_and_uc_tables(ctx, *out);

    // 5c. [ENV-TRACE] Bionic, Raw SVC & JNI Call Audit Trail
    g_api->printf_color(COL_AMBER, "\x1b[93m",
        "\n[ENV-TRACE] Bionic & JNI Call Audit Trail (%u events | JNI=%u, Bionic=%u, RawSVC=%u, LazyProxy=%u):\n",
        (unsigned)ctx->audit_total,
        (unsigned)ctx->jni_call_count,
        (unsigned)ctx->bionic_call_count,
        (unsigned)ctx->svc_call_count,
        (unsigned)ctx->lazy_proxy_count);
    for (uint32_t i = 0; i < ctx->audit_count; ++i) {
        g_api->printf_color(COL_DIM, "\x1b[90m",
            "  [%02u] %-16s | %s\n",
            (unsigned)(i + 1U), ctx->audit_log[i].tag, ctx->audit_log[i].detail);
    }

    if (verbose && ctx->trace_store) {
        print_unidbg_code_and_mem_trace(ctx);
    }

    // 5d. [JNI-RESULT] Decoded Return Value
    g_api->printf_color(COL_GREEN, "\x1b[92m",
        "\n[JNI-RESULT] Target: %s::%s @ 0x%08llx | Payload: \"%s\"\n",
        ctx->target_cls, ctx->target_name,
        (unsigned long long)out->target_vaddr, out->payload_used);

    if (out->has_str_ret) {
        g_api->printf_color(COL_GREEN, "\x1b[92m",
            "  Return Handle  : 0x%08llx (jstring -> UTF-8 @ 0x%08llx)\n"
            "  Decoded String : \"%s\"\n"
            "  Emulated Steps : %u instructions (Zero-Mock SUCCESS)\n",
            (unsigned long long)out->jni_ret,
            (unsigned long long)out->ret_data_vaddr,
            ctx->out_utf,
            (unsigned)ctx->total_steps);
        g_api->ui_notify("unidbg_jni: Zero-Mock ARM64 JNI signature & UC-SMT guards solved!");
    } else if (out->ret_kind == (uint8_t)HANDLE_BYTE_ARRAY) {
        g_api->printf_color(COL_GREEN, "\x1b[92m",
            "  Return Handle  : 0x%08llx (jbyteArray, len=%u @ 0x%08llx) | Steps: %u\n",
            (unsigned long long)out->jni_ret, (unsigned)out->ret_data_len,
            (unsigned long long)out->ret_data_vaddr, (unsigned)ctx->total_steps);
        g_api->ui_notify("unidbg_jni: Zero-Mock JNI byte[] call completed");
    } else {
        g_api->printf_color(COL_GREEN, "\x1b[92m",
            "  Return Value   : 0x%016llx (%lld) | Emulated Steps: %u\n",
            (unsigned long long)out->jni_ret, (long long)out->jni_ret,
            (unsigned)ctx->total_steps);
        g_api->ui_notify("unidbg_jni: Zero-Mock JNI execution completed");
    }

    annotate_jni_contracts(ctx, out->target_vaddr, out->has_str_ret);

    free_sandbox_ctx(ctx);
    g_api->free(out);
    return 0;
}

// ============================================================================
// Shell Command Handlers: jnirun, jnitrace, jnisolve, jnivfs, jnisnap
// ============================================================================

void join_payload_args(int argc, char **argv, int start_idx, char *out, size_t cap) {
    if (!out || cap == 0) return;
    out[0] = '\0';
    for (int i = start_idx; i < argc; ++i) {
        if (!argv[i]) continue;
        if (out[0] != '\0') str_append(out, cap, " ");
        str_append(out, cap, argv[i]);
    }
}

extern "C" int cmd_jnirun(int argc, char **argv) {
    const char *method = (argc >= 2) ? argv[1] : nullptr;
    char payload[160];
    payload[0] = '\0';
    if (argc >= 3) {
        join_payload_args(argc, argv, 2, payload, sizeof(payload));
    }
    return run_unidbg_jni_sandbox(method, (argc >= 3) ? payload : nullptr, false);
}

extern "C" int cmd_jnitrace(int argc, char **argv) {
    const char *method = (argc >= 2) ? argv[1] : nullptr;
    char payload[160];
    payload[0] = '\0';
    if (argc >= 3) {
        join_payload_args(argc, argv, 2, payload, sizeof(payload));
    }
    return run_unidbg_jni_sandbox(method, (argc >= 3) ? payload : nullptr, true);
}

struct JniSolveWorkspace {
    char           payload[160];
    char           baseline_out[144];
    char           ascii_tag[16];
    JniPassOutcome pass1_out;
    JniPassOutcome pass2_out;
};

void format_witness_ascii_be(uint64_t val, uint8_t width_bits, char *out, size_t cap) {
    if (!out || cap < 6U) return;
    out[0] = '\0';
    const unsigned n_bytes = (width_bits == 64U && (val >> 32U) != 0ULL) ? 8U : 4U;
    if (n_bytes + 1U > cap) return;
    for (unsigned i = 0; i < n_bytes; ++i) {
        const unsigned sh = (n_bytes - 1U - i) * 8U;
        const uint8_t  b  = (uint8_t)((val >> sh) & 0xFFULL);
        if (b < 0x20U || b > 0x7EU) {
            out[0] = '\0';
            return;
        }
        out[i] = (char)b;
    }
    out[n_bytes] = '\0';
}

extern "C" int cmd_jnisolve(int argc, char **argv) {
    if (!g_api) return 1;
    JniSolveWorkspace *ws = static_cast<JniSolveWorkspace *>(g_api->malloc(sizeof(JniSolveWorkspace)));
    if (!ws) {
        g_api->printf_color(COL_RED, "\x1b[91m", "[JNISOLVE] Out of heap memory.\n");
        return 1;
    }
    mem_zero(ws, sizeof(JniSolveWorkspace));

    const char *method = (argc >= 2) ? argv[1] : nullptr;
    if (argc >= 3) {
        join_payload_args(argc, argv, 2, ws->payload, sizeof(ws->payload));
    }

    // Pass 1: Concrete Unidbg Baseline (arg = 0) + Coupled Bitvector Guard Capture
    JniSandboxCtx *ctx1 = exec_jni_sandbox_pass(
        method, (argc >= 3) ? ws->payload : nullptr,
        false, false, true, false, 0ULL, &ws->pass1_out);
    if (!ctx1) {
        g_api->free(ws);
        return 1;
    }

    str_copy(ws->baseline_out, sizeof(ws->baseline_out),
             ws->pass1_out.has_str_ret ? ctx1->out_utf : "(non-string)");

    const bool     captured    = ctx1->alg_captured_cmp;
    const uint64_t solved_val  = ctx1->alg_solved_val;
    const uint8_t  solved_bits = (ctx1->alg_captured_width == 64U) ? 64U : 32U;

    if (!captured) {
        print_sandbox_header(ctx1);
        print_reg_natives_and_uc_tables(ctx1, ws->pass1_out);

        g_api->printf_color(COL_CYAN, "\x1b[96m",
            "\n[JNISOLVE // ANTI-UNIDBG CONCOLIC HONEYPOT & GUARD REPORT]\n");
        g_api->printf_color(COL_PRIMARY, "\x1b[37m",
            "  Target Method / VA            : %s::%s @ 0x%08llx (Payload: \"%s\")\n"
            "  Baseline (Naive Unidbg arg=0) : \"%s\" [SINGLE-PATH / NO HONEYPOT DIVERGENCE]\n"
            "  Solved Guard Witness          : (none — no coupled algebraic int/long guard on JNI args)\n",
            ctx1->target_cls, ctx1->target_name,
            (unsigned long long)ws->pass1_out.target_vaddr,
            ws->pass1_out.payload_used,
            ws->baseline_out);
        g_api->printf_color(COL_GREEN, "\x1b[92m",
            "  Verified True Signature       : \"%s\" [VERIFIED]\n"
            "  Anti-Unidbg Defenses Passed   : Raw SVC #0=%u, Consistent ProcFS=%u, CNTVCT_EL0=%u, ARM64-SMC=%u\n",
            ws->baseline_out,
            (unsigned)ctx1->svc_call_count,
            (unsigned)ctx1->vfs_open_count,
            (unsigned)ctx1->cntvct_trap_count,
            (unsigned)ctx1->smc_event_count);

        annotate_jni_contracts(ctx1, ws->pass1_out.target_vaddr, ws->pass1_out.has_str_ret);
        free_sandbox_ctx(ctx1);
        g_api->free(ws);
        return 0;
    }

    // Free Pass 1 sandbox before allocating Pass 2 to keep Ring-0 peak heap minimal
    free_sandbox_ctx(ctx1);
    ctx1 = nullptr;

    // Pass 2: Re-execute with Solved Guard Witness (override_int_arg = solved_val)
    JniSandboxCtx *ctx2 = exec_jni_sandbox_pass(
        method, (argc >= 3) ? ws->payload : nullptr,
        false, true, false, true, solved_val, &ws->pass2_out);
    if (!ctx2) {
        g_api->free(ws);
        return 1;
    }

    print_reg_natives_and_uc_tables(ctx2, ws->pass2_out);

    const char *solved_str = ws->pass2_out.has_str_ret ? ctx2->out_utf : "(non-string)";
    const bool  is_honeypot = !str_eq(ws->baseline_out, solved_str);
    format_witness_ascii_be(solved_val, solved_bits, ws->ascii_tag, sizeof(ws->ascii_tag));

    g_api->printf_color(COL_CYAN, "\x1b[96m",
        "\n[JNISOLVE // ANTI-UNIDBG CONCOLIC HONEYPOT & GUARD REPORT]\n");
    g_api->printf_color(COL_PRIMARY, "\x1b[37m",
        "  Target Method / VA            : %s::%s @ 0x%08llx (Payload: \"%s\")\n",
        ctx2->target_cls, ctx2->target_name,
        (unsigned long long)ws->pass2_out.target_vaddr,
        ws->pass2_out.payload_used);
    g_api->printf_color(is_honeypot ? COL_AMBER : COL_PRIMARY,
                        is_honeypot ? "\x1b[93m" : "\x1b[37m",
        "  Baseline (Naive Unidbg arg=0) : \"%s\" %s\n",
        ws->baseline_out,
        is_honeypot ? "[DECOY / HONEYPOT BRANCH!]" : "[BASELINE]");

    if (ws->ascii_tag[0] != '\0') {
        g_api->printf_color(COL_MAGENTA, "\x1b[95m",
            "  Solved Guard Witness          : auth_factor = 0x%llx (\"%s\") [INVERTED MOD 2^%u]\n",
            (unsigned long long)solved_val, ws->ascii_tag, (unsigned)solved_bits);
    } else {
        g_api->printf_color(COL_MAGENTA, "\x1b[95m",
            "  Solved Guard Witness          : auth_factor = 0x%llx [INVERTED MOD 2^%u]\n",
            (unsigned long long)solved_val, (unsigned)solved_bits);
    }

    g_api->printf_color(COL_GREEN, "\x1b[92m",
        "  Verified True Signature       : \"%s\" [REAL PRODUCTION BRANCH UNLOCKED!]\n"
        "  Anti-Unidbg Defenses Passed   : Raw SVC #0=%u, Consistent ProcFS=%u, CNTVCT_EL0=%u, ARM64-SMC=%u\n",
        solved_str,
        (unsigned)ctx2->svc_call_count,
        (unsigned)ctx2->vfs_open_count,
        (unsigned)ctx2->cntvct_trap_count,
        (unsigned)ctx2->smc_event_count);

    g_api->ui_notify("jnisolve: Anti-Unidbg honeypot bypassed & real JNI production signature solved!");

    annotate_jni_contracts(ctx2, ws->pass2_out.target_vaddr, ws->pass2_out.has_str_ret);

    free_sandbox_ctx(ctx2);
    g_api->free(ws);
    return 0;
}

extern "C" int cmd_jnivfs(int argc, char **argv) {
    if (!g_api) return 1;
    JniVfsConfig *cfg = ensure_vfs_cfg();
    if (!cfg) {
        g_api->printf_color(COL_RED, "\x1b[91m", "[JNIVFS] Failed to allocate VFS config store.\n");
        return 1;
    }

    if (argc < 2 || str_eq(argv[1], "status")) {
        const char *pkg_src = (cfg->last_solved_pkg[0] != '\0')
                              ? "auto-synced from UC-SMT ActivityThread.currentPackageName()"
                              : ((cfg->pkg_override[0] != '\0') ? "manual override" : "default");
        g_api->printf_color(COL_CYAN, "\x1b[96m",
            "\n=== [JNIVFS] Synthetic 3-Way Consistent Android /proc/self & Bionic VFS ===\n");
        g_api->printf_color(COL_PRIMARY, "\x1b[37m",
            "  Active Package : %s (%s)\n"
            "  Process / User : pid=%u | tid=%u | uid=%u | TracerPid=0\n"
            "  Virtual Timer  : CNTVCT_EL0=+%u ticks/read | CNTFRQ_EL0=19.2 MHz\n"
            "  Active .so Map : 0x%08llx-0x%08llx (%s)\n",
            effective_vfs_pkg(cfg), pkg_src,
            (unsigned)cfg->pid, (unsigned)cfg->pid, (unsigned)cfg->uid,
            (unsigned)cfg->cntvct_step,
            (unsigned long long)cfg->last_img_base,
            (unsigned long long)cfg->last_img_vend,
            cfg->last_soname);
        g_api->printf_color(COL_GREEN, "\x1b[92m",
            "  Negative Guard : /su, magisk, frida, xposed, substrate -> -ENOENT\n"
            "  Mounted Files  : /proc/self/status, /proc/self/maps, /proc/self/cmdline,\n"
            "                   /proc/cpuinfo, /system/build.prop\n");
        return 0;
    }

    if (str_eq(argv[1], "reset") || str_eq(argv[1], "clear")) {
        reset_vfs_cfg_defaults(cfg);
        g_api->printf_color(COL_GREEN, "\x1b[92m",
            "[JNIVFS] Reset synthetic Android ProcFS configuration to clean defaults (pid=%u, uid=%u).\n",
            (unsigned)cfg->pid, (unsigned)cfg->uid);
        return 0;
    }

    if (str_eq(argv[1], "cat")) {
        if (argc < 3 || !argv[2]) {
            g_api->printf_color(COL_AMBER, "\x1b[93m", "Usage: jnivfs cat <path>\n");
            return 1;
        }
        const char *path = argv[2];
        if (is_anti_root_or_hook_path(path)) {
            g_api->printf_color(COL_AMBER, "\x1b[93m",
                "[JNIVFS] openat(\"%s\") -> -ENOENT (clean anti-root/anti-frida negative filter)\n",
                path);
            return 0;
        }
        uint32_t flen = 0U;
        if (!synthesize_vfs_file(path, effective_vfs_pkg(cfg), cfg->last_soname,
                                 cfg->last_img_base, cfg->last_img_vend,
                                 cfg->pid, cfg->uid,
                                 cfg->cat_buf, sizeof(cfg->cat_buf), &flen)) {
            g_api->printf_color(COL_RED, "\x1b[91m",
                "[JNIVFS] Virtual path '%s' not mounted (-ENOENT).\n", path);
            return 1;
        }
        g_api->printf_color(COL_CYAN, "\x1b[96m",
            "--- [JNIVFS] %s (%u bytes) ---\n", path, (unsigned)flen);
        g_api->printf_color(COL_PRIMARY, "\x1b[37m", "%s%s",
            cfg->cat_buf,
            (flen > 0U && cfg->cat_buf[str_len(cfg->cat_buf) > 0U ? str_len(cfg->cat_buf) - 1U : 0U] == '\n')
            ? "" : "\n");
        return 0;
    }

    if (str_eq(argv[1], "set")) {
        if (argc < 4 || !argv[2] || !argv[3]) {
            g_api->printf_color(COL_AMBER, "\x1b[93m",
                "Usage: jnivfs set <pkg|pid|uid> <val>\n");
            return 1;
        }
        if (str_eq(argv[2], "pkg") || str_eq(argv[2], "package")) {
            str_copy(cfg->pkg_override, sizeof(cfg->pkg_override), argv[3]);
            cfg->last_solved_pkg[0] = '\0';
            g_api->printf_color(COL_GREEN, "\x1b[92m",
                "[JNIVFS] Set package override -> \"%s\"\n", cfg->pkg_override);
            return 0;
        }
        if (str_eq(argv[2], "pid")) {
            const int64_t v = parse_int_or_zero(argv[3]);
            if (v <= 0) {
                g_api->printf_color(COL_RED, "\x1b[91m", "[JNIVFS] Invalid PID '%s'.\n", argv[3]);
                return 1;
            }
            cfg->pid = (uint32_t)v;
            g_api->printf_color(COL_GREEN, "\x1b[92m",
                "[JNIVFS] Set virtual PID/TID -> %u\n", (unsigned)cfg->pid);
            return 0;
        }
        if (str_eq(argv[2], "uid")) {
            const int64_t v = parse_int_or_zero(argv[3]);
            if (v < 0) {
                g_api->printf_color(COL_RED, "\x1b[91m", "[JNIVFS] Invalid UID '%s'.\n", argv[3]);
                return 1;
            }
            cfg->uid = (uint32_t)v;
            g_api->printf_color(COL_GREEN, "\x1b[92m",
                "[JNIVFS] Set virtual UID -> %u\n", (unsigned)cfg->uid);
            return 0;
        }
        if (str_eq(argv[2], "step") || str_eq(argv[2], "cntvct_step")) {
            const int64_t v = parse_int_or_zero(argv[3]);
            if (v <= 0) {
                g_api->printf_color(COL_RED, "\x1b[91m", "[JNIVFS] Invalid CNTVCT step '%s'.\n", argv[3]);
                return 1;
            }
            cfg->cntvct_step = (uint32_t)v;
            g_api->printf_color(COL_GREEN, "\x1b[92m",
                "[JNIVFS] Set CNTVCT_EL0 virtual step -> +%u ticks/read\n", (unsigned)cfg->cntvct_step);
            return 0;
        }
    }

    g_api->printf_color(COL_AMBER, "\x1b[93m",
        "Usage: jnivfs [status|cat <path>|set <pkg|pid|uid> <val>|reset]\n");
    return 1;
}

bool parse_hex_byte_stream(int argc, char **argv, int start_idx, uint8_t *out_buf,
                           uint32_t max_cap, uint32_t *out_len) {
    uint32_t n = 0U;
    for (int a = start_idx; a < argc; ++a) {
        const char *s = argv[a];
        if (!s) continue;
        size_t i = 0U;
        if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) i = 2U;

        int hi_nib = -1;
        for (; s[i] != '\0'; ++i) {
            const char c = s[i];
            if (c == ':' || c == '-' || c == '_' || c == ',') continue;
            const int nib = hex_nibble(c);
            if (nib < 0) return false;
            if (hi_nib < 0) {
                hi_nib = nib;
            } else {
                if (n >= max_cap) return false;
                out_buf[n++] = (uint8_t)((hi_nib << 4) | nib);
                hi_nib = -1;
            }
        }
        if (hi_nib >= 0) {
            if (n >= max_cap) return false;
            out_buf[n++] = (uint8_t)hi_nib;
        }
    }
    *out_len = n;
    return (n > 0U);
}

extern "C" int cmd_jnisnap(int argc, char **argv) {
    if (!g_api) return 1;
    JniSnapshotStore *store = ensure_snap_store();
    if (!store) {
        g_api->printf_color(COL_RED, "\x1b[91m", "[JNISNAP] Failed to allocate snapshot store.\n");
        return 1;
    }

    if (argc < 2 || str_eq(argv[1], "status")) {
        g_api->printf_color(COL_CYAN, "\x1b[96m",
            "\n=== [JNISNAP] Zero-Code Virtual Memory Snapshot Page Hydration Store ===\n");
        g_api->printf_color(COL_PRIMARY, "\x1b[37m",
            "  Active Patches : %u / %u (auto-hydrates 4-KiB pages on demand during jnirun/jnitrace)\n",
            (unsigned)store->count, (unsigned)MAX_SNAP_PATCHES);
        if (store->count == 0U) {
            g_api->printf_color(COL_DIM, "\x1b[90m",
                "  (Empty — use `jnisnap hydrate <hex_addr> <hex_bytes>` to mount external state)\n");
        } else {
            static const char HEX[] = "0123456789abcdef";
            for (uint32_t i = 0; i < MAX_SNAP_PATCHES; ++i) {
                const SnapPatch &sp = store->patches[i];
                if (!sp.used) continue;
                char preview[52];
                size_t p = 0U;
                const uint32_t show = (sp.len > 16U) ? 16U : sp.len;
                for (uint32_t k = 0; k < show && p + 3U < sizeof(preview); ++k) {
                    preview[p++] = HEX[(sp.data[k] >> 4U) & 0xFU];
                    preview[p++] = HEX[sp.data[k] & 0xFU];
                }
                if (sp.len > 16U && p + 4U < sizeof(preview)) {
                    preview[p++] = '.'; preview[p++] = '.'; preview[p++] = '.';
                }
                preview[p] = '\0';
                g_api->printf_color(COL_GREEN, "\x1b[92m",
                    "  [%02u] VA=0x%012llx..0x%012llx (%3u B) | hits=%-3u | %s\n",
                    (unsigned)i,
                    (unsigned long long)sp.addr,
                    (unsigned long long)(sp.addr + sp.len),
                    (unsigned)sp.len,
                    (unsigned)sp.hits,
                    preview);
            }
        }
        return 0;
    }

    if (str_eq(argv[1], "reset") || str_eq(argv[1], "clear")) {
        mem_zero(store, sizeof(JniSnapshotStore));
        g_api->printf_color(COL_GREEN, "\x1b[92m",
            "[JNISNAP] Cleared all virtual memory snapshot hydration patches.\n");
        return 0;
    }

    if (str_eq(argv[1], "hydrate")) {
        if (argc < 4) {
            g_api->printf_color(COL_AMBER, "\x1b[93m",
                "Usage: jnisnap hydrate <hex_addr> <hex_bytes>\n");
            return 1;
        }
        uint64_t target_addr = 0ULL;
        if (!parse_hex_u64(argv[2], &target_addr)) {
            g_api->printf_color(COL_RED, "\x1b[91m",
                "[JNISNAP] Invalid hex virtual address '%s'.\n", argv[2]);
            return 1;
        }

        // Parse directly into an available or matching slot in heap-backed store (tiny stack!)
        int slot = -1;
        for (uint32_t i = 0; i < MAX_SNAP_PATCHES; ++i) {
            if (store->patches[i].used && store->patches[i].addr == target_addr) {
                slot = (int)i;
                break;
            }
        }
        if (slot < 0) {
            for (uint32_t i = 0; i < MAX_SNAP_PATCHES; ++i) {
                if (!store->patches[i].used) {
                    slot = (int)i;
                    break;
                }
            }
        }
        if (slot < 0) {
            g_api->printf_color(COL_RED, "\x1b[91m",
                "[JNISNAP] Snapshot store full (%u patches). Run `jnisnap reset`.\n",
                (unsigned)MAX_SNAP_PATCHES);
            return 1;
        }

        SnapPatch &sp = store->patches[slot];
        const bool was_used = sp.used;
        uint32_t parsed_len = 0U;
        if (!parse_hex_byte_stream(argc, argv, 3, sp.data, (uint32_t)sizeof(sp.data), &parsed_len)) {
            if (!was_used) sp.used = false;
            g_api->printf_color(COL_RED, "\x1b[91m",
                "[JNISNAP] Invalid hex byte payload (provide 1..256 bytes in hex).\n");
            return 1;
        }
        sp.used = true;
        sp.addr = target_addr;
        sp.len  = parsed_len;
        sp.hits = 0U;
        if (!was_used) store->count++;

        g_api->printf_color(COL_GREEN, "\x1b[92m",
            "[JNISNAP] Mounted %u-byte snapshot @ VA=0x%012llx (page 0x%012llx ready for on-demand hydration).\n",
            (unsigned)sp.len,
            (unsigned long long)sp.addr,
            (unsigned long long)(sp.addr & ~0xFFFULL));
        return 0;
    }

    g_api->printf_color(COL_AMBER, "\x1b[93m",
        "Usage: jnisnap [hydrate <hex_addr> <hex_bytes> | status | reset]\n");
    return 1;
}

extern "C" int plugin_on_load(int plugin_id, const nexus_api_t *api) {
    if (!api || api->abi_version != NEXUS_PLUGIN_ABI_VERSION) {
        return -1;
    }
    g_api = api;

    g_api->register_cmd(
        plugin_id,
        "jnirun",
        "jnirun [method_or_sym] [payload]",
        "Zero-Mock ARM64 Android Bionic + 236-slot JNIEnv + UC-SymExec runner",
        &cmd_jnirun);

    g_api->register_cmd(
        plugin_id,
        "jnitrace",
        "jnitrace [method_or_sym] [payload]",
        "Trace RegisterNatives, JNI calls, Bionic shims & UC-SMT constraints",
        &cmd_jnitrace);

    g_api->register_cmd(
        plugin_id,
        "jnisolve",
        "jnisolve [method_or_sym] [payload]",
        "Concolic honeypot detector + coupled bitvector JNI guard solver",
        &cmd_jnisolve);

    g_api->register_cmd(
        plugin_id,
        "jnivfs",
        "jnivfs [status|cat <path>|set <pkg|pid|uid> <val>|reset]",
        "Inspect/configure synthetic consistent Android /proc/self VFS",
        &cmd_jnivfs);

    g_api->register_cmd(
        plugin_id,
        "jnisnap",
        "jnisnap [hydrate <va> <hex>|status|reset]",
        "Mount on-demand virtual memory snapshot pages for JNI execution",
        &cmd_jnisnap);

    return 0;
}

extern "C" void plugin_on_unload(int plugin_id) {
    (void)plugin_id;
    if (g_snap_store && g_api) {
        g_api->free(g_snap_store);
    }
    if (g_vfs_cfg && g_api) {
        g_api->free(g_vfs_cfg);
    }
    g_snap_store = nullptr;
    g_vfs_cfg    = nullptr;
    g_api        = nullptr;
}

} // namespace

NEXUS_DECLARE_PLUGIN(
    "unidbg_jni",
    "10.0.0",
    "NEXUS Enterprise Mobile RE Lab",
    "Anti-Unidbg ARM64 Raw SVC ProcFS, CNTVCT/SMC, 236-Slot JNIEnv & Concolic Honeypot Solver",
    &plugin_on_load,
    &plugin_on_unload
);
