#include "callgraph_report.h"
#include "re_core.h"
#include "cross_arch.h"
#include "ata_disk.h"
#include "tarfs.h"
#include "memory.h"
#include "klibc.h"

// ============================================================================
// NEXUS-RE OS v5.0 TITAN // Whole-Program Call-Graph & Executive Audit Engine
// Pure integer Ring-0 implementation (-mno-sse, zero FPU, heap-backed state)
// ============================================================================

namespace {

constexpr int    CG_MAX_IMPORT_NODES = 64;
constexpr int    CG_MAX_NODES        = RE_MAX_FUNCTIONS + CG_MAX_IMPORT_NODES;
constexpr int    CG_MAX_OUT_EDGES    = 32;
constexpr int    CG_MAX_SYSCALLS     = 64;
constexpr int    CG_MAX_TREE_LINES   = 256;
constexpr size_t REPORT_BUF_CAP      = 32768U;

constexpr uint64_t SHF_WRITE_BIT     = 0x1ULL;
constexpr uint64_t SHF_ALLOC_BIT     = 0x2ULL;
constexpr uint64_t SHF_EXEC_BIT      = 0x4ULL;
constexpr uint32_t SHT_NOBITS_VAL    = 8U;

constexpr uint16_t ELF_ET_REL        = 1U;
constexpr uint16_t ELF_ET_EXEC       = 2U;
constexpr uint16_t ELF_ET_DYN        = 3U;

struct cg_node_t {
    char     name[68];
    uint64_t start_addr;
    uint64_t end_addr;
    uint32_t insn_count;
    uint32_t block_count;

    bool     is_import_node;
    int      iat_import_idx;    // >= 0 if Win64 IAT virtual node or .text FF 25 stub
    bool     has_syscall;
    char     syscall_tag[28];   // e.g. "INT 0x80", "SYSCALL", "SVC #0", "ECALL"
    bool     is_self_recursive;

    uint16_t fan_in;            // Distinct caller count (excluding self-edges)
    uint16_t fan_out;           // Distinct callee count
    int16_t  callees[CG_MAX_OUT_EDGES];
};

struct cg_syscall_site_t {
    uint64_t vaddr;
    int      func_idx;
    int64_t  sys_nr;            // >= 0 if immediate syscall # recovered, else -1
    char     mech[24];          // e.g. "INT 0x80", "SYSCALL", "SVC #0", "ECALL"
};

struct cg_workspace_t {
    int               func_node_count;
    int               total_node_count;
    int               entry_node_idx;
    uint32_t          total_edges;

    cg_node_t         nodes[CG_MAX_NODES];

    int               syscall_count;
    cg_syscall_site_t syscalls[CG_MAX_SYSCALLS];

    // DFS / reachability scratch state (kept off Ring-0 stack)
    bool              active_stack[CG_MAX_NODES];
    bool              reachable_from_entry[CG_MAX_NODES];
    int               emitted_lines;
    bool              line_cap_hit;
    char              line_scratch[256];
};

struct md_writer_t {
    char  *buf;
    size_t cap;
    size_t len;
    bool   truncated;
};

// ============================================================================
// String, Digest & Formatting Helpers (Zero FPU/SSE)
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

bool str_contains_ci(const char *haystack, const char *needle) {
    if (!haystack || !needle || needle[0] == '\0') {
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

uint64_t compute_fnv1a_64(const void *data, size_t len) {
    const uint8_t *bytes = static_cast<const uint8_t *>(data);
    uint64_t       hash  = 0xcbf29ce484222325ULL;
    for (size_t i = 0; i < len; ++i) {
        hash ^= (uint64_t)bytes[i];
        hash *= 0x100000001b3ULL;
    }
    return hash;
}

void md_printf(md_writer_t *w, const char *fmt, ...) {
    if (!w || !w->buf || w->cap == 0 || w->len + 1 >= w->cap) {
        if (w) {
            w->truncated = true;
        }
        return;
    }
    const size_t avail = w->cap - w->len;
    va_list      ap;
    va_start(ap, fmt);
    const int n = kvsnprintf(w->buf + w->len, avail, fmt, ap);
    va_end(ap);

    if (n <= 0) {
        return;
    }
    if ((size_t)n >= avail) {
        w->len       = w->cap - 1;
        w->buf[w->len] = '\0';
        w->truncated = true;
    } else {
        w->len += (size_t)n;
    }
}

void sanitize_md_text(const char *src, char *dst, size_t dst_cap) {
    if (!dst || dst_cap == 0) {
        return;
    }
    dst[0] = '\0';
    if (!src) {
        return;
    }

    size_t out = 0;
    for (size_t i = 0; src[i] != '\0' && out + 1 < dst_cap; ++i) {
        const uint8_t c = (uint8_t)src[i];
        if (c == '\n') {
            if (out + 2 >= dst_cap) break;
            dst[out++] = '\\';
            dst[out++] = 'n';
        } else if (c == '\r') {
            if (out + 2 >= dst_cap) break;
            dst[out++] = '\\';
            dst[out++] = 'r';
        } else if (c == '\t') {
            if (out + 2 >= dst_cap) break;
            dst[out++] = '\\';
            dst[out++] = 't';
        } else if (c == '|') {
            if (out + 2 >= dst_cap) break;
            dst[out++] = '\\';
            dst[out++] = '|';
        } else if (c == '`') {
            dst[out++] = '\'';
        } else if (c >= 0x20U && c <= 0x7EU) {
            dst[out++] = (char)c;
        } else {
            if (out + 4 >= dst_cap) break;
            static const char kHex[17] = "0123456789abcdef";
            dst[out++] = '\\';
            dst[out++] = 'x';
            dst[out++] = kHex[(c >> 4) & 0xFU];
            dst[out++] = kHex[c & 0xFU];
        }
    }
    dst[out] = '\0';
}

bool normalize_report_filename(const char *raw, char *out_clean, size_t cap) {
    if (!out_clean || cap == 0) {
        return false;
    }
    const char *p = (raw && raw[0] != '\0') ? raw : "audit_report.md";
    while (*p != '\0' && kisspace(*p)) {
        ++p;
    }
    for (;;) {
        if (p[0] == '/') {
            ++p;
        } else if (p[0] == '.' && p[1] == '/') {
            p += 2;
        } else if (kstrncmp(p, "disk/", 5) == 0) {
            p += 5;
        } else {
            break;
        }
    }
    if (*p == '\0' || kstrcmp(p, "disk") == 0) {
        p = "audit_report.md";
    }

    copy_str_safe(out_clean, cap, p);
    size_t len = kstrlen(out_clean);
    while (len > 0 && (out_clean[len - 1] == '/' || kisspace(out_clean[len - 1]))) {
        out_clean[--len] = '\0';
    }
    if (len == 0) {
        copy_str_safe(out_clean, cap, "audit_report.md");
    }
    return true;
}

// ============================================================================
// Register / Instruction Helpers for Indirect Win64 IAT & Syscall Detection
// ============================================================================

int parse_x86_gpr64_prefix(const char *s, bool exact_only) {
    if (!s || s[0] == '\0') {
        return -1;
    }
    while (*s != '\0' && kisspace(*s)) {
        ++s;
    }
    static const char *const kGprs64[16] = {
        "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
        "r8",  "r9",  "r10", "r11", "r12", "r13", "r14", "r15"
    };
    static const char *const kGprs32[16] = {
        "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi",
        "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d"
    };

    for (int i = 0; i < 16; ++i) {
        const size_t n64 = kstrlen(kGprs64[i]);
        if (kstrncmp(s, kGprs64[i], n64) == 0) {
            const char tail = s[n64];
            if (exact_only) {
                if (tail == '\0' || kisspace(tail)) return i;
            } else {
                if (tail == '\0' || tail == ',' || kisspace(tail)) return i;
            }
        }
        const size_t n32 = kstrlen(kGprs32[i]);
        if (kstrncmp(s, kGprs32[i], n32) == 0) {
            const char tail = s[n32];
            if (exact_only) {
                if (tail == '\0' || kisspace(tail)) return i;
            } else {
                if (tail == '\0' || tail == ',' || kisspace(tail)) return i;
            }
        }
    }
    return -1;
}

bool parse_second_operand_u64(const char *operands, uint64_t *out_val) {
    if (!operands || !out_val) {
        return false;
    }
    const char *comma = kstrchr(operands, ',');
    if (!comma) {
        return false;
    }
    const char *p = comma + 1;
    while (*p != '\0' && kisspace(*p)) {
        ++p;
    }
    if (*p == '#') {
        ++p;
    }
    if (*p == '\0' || (*p != '+' && *p != '-' && !kisdigit(*p))) {
        return false;
    }
    const char *endp = nullptr;
    const uint64_t v = kstrtoull(p, &endp, 0);
    if (endp == p) {
        return false;
    }
    *out_val = v;
    return true;
}

// Raw fallback decoder for x86_64 RIP-relative indirect call/jmp (`FF 15 disp32` / `FF 25 disp32`)
bool extract_raw_rip_indirect_call_or_jmp(const nexus_insn_t &insn,
                                          bool *out_is_call,
                                          uint64_t *out_rip_target) {
    if (!cross_arch_is_native_x86_64() || insn.len < 6) {
        return false;
    }
    uint8_t pos = 0;
    while (pos < insn.len) {
        const uint8_t b = insn.bytes[pos];
        if (b == 0x66U || b == 0x67U || b == 0xF2U || b == 0xF3U ||
            b == 0x2EU || b == 0x3EU || b == 0x64U || b == 0x65U ||
            (b & 0xF0U) == 0x40U) {
            ++pos;
        } else {
            break;
        }
    }
    if (pos + 6U != insn.len || insn.bytes[pos] != 0xFFU) {
        return false;
    }
    const uint8_t modrm = insn.bytes[pos + 1];
    if (modrm != 0x15U && modrm != 0x25U) {
        return false;
    }
    const int32_t disp32 = (int32_t)((uint32_t)insn.bytes[pos + 2] |
                                     ((uint32_t)insn.bytes[pos + 3] << 8) |
                                     ((uint32_t)insn.bytes[pos + 4] << 16) |
                                     ((uint32_t)insn.bytes[pos + 5] << 24));
    if (out_is_call) {
        *out_is_call = (modrm == 0x15U);
    }
    if (out_rip_target) {
        *out_rip_target = (uint64_t)((int64_t)(insn.addr + (uint64_t)insn.len) + (int64_t)disp32);
    }
    return true;
}

bool classify_syscall_insn(const nexus_insn_t &insn, char *out_tag, size_t tag_cap) {
    if (kstrcmp(insn.mnemonic, "syscall") == 0) {
        copy_str_safe(out_tag, tag_cap, "SYSCALL");
        return true;
    }
    if (kstrcmp(insn.mnemonic, "sysenter") == 0) {
        copy_str_safe(out_tag, tag_cap, "SYSENTER");
        return true;
    }
    if (kstrcmp(insn.mnemonic, "int") == 0) {
        if (kstrcmp(insn.operands, "0x80") == 0) {
            copy_str_safe(out_tag, tag_cap, "INT 0x80");
            return true;
        }
        if (kstrcasecmp(insn.operands, "0x2e") == 0) {
            copy_str_safe(out_tag, tag_cap, "INT 0x2E");
            return true;
        }
    }
    if (kstrcmp(insn.mnemonic, "svc") == 0) {
        if (insn.operands[0] != '\0') {
            ksnprintf(out_tag, tag_cap, "SVC %s", insn.operands);
        } else {
            copy_str_safe(out_tag, tag_cap, "SVC");
        }
        return true;
    }
    if (kstrcmp(insn.mnemonic, "ecall") == 0) {
        copy_str_safe(out_tag, tag_cap, "ECALL");
        return true;
    }
    return false;
}

void track_syscall_number_reg(const nexus_insn_t &insn, int64_t *io_sys_nr) {
    if (!io_sys_nr) {
        return;
    }
    if (insn.is_call) {
        *io_sys_nr = -1;
        return;
    }

    if (!g_target.is_pe64 && g_target.elf_machine == NEXUS_EM_AARCH64) {
        // ARM64 Linux EABI: syscall number in x8 / w8
        if ((kstrcmp(insn.mnemonic, "mov") == 0 || kstrcmp(insn.mnemonic, "movz") == 0) &&
            (kstrncmp(insn.operands, "x8,", 3) == 0 || kstrncmp(insn.operands, "w8,", 3) == 0)) {
            uint64_t imm = 0;
            if (parse_second_operand_u64(insn.operands, &imm) && imm <= 1024ULL) {
                *io_sys_nr = (int64_t)imm;
            }
        }
        return;
    }

    if (!g_target.is_pe64 && g_target.elf_machine == NEXUS_EM_RISCV) {
        // RISC-V64 Linux ABI: syscall number in a7
        if ((kstrcmp(insn.mnemonic, "li") == 0 ||
             kstrcmp(insn.mnemonic, "c.li") == 0) &&
            kstrncmp(insn.operands, "a7,", 3) == 0) {
            uint64_t imm = 0;
            if (parse_second_operand_u64(insn.operands, &imm) && imm <= 1024ULL) {
                *io_sys_nr = (int64_t)imm;
            }
        } else if (kstrcmp(insn.mnemonic, "addi") == 0 &&
                   kstrncmp(insn.operands, "a7, zero,", 9) == 0) {
            const char *last_comma = kstrrchr(insn.operands, ',');
            if (last_comma) {
                const char *endp = nullptr;
                const uint64_t v = kstrtoull(last_comma + 1, &endp, 0);
                if (endp != last_comma + 1 && v <= 1024ULL) {
                    *io_sys_nr = (int64_t)v;
                }
            }
        }
        return;
    }

    // x86_64 Linux / NEXUS-RE Ring-3 ABI: syscall number in eax / rax
    const int dst_gpr = parse_x86_gpr64_prefix(insn.operands, false);
    if (dst_gpr == 0) { // RAX / EAX
        if (kstrcmp(insn.mnemonic, "mov") == 0 || kstrcmp(insn.mnemonic, "movabs") == 0) {
            uint64_t imm = 0;
            if (parse_second_operand_u64(insn.operands, &imm) && imm <= 1024ULL) {
                *io_sys_nr = (int64_t)imm;
            } else {
                *io_sys_nr = -1;
            }
        } else if (kstrcmp(insn.mnemonic, "xor") == 0 &&
                   (kstrcmp(insn.operands, "eax, eax") == 0 ||
                    kstrcmp(insn.operands, "rax, rax") == 0)) {
            *io_sys_nr = 0;
        }
    }
}

void format_syscall_abi_hint(int64_t sys_nr, const char *mech, char *out, size_t cap) {
    if (!out || cap == 0) {
        return;
    }
    const bool is_generic_eabi =
        !g_target.is_pe64 &&
        (g_target.elf_machine == NEXUS_EM_AARCH64 || g_target.elf_machine == NEXUS_EM_RISCV);

    if (sys_nr < 0) {
        if (is_generic_eabi) {
            ksnprintf(out, cap, "Dynamic %s trap (reg nr)", mech);
        } else {
            ksnprintf(out, cap, "Dynamic %s kernel gateway", mech);
        }
        return;
    }

    const char *name = nullptr;
    if (is_generic_eabi) {
        switch (sys_nr) {
            case 56:  name = "sys_openat";     break;
            case 57:  name = "sys_close";      break;
            case 63:  name = "sys_read";       break;
            case 64:  name = "sys_write";      break;
            case 93:  name = "sys_exit";       break;
            case 94:  name = "sys_exit_group"; break;
            case 117: name = "sys_ptrace";     break;
            case 172: name = "sys_getpid";     break;
            case 214: name = "sys_brk";        break;
            case 222: name = "sys_mmap";       break;
            case 226: name = "sys_mprotect";   break;
            default:  break;
        }
    } else {
        switch (sys_nr) {
            case 0:   name = "sys_read";       break;
            case 1:   name = "sys_write";      break;
            case 2:   name = "sys_open";       break;
            case 3:   name = "sys_close";      break;
            case 9:   name = "sys_mmap";       break;
            case 10:  name = "sys_mprotect";   break;
            case 12:  name = "sys_brk";        break;
            case 39:  name = "sys_getpid";     break;
            case 60:  name = "sys_exit";       break;
            case 101: name = "sys_ptrace [ANTI-DEBUG]"; break;
            case 158: name = "sys_arch_prctl"; break;
            case 231: name = "sys_exit_group"; break;
            case 257: name = "sys_openat";     break;
            default:  break;
        }
    }

    if (name) {
        ksnprintf(out, cap, "%s (nr=%lld)", name, (long long)sys_nr);
    } else {
        ksnprintf(out, cap, "syscall nr=%lld (0x%llx)",
                  (long long)sys_nr, (unsigned long long)sys_nr);
    }
}

// ============================================================================
// Whole-Program Call-Graph Construction
// ============================================================================

int find_func_node_exact(const cg_workspace_t *cg, uint64_t vaddr) {
    if (!cg || vaddr == 0) {
        return -1;
    }
    for (int i = 0; i < cg->func_node_count; ++i) {
        if (cg->nodes[i].start_addr == vaddr) {
            return i;
        }
    }
    return -1;
}

int find_func_node_containing(const cg_workspace_t *cg, uint64_t vaddr) {
    if (!cg || vaddr == 0) {
        return -1;
    }
    const int exact = find_func_node_exact(cg, vaddr);
    if (exact >= 0) {
        return exact;
    }
    for (int i = 0; i < cg->func_node_count; ++i) {
        if (vaddr >= cg->nodes[i].start_addr && vaddr < cg->nodes[i].end_addr) {
            return i;
        }
    }
    return -1;
}

int find_import_by_target_addr(uint64_t addr) {
    if (!g_target.is_pe64 || addr == 0) {
        return -1;
    }
    const int imp_lim = (g_target.import_count < CG_MAX_IMPORT_NODES)
                            ? g_target.import_count
                            : CG_MAX_IMPORT_NODES;
    for (int m = 0; m < imp_lim; ++m) {
        if (g_target.imports[m].iat_vaddr == addr ||
            g_target.imports[m].thunk_vaddr == addr) {
            return m;
        }
    }
    return -1;
}

void add_cg_edge(cg_workspace_t *cg, int caller_idx, int callee_idx) {
    if (!cg ||
        caller_idx < 0 || caller_idx >= cg->total_node_count ||
        callee_idx < 0 || callee_idx >= cg->total_node_count) {
        return;
    }

    cg_node_t &src = cg->nodes[caller_idx];
    cg_node_t &dst = cg->nodes[callee_idx];

    if (caller_idx == callee_idx) {
        src.is_self_recursive = true;
    }

    for (uint16_t i = 0; i < src.fan_out; ++i) {
        if (src.callees[i] == (int16_t)callee_idx) {
            return;
        }
    }

    if (src.fan_out < CG_MAX_OUT_EDGES) {
        src.callees[src.fan_out++] = (int16_t)callee_idx;
        if (caller_idx != callee_idx) {
            dst.fan_in++;
        }
        cg->total_edges++;
    }
}

void record_syscall_site(cg_workspace_t *cg, uint64_t vaddr, int func_idx,
                         const char *tag, int64_t sys_nr) {
    if (!cg || cg->syscall_count >= CG_MAX_SYSCALLS) {
        return;
    }
    for (int i = 0; i < cg->syscall_count; ++i) {
        if (cg->syscalls[i].vaddr == vaddr) {
            return;
        }
    }
    cg_syscall_site_t &site = cg->syscalls[cg->syscall_count++];
    site.vaddr    = vaddr;
    site.func_idx = func_idx;
    site.sys_nr   = sys_nr;
    copy_str_safe(site.mech, sizeof(site.mech), tag);
}

void mark_reachable_dfs(cg_workspace_t *cg, int u) {
    if (!cg || u < 0 || u >= cg->total_node_count || cg->reachable_from_entry[u]) {
        return;
    }
    cg->reachable_from_entry[u] = true;
    const cg_node_t &nd = cg->nodes[u];
    for (uint16_t i = 0; i < nd.fan_out; ++i) {
        mark_reachable_dfs(cg, nd.callees[i]);
    }
}

bool build_callgraph(cg_workspace_t *cg) {
    if (!cg || !g_target.loaded) {
        return false;
    }
    kmemset(cg, 0, sizeof(*cg));
    cg->entry_node_idx = -1;

    if (g_target.function_count <= 0) {
        re_analyze_xrefs_and_functions();
    }

    const int fn_cnt = (g_target.function_count < RE_MAX_FUNCTIONS)
                           ? g_target.function_count
                           : RE_MAX_FUNCTIONS;
    const int imp_cnt = (g_target.is_pe64 && g_target.import_count > 0)
                            ? ((g_target.import_count < CG_MAX_IMPORT_NODES)
                                   ? g_target.import_count
                                   : CG_MAX_IMPORT_NODES)
                            : 0;

    cg->func_node_count  = fn_cnt;
    cg->total_node_count = fn_cnt + imp_cnt;

    // 1. Initialize internal function nodes
    for (int i = 0; i < fn_cnt; ++i) {
        const re_function_t &fn = g_target.functions[i];
        cg_node_t           &nd = cg->nodes[i];

        nd.start_addr     = fn.start_addr;
        nd.end_addr       = (fn.end_addr > fn.start_addr) ? fn.end_addr : (fn.start_addr + 1ULL);
        nd.insn_count     = fn.insn_count;
        nd.block_count    = fn.block_count;
        nd.is_import_node = false;
        nd.iat_import_idx = -1;

        char sym_name[48];
        sym_name[0] = '\0';
        if (kstrncmp(fn.name, "sub_", 4) == 0 &&
            re_symbol_at(fn.start_addr, sym_name, sizeof(sym_name), nullptr) &&
            sym_name[0] != '\0') {
            copy_str_safe(nd.name, sizeof(nd.name), sym_name);
        } else if (fn.name[0] != '\0') {
            copy_str_safe(nd.name, sizeof(nd.name), fn.name);
        } else {
            ksnprintf(nd.name, sizeof(nd.name), "sub_%llx", (unsigned long long)fn.start_addr);
        }

        if (fn.start_addr == g_target.entry_vaddr) {
            cg->entry_node_idx = i;
        }
    }

    if (cg->entry_node_idx < 0 && fn_cnt > 0) {
        cg->entry_node_idx = find_func_node_containing(cg, g_target.entry_vaddr);
        if (cg->entry_node_idx < 0) {
            cg->entry_node_idx = 0;
        }
    }

    // 2. Initialize virtual Win64 IAT API nodes (`DLL!Function`)
    for (int m = 0; m < imp_cnt; ++m) {
        cg_node_t &nd     = cg->nodes[fn_cnt + m];
        nd.start_addr     = g_target.imports[m].iat_vaddr;
        nd.end_addr       = nd.start_addr + 8ULL;
        nd.insn_count     = 1U;
        nd.block_count    = 1U;
        nd.is_import_node = true;
        nd.iat_import_idx = m;

        if (g_target.imports[m].dll_name[0] != '\0') {
            ksnprintf(nd.name, sizeof(nd.name), "%s!%s",
                      g_target.imports[m].dll_name,
                      g_target.imports[m].func_name);
        } else {
            copy_str_safe(nd.name, sizeof(nd.name), g_target.imports[m].func_name);
        }
    }

    // 3. Direct instruction-level sweep over each function:
    //    - Direct calls (`is_call && has_target`)
    //    - RIP-relative indirect Win64 IAT calls (`FF 15 [rip+disp]`) & `.text` stubs (`FF 25`)
    //    - Register-cached Win64 IAT calls (`mov reg, [rip+disp]` -> `call reg` / `jmp reg`)
    //    - Inter-procedural tail-call jumps (`jmp other_func_entry`)
    //    - System call / supervisor traps (`int 0x80`, `syscall`, `svc`, `ecall`)
    for (int f = 0; f < fn_cnt; ++f) {
        cg_node_t &fn_node = cg->nodes[f];
        uint64_t   pc      = fn_node.start_addr;
        uint32_t   steps   = 0;
        int64_t    sys_nr  = -1;

        int reg_iat[16];
        for (int r = 0; r < 16; ++r) {
            reg_iat[r] = -1;
        }

        while (pc < fn_node.end_addr && steps < 4096U) {
            nexus_insn_t insn;
            const int len = re_disasm_one(pc, &insn);
            if (len <= 0 || pc + (uint64_t)len > fn_node.end_addr) {
                break;
            }
            ++steps;

            // Check system call / trap instruction first (uses sys_nr loaded by preceding insns)
            char sys_tag[28];
            if (classify_syscall_insn(insn, sys_tag, sizeof(sys_tag))) {
                if (!fn_node.has_syscall) {
                    fn_node.has_syscall = true;
                    copy_str_safe(fn_node.syscall_tag, sizeof(fn_node.syscall_tag), sys_tag);
                }
                record_syscall_site(cg, pc, f, sys_tag, sys_nr);
            }

            // Resolve RIP-relative target (from disassembler or raw `FF 15` / `FF 25` fallback)
            bool     has_tgt    = insn.has_target;
            uint64_t tgt_addr   = insn.target_addr;
            bool     raw_iscall = false;
            uint64_t raw_riptgt = 0;
            if (extract_raw_rip_indirect_call_or_jmp(insn, &raw_iscall, &raw_riptgt)) {
                has_tgt  = true;
                tgt_addr = raw_riptgt;
            }

            if (insn.is_call || raw_iscall) {
                bool resolved = false;
                if (has_tgt) {
                    const int callee_fn = find_func_node_exact(cg, tgt_addr);
                    if (callee_fn >= 0) {
                        add_cg_edge(cg, f, callee_fn);
                        resolved = true;
                    } else {
                        const int imp_m = find_import_by_target_addr(tgt_addr);
                        if (imp_m >= 0) {
                            add_cg_edge(cg, f, fn_cnt + imp_m);
                            resolved = true;
                        } else {
                            const int contain_fn = find_func_node_containing(cg, tgt_addr);
                            if (contain_fn >= 0 && contain_fn != f) {
                                add_cg_edge(cg, f, contain_fn);
                                resolved = true;
                            }
                        }
                    }
                }

                // Register-indirect Win64 IAT call (`call rbx` after `mov rbx, qword ptr [rip+disp]`)
                if (!resolved && g_target.is_pe64 && !has_tgt) {
                    const int gpr = parse_x86_gpr64_prefix(insn.operands, true);
                    if (gpr >= 0 && reg_iat[gpr] >= 0) {
                        add_cg_edge(cg, f, fn_cnt + reg_iat[gpr]);
                    }
                }

                // Volatile caller-saved registers are clobbered across calls
                reg_iat[0]  = -1; // rax
                reg_iat[1]  = -1; // rcx
                reg_iat[2]  = -1; // rdx
                reg_iat[8]  = -1; // r8
                reg_iat[9]  = -1; // r9
                reg_iat[10] = -1; // r10
                reg_iat[11] = -1; // r11
            } else if (insn.is_branch && !insn.is_cond_branch) {
                if (has_tgt) {
                    const int imp_m = find_import_by_target_addr(tgt_addr);
                    if (imp_m >= 0) {
                        if (fn_node.insn_count <= 2U) {
                            fn_node.iat_import_idx = imp_m;
                        } else {
                            add_cg_edge(cg, f, fn_cnt + imp_m);
                        }
                    } else if (tgt_addr < fn_node.start_addr || tgt_addr >= fn_node.end_addr) {
                        // Unconditional tail-call jump to another function's entry point
                        const int tail_callee = find_func_node_exact(cg, tgt_addr);
                        if (tail_callee >= 0 && tail_callee != f) {
                            add_cg_edge(cg, f, tail_callee);
                        }
                    }
                } else if (g_target.is_pe64) {
                    const int gpr = parse_x86_gpr64_prefix(insn.operands, true);
                    if (gpr >= 0 && reg_iat[gpr] >= 0) {
                        add_cg_edge(cg, f, fn_cnt + reg_iat[gpr]);
                    }
                }
            } else if (g_target.is_pe64) {
                // Track `mov <gpr64>, qword ptr [rip + disp32]` loading an IAT slot
                const int dst_gpr = parse_x86_gpr64_prefix(insn.operands, false);
                if (dst_gpr >= 0) {
                    if (kstrcmp(insn.mnemonic, "mov") == 0 && has_tgt) {
                        reg_iat[dst_gpr] = find_import_by_target_addr(tgt_addr);
                    } else if (kstrcmp(insn.mnemonic, "cmp") != 0 &&
                               kstrcmp(insn.mnemonic, "test") != 0) {
                        reg_iat[dst_gpr] = -1;
                    }
                }
            }

            track_syscall_number_reg(insn, &sys_nr);
            pc += (uint64_t)len;
        }
    }

    // 4. Cross-check global `g_target.xrefs[]` (`XREF_CALL`) to catch any additional edges
    for (int i = 0; i < g_target.xref_count; ++i) {
        const re_xref_t &xr = g_target.xrefs[i];
        if (xr.type != XREF_CALL) {
            continue;
        }
        const int caller = find_func_node_containing(cg, xr.from_addr);
        if (caller < 0) {
            continue;
        }
        int callee = find_func_node_exact(cg, xr.to_addr);
        if (callee < 0) {
            const int imp_m = find_import_by_target_addr(xr.to_addr);
            if (imp_m >= 0) {
                callee = fn_cnt + imp_m;
            }
        }
        if (callee >= 0) {
            add_cg_edge(cg, caller, callee);
        }
    }

    // 5. Compute full entry-point reachability across whole program
    if (cg->entry_node_idx >= 0) {
        mark_reachable_dfs(cg, cg->entry_node_idx);
    }

    return true;
}

int resolve_root_node(const cg_workspace_t *cg, const char *root_sym_or_null) {
    if (!cg || cg->func_node_count <= 0) {
        return -1;
    }

    const char *q = root_sym_or_null;
    if (q) {
        while (*q != '\0' && kisspace(*q)) {
            ++q;
        }
    }
    if (!q || *q == '\0') {
        return (cg->entry_node_idx >= 0) ? cg->entry_node_idx : 0;
    }

    // 1. Exact function name match (case-sensitive, then case-insensitive)
    for (int i = 0; i < cg->func_node_count; ++i) {
        if (kstrcmp(cg->nodes[i].name, q) == 0) {
            return i;
        }
    }
    for (int i = 0; i < cg->func_node_count; ++i) {
        if (kstrcasecmp(cg->nodes[i].name, q) == 0) {
            return i;
        }
    }

    // 2. Symbol table lookup (`re_find_symbol`)
    uint64_t sym_vaddr = 0;
    if (re_find_symbol(q, &sym_vaddr)) {
        const int idx = find_func_node_containing(cg, sym_vaddr);
        if (idx >= 0) {
            return idx;
        }
    }

    // 3. Numeric virtual address (`0x...`, decimal, or bare hex digits)
    const char *endp = nullptr;
    uint64_t parsed = kstrtoull(q, &endp, 0);
    if (!endp || *endp != '\0' || endp == q) {
        parsed = kstrtoull(q, &endp, 16);
    }
    if (endp && endp != q && *endp == '\0') {
        return find_func_node_containing(cg, parsed);
    }

    return -1;
}

// ============================================================================
// Unified ASCII/ANSI & Markdown Call-Graph Tree Renderer
// ============================================================================

void format_cg_node_label(const cg_workspace_t *cg,
                          int node_idx,
                          int depth,
                          int max_depth,
                          bool is_cycle,
                          char *out_buf,
                          size_t out_cap,
                          uint32_t *out_color,
                          const char **out_ansi) {
    const cg_node_t &nd = cg->nodes[node_idx];

    uint32_t    col  = COLOR_FG_PRIMARY;
    const char *ansi = "\x1b[37m";

    if (depth == 0) {
        col  = COLOR_NEON_CYAN;
        ansi = "\x1b[96m";
    }

    char metrics[48];
    metrics[0] = '\0';
    if (!nd.is_import_node && nd.iat_import_idx < 0 && !is_cycle) {
        if (depth == 0) {
            if (nd.fan_in == 0) {
                ksnprintf(metrics, sizeof(metrics), " (%u insns, fan-out=%u)",
                          (unsigned)nd.insn_count, (unsigned)nd.fan_out);
            } else {
                ksnprintf(metrics, sizeof(metrics), " (%u insns, fan-in=%u, fan-out=%u)",
                          (unsigned)nd.insn_count, (unsigned)nd.fan_in, (unsigned)nd.fan_out);
            }
        } else if (nd.fan_out > 0 || nd.insn_count >= 14U) {
            ksnprintf(metrics, sizeof(metrics), " (%u insns, fan-in=%u, fan-out=%u)",
                      (unsigned)nd.insn_count, (unsigned)nd.fan_in, (unsigned)nd.fan_out);
        }
    }

    char badges[96];
    badges[0] = '\0';

    if (is_cycle) {
        copy_str_safe(badges, sizeof(badges), " [RECURSIVE CYCLE]");
        col  = COLOR_NEON_RED;
        ansi = "\x1b[91m";
    } else {
        if (nd.is_import_node) {
            copy_str_safe(badges, sizeof(badges), " [WIN64-IAT]");
            col  = COLOR_NEON_AMBER;
            ansi = "\x1b[93m";
        } else if (nd.iat_import_idx >= 0 && nd.iat_import_idx < g_target.import_count) {
            const auto &imp = g_target.imports[nd.iat_import_idx];
            if (imp.dll_name[0] != '\0') {
                ksnprintf(badges, sizeof(badges), " [WIN64-IAT: %s!%s]",
                          imp.dll_name, imp.func_name);
            } else {
                ksnprintf(badges, sizeof(badges), " [WIN64-IAT: %s]", imp.func_name);
            }
            col  = COLOR_NEON_AMBER;
            ansi = "\x1b[93m";
        }

        if (nd.has_syscall) {
            char sys_badge[44];
            ksnprintf(sys_badge, sizeof(sys_badge), " [SYSCALL: %s]", nd.syscall_tag);
            kstrncat(badges, sys_badge, sizeof(badges) - kstrlen(badges) - 1);
            col  = COLOR_NEON_MAGENTA;
            ansi = "\x1b[95m";
        }

        if (nd.is_self_recursive) {
            kstrncat(badges, " [RECURSIVE]", sizeof(badges) - kstrlen(badges) - 1);
            col  = COLOR_NEON_RED;
            ansi = "\x1b[91m";
        }

        if (nd.fan_out == 0 && !nd.has_syscall && !nd.is_import_node && nd.iat_import_idx < 0) {
            kstrncat(badges, " [LEAF]", sizeof(badges) - kstrlen(badges) - 1);
            if (depth > 0) {
                col  = COLOR_NEON_GREEN;
                ansi = "\x1b[92m";
            }
        } else if (depth >= max_depth && nd.fan_out > 0) {
            char lim_badge[36];
            ksnprintf(lim_badge, sizeof(lim_badge), " [... +%u callee(s)]", (unsigned)nd.fan_out);
            kstrncat(badges, lim_badge, sizeof(badges) - kstrlen(badges) - 1);
        }
    }

    ksnprintf(out_buf, out_cap, "[%s @ 0x%08llx]%s%s",
              nd.name,
              (unsigned long long)nd.start_addr,
              metrics,
              badges);

    if (out_color) *out_color = col;
    if (out_ansi)  *out_ansi  = ansi;
}

void emit_cg_tree_dfs(cg_workspace_t *cg,
                      int node_idx,
                      int depth,
                      int max_depth,
                      const char *prefix,
                      bool is_last,
                      md_writer_t *opt_md) {
    if (!cg || node_idx < 0 || node_idx >= cg->total_node_count) {
        return;
    }
    if (cg->emitted_lines >= CG_MAX_TREE_LINES) {
        if (!cg->line_cap_hit) {
            cg->line_cap_hit = true;
            if (opt_md) {
                md_printf(opt_md, "  ... [call-graph output capped at %d nodes]\n", CG_MAX_TREE_LINES);
            } else {
                kprintf_color(COLOR_FG_DIM, "\x1b[90m",
                              "  ... [call-graph output capped at %d nodes]\n", CG_MAX_TREE_LINES);
            }
        }
        return;
    }

    const bool is_cycle = cg->active_stack[node_idx];
    uint32_t    col     = COLOR_FG_PRIMARY;
    const char *ansi    = "\x1b[37m";

    format_cg_node_label(cg, node_idx, depth, max_depth, is_cycle,
                         cg->line_scratch, sizeof(cg->line_scratch),
                         &col, &ansi);

    cg->emitted_lines++;
    if (depth == 0) {
        if (opt_md) {
            md_printf(opt_md, "%s\n", cg->line_scratch);
        } else {
            kprintf_color(col, ansi, "%s\n", cg->line_scratch);
        }
    } else {
        const char *conn = is_last ? "`-- " : "+-- ";
        if (opt_md) {
            md_printf(opt_md, "%s%s%s\n", prefix, conn, cg->line_scratch);
        } else {
            kprintf_color(col, ansi, "%s%s%s\n", prefix, conn, cg->line_scratch);
        }
    }

    if (is_cycle || depth >= max_depth) {
        return;
    }

    const cg_node_t &nd = cg->nodes[node_idx];
    if (nd.fan_out == 0) {
        return;
    }

    char child_prefix[72];
    if (depth == 0) {
        copy_str_safe(child_prefix, sizeof(child_prefix), "  ");
    } else {
        ksnprintf(child_prefix, sizeof(child_prefix), "%s%s",
                  prefix, is_last ? "      " : "|     ");
    }

    cg->active_stack[node_idx] = true;
    for (uint16_t i = 0; i < nd.fan_out; ++i) {
        const bool last_child = (i + 1U == nd.fan_out);
        emit_cg_tree_dfs(cg, nd.callees[i], depth + 1, max_depth,
                         child_prefix, last_child, opt_md);
    }
    cg->active_stack[node_idx] = false;
}

bool is_orphan_candidate(const cg_workspace_t *cg, int idx) {
    if (!cg || idx < 0 || idx >= cg->func_node_count) {
        return false;
    }
    if (idx == cg->entry_node_idx) {
        return false;
    }
    const cg_node_t &nd = cg->nodes[idx];
    if (nd.start_addr == g_target.entry_vaddr) {
        return false;
    }
    if (nd.is_import_node || nd.iat_import_idx >= 0) {
        return false;
    }
    return (nd.fan_in == 0) || (!cg->reachable_from_entry[idx]);
}

// ============================================================================
// Audit Report Classification & Key Function Selection Helpers
// ============================================================================

const char *elf_type_label(uint16_t e_type) {
    switch (e_type) {
        case ELF_ET_REL:  return "ELF64 Relocatable Object (ET_REL)";
        case ELF_ET_EXEC: return "ELF64 Static/Fixed Executable (ET_EXEC)";
        case ELF_ET_DYN:  return "ELF64 Shared Object / PIE Executable (ET_DYN)";
        default:          return "ELF64 Binary";
    }
}

const char *entropy_posture_label(uint32_t ent_hundredths) {
    if (ent_hundredths >= 720U) {
        return "HIGH (Packed / Encrypted / Compressed Payload Suspected)";
    }
    if (ent_hundredths >= 620U) {
        return "MODERATE-HIGH (Dense Native Code / Embedded Tables)";
    }
    return "NORMAL (Unpacked Native Code & Structured Data)";
}

void format_section_perms(uint64_t sh_flags, char *out, size_t cap) {
    if ((sh_flags & SHF_ALLOC_BIT) == 0ULL &&
        (sh_flags & (SHF_WRITE_BIT | SHF_EXEC_BIT)) == 0ULL) {
        copy_str_safe(out, cap, "---");
        return;
    }
    const char r = 'R';
    const char w = (sh_flags & SHF_WRITE_BIT) ? 'W' : '-';
    const char x = (sh_flags & SHF_EXEC_BIT)  ? 'X' : '-';
    if (w == 'W' && x == 'X') {
        ksnprintf(out, cap, "%c%c%c [!W^X]", r, w, x);
    } else {
        ksnprintf(out, cap, "%c%c%c", r, w, x);
    }
}

const char *classify_section(const re_section_t &sec) {
    if (sec.sh_type == SHT_NOBITS_VAL || kstrcmp(sec.name, ".bss") == 0) {
        return "Uninitialized BSS (Zero-Fill)";
    }
    if (sec.entropy_hundredths >= 720U) {
        return "Packed / Encrypted / High-Entropy";
    }
    if ((sec.sh_flags & (SHF_WRITE_BIT | SHF_EXEC_BIT)) == (SHF_WRITE_BIT | SHF_EXEC_BIT)) {
        return "Self-Modifying / RWX Segment";
    }
    if (sec.sh_flags & SHF_EXEC_BIT) {
        return "Executable Machine Code";
    }
    if (kstrncmp(sec.name, ".idata", 6) == 0 || kstrcmp(sec.name, ".plt") == 0) {
        return "Import Table / Dynamic Linkage";
    }
    if (sec.entropy_hundredths >= 640U) {
        return "Dense Constants / Lookup Tables";
    }
    if (sec.sh_flags & SHF_WRITE_BIT) {
        return "Writable Global Data";
    }
    if (sec.sh_flags & SHF_ALLOC_BIT) {
        return "Read-Only Constants / Strings";
    }
    if (kstrncmp(sec.name, ".debug", 6) == 0) {
        return "DWARF Debug Information";
    }
    if (kstrcmp(sec.name, ".symtab") == 0 || kstrcmp(sec.name, ".strtab") == 0 ||
        kstrcmp(sec.name, ".shstrtab") == 0) {
        return "Symbol / String Metadata";
    }
    return "Auxiliary Metadata";
}

const char *classify_win64_import(const char *func_name) {
    if (!func_name) return "Win32 API Import";
    if (str_contains_ci(func_name, "VirtualAlloc") ||
        str_contains_ci(func_name, "VirtualProtect") ||
        str_contains_ci(func_name, "HeapAlloc")) {
        return "Memory Allocation / RWX Control";
    }
    if (str_contains_ci(func_name, "Debugger") ||
        str_contains_ci(func_name, "PerformanceCounter") ||
        str_contains_ci(func_name, "TickCount")) {
        return "Anti-Debug / Timing Probe";
    }
    if (str_contains_ci(func_name, "WriteProcess") ||
        str_contains_ci(func_name, "RemoteThread") ||
        str_contains_ci(func_name, "OpenProcess")) {
        return "Process Manipulation / Injection";
    }
    if (str_contains_ci(func_name, "Crypt") ||
        str_contains_ci(func_name, "BCrypt")) {
        return "Cryptography API";
    }
    if (str_contains_ci(func_name, "RegOpen") ||
        str_contains_ci(func_name, "RegSet") ||
        str_contains_ci(func_name, "RegQuery")) {
        return "Registry Access";
    }
    if (str_contains_ci(func_name, "Socket") ||
        str_contains_ci(func_name, "Internet") ||
        str_contains_ci(func_name, "WinHttp")) {
        return "Network I/O";
    }
    if (str_contains_ci(func_name, "WriteFile") ||
        str_contains_ci(func_name, "ReadFile") ||
        str_contains_ci(func_name, "StdHandle") ||
        str_contains_ci(func_name, "Console") ||
        str_contains_ci(func_name, "MessageBox")) {
        return "Console / File / UI I/O";
    }
    if (str_contains_ci(func_name, "CommandLine") ||
        str_contains_ci(func_name, "Environment")) {
        return "Process Arguments / Environment";
    }
    if (str_contains_ci(func_name, "ExitProcess") ||
        str_contains_ci(func_name, "TerminateProcess")) {
        return "Process Termination";
    }
    return "Win32 Runtime Import";
}

int score_function_for_decompilation(const cg_workspace_t *cg, int idx, bool has_explicit_main) {
    const cg_node_t &nd = cg->nodes[idx];
    if (nd.is_import_node || nd.iat_import_idx >= 0 || nd.insn_count == 0U) {
        return -100000;
    }

    int score = 0;
    if (kstrcmp(nd.name, "main") == 0 ||
        kstrcmp(nd.name, "WinMain") == 0 ||
        kstrcmp(nd.name, "wWinMain") == 0 ||
        kstrcmp(nd.name, "DllMain") == 0) {
        score += 12000;
    } else if (idx == cg->entry_node_idx || nd.start_addr == g_target.entry_vaddr) {
        score += has_explicit_main ? 3500 : 9500;
    }

    if (str_contains_ci(nd.name, "verify") ||
        str_contains_ci(nd.name, "check")  ||
        str_contains_ci(nd.name, "auth")   ||
        str_contains_ci(nd.name, "license")||
        str_contains_ci(nd.name, "token")  ||
        str_contains_ci(nd.name, "pin")    ||
        str_contains_ci(nd.name, "key")    ||
        str_contains_ci(nd.name, "crypt")  ||
        str_contains_ci(nd.name, "cipher") ||
        str_contains_ci(nd.name, "vault")  ||
        str_contains_ci(nd.name, "secret") ||
        str_contains_ci(nd.name, "flag")   ||
        str_contains_ci(nd.name, "backdoor") ||
        str_contains_ci(nd.name, "vuln")) {
        score += 10000;
    }

    // Deprioritize tiny raw syscall/IO wrappers so core business/crypto logic comes first
    if (nd.insn_count <= 8U && nd.has_syscall && nd.fan_out == 0U) {
        score -= 1500;
    }

    if (kstrncmp(nd.name, "sub_", 4) != 0) {
        score += 400;
    }

    const uint32_t capped_insns  = (nd.insn_count < 120U) ? nd.insn_count : 120U;
    const uint32_t capped_blocks = (nd.block_count < 32U) ? nd.block_count : 32U;
    score += (int)(capped_insns * 15U + capped_blocks * 30U + (uint32_t)nd.fan_out * 25U);
    return score;
}

int select_key_functions_for_report(const cg_workspace_t *cg, int out_indices[3]) {
    if (!cg || cg->func_node_count <= 0) {
        return 0;
    }

    bool has_explicit_main = false;
    for (int i = 0; i < cg->func_node_count; ++i) {
        if (kstrcmp(cg->nodes[i].name, "main") == 0 ||
            kstrcmp(cg->nodes[i].name, "WinMain") == 0) {
            has_explicit_main = true;
            break;
        }
    }

    int picked = 0;
    for (int slot = 0; slot < 3; ++slot) {
        int best_idx   = -1;
        int best_score = -99999;

        for (int i = 0; i < cg->func_node_count; ++i) {
            bool already = false;
            for (int p = 0; p < picked; ++p) {
                if (out_indices[p] == i) {
                    already = true;
                    break;
                }
            }
            if (already) {
                continue;
            }
            const int sc = score_function_for_decompilation(cg, i, has_explicit_main);
            if (sc > best_score) {
                best_score = sc;
                best_idx   = i;
            }
        }

        if (best_idx < 0 || best_score <= -50000) {
            break;
        }
        out_indices[picked++] = best_idx;
    }
    return picked;
}

} // namespace

// ============================================================================
// Public Whole-Program Call-Graph & Automated Audit Report API
// ============================================================================

EXTERN_C_BEGIN

void re_print_callgraph(const char *root_sym_or_null, int max_depth) {
    if (!g_target.loaded) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[CALLGRAPH] No target binary loaded. Run 'load <sample>' first.\n");
        return;
    }

    const int clamped_depth = (max_depth <= 0) ? 5 : ((max_depth > 8) ? 8 : max_depth);

    cg_workspace_t *cg = static_cast<cg_workspace_t *>(kmalloc(sizeof(cg_workspace_t)));
    if (!cg) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[CALLGRAPH] Out of kernel heap allocating call-graph workspace.\n");
        return;
    }

    if (!build_callgraph(cg) || cg->func_node_count <= 0) {
        kprintf_color(COLOR_NEON_AMBER, "\x1b[93m",
                      "[CALLGRAPH] No executable functions discovered in '%s'.\n",
                      g_target.filepath);
        kfree(cg);
        return;
    }

    const int root_idx = resolve_root_node(cg, root_sym_or_null);
    if (root_idx < 0) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[CALLGRAPH] Could not resolve root symbol/address '%s' (try 'sym').\n",
                      root_sym_or_null ? root_sym_or_null : "");
        kfree(cg);
        return;
    }

    kprintf_color(COLOR_NEON_CYAN, "\x1b[96m",
                  "=== [NEXUS-RE WHOLE-PROGRAM CALL-GRAPH] Target: %s (%s, max_depth=%d) ===\n",
                  g_target.filepath,
                  cross_arch_name(g_target.elf_machine, g_target.is_pe64),
                  clamped_depth);
    kprintf_color(COLOR_FG_DIM, "\x1b[90m",
                  "    Functions: %d | Call Edges: %u | Syscall Sites: %d | Win64 IAT Imports: %d\n",
                  cg->func_node_count,
                  (unsigned)cg->total_edges,
                  cg->syscall_count,
                  g_target.is_pe64 ? g_target.import_count : 0);

    emit_cg_tree_dfs(cg, root_idx, 0, clamped_depth, "", true, nullptr);

    // Unreachable / Orphan Function Discovery (`fan-in == 0` other than entry point)
    int orphan_count = 0;
    for (int i = 0; i < cg->func_node_count; ++i) {
        if (is_orphan_candidate(cg, i)) {
            ++orphan_count;
        }
    }

    if (orphan_count > 0) {
        kprintf_color(COLOR_NEON_AMBER, "\x1b[93m",
                      "--- [UNREACHABLE / ORPHAN FUNCTIONS (%d detected — potential hidden/debug handlers)] ---\n",
                      orphan_count);
        for (int i = 0; i < cg->func_node_count; ++i) {
            if (!is_orphan_candidate(cg, i)) {
                continue;
            }
            const cg_node_t &nd = cg->nodes[i];
            const char *reason  = (nd.fan_in == 0) ? "ORPHAN: fan-in=0" : "UNREACHABLE FROM ENTRY";
            kprintf_color(COLOR_NEON_YELLOW, "\x1b[93m",
                          "  [!] [%s @ 0x%08llx] (%u insns, fan-in=%u, fan-out=%u)%s [%s]\n",
                          nd.name,
                          (unsigned long long)nd.start_addr,
                          (unsigned)nd.insn_count,
                          (unsigned)nd.fan_in,
                          (unsigned)nd.fan_out,
                          nd.has_syscall ? " [SYSCALL]" : "",
                          reason);
        }
    } else {
        kprintf_color(COLOR_NEON_GREEN, "\x1b[92m",
                      "--- [ORPHAN ANALYSIS] 0 unreachable/orphan functions (100%% call-graph coverage from entry) ---\n");
    }

    kfree(cg);
}

bool re_export_audit_report(const char *dest_filename) {
    if (!g_target.loaded || !g_target.raw_data || g_target.raw_size == 0) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[REPORT] No target binary loaded. Run 'load <sample>' before exporting an audit report.\n");
        return false;
    }

    char clean_name[52];
    normalize_report_filename(dest_filename, clean_name, sizeof(clean_name));

    char *buf = static_cast<char *>(kmalloc(REPORT_BUF_CAP));
    if (!buf) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[REPORT] Out of kernel heap allocating 32 KiB Markdown buffer.\n");
        return false;
    }
    buf[0] = '\0';

    cg_workspace_t *cg = static_cast<cg_workspace_t *>(kmalloc(sizeof(cg_workspace_t)));
    if (!cg) {
        kfree(buf);
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[REPORT] Out of kernel heap allocating call-graph workspace.\n");
        return false;
    }
    build_callgraph(cg);

    md_writer_t w;
    w.buf       = buf;
    w.cap       = REPORT_BUF_CAP;
    w.len       = 0;
    w.truncated = false;

    const uint32_t bin_crc32  = kcrc32(g_target.raw_data, g_target.raw_size);
    const uint64_t bin_fnv1a  = compute_fnv1a_64(g_target.raw_data, g_target.raw_size);
    const uint32_t ent_whole  = g_target.overall_entropy_hundredths / 100U;
    const uint32_t ent_frac   = g_target.overall_entropy_hundredths % 100U;
    const char    *arch_str   = cross_arch_name(g_target.elf_machine, g_target.is_pe64);

    char entry_sym[48];
    entry_sym[0] = '\0';
    if (!re_symbol_at(g_target.entry_vaddr, entry_sym, sizeof(entry_sym), nullptr) ||
        entry_sym[0] == '\0') {
        copy_str_safe(entry_sym, sizeof(entry_sym),
                      g_target.is_pe64 ? "WinMainCRTStartup" : "_start");
    }

    // ========================================================================
    // Report Banner & Section 1: Executive Binary Identity & Security Posture
    // ========================================================================
    md_printf(&w, "# NEXUS-RE OS v5.0 TITAN — Binary Reverse Engineering Audit Report\n\n");
    md_printf(&w, "> Generated autonomously by **NEXUS-RE OS v5.0 TITAN** Ring-0 Static Analysis, "
                  "Whole-Program Call-Graph & Hex-Lift Decompiler Engine.\n\n");

    md_printf(&w, "## 1. Executive Binary Identity & Security Posture\n\n");
    md_printf(&w, "| Property | Value |\n");
    md_printf(&w, "| :--- | :--- |\n");
    md_printf(&w, "| **Target Path** | `%s` |\n", g_target.filepath);
    md_printf(&w, "| **File Size** | %llu bytes (%llu.%02llu KiB) |\n",
              (unsigned long long)g_target.raw_size,
              (unsigned long long)(g_target.raw_size / 1024ULL),
              (unsigned long long)(((g_target.raw_size % 1024ULL) * 100ULL) / 1024ULL));
    md_printf(&w, "| **Container Format** | %s |\n",
              g_target.is_pe64 ? "PE32+ (Windows x64 Portable Executable)"
                               : elf_type_label(g_target.elf_type));
    md_printf(&w, "| **ISA Architecture** | `%s` |\n", arch_str);
    md_printf(&w, "| **Entry Point** | `0x%08llx` (`%s`) |\n",
              (unsigned long long)g_target.entry_vaddr, entry_sym);
    if (g_target.is_pe64) {
        md_printf(&w, "| **ImageBase / LoadBias** | Mapped `0x%08llx` (PE Preferred ImageBase `0x%016llx`, Bias `0x%08llx`) |\n",
                  (unsigned long long)g_target.base_vaddr,
                  (unsigned long long)g_target.orig_image_base,
                  (unsigned long long)g_target.load_bias);
    } else {
        md_printf(&w, "| **ImageBase / LoadBias** | Base `0x%08llx` .. `0x%08llx` (LoadBias `0x%08llx`) |\n",
                  (unsigned long long)g_target.base_vaddr,
                  (unsigned long long)g_target.end_vaddr,
                  (unsigned long long)g_target.load_bias);
    }
    md_printf(&w, "| **CRC32 Digest** | `0x%08x` |\n", (unsigned)bin_crc32);
    md_printf(&w, "| **FNV-1a (64-bit) Digest** | `0x%016llx` |\n", (unsigned long long)bin_fnv1a);
    md_printf(&w, "| **PIE / ASLR** | %s |\n",
              g_target.is_pie ? "**ENABLED** (Position-Independent / Dynamic Base)"
                              : "**DISABLED** (Fixed Virtual Address Layout)");
    md_printf(&w, "| **NX / DEP (W^X)** | %s |\n",
              g_target.has_nx ? "**ENABLED** (Non-Executable Stack / W^X Enforced)"
                              : "**DISABLED** (Executable Stack / Legacy Permissions)");
    md_printf(&w, "| **Stripped Status** | %s (%d symbols, %d functions, %d XREFs) |\n",
              g_target.is_stripped ? "**STRIPPED**" : "**NOT STRIPPED**",
              g_target.symbol_count,
              cg->func_node_count,
              g_target.xref_count);
    md_printf(&w, "| **Overall Entropy** | **%u.%02u bits/byte** — %s |\n",
              (unsigned)ent_whole, (unsigned)ent_frac,
              entropy_posture_label(g_target.overall_entropy_hundredths));
    md_printf(&w, "| **Live Patches Applied** | **%d** active byte modification(s) |\n\n",
              g_target.patch_count);

    if (g_target.patch_count > 0) {
        const int max_p = (g_target.patch_count < 8) ? g_target.patch_count : 8;
        md_printf(&w, "**Active Live Patch Ledger (%d/%d shown):** ", max_p, g_target.patch_count);
        for (int p = 0; p < max_p; ++p) {
            md_printf(&w, "`0x%08llx: %02x->%02x`%s",
                      (unsigned long long)g_target.patches[p].vaddr,
                      (unsigned)g_target.patches[p].orig_byte,
                      (unsigned)g_target.patches[p].new_byte,
                      (p + 1 < max_p) ? ", " : "");
        }
        md_printf(&w, "\n\n");
    }

    // ========================================================================
    // Section 2: Section & Entropy Map
    // ========================================================================
    md_printf(&w, "## 2. Section & Entropy Map\n\n");
    if (g_target.section_count > 0) {
        md_printf(&w, "| Section | VAddr | Size | Perms | Entropy | Classification |\n");
        md_printf(&w, "| :--- | :--- | :--- | :--- | :--- | :--- |\n");
        for (int i = 0; i < g_target.section_count; ++i) {
            const re_section_t &sec = g_target.sections[i];
            char perms[20];
            char safe_sec[48];
            format_section_perms(sec.sh_flags, perms, sizeof(perms));
            sanitize_md_text(sec.name[0] ? sec.name : "(unnamed)", safe_sec, sizeof(safe_sec));

            md_printf(&w, "| `%s` | `0x%08llx` | `0x%llx` (%llu B) | `%s` | %u.%02u bits/byte | %s |\n",
                      safe_sec,
                      (unsigned long long)sec.vaddr,
                      (unsigned long long)sec.size,
                      (unsigned long long)sec.size,
                      perms,
                      (unsigned)(sec.entropy_hundredths / 100U),
                      (unsigned)(sec.entropy_hundredths % 100U),
                      classify_section(sec));
        }
        md_printf(&w, "\n");
    } else {
        md_printf(&w, "_Section header table absent (sectionless binary; %d program segments mapped)._\n\n",
                  g_target.segment_count);
    }

    // ========================================================================
    // Section 3: Imported APIs / Syscall Surface
    // ========================================================================
    md_printf(&w, "## 3. Imported APIs / Syscall Surface\n\n");
    if (g_target.is_pe64) {
        md_printf(&w, "### Windows x64 PE32+ Import Address Table (%d Imported APIs)\n\n",
                  g_target.import_count);
        if (g_target.import_count > 0) {
            md_printf(&w, "| # | DLL!Function | IAT Slot VAddr | Sandbox Thunk | Capability Classification |\n");
            md_printf(&w, "| :--- | :--- | :--- | :--- | :--- |\n");
            for (int m = 0; m < g_target.import_count; ++m) {
                char dll_fn[72];
                char safe_api[80];
                if (g_target.imports[m].dll_name[0] != '\0') {
                    ksnprintf(dll_fn, sizeof(dll_fn), "%s!%s",
                              g_target.imports[m].dll_name,
                              g_target.imports[m].func_name);
                } else {
                    copy_str_safe(dll_fn, sizeof(dll_fn), g_target.imports[m].func_name);
                }
                sanitize_md_text(dll_fn, safe_api, sizeof(safe_api));
                md_printf(&w, "| %d | `%s` | `0x%08llx` | `0x%08llx` | %s |\n",
                          m,
                          safe_api,
                          (unsigned long long)g_target.imports[m].iat_vaddr,
                          (unsigned long long)g_target.imports[m].thunk_vaddr,
                          classify_win64_import(g_target.imports[m].func_name));
            }
            md_printf(&w, "\n");
        } else {
            md_printf(&w, "_No PE32+ IAT imports present._\n\n");
        }
    }

    md_printf(&w, "### Detected Kernel Syscall & Supervisor Trap Sites (%d Sites)\n\n",
              cg->syscall_count);
    if (cg->syscall_count > 0) {
        md_printf(&w, "| Site VAddr | Enclosing Function | Trap Mechanism | ABI / Syscall Resolution |\n");
        md_printf(&w, "| :--- | :--- | :--- | :--- |\n");
        for (int i = 0; i < cg->syscall_count; ++i) {
            const cg_syscall_site_t &sc = cg->syscalls[i];
            const char *fn_name = (sc.func_idx >= 0 && sc.func_idx < cg->func_node_count)
                                      ? cg->nodes[sc.func_idx].name
                                      : "(unknown)";
            char abi_hint[56];
            char safe_fn[64];
            format_syscall_abi_hint(sc.sys_nr, sc.mech, abi_hint, sizeof(abi_hint));
            sanitize_md_text(fn_name, safe_fn, sizeof(safe_fn));
            md_printf(&w, "| `0x%08llx` | `%s` | `%s` | %s |\n",
                      (unsigned long long)sc.vaddr,
                      safe_fn,
                      sc.mech,
                      abi_hint);
        }
        md_printf(&w, "\n");
    } else {
        md_printf(&w, "_No direct supervisor syscall trap instructions (`int 0x80` / `syscall` / `svc` / `ecall`) detected in static code sections._\n\n");
    }

    // ========================================================================
    // Section 4: Whole-Program Call-Graph Hierarchy
    // ========================================================================
    md_printf(&w, "## 4. Whole-Program Call-Graph Hierarchy\n\n");
    if (cg->func_node_count > 0) {
        const int root_idx = (cg->entry_node_idx >= 0) ? cg->entry_node_idx : 0;
        cg->emitted_lines  = 0;
        cg->line_cap_hit   = false;
        kmemset(cg->active_stack, 0, sizeof(cg->active_stack));

        md_printf(&w, "```text\n");
        emit_cg_tree_dfs(cg, root_idx, 0, 6, "", true, &w);
        md_printf(&w, "```\n\n");

        int orphan_cnt = 0;
        for (int i = 0; i < cg->func_node_count; ++i) {
            if (is_orphan_candidate(cg, i)) {
                ++orphan_cnt;
            }
        }
        if (orphan_cnt > 0) {
            md_printf(&w, "**Unreachable / Orphan Functions (%d detected — zero incoming calls from entry):**\n\n",
                      orphan_cnt);
            for (int i = 0; i < cg->func_node_count; ++i) {
                if (!is_orphan_candidate(cg, i)) {
                    continue;
                }
                const cg_node_t &nd = cg->nodes[i];
                md_printf(&w, "- `%s` @ `0x%08llx` (%u insns, fan-in=%u, fan-out=%u)%s\n",
                          nd.name,
                          (unsigned long long)nd.start_addr,
                          (unsigned)nd.insn_count,
                          (unsigned)nd.fan_in,
                          (unsigned)nd.fan_out,
                          nd.has_syscall ? " `[SYSCALL]`" : "");
            }
            md_printf(&w, "\n");
        } else {
            md_printf(&w, "_Orphan Analysis: 0 unreachable/dead functions — 100%% of discovered functions are reachable from entry._\n\n");
        }
    } else {
        md_printf(&w, "_No executable functions discovered._\n\n");
    }

    // ========================================================================
    // Section 5: Intelligence Annotations, Deobfuscated Strings & Bookmarks
    // ========================================================================
    md_printf(&w, "## 5. Intelligence Annotations, Deobfuscated Strings & Bookmarks\n\n");
    md_printf(&w, "### Automated & Analyst Annotations (%d Entries)\n\n", g_target.comment_count);
    if (g_target.comment_count > 0) {
        md_printf(&w, "| VAddr | Location | Intelligence Note / Recovered Artifact |\n");
        md_printf(&w, "| :--- | :--- | :--- |\n");
        for (int i = 0; i < g_target.comment_count; ++i) {
            const re_comment_t &cm = g_target.comments[i];
            char loc[60];
            char sym_n[40];
            uint64_t delta = 0;
            if (re_symbol_at(cm.vaddr, sym_n, sizeof(sym_n), &delta) && sym_n[0] != '\0') {
                if (delta == 0ULL) {
                    copy_str_safe(loc, sizeof(loc), sym_n);
                } else {
                    ksnprintf(loc, sizeof(loc), "%s+0x%llx", sym_n, (unsigned long long)delta);
                }
            } else {
                const re_section_t *sec = re_section_for_vaddr(cm.vaddr);
                copy_str_safe(loc, sizeof(loc), (sec && sec->name[0]) ? sec->name : "image");
            }
            char safe_loc[68];
            char safe_txt[128];
            sanitize_md_text(loc, safe_loc, sizeof(safe_loc));
            sanitize_md_text(cm.text, safe_txt, sizeof(safe_txt));
            md_printf(&w, "| `0x%08llx` | `%s` | %s |\n",
                      (unsigned long long)cm.vaddr, safe_loc, safe_txt);
        }
        md_printf(&w, "\n");
    } else {
        md_printf(&w, "_No comments or intelligence annotations recorded._\n\n");
    }

    md_printf(&w, "### Analyst Bookmarks (%d Entries)\n\n", g_target.bookmark_count);
    if (g_target.bookmark_count > 0) {
        for (int i = 0; i < g_target.bookmark_count; ++i) {
            char safe_lbl[80];
            sanitize_md_text(g_target.bookmarks[i].label, safe_lbl, sizeof(safe_lbl));
            md_printf(&w, "- **`0x%08llx`** — `%s`\n",
                      (unsigned long long)g_target.bookmarks[i].vaddr,
                      safe_lbl);
        }
        md_printf(&w, "\n");
    } else {
        md_printf(&w, "_No bookmarks recorded._\n\n");
    }

    // ========================================================================
    // Section 6: Key Extracted Strings (Top 16)
    // ========================================================================
    const int str_show = (g_target.string_count < 16) ? g_target.string_count : 16;
    md_printf(&w, "## 6. Key Extracted Strings (Top %d of %d)\n\n",
              str_show, g_target.string_count);
    if (str_show > 0) {
        md_printf(&w, "| # | VAddr | Section | Len | Extracted ASCII Literal |\n");
        md_printf(&w, "| :--- | :--- | :--- | :--- | :--- |\n");
        for (int i = 0; i < str_show; ++i) {
            const re_string_t  &st  = g_target.strings[i];
            const re_section_t *sec = re_section_for_vaddr(st.vaddr);
            char safe_sec[36];
            char safe_val[112];
            sanitize_md_text((sec && sec->name[0]) ? sec->name : ".rodata",
                             safe_sec, sizeof(safe_sec));
            sanitize_md_text(st.value, safe_val, sizeof(safe_val));
            md_printf(&w, "| %d | `0x%08llx` | `%s` | %u | `%s` |\n",
                      i,
                      (unsigned long long)st.vaddr,
                      safe_sec,
                      (unsigned)st.len,
                      safe_val);
        }
        md_printf(&w, "\n");
    } else {
        md_printf(&w, "_No printable strings (>= 4 chars) extracted from target image._\n\n");
    }

    // ========================================================================
    // Section 7: Hex-Lift Pseudo-C Decompilation of Key Functions (Up to 3)
    // ========================================================================
    md_printf(&w, "## 7. Hex-Lift Pseudo-C Decompilation of Key Functions\n\n");

    int key_fns[3] = { -1, -1, -1 };
    const int num_key_fns = select_key_functions_for_report(cg, key_fns);

    re_decomp_line_t *dlines = static_cast<re_decomp_line_t *>(
        kmalloc(sizeof(re_decomp_line_t) * DECOMP_MAX_LINES));

    if (num_key_fns > 0 && dlines != nullptr) {
        for (int k = 0; k < num_key_fns; ++k) {
            const cg_node_t &fn = cg->nodes[key_fns[k]];
            char sig_buf[112];
            sig_buf[0] = '\0';

            const int nlines = re_decompile_function(fn.start_addr,
                                                     dlines,
                                                     DECOMP_MAX_LINES,
                                                     sig_buf,
                                                     sizeof(sig_buf));

            md_printf(&w, "### 7.%d `%s` @ `0x%08llx` (%u instructions, %u CFG blocks)\n\n",
                      k + 1,
                      fn.name,
                      (unsigned long long)fn.start_addr,
                      (unsigned)fn.insn_count,
                      (unsigned)fn.block_count);

            md_printf(&w, "```c\n");
            if (nlines > 0) {
                if (sig_buf[0] != '\0' && dlines[0].text[0] == '{') {
                    md_printf(&w, "%s\n", sig_buf);
                }
                for (int ln = 0; ln < nlines; ++ln) {
                    md_printf(&w, "%s\n", dlines[ln].text);
                }
            } else {
                md_printf(&w, "/* Decompilation unavailable for %s @ 0x%08llx */\n",
                          fn.name, (unsigned long long)fn.start_addr);
            }
            md_printf(&w, "```\n\n");
        }
    } else if (num_key_fns == 0) {
        md_printf(&w, "_No eligible functions available for Pseudo-C decompilation._\n\n");
    } else {
        md_printf(&w, "_Skipped Pseudo-C lift (insufficient heap for decompiler line buffer)._\n\n");
    }

    if (dlines) {
        kfree(dlines);
    }

    // ========================================================================
    // Persist Markdown Report to ATA NXFS (/disk/<name>) with TarFS Fallback
    // ========================================================================
    const uint32_t report_crc = kcrc32(w.buf, w.len);
    char tar_path[96];
    ksnprintf(tar_path, sizeof(tar_path), "disk/%s", clean_name);

    bool persisted_ata = false;
    bool persisted_ok  = false;

    if (ata_disk_is_present() && nxfs_write_file(clean_name, w.buf, w.len)) {
        persisted_ata = true;
        persisted_ok  = true;
    } else if (tarfs_write_file(tar_path, w.buf, w.len)) {
        persisted_ata = false;
        persisted_ok  = true;
    }

    if (persisted_ok) {
        kprintf_color(COLOR_NEON_GREEN, "\x1b[92m",
                      "[REPORT] Exported Audit Report -> /disk/%s (%llu bytes, CRC32=0x%08x, %s)\n",
                      clean_name,
                      (unsigned long long)w.len,
                      (unsigned)report_crc,
                      persisted_ata ? "ATA NXFS + TarFS" : "TarFS RAM fallback");
    } else {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[REPORT] Failed to persist '/disk/%s' (%llu bytes) to NXFS or TarFS.\n",
                      clean_name,
                      (unsigned long long)w.len);
    }

    kfree(cg);
    kfree(buf);
    return persisted_ok;
}

EXTERN_C_END
