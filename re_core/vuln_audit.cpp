#include "vuln_audit.h"
#include "re_core.h"
#include "cross_arch.h"
#include "ata_disk.h"
#include "tarfs.h"
#include "memory.h"
#include "klibc.h"

// ============================================================================
// NEXUS-RE OS v6.0 ZENITH // Commercial CWE Vulnerability Auditor & SARIF v2.1.0
// Pure integer Ring-0 static dataflow engine (-mno-sse, zero FPU, heap-backed)
// ============================================================================

namespace {

constexpr size_t   SARIF_BUF_CAP      = 24576U;
constexpr int      AUDIT_MAX_FN_INSNS = 512;

constexpr uint64_t SHF_WRITE_BIT      = 0x1ULL;
constexpr uint64_t SHF_ALLOC_BIT      = 0x2ULL;
constexpr uint64_t SHF_EXEC_BIT       = 0x4ULL;

constexpr uint32_t PT_LOAD_VAL        = 1U;
constexpr uint32_t PF_X_BIT           = 0x1U;
constexpr uint32_t PF_W_BIT           = 0x2U;
constexpr uint16_t ELF_ET_REL         = 1U;

enum audit_isa_t {
    ISA_X86_64_SYSV  = 0,
    ISA_X86_64_WIN64 = 1,
    ISA_ARM64        = 2,
    ISA_RISCV64      = 3
};

enum wrapper_kind_t {
    WRAP_NONE       = 0,
    WRAP_SYS_READ   = 1,
    WRAP_SYS_WRITE  = 2,
    WRAP_SYS_MMAP   = 3,
    WRAP_SYS_PTRACE = 4
};

enum sink_kind_t {
    SINK_NONE               = 0,
    SINK_BOUNDED_READ       = 1, // sys_read, read, recv, pread, ReadFile
    SINK_UNBOUNDED_STR      = 2, // gets, strcpy, strcat, sprintf, wcscpy
    SINK_BOUNDED_MEM_WRITE  = 3, // memcpy, memmove, memset, strncpy, fgets
    SINK_BOUNDED_IO_OUT     = 4, // sys_write, write, send, WriteFile
    SINK_ALLOC_SIZE         = 5, // malloc, kmalloc, kzalloc, realloc, VirtualAlloc, HeapAlloc, mmap
    SINK_ANTIDEBUG          = 6  // IsDebuggerPresent, CheckRemoteDebuggerPresent, ptrace
};

struct fn_meta_t {
    char           name[48];
    uint64_t       start_addr;
    uint64_t       end_addr;
    wrapper_kind_t wrap_kind;
    int            iat_import_idx; // >= 0 if Win64 .text `FF 25` import stub
};

struct reg_flow_t {
    bool     is_stack_ptr;
    int64_t  stack_offset;

    bool     has_imm;
    int64_t  imm_val;

    bool     from_param;
    bool     int_overflow_taint;
    bool     int_overflow_checked;
    uint64_t overflow_addr;
    char     overflow_op[24];

    int      iat_idx; // >= 0 if holding a Win64 IAT function pointer
};

struct mem_op_info_t {
    bool    is_mem;
    bool    has_base;
    int     base_reg;
    bool    base_is_zero;
    bool    has_index;
    int     index_reg;
    uint8_t scale;
    int64_t disp;
    bool    is_seg_tls;
    bool    is_rip_rel;
    bool    is_pre_or_post_idx;
};

struct audit_workspace_t {
    audit_isa_t  isa;
    int          fn_count;
    fn_meta_t    fns[RE_MAX_FUNCTIONS];

    int          insn_count;
    nexus_insn_t insns[AUDIT_MAX_FN_INSNS];
    reg_flow_t   regs[32];
};

struct json_writer_t {
    char  *buf;
    size_t cap;
    size_t len;
    bool   truncated;
};

struct sarif_rule_def_t {
    const char *id;
    const char *name;
    const char *default_level;
    const char *sec_severity;
    const char *short_desc;
    const char *help_text;
};

const sarif_rule_def_t kSarifRules[] = {
    {
        "CWE-121",
        "StackBufferOverflowSink",
        "error",
        "9.3",
        "Stack-based Buffer Overflow or Stack Execution Sink",
        "Clamp read/copy lengths to stack allocation bounds, enable stack canaries, and enforce non-executable stack (NX/W^X)."
    },
    {
        "CWE-190",
        "IntegerOverflowToSinkSize",
        "error",
        "7.8",
        "Integer Overflow or Wraparound Flowing into Memory/IO Sink Size",
        "Validate untrusted count parameters against upper bounds prior to multiplication or left-shift scaling."
    },
    {
        "CWE-284",
        "SupervisorPrivilegeViolation",
        "error",
        "8.2",
        "Improper Access Control / Ring-0 Supervisor Privilege Violation",
        "Remove privileged supervisor instructions and kernel-space memory references from CPL=3 user-mode binaries."
    },
    {
        "CWE-476",
        "NullPointerDereference",
        "warning",
        "6.2",
        "NULL Pointer Dereference Hazard",
        "Validate pointers against NULL prior to memory read/write operations."
    },
    {
        "CWE-327",
        "WeakXorStreamCipher",
        "warning",
        "5.9",
        "Use of a Broken or Risky Cryptographic Algorithm (Weak XOR Cipher)",
        "Replace single-byte or short-key XOR verification/obfuscation loops with authenticated cryptography (AES-GCM / ChaCha20-Poly1305) or Argon2/SHA-256."
    },
    {
        "CWE-798",
        "HardcodedObfuscatedSecret",
        "error",
        "7.5",
        "Use of Hard-coded or Obfuscated Embedded Credentials / Keys",
        "Remove embedded keys and XOR-obfuscated secrets from binary data sections; provision secrets via hardware vault or runtime key management."
    },
    {
        "CWE-693",
        "ExploitMitigationPosture",
        "note",
        "4.3",
        "Protection Mechanism Failure / Exploit Mitigation & Anti-Analysis Posture",
        "Enforce W^X section permissions, non-executable stack (NX/DEP), dynamic base relocation (PIE/ASLR), and review anti-debugging traps."
    }
};

constexpr int kSarifRuleCount = (int)(sizeof(kSarifRules) / sizeof(kSarifRules[0]));

// ============================================================================
// Safe String & JSON Writer Helpers (Zero FPU/SSE)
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

const char *trim_left(const char *s) {
    if (!s) {
        return "";
    }
    while (*s != '\0' && kisspace(*s)) {
        ++s;
    }
    return s;
}

void trim_in_place(char *s) {
    if (!s) {
        return;
    }
    const char *start = trim_left(s);
    if (start != s) {
        const size_t n = kstrlen(start);
        kmemmove(s, start, n + 1U);
    }
    size_t len = kstrlen(s);
    while (len > 0 && kisspace(s[len - 1])) {
        s[--len] = '\0';
    }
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

bool str_starts_with_ci(const char *s, const char *prefix) {
    if (!s || !prefix) {
        return false;
    }
    size_t i = 0;
    while (prefix[i] != '\0') {
        if (s[i] == '\0' || ktolower(s[i]) != ktolower(prefix[i])) {
            return false;
        }
        ++i;
    }
    return true;
}

bool str_eq_ci(const char *a, const char *b) {
    return (a && b) ? (kstrcasecmp(a, b) == 0) : false;
}

void normalize_sarif_filename(const char *raw, char *out_clean, size_t cap) {
    if (!out_clean || cap == 0) {
        return;
    }
    const char *p = (raw && raw[0] != '\0') ? raw : "cwe_audit.sarif";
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
        p = "cwe_audit.sarif";
    }
    copy_str_safe(out_clean, cap, p);
    size_t len = kstrlen(out_clean);
    while (len > 0 && (out_clean[len - 1] == '/' || kisspace(out_clean[len - 1]))) {
        out_clean[--len] = '\0';
    }
    if (len == 0) {
        copy_str_safe(out_clean, cap, "cwe_audit.sarif");
    }
}

void json_printf(json_writer_t *w, const char *fmt, ...) {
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
        w->len         = w->cap - 1;
        w->buf[w->len] = '\0';
        w->truncated   = true;
    } else {
        w->len += (size_t)n;
    }
}

void json_escape_str(const char *src, char *dst, size_t dst_cap) {
    if (!dst || dst_cap == 0) {
        return;
    }
    dst[0] = '\0';
    if (!src) {
        return;
    }

    static const char kHex[17] = "0123456789abcdef";
    size_t out = 0;
    for (size_t i = 0; src[i] != '\0' && out + 1 < dst_cap; ++i) {
        const uint8_t c = (uint8_t)src[i];
        if (c == '"' || c == '\\') {
            if (out + 2 >= dst_cap) break;
            dst[out++] = '\\';
            dst[out++] = (char)c;
        } else if (c == '\b') {
            if (out + 2 >= dst_cap) break;
            dst[out++] = '\\';
            dst[out++] = 'b';
        } else if (c == '\f') {
            if (out + 2 >= dst_cap) break;
            dst[out++] = '\\';
            dst[out++] = 'f';
        } else if (c == '\n') {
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
        } else if (c >= 0x20U && c <= 0x7EU) {
            dst[out++] = (char)c;
        } else {
            if (out + 6 >= dst_cap) break;
            dst[out++] = '\\';
            dst[out++] = 'u';
            dst[out++] = '0';
            dst[out++] = '0';
            dst[out++] = kHex[(c >> 4) & 0xFU];
            dst[out++] = kHex[c & 0xFU];
        }
    }
    dst[out] = '\0';
}

// ============================================================================
// Multi-ISA Detection, Register Mapping & Operand Parsing
// ============================================================================

audit_isa_t detect_target_isa() {
    if (g_target.is_pe64) {
        return ISA_X86_64_WIN64;
    }
    if (g_target.elf_machine == NEXUS_EM_AARCH64) {
        return ISA_ARM64;
    }
    if (g_target.elf_machine == NEXUS_EM_RISCV) {
        return ISA_RISCV64;
    }
    return ISA_X86_64_SYSV;
}

int stack_pointer_reg(audit_isa_t isa) {
    switch (isa) {
        case ISA_ARM64:        return 31; // sp
        case ISA_RISCV64:      return 2;  // sp
        case ISA_X86_64_SYSV:
        case ISA_X86_64_WIN64:
        default:               return 4;  // rsp
    }
}

bool is_callee_saved_reg(audit_isa_t isa, int r) {
    if (r < 0 || r >= 32) {
        return false;
    }
    switch (isa) {
        case ISA_X86_64_SYSV:
            return (r == 3 || r == 4 || r == 5 || (r >= 12 && r <= 15));
        case ISA_X86_64_WIN64:
            return (r == 3 || r == 4 || r == 5 || r == 6 || r == 7 || (r >= 12 && r <= 15));
        case ISA_ARM64:
            return ((r >= 19 && r <= 29) || r == 31);
        case ISA_RISCV64:
            return (r == 2 || r == 8 || r == 9 || (r >= 18 && r <= 27));
        default:
            return false;
    }
}

bool is_entry_param_reg(audit_isa_t isa, int r) {
    switch (isa) {
        case ISA_X86_64_SYSV:
            return (r == 7 || r == 6 || r == 2 || r == 1 || r == 8 || r == 9);
        case ISA_X86_64_WIN64:
            return (r == 1 || r == 2 || r == 8 || r == 9);
        case ISA_ARM64:
            return (r >= 0 && r <= 7);
        case ISA_RISCV64:
            return (r >= 10 && r <= 17);
        default:
            return false;
    }
}

int parse_reg_token(audit_isa_t isa,
                    const char *tok,
                    bool *out_is_zero,
                    int *out_width_bytes) {
    if (out_is_zero) {
        *out_is_zero = false;
    }
    if (out_width_bytes) {
        *out_width_bytes = 8;
    }
    if (!tok) {
        return -1;
    }

    char clean[24];
    copy_str_safe(clean, sizeof(clean), tok);
    trim_in_place(clean);
    if (clean[0] == '\0') {
        return -1;
    }

    if (isa == ISA_X86_64_SYSV || isa == ISA_X86_64_WIN64) {
        static const char *const kReg64[16] = {
            "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
            "r8",  "r9",  "r10", "r11", "r12", "r13", "r14", "r15"
        };
        static const char *const kReg32[16] = {
            "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi",
            "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d"
        };
        static const char *const kReg16[16] = {
            "ax",  "cx",  "dx",  "bx",  "sp",  "bp",  "si",  "di",
            "r8w", "r9w", "r10w", "r11w", "r12w", "r13w", "r14w", "r15w"
        };
        static const char *const kReg8[16] = {
            "al",  "cl",  "dl",  "bl",  "spl", "bpl", "sil", "dil",
            "r8b", "r9b", "r10b", "r11b", "r12b", "r13b", "r14b", "r15b"
        };
        static const char *const kReg8Hi[4] = { "ah", "ch", "dh", "bh" };

        for (int i = 0; i < 16; ++i) {
            if (str_eq_ci(clean, kReg64[i])) {
                if (out_width_bytes) *out_width_bytes = 8;
                return i;
            }
            if (str_eq_ci(clean, kReg32[i])) {
                if (out_width_bytes) *out_width_bytes = 4;
                return i;
            }
            if (str_eq_ci(clean, kReg16[i])) {
                if (out_width_bytes) *out_width_bytes = 2;
                return i;
            }
            if (str_eq_ci(clean, kReg8[i])) {
                if (out_width_bytes) *out_width_bytes = 1;
                return i;
            }
        }
        for (int i = 0; i < 4; ++i) {
            if (str_eq_ci(clean, kReg8Hi[i])) {
                if (out_width_bytes) *out_width_bytes = 1;
                return i;
            }
        }
        return -1;
    }

    if (isa == ISA_ARM64) {
        if (str_eq_ci(clean, "sp")) {
            if (out_width_bytes) *out_width_bytes = 8;
            return 31;
        }
        if (str_eq_ci(clean, "wsp")) {
            if (out_width_bytes) *out_width_bytes = 4;
            return 31;
        }
        if (str_eq_ci(clean, "xzr")) {
            if (out_is_zero)     *out_is_zero     = true;
            if (out_width_bytes) *out_width_bytes = 8;
            return -1;
        }
        if (str_eq_ci(clean, "wzr")) {
            if (out_is_zero)     *out_is_zero     = true;
            if (out_width_bytes) *out_width_bytes = 4;
            return -1;
        }
        if (str_eq_ci(clean, "fp")) {
            return 29;
        }
        if (str_eq_ci(clean, "lr")) {
            return 30;
        }
        const char pfx = ktolower(clean[0]);
        if ((pfx == 'x' || pfx == 'w') && kisdigit(clean[1])) {
            const char *endp = nullptr;
            const uint64_t idx = kstrtoull(clean + 1, &endp, 10);
            if (endp && *endp == '\0' && idx <= 30ULL) {
                if (out_width_bytes) *out_width_bytes = (pfx == 'x') ? 8 : 4;
                return (int)idx;
            }
        }
        return -1;
    }

    if (isa == ISA_RISCV64) {
        static const char *const kRvRegs[32] = {
            "zero", "ra", "sp",  "gp",  "tp", "t0", "t1", "t2",
            "s0",   "s1", "a0",  "a1",  "a2", "a3", "a4", "a5",
            "a6",   "a7", "s2",  "s3",  "s4", "s5", "s6", "s7",
            "s8",   "s9", "s10", "s11", "t3", "t4", "t5", "t6"
        };
        if (str_eq_ci(clean, "fp")) {
            return 8;
        }
        for (int i = 0; i < 32; ++i) {
            if (str_eq_ci(clean, kRvRegs[i])) {
                if (i == 0) {
                    if (out_is_zero) *out_is_zero = true;
                    return -1;
                }
                return i;
            }
        }
        if (ktolower(clean[0]) == 'x' && kisdigit(clean[1])) {
            const char *endp = nullptr;
            const uint64_t idx = kstrtoull(clean + 1, &endp, 10);
            if (endp && *endp == '\0' && idx <= 31ULL) {
                if (idx == 0ULL) {
                    if (out_is_zero) *out_is_zero = true;
                    return -1;
                }
                return (int)idx;
            }
        }
    }

    return -1;
}

int split_operands(const char *operands, char out_parts[4][48]) {
    for (int i = 0; i < 4; ++i) {
        out_parts[i][0] = '\0';
    }
    if (!operands || operands[0] == '\0') {
        return 0;
    }

    char clean[64];
    size_t clen = 0;
    while (operands[clen] != '\0' && operands[clen] != ';' && clen + 1 < sizeof(clean)) {
        clean[clen] = operands[clen];
        ++clen;
    }
    clean[clen] = '\0';
    trim_in_place(clean);
    if (clean[0] == '\0') {
        return 0;
    }

    int    part_idx  = 0;
    size_t write_pos = 0;
    int    bdepth    = 0;

    for (size_t i = 0; clean[i] != '\0'; ++i) {
        const char c = clean[i];
        if (c == '[' || c == '(') {
            ++bdepth;
        } else if ((c == ']' || c == ')') && bdepth > 0) {
            --bdepth;
        }

        if (c == ',' && bdepth == 0) {
            out_parts[part_idx][write_pos] = '\0';
            trim_in_place(out_parts[part_idx]);
            if (part_idx + 1 >= 4) {
                return 4;
            }
            ++part_idx;
            write_pos = 0;
        } else {
            if (write_pos + 1 < 48U) {
                out_parts[part_idx][write_pos++] = c;
            }
        }
    }

    out_parts[part_idx][write_pos] = '\0';
    trim_in_place(out_parts[part_idx]);
    return part_idx + 1;
}

bool parse_imm_i64(const char *tok, int64_t *out_val) {
    if (!tok || !out_val) {
        return false;
    }
    const char *p = trim_left(tok);
    if (*p == '#' || *p == '$') {
        ++p;
        p = trim_left(p);
    }
    if (*p == '\0') {
        return false;
    }
    if (*p != '+' && *p != '-' && !kisdigit(*p)) {
        return false;
    }

    bool neg = false;
    if (*p == '+') {
        ++p;
    } else if (*p == '-') {
        neg = true;
        ++p;
    }
    if (!kisdigit(*p)) {
        return false;
    }

    int base = 10;
    if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X') && kisxdigit(p[2])) {
        base = 16;
        p += 2;
    }

    const char *endp = nullptr;
    const uint64_t mag = kstrtoull(p, &endp, base);
    if (!endp || endp == p) {
        return false;
    }
    while (*endp != '\0' && kisspace(*endp)) {
        ++endp;
    }
    if (*endp != '\0') {
        return false;
    }

    *out_val = neg ? -(int64_t)mag : (int64_t)mag;
    return true;
}

bool parse_mem_operand(audit_isa_t isa, const char *tok, mem_op_info_t *out) {
    if (!out) {
        return false;
    }
    kmemset(out, 0, sizeof(*out));
    out->base_reg  = -1;
    out->index_reg = -1;
    out->scale     = 1;

    if (!tok || tok[0] == '\0') {
        return false;
    }

    // RISC-V `disp(base)` or `(base)` syntax
    if (isa == ISA_RISCV64) {
        const char *lp = kstrchr(tok, '(');
        const char *rp = lp ? kstrchr(lp + 1, ')') : nullptr;
        if (!lp || !rp) {
            return false;
        }
        char disp_str[24];
        size_t dlen = (size_t)(lp - tok);
        if (dlen >= sizeof(disp_str)) {
            dlen = sizeof(disp_str) - 1;
        }
        kmemcpy(disp_str, tok, dlen);
        disp_str[dlen] = '\0';
        trim_in_place(disp_str);

        int64_t disp = 0;
        if (disp_str[0] != '\0' && !parse_imm_i64(disp_str, &disp)) {
            return false;
        }

        char reg_str[24];
        size_t rlen = (size_t)(rp - (lp + 1));
        if (rlen >= sizeof(reg_str)) {
            rlen = sizeof(reg_str) - 1;
        }
        kmemcpy(reg_str, lp + 1, rlen);
        reg_str[rlen] = '\0';
        trim_in_place(reg_str);

        bool is_z = false;
        const int breg = parse_reg_token(isa, reg_str, &is_z, nullptr);
        if (breg < 0 && !is_z) {
            return false;
        }

        out->is_mem       = true;
        out->has_base     = (breg >= 0);
        out->base_reg     = breg;
        out->base_is_zero = is_z;
        out->disp         = disp;
        return true;
    }

    const char *lb = kstrchr(tok, '[');
    const char *rb = lb ? kstrchr(lb + 1, ']') : nullptr;
    if (!lb || !rb) {
        return false;
    }

    out->is_mem = true;
    if (str_contains_ci(tok, "fs:") || str_contains_ci(tok, "gs:")) {
        out->is_seg_tls = true;
    }
    if (rb[1] == '!') {
        out->is_pre_or_post_idx = true;
    }

    char inner[48];
    size_t ilen = (size_t)(rb - (lb + 1));
    if (ilen >= sizeof(inner)) {
        ilen = sizeof(inner) - 1;
    }
    kmemcpy(inner, lb + 1, ilen);
    inner[ilen] = '\0';
    trim_in_place(inner);

    if (isa == ISA_ARM64) {
        // `[base]`, `[base, #imm]`, `[base, #imm]!`, `[base, idx, ...]`
        char sub[4][48];
        const int nsub = split_operands(inner, sub);
        if (nsub >= 1) {
            bool is_z = false;
            const int breg = parse_reg_token(isa, sub[0], &is_z, nullptr);
            if (breg >= 0) {
                out->has_base = true;
                out->base_reg = breg;
            } else if (is_z) {
                out->base_is_zero = true;
            }
        }
        if (nsub >= 2) {
            int64_t d = 0;
            if (parse_imm_i64(sub[1], &d)) {
                out->disp = d;
            } else {
                bool is_z = false;
                const int ireg = parse_reg_token(isa, sub[1], &is_z, nullptr);
                if (ireg >= 0) {
                    out->has_index = true;
                    out->index_reg = ireg;
                }
            }
        }
        return true;
    }

    // x86_64 `[rip + 0x...]`, `[0x0]`, `[0x100000]`, `[rsp + 0x8]`, `[rbx + rdx*4 - 0x10]`
    if (str_starts_with_ci(inner, "rip") || str_starts_with_ci(inner, "eip")) {
        out->is_rip_rel = true;
        return true;
    }

    int64_t direct_abs = 0;
    if (parse_imm_i64(inner, &direct_abs)) {
        out->disp = direct_abs;
        return true;
    }

    // Tokenize terms separated by '+' or '-'
    size_t pos = 0;
    int    sign = 1;
    while (inner[pos] != '\0') {
        while (inner[pos] != '\0' && kisspace(inner[pos])) {
            ++pos;
        }
        if (inner[pos] == '+') {
            sign = 1;
            ++pos;
            continue;
        }
        if (inner[pos] == '-') {
            sign = -1;
            ++pos;
            continue;
        }

        char term[28];
        size_t tlen = 0;
        while (inner[pos] != '\0' && inner[pos] != '+' && inner[pos] != '-') {
            if (tlen + 1 < sizeof(term)) {
                term[tlen++] = inner[pos];
            }
            ++pos;
        }
        term[tlen] = '\0';
        trim_in_place(term);
        if (term[0] == '\0') {
            continue;
        }

        const char *star = kstrchr(term, '*');
        if (star) {
            char rpart[16];
            size_t rl = (size_t)(star - term);
            if (rl >= sizeof(rpart)) rl = sizeof(rpart) - 1;
            kmemcpy(rpart, term, rl);
            rpart[rl] = '\0';
            trim_in_place(rpart);

            int64_t sc = 1;
            (void)parse_imm_i64(star + 1, &sc);
            const int ireg = parse_reg_token(isa, rpart, nullptr, nullptr);
            if (ireg >= 0) {
                out->has_index = true;
                out->index_reg = ireg;
                out->scale     = (sc > 0 && sc <= 8) ? (uint8_t)sc : 1U;
            }
        } else {
            int64_t dval = 0;
            if (parse_imm_i64(term, &dval)) {
                out->disp += (int64_t)sign * dval;
            } else {
                const int r = parse_reg_token(isa, term, nullptr, nullptr);
                if (r >= 0) {
                    if (!out->has_base) {
                        out->has_base = true;
                        out->base_reg = r;
                    } else if (!out->has_index) {
                        out->has_index = true;
                        out->index_reg = r;
                        out->scale     = 1U;
                    }
                }
            }
        }
        sign = 1;
    }

    return true;
}

// ============================================================================
// Win64 RIP-Relative Indirect Call/Jump & Syscall / Sink Classifiers
// ============================================================================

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

int find_import_by_addr(uint64_t addr) {
    if (!g_target.is_pe64 || addr == 0) {
        return -1;
    }
    const int lim = (g_target.import_count < 64) ? g_target.import_count : 64;
    for (int i = 0; i < lim; ++i) {
        if (g_target.imports[i].iat_vaddr == addr ||
            g_target.imports[i].thunk_vaddr == addr) {
            return i;
        }
    }
    return -1;
}

bool is_syscall_trap_insn(const nexus_insn_t &insn) {
    if (kstrcmp(insn.mnemonic, "syscall") == 0 ||
        kstrcmp(insn.mnemonic, "sysenter") == 0 ||
        kstrcmp(insn.mnemonic, "svc") == 0 ||
        kstrcmp(insn.mnemonic, "ecall") == 0) {
        return true;
    }
    if (kstrcmp(insn.mnemonic, "int") == 0 &&
        (kstrcmp(insn.operands, "0x80") == 0 || kstrcasecmp(insn.operands, "0x2e") == 0)) {
        return true;
    }
    return false;
}

bool is_ring0_priv_insn(const nexus_insn_t &insn) {
    static const char *const kPrivMnems[] = {
        "cli", "sti", "hlt", "lgdt", "lidt", "ltr", "lldt", "lmsw",
        "clts", "invlpg", "wbinvd", "invd", "wrmsr", "rdmsr",
        "swapgs", "sysret", "sysretq", "iret", "iretd", "iretq",
        "hvc", "smc", "eret", "sret", "mret"
    };
    for (size_t i = 0; i < sizeof(kPrivMnems) / sizeof(kPrivMnems[0]); ++i) {
        if (kstrcmp(insn.mnemonic, kPrivMnems[i]) == 0) {
            return true;
        }
    }
    return false;
}

const char *strip_func_prefix(const char *name) {
    if (!name) {
        return "";
    }
    const char *bang = kstrrchr(name, '!');
    if (bang && bang[1] != '\0') {
        name = bang + 1;
    }
    if (kstrncmp(name, "__imp_", 6) == 0) {
        name += 6;
    }
    while (*name == '_') {
        ++name;
    }
    return name;
}

sink_kind_t classify_callee_sink_by_name(const char *raw_name,
                                         audit_isa_t isa,
                                         int *out_buf_reg,
                                         int *out_len_reg) {
    if (out_buf_reg) *out_buf_reg = -1;
    if (out_len_reg) *out_len_reg = -1;
    if (!raw_name || raw_name[0] == '\0') {
        return SINK_NONE;
    }

    const char *base = strip_func_prefix(raw_name);

    // 1. Anti-debugging / environment inspection APIs (CWE-693)
    if (str_eq_ci(base, "IsDebuggerPresent") ||
        str_eq_ci(base, "CheckRemoteDebuggerPresent") ||
        str_eq_ci(base, "NtQueryInformationProcess") ||
        str_eq_ci(base, "ptrace") ||
        str_eq_ci(base, "sys_ptrace")) {
        return SINK_ANTIDEBUG;
    }

    // 2. Bounded external read / ingest sinks (CWE-121 + CWE-190)
    if (str_eq_ci(base, "ReadFile")) {
        // BOOL ReadFile(HANDLE hFile[rcx], LPVOID lpBuffer[rdx], DWORD nBytes[r8], ...)
        if (out_buf_reg) *out_buf_reg = 2; // rdx
        if (out_len_reg) *out_len_reg = 8; // r8
        return SINK_BOUNDED_READ;
    }
    if (str_eq_ci(base, "sys_read") ||
        str_eq_ci(base, "read") ||
        str_eq_ci(base, "pread") ||
        str_eq_ci(base, "pread64") ||
        str_eq_ci(base, "recv") ||
        str_eq_ci(base, "recvfrom")) {
        if (isa == ISA_X86_64_WIN64) {
            if (out_buf_reg) *out_buf_reg = 2; // rdx
            if (out_len_reg) *out_len_reg = 8; // r8
        } else if (isa == ISA_ARM64) {
            if (out_buf_reg) *out_buf_reg = 1; // x1
            if (out_len_reg) *out_len_reg = 2; // x2
        } else if (isa == ISA_RISCV64) {
            if (out_buf_reg) *out_buf_reg = 11; // a1
            if (out_len_reg) *out_len_reg = 12; // a2
        } else {
            if (out_buf_reg) *out_buf_reg = 6; // rsi
            if (out_len_reg) *out_len_reg = 2; // rdx
        }
        return SINK_BOUNDED_READ;
    }

    // 3. Unbounded string / line copy sinks (CWE-121)
    if (str_eq_ci(base, "gets") ||
        str_eq_ci(base, "strcpy") ||
        str_eq_ci(base, "wcscpy") ||
        str_eq_ci(base, "lstrcpyA") ||
        str_eq_ci(base, "lstrcpyW") ||
        str_eq_ci(base, "strcat") ||
        str_eq_ci(base, "sprintf") ||
        str_eq_ci(base, "vsprintf")) {
        if (isa == ISA_X86_64_WIN64) {
            if (out_buf_reg) *out_buf_reg = 1; // rcx
        } else if (isa == ISA_ARM64) {
            if (out_buf_reg) *out_buf_reg = 0; // x0
        } else if (isa == ISA_RISCV64) {
            if (out_buf_reg) *out_buf_reg = 10; // a0
        } else {
            if (out_buf_reg) *out_buf_reg = 7; // rdi
        }
        return SINK_UNBOUNDED_STR;
    }

    // 4. Bounded memory write sinks: memcpy / memmove / memset / strncpy / fgets
    if (str_eq_ci(base, "fgets")) {
        if (isa == ISA_X86_64_WIN64) {
            if (out_buf_reg) *out_buf_reg = 1; // rcx
            if (out_len_reg) *out_len_reg = 2; // rdx
        } else if (isa == ISA_ARM64) {
            if (out_buf_reg) *out_buf_reg = 0; // x0
            if (out_len_reg) *out_len_reg = 1; // x1
        } else if (isa == ISA_RISCV64) {
            if (out_buf_reg) *out_buf_reg = 10; // a0
            if (out_len_reg) *out_len_reg = 11; // a1
        } else {
            if (out_buf_reg) *out_buf_reg = 7; // rdi
            if (out_len_reg) *out_len_reg = 6; // rsi
        }
        return SINK_BOUNDED_MEM_WRITE;
    }
    if (str_eq_ci(base, "memcpy") ||
        str_eq_ci(base, "memmove") ||
        str_eq_ci(base, "memset") ||
        str_eq_ci(base, "strncpy") ||
        str_eq_ci(base, "RtlMoveMemory") ||
        str_eq_ci(base, "RtlCopyMemory")) {
        if (isa == ISA_X86_64_WIN64) {
            if (out_buf_reg) *out_buf_reg = 1; // rcx
            if (out_len_reg) *out_len_reg = 8; // r8
        } else if (isa == ISA_ARM64) {
            if (out_buf_reg) *out_buf_reg = 0; // x0
            if (out_len_reg) *out_len_reg = 2; // x2
        } else if (isa == ISA_RISCV64) {
            if (out_buf_reg) *out_buf_reg = 10; // a0
            if (out_len_reg) *out_len_reg = 12; // a2
        } else {
            if (out_buf_reg) *out_buf_reg = 7; // rdi
            if (out_len_reg) *out_len_reg = 2; // rdx
        }
        return SINK_BOUNDED_MEM_WRITE;
    }

    // 5. Bounded IO output sinks (CWE-190 size check)
    if (str_eq_ci(base, "WriteFile") ||
        str_eq_ci(base, "sys_write") ||
        str_eq_ci(base, "write") ||
        str_eq_ci(base, "send")) {
        if (isa == ISA_X86_64_WIN64) {
            if (out_buf_reg) *out_buf_reg = 2; // rdx
            if (out_len_reg) *out_len_reg = 8; // r8
        } else if (isa == ISA_ARM64) {
            if (out_buf_reg) *out_buf_reg = 1; // x1
            if (out_len_reg) *out_len_reg = 2; // x2
        } else if (isa == ISA_RISCV64) {
            if (out_buf_reg) *out_buf_reg = 11; // a1
            if (out_len_reg) *out_len_reg = 12; // a2
        } else {
            if (out_buf_reg) *out_buf_reg = 6; // rsi
            if (out_len_reg) *out_len_reg = 2; // rdx
        }
        return SINK_BOUNDED_IO_OUT;
    }

    // 6. Heap / Virtual allocation size sinks (CWE-190)
    if (str_eq_ci(base, "HeapAlloc")) {
        if (out_len_reg) *out_len_reg = 8; // r8 (dwBytes)
        return SINK_ALLOC_SIZE;
    }
    if (str_eq_ci(base, "VirtualAlloc") ||
        str_eq_ci(base, "LocalAlloc") ||
        str_eq_ci(base, "GlobalAlloc") ||
        str_eq_ci(base, "realloc") ||
        str_eq_ci(base, "mmap") ||
        str_eq_ci(base, "sys_mmap")) {
        if (isa == ISA_X86_64_WIN64) {
            if (out_len_reg) *out_len_reg = 2; // rdx
        } else if (isa == ISA_ARM64) {
            if (out_len_reg) *out_len_reg = 1; // x1
        } else if (isa == ISA_RISCV64) {
            if (out_len_reg) *out_len_reg = 11; // a1
        } else {
            if (out_len_reg) *out_len_reg = 6; // rsi
        }
        return SINK_ALLOC_SIZE;
    }
    if (str_eq_ci(base, "malloc") ||
        str_eq_ci(base, "kmalloc") ||
        str_eq_ci(base, "kzalloc") ||
        str_eq_ci(base, "alloca")) {
        if (isa == ISA_X86_64_WIN64) {
            if (out_len_reg) *out_len_reg = 1; // rcx
        } else if (isa == ISA_ARM64) {
            if (out_len_reg) *out_len_reg = 0; // x0
        } else if (isa == ISA_RISCV64) {
            if (out_len_reg) *out_len_reg = 10; // a0
        } else {
            if (out_len_reg) *out_len_reg = 7; // rdi
        }
        return SINK_ALLOC_SIZE;
    }

    return SINK_NONE;
}

sink_kind_t classify_syscall_sink(audit_isa_t isa,
                                  int64_t sys_nr,
                                  int *out_buf_reg,
                                  int *out_len_reg) {
    if (out_buf_reg) *out_buf_reg = -1;
    if (out_len_reg) *out_len_reg = -1;
    if (sys_nr < 0) {
        return SINK_NONE;
    }

    if (isa == ISA_ARM64 || isa == ISA_RISCV64) {
        const int b_reg = (isa == ISA_ARM64) ? 1 : 11;
        const int l_reg = (isa == ISA_ARM64) ? 2 : 12;
        if (sys_nr == 63) { // __NR_read
            if (out_buf_reg) *out_buf_reg = b_reg;
            if (out_len_reg) *out_len_reg = l_reg;
            return SINK_BOUNDED_READ;
        }
        if (sys_nr == 64) { // __NR_write
            if (out_buf_reg) *out_buf_reg = b_reg;
            if (out_len_reg) *out_len_reg = l_reg;
            return SINK_BOUNDED_IO_OUT;
        }
        if (sys_nr == 222) { // __NR_mmap
            if (out_len_reg) *out_len_reg = b_reg;
            return SINK_ALLOC_SIZE;
        }
        if (sys_nr == 117) { // __NR_ptrace
            return SINK_ANTIDEBUG;
        }
        return SINK_NONE;
    }

    // x86_64 Linux / NEXUS Ring-3 INT 0x80 & SYSCALL ABI
    if (sys_nr == 0) { // sys_read
        if (out_buf_reg) *out_buf_reg = 6; // rsi
        if (out_len_reg) *out_len_reg = 2; // rdx
        return SINK_BOUNDED_READ;
    }
    if (sys_nr == 1) { // sys_write
        if (out_buf_reg) *out_buf_reg = 6; // rsi
        if (out_len_reg) *out_len_reg = 2; // rdx
        return SINK_BOUNDED_IO_OUT;
    }
    if (sys_nr == 9) { // sys_mmap
        if (out_len_reg) *out_len_reg = 6; // rsi
        return SINK_ALLOC_SIZE;
    }
    if (sys_nr == 101) { // sys_ptrace
        return SINK_ANTIDEBUG;
    }
    return SINK_NONE;
}

// ============================================================================
// Finding Emission & Deduplication by (cwe_id, func_name)
// ============================================================================

void emit_finding_dedup(vuln_report_t  *rep,
                        const char     *cwe_id,
                        const char     *rule_name,
                        vuln_severity_t severity,
                        uint32_t        cvss_tenths,
                        uint64_t        vaddr,
                        const char     *func_name,
                        const char     *evidence,
                        const char     *remediation) {
    if (!rep || !cwe_id || cwe_id[0] == '\0') {
        return;
    }
    const char *fn_clean = (func_name && func_name[0] != '\0') ? func_name : "(global)";

    for (int i = 0; i < rep->count; ++i) {
        vuln_finding_t &ex = rep->items[i];
        if (kstrcmp(ex.cwe_id, cwe_id) == 0 && kstrcmp(ex.func_name, fn_clean) == 0) {
            if ((int)severity > (int)ex.severity ||
                (severity == ex.severity && cvss_tenths > ex.cvss_tenths)) {
                copy_str_safe(ex.rule_name, sizeof(ex.rule_name), rule_name);
                ex.severity    = severity;
                ex.cvss_tenths = cvss_tenths;
                ex.vaddr       = vaddr;
                copy_str_safe(ex.evidence, sizeof(ex.evidence), evidence);
                copy_str_safe(ex.remediation, sizeof(ex.remediation), remediation);
            }
            return;
        }
    }

    if (rep->count >= VULN_MAX_FINDINGS) {
        return;
    }

    vuln_finding_t &item = rep->items[rep->count++];
    kmemset(&item, 0, sizeof(item));
    copy_str_safe(item.cwe_id, sizeof(item.cwe_id), cwe_id);
    copy_str_safe(item.rule_name, sizeof(item.rule_name), rule_name);
    item.severity    = severity;
    item.cvss_tenths = cvss_tenths;
    item.vaddr       = vaddr;
    copy_str_safe(item.func_name, sizeof(item.func_name), fn_clean);
    copy_str_safe(item.evidence, sizeof(item.evidence), evidence);
    copy_str_safe(item.remediation, sizeof(item.remediation), remediation);
}

void sort_and_score_report(vuln_report_t *rep) {
    if (!rep) {
        return;
    }

    // Stable insertion sort: highest severity first, then highest CVSS tenths
    for (int i = 1; i < rep->count; ++i) {
        const vuln_finding_t key = rep->items[i];
        int j = i - 1;
        while (j >= 0) {
            const vuln_finding_t &cur = rep->items[j];
            const bool higher = ((int)key.severity > (int)cur.severity) ||
                                (key.severity == cur.severity && key.cvss_tenths > cur.cvss_tenths);
            if (!higher) {
                break;
            }
            rep->items[j + 1] = rep->items[j];
            --j;
        }
        rep->items[j + 1] = key;
    }

    rep->critical_count = 0;
    rep->high_count     = 0;
    rep->medium_count   = 0;
    rep->low_info_count = 0;

    for (int i = 0; i < rep->count; ++i) {
        switch (rep->items[i].severity) {
            case VULN_SEV_CRITICAL: rep->critical_count++; break;
            case VULN_SEV_HIGH:     rep->high_count++;     break;
            case VULN_SEV_MEDIUM:   rep->medium_count++;   break;
            case VULN_SEV_LOW:
            case VULN_SEV_INFO:
            default:                rep->low_info_count++; break;
        }
    }

    const uint32_t raw_score = rep->critical_count * 35U +
                               rep->high_count     * 20U +
                               rep->medium_count   * 10U +
                               rep->low_info_count * 4U;
    rep->risk_score_100 = (raw_score > 100U) ? 100U : raw_score;
}

// ============================================================================
// Function Pre-Pass & Instruction Loader
// ============================================================================

int decode_function_insns(const fn_meta_t &fn, nexus_insn_t *out_insns, int max_insns) {
    uint64_t pc  = fn.start_addr;
    int      cnt = 0;
    while (pc < fn.end_addr && cnt < max_insns) {
        nexus_insn_t &insn = out_insns[cnt];
        const int len = re_disasm_one(pc, &insn);
        if (len <= 0 || pc + (uint64_t)len > fn.end_addr) {
            break;
        }
        ++cnt;
        pc += (uint64_t)len;
    }
    return cnt;
}

void init_function_metadata(audit_workspace_t *ws) {
    ws->isa = detect_target_isa();
    if (g_target.function_count <= 0) {
        re_analyze_xrefs_and_functions();
    }

    const int fn_cnt = (g_target.function_count < RE_MAX_FUNCTIONS)
                           ? g_target.function_count
                           : RE_MAX_FUNCTIONS;
    ws->fn_count = fn_cnt;

    const int sys_reg = (ws->isa == ISA_ARM64)   ? 8  :
                        (ws->isa == ISA_RISCV64) ? 17 : 0; // x8 / a7 / rax

    for (int i = 0; i < fn_cnt; ++i) {
        const re_function_t &src = g_target.functions[i];
        fn_meta_t           &dst = ws->fns[i];

        dst.start_addr     = src.start_addr;
        dst.end_addr       = (src.end_addr > src.start_addr) ? src.end_addr : (src.start_addr + 1ULL);
        dst.wrap_kind      = WRAP_NONE;
        dst.iat_import_idx = -1;

        char sym_name[48];
        sym_name[0] = '\0';
        if (kstrncmp(src.name, "sub_", 4) == 0 &&
            re_symbol_at(src.start_addr, sym_name, sizeof(sym_name), nullptr) &&
            sym_name[0] != '\0') {
            copy_str_safe(dst.name, sizeof(dst.name), sym_name);
        } else if (src.name[0] != '\0') {
            copy_str_safe(dst.name, sizeof(dst.name), src.name);
        } else {
            ksnprintf(dst.name, sizeof(dst.name), "sub_%llx", (unsigned long long)src.start_addr);
        }

        // Pre-classify tiny syscall wrappers & Win64 `.text` IAT jump thunks (`FF 25`)
        const int n = decode_function_insns(dst, ws->insns, 16);
        if (n >= 1 && n <= 2 && ws->isa == ISA_X86_64_WIN64) {
            bool     raw_call = false;
            uint64_t raw_tgt  = 0;
            if (extract_raw_rip_indirect_call_or_jmp(ws->insns[0], &raw_call, &raw_tgt) && !raw_call) {
                dst.iat_import_idx = find_import_by_addr(raw_tgt);
            } else if (ws->insns[0].is_branch && !ws->insns[0].is_cond_branch && ws->insns[0].has_target) {
                dst.iat_import_idx = find_import_by_addr(ws->insns[0].target_addr);
            }
        }

        if (n > 0 && n <= 12) {
            int64_t sys_nr = -1;
            for (int k = 0; k < n; ++k) {
                const nexus_insn_t &in = ws->insns[k];
                char parts[4][48];
                const int np = split_operands(in.operands, parts);
                if (np >= 2) {
                    const int dreg = parse_reg_token(ws->isa, parts[0], nullptr, nullptr);
                    if (dreg == sys_reg) {
                        if (kstrcmp(in.mnemonic, "xor") == 0 &&
                            parse_reg_token(ws->isa, parts[1], nullptr, nullptr) == sys_reg) {
                            sys_nr = 0;
                        } else if (kstrcmp(in.mnemonic, "mov") == 0 ||
                                   kstrcmp(in.mnemonic, "movz") == 0 ||
                                   kstrcmp(in.mnemonic, "li") == 0 ||
                                   kstrcmp(in.mnemonic, "c.li") == 0) {
                            int64_t imm = 0;
                            if (parse_imm_i64(parts[1], &imm)) {
                                sys_nr = imm;
                            }
                        }
                    }
                }
                if (is_syscall_trap_insn(in) && sys_nr >= 0) {
                    const sink_kind_t sk = classify_syscall_sink(ws->isa, sys_nr, nullptr, nullptr);
                    if (sk == SINK_BOUNDED_READ)       dst.wrap_kind = WRAP_SYS_READ;
                    else if (sk == SINK_BOUNDED_IO_OUT) dst.wrap_kind = WRAP_SYS_WRITE;
                    else if (sk == SINK_ALLOC_SIZE)     dst.wrap_kind = WRAP_SYS_MMAP;
                    else if (sk == SINK_ANTIDEBUG)      dst.wrap_kind = WRAP_SYS_PTRACE;
                    break;
                }
            }
        }
    }
}

int find_fn_by_addr(const audit_workspace_t *ws, uint64_t addr) {
    if (!ws || addr == 0) {
        return -1;
    }
    for (int i = 0; i < ws->fn_count; ++i) {
        if (ws->fns[i].start_addr == addr) {
            return i;
        }
    }
    return -1;
}

void clear_reg_flow(reg_flow_t *rf) {
    if (!rf) {
        return;
    }
    kmemset(rf, 0, sizeof(*rf));
    rf->iat_idx = -1;
}

void reset_function_reg_flow(audit_workspace_t *ws) {
    for (int r = 0; r < 32; ++r) {
        clear_reg_flow(&ws->regs[r]);
        if (is_entry_param_reg(ws->isa, r)) {
            ws->regs[r].from_param = true;
        }
    }
    const int sp_r = stack_pointer_reg(ws->isa);
    ws->regs[sp_r].is_stack_ptr = true;
    ws->regs[sp_r].stack_offset = 0;
}

void clobber_caller_saved_regs(audit_workspace_t *ws) {
    for (int r = 0; r < 32; ++r) {
        if (!is_callee_saved_reg(ws->isa, r)) {
            clear_reg_flow(&ws->regs[r]);
        }
    }
}

// ============================================================================
// Pass 4 Helper: CWE-327 Weak Single-Byte / Short-Key XOR Loop Detector
// ============================================================================

bool is_byte_access_insn(audit_isa_t isa, const nexus_insn_t &in) {
    if (str_contains_ci(in.operands, "byte ptr")) {
        return true;
    }
    if (kstrcmp(in.mnemonic, "movzx") == 0 || kstrcmp(in.mnemonic, "movsx") == 0) {
        char parts[4][48];
        if (split_operands(in.operands, parts) >= 2) {
            int w = 8;
            if (parse_reg_token(isa, parts[1], nullptr, &w) >= 0 && w == 1) {
                return true;
            }
        }
    }
    if (isa == ISA_X86_64_SYSV || isa == ISA_X86_64_WIN64) {
        char parts[4][48];
        const int np = split_operands(in.operands, parts);
        for (int p = 0; p < np; ++p) {
            int w = 8;
            if (parse_reg_token(isa, parts[p], nullptr, &w) >= 0 && w == 1) {
                return true;
            }
        }
    }
    if (isa == ISA_ARM64) {
        if (kstrcmp(in.mnemonic, "ldrb") == 0 || kstrcmp(in.mnemonic, "ldurb") == 0 ||
            kstrcmp(in.mnemonic, "ldrsb") == 0 || kstrcmp(in.mnemonic, "strb") == 0 ||
            kstrcmp(in.mnemonic, "sturb") == 0 || kstrcmp(in.mnemonic, "uxtb") == 0) {
            return true;
        }
    }
    if (isa == ISA_RISCV64) {
        if (kstrcmp(in.mnemonic, "lbu") == 0 || kstrcmp(in.mnemonic, "lb") == 0 ||
            kstrcmp(in.mnemonic, "sb") == 0) {
            return true;
        }
    }
    return false;
}

bool is_nonzero_xor_insn(audit_isa_t isa,
                         const nexus_insn_t &in,
                         bool *out_has_byte_imm,
                         uint8_t *out_key_imm) {
    if (out_has_byte_imm) *out_has_byte_imm = false;
    if (out_key_imm)      *out_key_imm      = 0;

    const bool is_xor_mnem =
        (kstrcmp(in.mnemonic, "xor") == 0 ||
         kstrcmp(in.mnemonic, "eor") == 0 ||
         kstrcmp(in.mnemonic, "xori") == 0 ||
         kstrcmp(in.mnemonic, "c.xor") == 0);
    if (!is_xor_mnem) {
        return false;
    }

    char parts[4][48];
    const int np = split_operands(in.operands, parts);
    if (np < 2) {
        return false;
    }

    if (np == 2) {
        // x86_64 `xor dst, src/imm` or RVC `c.xor rd, rs2`
        int64_t imm = 0;
        if (parse_imm_i64(parts[1], &imm)) {
            const uint64_t u = (uint64_t)imm & 0xFFFFFFFFULL;
            if (u == 0ULL) {
                return false;
            }
            if (u <= 0xFFULL) {
                if (out_has_byte_imm) *out_has_byte_imm = true;
                if (out_key_imm)      *out_key_imm      = (uint8_t)u;
            }
            return true;
        }
        const int r0 = parse_reg_token(isa, parts[0], nullptr, nullptr);
        const int r1 = parse_reg_token(isa, parts[1], nullptr, nullptr);
        if (r0 >= 0 && r0 == r1) {
            return false; // `xor eax, eax` register zeroing idiom
        }
        return true;
    }

    // 3-operand ARM64 `eor rd, rn, rm/#imm` or RISC-V `xori rd, rs1, imm` / `xor rd, rs1, rs2`
    int64_t imm = 0;
    if (parse_imm_i64(parts[2], &imm)) {
        const uint64_t u = (uint64_t)imm & 0xFFFFFFFFULL;
        if (u == 0ULL || u == 0xFFFFFFFFULL) {
            return false; // bitwise NOT (`xori rd, rs1, -1`) is not an XOR cipher key
        }
        if (u <= 0xFFULL) {
            if (out_has_byte_imm) *out_has_byte_imm = true;
            if (out_key_imm)      *out_key_imm      = (uint8_t)u;
        }
        return true;
    }

    bool z1 = false;
    bool z2 = false;
    const int r1 = parse_reg_token(isa, parts[1], &z1, nullptr);
    const int r2 = parse_reg_token(isa, parts[2], &z2, nullptr);
    if ((r1 >= 0 && r1 == r2) || z1 || z2) {
        return false;
    }
    return true;
}

void detect_cwe327_xor_loop_in_fn(const audit_workspace_t *ws,
                                  const fn_meta_t         &fn,
                                  vuln_report_t           *rep) {
    const int n = ws->insn_count;
    if (n < 4) {
        return;
    }

    // Track small byte constants loaded into registers prior to or inside loops (e.g. ARM64 `mov w5, #0x37`)
    int64_t reg_const[32];
    for (int r = 0; r < 32; ++r) {
        reg_const[r] = -1;
    }
    for (int i = 0; i < n; ++i) {
        const nexus_insn_t &in = ws->insns[i];
        if (kstrcmp(in.mnemonic, "mov") == 0 || kstrcmp(in.mnemonic, "movz") == 0 ||
            kstrcmp(in.mnemonic, "li") == 0  || kstrcmp(in.mnemonic, "c.li") == 0) {
            char parts[4][48];
            if (split_operands(in.operands, parts) >= 2) {
                const int d = parse_reg_token(ws->isa, parts[0], nullptr, nullptr);
                int64_t imm = 0;
                if (d >= 0 && parse_imm_i64(parts[1], &imm) && imm >= 1 && imm <= 0xFF) {
                    reg_const[d] = imm;
                }
            }
        }
    }

    for (int br_idx = 1; br_idx < n; ++br_idx) {
        const nexus_insn_t &br = ws->insns[br_idx];
        if (!br.is_branch || !br.has_target || br.target_addr >= br.addr) {
            continue;
        }
        if (br.target_addr < fn.start_addr) {
            continue;
        }

        // Find loop header instruction index
        int head_idx = -1;
        for (int i = 0; i < br_idx; ++i) {
            if (ws->insns[i].addr == br.target_addr) {
                head_idx = i;
                break;
            }
        }
        if (head_idx < 0) {
            continue;
        }

        bool     has_byte_op     = false;
        bool     has_cmp_or_save = false;
        int      xor_idx         = -1;
        bool     has_key_byte    = false;
        uint8_t  key_byte        = 0;

        for (int k = head_idx; k <= br_idx; ++k) {
            const nexus_insn_t &in = ws->insns[k];
            if (in.is_ret) {
                // Backward jump landed on an early-return epilogue, NOT a loop header!
                xor_idx = -1;
                break;
            }
            if (is_byte_access_insn(ws->isa, in)) {
                has_byte_op = true;
            }
            if (kstrcmp(in.mnemonic, "cmp") == 0 ||
                kstrcmp(in.mnemonic, "bne") == 0 ||
                kstrcmp(in.mnemonic, "beq") == 0 ||
                kstrcmp(in.mnemonic, "strb") == 0 ||
                kstrcmp(in.mnemonic, "sb") == 0 ||
                (kstrcmp(in.mnemonic, "mov") == 0 && str_contains_ci(in.operands, "byte ptr ["))) {
                has_cmp_or_save = true;
            }

            bool    imm_flag = false;
            uint8_t imm_k    = 0;
            if (xor_idx < 0 && is_nonzero_xor_insn(ws->isa, in, &imm_flag, &imm_k)) {
                xor_idx = k;
                if (imm_flag) {
                    has_key_byte = true;
                    key_byte     = imm_k;
                } else {
                    char xparts[4][48];
                    const int xnp = split_operands(in.operands, xparts);
                    const int src_r = (xnp >= 3)
                                          ? parse_reg_token(ws->isa, xparts[2], nullptr, nullptr)
                                          : parse_reg_token(ws->isa, xparts[1], nullptr, nullptr);
                    if (src_r >= 0 && reg_const[src_r] >= 1 && reg_const[src_r] <= 0xFF) {
                        has_key_byte = true;
                        key_byte     = (uint8_t)reg_const[src_r];
                    }
                }
            }
        }

        // Require genuine byte-stream XOR verification or decryption loop (excludes checksum-only fold without key/cmp/store)
        if (xor_idx >= 0 && has_byte_op && (has_key_byte || has_cmp_or_save)) {
            if (!has_key_byte && !has_cmp_or_save) {
                continue;
            }
            // Exclude pure byte-accumulator XOR checksum (`acc ^= buf[i]`) when neither immediate key nor byte comparison/output store exists
            if (!has_key_byte) {
                bool has_byte_cmp_or_store = false;
                for (int k = head_idx; k <= br_idx; ++k) {
                    const nexus_insn_t &in = ws->insns[k];
                    if (kstrcmp(in.mnemonic, "strb") == 0 || kstrcmp(in.mnemonic, "sb") == 0 ||
                        (kstrcmp(in.mnemonic, "mov") == 0 && str_contains_ci(in.operands, "byte ptr [")) ||
                        (kstrcmp(in.mnemonic, "cmp") == 0 && is_byte_access_insn(ws->isa, in))) {
                        has_byte_cmp_or_store = true;
                        break;
                    }
                }
                if (!has_byte_cmp_or_store) {
                    continue;
                }
            }

            char evid[96];
            if (has_key_byte) {
                ksnprintf(evid, sizeof(evid),
                          "Single-byte XOR stream loop (key=0x%02x) used for secret verification/decoding",
                          (unsigned)key_byte);
            } else {
                copy_str_safe(evid, sizeof(evid),
                              "Short-key/rolling XOR byte loop used for secret verification/obfuscation");
            }

            emit_finding_dedup(
                rep,
                "CWE-327",
                "WeakXorStreamCipher",
                VULN_SEV_MEDIUM,
                59U,
                ws->insns[xor_idx].addr,
                fn.name,
                evid,
                "Replace XOR byte stream cipher with AES-256-GCM or constant-time SHA-256/Argon2");
            return;
        }
    }
}

// ============================================================================
// Intra-Procedural Dataflow Sweep per Function (Passes 1, 2, 3, 4-XOR, 5-Trap)
// ============================================================================

void audit_single_function(audit_workspace_t *ws, int fn_idx, vuln_report_t *rep) {
    const fn_meta_t &fn = ws->fns[fn_idx];

    // Skip 1-instruction Win64 `.text` `FF 25` IAT import jump stubs
    if (fn.iat_import_idx >= 0) {
        return;
    }

    ws->insn_count = decode_function_insns(fn, ws->insns, AUDIT_MAX_FN_INSNS);
    if (ws->insn_count <= 0) {
        return;
    }

    reset_function_reg_flow(ws);

    const int sp_reg  = stack_pointer_reg(ws->isa);
    const int sys_reg = (ws->isa == ISA_ARM64)   ? 8  :
                        (ws->isa == ISA_RISCV64) ? 17 : 0;

    uint64_t stack_frame_size   = 0ULL;
    uint64_t cur_sp_alloc       = 0ULL;
    int      pending_cmp_reg_a  = -1;
    int      pending_cmp_reg_b  = -1;
    int      last_scaled_reg    = -1;

    for (int i = 0; i < ws->insn_count; ++i) {
        const nexus_insn_t &in = ws->insns[i];
        char parts[4][48];
        const int np = split_operands(in.operands, parts);

        // --------------------------------------------------------------------
        // Pass 5 (In-Function): RDTSC / RDTSCP hardware timing anti-analysis
        // --------------------------------------------------------------------
        if (kstrcmp(in.mnemonic, "rdtsc") == 0 || kstrcmp(in.mnemonic, "rdtscp") == 0) {
            emit_finding_dedup(
                rep,
                "CWE-693",
                "ExploitMitigationPosture",
                VULN_SEV_LOW,
                43U,
                in.addr,
                fn.name,
                "Hardware cycle-counter timing check (rdtsc) anti-debug trap detected",
                "Avoid brittle RDTSC timing guards; use signed integrity attestation");
        }

        // --------------------------------------------------------------------
        // Pass 3: Privileged Ring-0 Instruction inside User-Mode Target
        // --------------------------------------------------------------------
        if (is_ring0_priv_insn(in)) {
            char evid[96];
            ksnprintf(evid, sizeof(evid),
                      "Privileged supervisor instruction '%s' inside Ring-3 user-mode binary",
                      in.mnemonic);
            emit_finding_dedup(
                rep,
                "CWE-284",
                "SupervisorPrivilegeViolation",
                VULN_SEV_HIGH,
                82U,
                in.addr,
                fn.name,
                evid,
                "Remove Ring-0 privileged instructions from CPL=3 user-mode code paths");
        }

        // --------------------------------------------------------------------
        // Pass 3: Memory Dereference to 0x0 (CWE-476) or Ring-0 Kernel (CWE-284)
        // --------------------------------------------------------------------
        if (kstrcmp(in.mnemonic, "lea") != 0 &&
            kstrcmp(in.mnemonic, "nop") != 0 &&
            !in.is_call && !in.is_branch) {
            for (int p = 0; p < np; ++p) {
                mem_op_info_t mem;
                if (!parse_mem_operand(ws->isa, parts[p], &mem) || !mem.is_mem) {
                    continue;
                }
                if (mem.is_seg_tls || mem.is_rip_rel || mem.has_index) {
                    continue;
                }

                bool     known_addr = false;
                uint64_t eff_addr   = 0ULL;
                if (!mem.has_base) {
                    // Direct absolute `[0x0]` / `[0x100000]` or RISC-V `disp(zero)`
                    known_addr = true;
                    eff_addr   = (uint64_t)mem.disp;
                } else if (mem.base_reg >= 0 && mem.base_reg < 32 &&
                           !ws->regs[mem.base_reg].is_stack_ptr &&
                           ws->regs[mem.base_reg].has_imm) {
                    known_addr = true;
                    eff_addr   = (uint64_t)(ws->regs[mem.base_reg].imm_val + mem.disp);
                }

                if (known_addr) {
                    if (eff_addr == 0ULL) {
                        emit_finding_dedup(
                            rep,
                            "CWE-476",
                            "NullPointerDereference",
                            VULN_SEV_MEDIUM,
                            62U,
                            in.addr,
                            fn.name,
                            "Direct memory dereference of NULL virtual address 0x00000000",
                            "Add explicit NULL pointer check and enforce unmapped zero-page guard");
                    } else if (eff_addr >= NEXUS_KERNEL_BASE &&
                               eff_addr < NEXUS_SANDBOX_BASE &&
                               re_section_for_vaddr(eff_addr) == nullptr) {
                        char evid[96];
                        ksnprintf(evid, sizeof(evid),
                                  "Unauthorized Ring-3 memory access to Ring-0 supervisor address 0x%08llx",
                                  (unsigned long long)eff_addr);
                        emit_finding_dedup(
                            rep,
                            "CWE-284",
                            "SupervisorPrivilegeViolation",
                            VULN_SEV_HIGH,
                            82U,
                            in.addr,
                            fn.name,
                            evid,
                            "Enforce Ring-3 PTE_USER=0 isolation and remove supervisor memory accesses");
                    }
                }
            }
        }

        // --------------------------------------------------------------------
        // Stack Frame Allocation Tracking (x86_64, ARM64, RISC-V 64)
        // --------------------------------------------------------------------
        if ((ws->isa == ISA_X86_64_SYSV || ws->isa == ISA_X86_64_WIN64) && np == 2) {
            const int dreg = parse_reg_token(ws->isa, parts[0], nullptr, nullptr);
            int64_t   imm  = 0;
            if (dreg == sp_reg && parse_imm_i64(parts[1], &imm)) {
                if (kstrcmp(in.mnemonic, "sub") == 0 && imm > 0 && imm <= 0x100000) {
                    cur_sp_alloc += (uint64_t)imm;
                    if (cur_sp_alloc > stack_frame_size) {
                        stack_frame_size = cur_sp_alloc;
                    }
                    continue;
                }
                if (kstrcmp(in.mnemonic, "add") == 0) {
                    if (imm < 0 && -imm <= 0x100000) {
                        cur_sp_alloc += (uint64_t)(-imm);
                        if (cur_sp_alloc > stack_frame_size) {
                            stack_frame_size = cur_sp_alloc;
                        }
                    } else if (imm > 0 && (uint64_t)imm <= cur_sp_alloc) {
                        cur_sp_alloc -= (uint64_t)imm;
                    }
                    continue;
                }
            }
        } else if (ws->isa == ISA_ARM64) {
            // `sub sp, sp, #imm` or pre-indexed `stp ..., [sp, #-imm]!` / `str ..., [sp, #-imm]!`
            if (kstrcmp(in.mnemonic, "sub") == 0 && np >= 3) {
                const int rd = parse_reg_token(ws->isa, parts[0], nullptr, nullptr);
                const int rn = parse_reg_token(ws->isa, parts[1], nullptr, nullptr);
                int64_t imm = 0;
                if (rd == sp_reg && rn == sp_reg && parse_imm_i64(parts[2], &imm) && imm > 0) {
                    if (np == 4 && str_contains_ci(parts[3], "lsl #12")) {
                        imm <<= 12;
                    }
                    if (imm <= 0x100000) {
                        cur_sp_alloc += (uint64_t)imm;
                        if (cur_sp_alloc > stack_frame_size) {
                            stack_frame_size = cur_sp_alloc;
                        }
                    }
                    continue;
                }
            } else if ((kstrcmp(in.mnemonic, "stp") == 0 || kstrncmp(in.mnemonic, "str", 3) == 0) && np >= 2) {
                mem_op_info_t mem;
                if (parse_mem_operand(ws->isa, parts[np - 1], &mem) &&
                    mem.is_pre_or_post_idx && mem.has_base && mem.base_reg == sp_reg &&
                    mem.disp < 0 && -mem.disp <= 0x100000) {
                    cur_sp_alloc += (uint64_t)(-mem.disp);
                    if (cur_sp_alloc > stack_frame_size) {
                        stack_frame_size = cur_sp_alloc;
                    }
                }
            }
        } else if (ws->isa == ISA_RISCV64) {
            // `addi sp, sp, -imm` / `c.addi sp, -imm` / `c.addi16sp sp, -imm`
            if (kstrcmp(in.mnemonic, "addi") == 0 && np == 3) {
                const int rd  = parse_reg_token(ws->isa, parts[0], nullptr, nullptr);
                const int rs1 = parse_reg_token(ws->isa, parts[1], nullptr, nullptr);
                int64_t imm = 0;
                if (rd == sp_reg && rs1 == sp_reg && parse_imm_i64(parts[2], &imm)) {
                    if (imm < 0 && -imm <= 0x100000) {
                        cur_sp_alloc += (uint64_t)(-imm);
                        if (cur_sp_alloc > stack_frame_size) {
                            stack_frame_size = cur_sp_alloc;
                        }
                    } else if (imm > 0 && (uint64_t)imm <= cur_sp_alloc) {
                        cur_sp_alloc -= (uint64_t)imm;
                    }
                    continue;
                }
            } else if ((kstrcmp(in.mnemonic, "c.addi") == 0 ||
                        kstrcmp(in.mnemonic, "c.addi16sp") == 0) && np == 2) {
                const int rd = parse_reg_token(ws->isa, parts[0], nullptr, nullptr);
                int64_t imm = 0;
                if (rd == sp_reg && parse_imm_i64(parts[1], &imm)) {
                    if (imm < 0 && -imm <= 0x100000) {
                        cur_sp_alloc += (uint64_t)(-imm);
                        if (cur_sp_alloc > stack_frame_size) {
                            stack_frame_size = cur_sp_alloc;
                        }
                    } else if (imm > 0 && (uint64_t)imm <= cur_sp_alloc) {
                        cur_sp_alloc -= (uint64_t)imm;
                    }
                    continue;
                }
            }
        }

        // --------------------------------------------------------------------
        // Bounds-Check Tracking for CWE-190 (`cmp`/`test` + conditional branch)
        // --------------------------------------------------------------------
        if (kstrcmp(in.mnemonic, "cmp") == 0 ||
            kstrcmp(in.mnemonic, "test") == 0 ||
            kstrcmp(in.mnemonic, "subs") == 0 ||
            kstrcmp(in.mnemonic, "tst") == 0 ||
            kstrcmp(in.mnemonic, "slt") == 0 ||
            kstrcmp(in.mnemonic, "sltu") == 0 ||
            kstrcmp(in.mnemonic, "slti") == 0 ||
            kstrcmp(in.mnemonic, "sltiu") == 0) {
            const int idx_a = (np >= 3 && (kstrcmp(in.mnemonic, "subs") == 0 ||
                                           kstrncmp(in.mnemonic, "slt", 3) == 0)) ? 1 : 0;
            const int idx_b = idx_a + 1;
            pending_cmp_reg_a = (np > idx_a) ? parse_reg_token(ws->isa, parts[idx_a], nullptr, nullptr) : -1;
            pending_cmp_reg_b = (np > idx_b) ? parse_reg_token(ws->isa, parts[idx_b], nullptr, nullptr) : -1;
            if (kstrncmp(in.mnemonic, "slt", 3) == 0) {
                if (pending_cmp_reg_a >= 0) ws->regs[pending_cmp_reg_a].int_overflow_checked = true;
                if (pending_cmp_reg_b >= 0) ws->regs[pending_cmp_reg_b].int_overflow_checked = true;
            }
            continue;
        }

        if (in.is_cond_branch) {
            // RISC-V `blt a0, t0, label` / ARM64 `cbz x0, label` compare registers directly
            if (np >= 2) {
                const int br_r0 = parse_reg_token(ws->isa, parts[0], nullptr, nullptr);
                const int br_r1 = (np >= 3) ? parse_reg_token(ws->isa, parts[1], nullptr, nullptr) : -1;
                if (br_r0 >= 0) ws->regs[br_r0].int_overflow_checked = true;
                if (br_r1 >= 0) ws->regs[br_r1].int_overflow_checked = true;
            }
            if (pending_cmp_reg_a >= 0) ws->regs[pending_cmp_reg_a].int_overflow_checked = true;
            if (pending_cmp_reg_b >= 0) ws->regs[pending_cmp_reg_b].int_overflow_checked = true;
            if (last_scaled_reg >= 0 &&
                (kstrcmp(in.mnemonic, "jo") == 0 || kstrcmp(in.mnemonic, "jno") == 0 ||
                 kstrcmp(in.mnemonic, "jb") == 0 || kstrcmp(in.mnemonic, "jae") == 0 ||
                 kstrcmp(in.mnemonic, "jc") == 0 || kstrcmp(in.mnemonic, "jnc") == 0)) {
                ws->regs[last_scaled_reg].int_overflow_checked = true;
            }
            pending_cmp_reg_a = -1;
            pending_cmp_reg_b = -1;
            continue;
        }

        if (kstrncmp(in.mnemonic, "cmov", 4) == 0 || kstrncmp(in.mnemonic, "csel", 4) == 0) {
            if (np >= 1) {
                const int d = parse_reg_token(ws->isa, parts[0], nullptr, nullptr);
                if (d >= 0) ws->regs[d].int_overflow_checked = true;
            }
            if (pending_cmp_reg_a >= 0) ws->regs[pending_cmp_reg_a].int_overflow_checked = true;
            if (pending_cmp_reg_b >= 0) ws->regs[pending_cmp_reg_b].int_overflow_checked = true;
            continue;
        }

        // --------------------------------------------------------------------
        // Call, Indirect Jump, & Syscall Sink Evaluation (Passes 1, 2, 5)
        // --------------------------------------------------------------------
        bool     raw_iscall = false;
        uint64_t raw_riptgt = 0;
        const bool has_raw_rip = extract_raw_rip_indirect_call_or_jmp(in, &raw_iscall, &raw_riptgt);
        const bool is_call_op  = in.is_call || raw_iscall;
        const bool is_sys_op   = is_syscall_trap_insn(in);
        const bool is_ind_jmp  = (!is_call_op && in.is_branch && !in.is_cond_branch &&
                                  !in.has_target && !has_raw_rip);

        if (is_call_op || is_sys_op || is_ind_jmp) {
            // 1) Check Indirect Call / Unconditional Jump to Stack-Derived Register (`run_mode_nx_stack`)
            if ((is_call_op || is_ind_jmp) && !in.has_target && !has_raw_rip && np >= 1) {
                int ind_reg = parse_reg_token(ws->isa, parts[0], nullptr, nullptr);
                if (ind_reg < 0 && ws->isa == ISA_RISCV64 && np >= 2) {
                    mem_op_info_t jmem;
                    if (parse_mem_operand(ws->isa, parts[1], &jmem) && jmem.has_base) {
                        ind_reg = jmem.base_reg;
                    }
                }
                if (ind_reg >= 0 && ws->regs[ind_reg].is_stack_ptr) {
                    emit_finding_dedup(
                        rep,
                        "CWE-121",
                        "IndirectCallToStackBuffer",
                        VULN_SEV_CRITICAL,
                        95U,
                        in.addr,
                        fn.name,
                        "Indirect control transfer to stack-derived buffer (CWE-121/CWE-693 W^X hazard)",
                        "Enforce NX/DEP non-executable stack (PT_GNU_STACK RW) and avoid trampolines");
                }
            }

            // 2) Resolve Callee / Syscall Sink Identity
            sink_kind_t sk      = SINK_NONE;
            int         buf_reg = -1;
            int         len_reg = -1;
            char        callee_label[48];
            callee_label[0] = '\0';

            if (is_sys_op) {
                const int64_t nr = ws->regs[sys_reg].has_imm ? ws->regs[sys_reg].imm_val : -1;
                sk = classify_syscall_sink(ws->isa, nr, &buf_reg, &len_reg);
                copy_str_safe(callee_label, sizeof(callee_label),
                              (sk == SINK_BOUNDED_READ) ? "sys_read" : "syscall");
            } else if (is_call_op) {
                const bool     has_t = has_raw_rip ? true : in.has_target;
                const uint64_t tgt   = has_raw_rip ? raw_riptgt : in.target_addr;

                if (has_t) {
                    const int imp_idx = find_import_by_addr(tgt);
                    if (imp_idx >= 0) {
                        copy_str_safe(callee_label, sizeof(callee_label),
                                      g_target.imports[imp_idx].func_name);
                    } else {
                        const int fn_callee = find_fn_by_addr(ws, tgt);
                        if (fn_callee >= 0) {
                            if (ws->fns[fn_callee].iat_import_idx >= 0) {
                                copy_str_safe(
                                    callee_label, sizeof(callee_label),
                                    g_target.imports[ws->fns[fn_callee].iat_import_idx].func_name);
                            } else {
                                copy_str_safe(callee_label, sizeof(callee_label),
                                              ws->fns[fn_callee].name);
                                if (ws->fns[fn_callee].wrap_kind == WRAP_SYS_READ) {
                                    sk = classify_callee_sink_by_name("sys_read", ws->isa, &buf_reg, &len_reg);
                                } else if (ws->fns[fn_callee].wrap_kind == WRAP_SYS_WRITE) {
                                    sk = classify_callee_sink_by_name("sys_write", ws->isa, &buf_reg, &len_reg);
                                } else if (ws->fns[fn_callee].wrap_kind == WRAP_SYS_MMAP) {
                                    sk = classify_callee_sink_by_name("sys_mmap", ws->isa, &buf_reg, &len_reg);
                                } else if (ws->fns[fn_callee].wrap_kind == WRAP_SYS_PTRACE) {
                                    sk = SINK_ANTIDEBUG;
                                }
                            }
                        } else {
                            re_symbol_at(tgt, callee_label, sizeof(callee_label), nullptr);
                        }
                    }
                } else if (ws->isa == ISA_X86_64_WIN64 && np >= 1) {
                    const int ind_r = parse_reg_token(ws->isa, parts[0], nullptr, nullptr);
                    if (ind_r >= 0 && ws->regs[ind_r].iat_idx >= 0) {
                        copy_str_safe(callee_label, sizeof(callee_label),
                                      g_target.imports[ws->regs[ind_r].iat_idx].func_name);
                    }
                }

                if (sk == SINK_NONE && callee_label[0] != '\0') {
                    sk = classify_callee_sink_by_name(callee_label, ws->isa, &buf_reg, &len_reg);
                }
            }

            // 3) Pass 5: Anti-Debug API / ptrace Check
            if (sk == SINK_ANTIDEBUG) {
                char evid[96];
                ksnprintf(evid, sizeof(evid),
                          "Anti-analysis debugger check '%s' invoked",
                          callee_label[0] ? strip_func_prefix(callee_label) : "ptrace");
                emit_finding_dedup(
                    rep,
                    "CWE-693",
                    "ExploitMitigationPosture",
                    VULN_SEV_LOW,
                    43U,
                    in.addr,
                    fn.name,
                    evid,
                    "Review anti-debug guard and rely on cryptographic/server authorization");
            }

            // 4) Pass 1: CWE-121 Stack Buffer Overflow Sink Check
            if (sk == SINK_BOUNDED_READ &&
                buf_reg >= 0 && len_reg >= 0 &&
                stack_frame_size > 0ULL &&
                ws->regs[buf_reg].is_stack_ptr &&
                ws->regs[len_reg].has_imm &&
                ws->regs[len_reg].imm_val > (int64_t)stack_frame_size) {
                const uint64_t write_len = (uint64_t)ws->regs[len_reg].imm_val;
                char evid[96];
                ksnprintf(evid, sizeof(evid),
                          "%llu-byte read sink exceeds %llu-byte stack frame",
                          (unsigned long long)write_len,
                          (unsigned long long)stack_frame_size);
                emit_finding_dedup(
                    rep,
                    "CWE-121",
                    "StackBufferOverflowSink",
                    VULN_SEV_CRITICAL,
                    93U,
                    in.addr,
                    fn.name,
                    evid,
                    "Clamp read length <= sizeof(stack_buf) and enable stack canaries");
            } else if (sk == SINK_UNBOUNDED_STR &&
                       buf_reg >= 0 &&
                       ws->regs[buf_reg].is_stack_ptr) {
                char evid[96];
                ksnprintf(evid, sizeof(evid),
                          "Unbounded '%s' write into %llu-byte stack frame",
                          callee_label[0] ? strip_func_prefix(callee_label) : "str_copy",
                          (unsigned long long)stack_frame_size);
                emit_finding_dedup(
                    rep,
                    "CWE-121",
                    "StackBufferOverflowSink",
                    VULN_SEV_CRITICAL,
                    93U,
                    in.addr,
                    fn.name,
                    evid,
                    "Replace unbounded copy with fgets/snprintf bounded to sizeof(stack_buf)");
            } else if (sk == SINK_BOUNDED_MEM_WRITE &&
                       buf_reg >= 0 && len_reg >= 0 &&
                       stack_frame_size > 0ULL &&
                       ws->regs[buf_reg].is_stack_ptr &&
                       ws->regs[len_reg].has_imm &&
                       ws->regs[len_reg].imm_val > (int64_t)stack_frame_size) {
                const uint64_t write_len = (uint64_t)ws->regs[len_reg].imm_val;
                char evid[96];
                ksnprintf(evid, sizeof(evid),
                          "%llu-byte memory copy sink exceeds %llu-byte stack frame",
                          (unsigned long long)write_len,
                          (unsigned long long)stack_frame_size);
                emit_finding_dedup(
                    rep,
                    "CWE-121",
                    "StackBufferOverflowSink",
                    VULN_SEV_CRITICAL,
                    93U,
                    in.addr,
                    fn.name,
                    evid,
                    "Clamp copy length <= sizeof(stack_buf) and enable stack canaries");
            }

            // 5) Pass 2: CWE-190 Integer Overflow Flowing into Sink Size Argument
            int size_check_reg = len_reg;
            if (size_check_reg < 0 && (is_call_op || is_sys_op)) {
                // Fallback ABI size argument register (`rdx` on SysV, `r8` on Win64, `x2` on ARM64, `a2` on RV64)
                const int abi_sz_reg = (ws->isa == ISA_X86_64_WIN64) ? 8  :
                                       (ws->isa == ISA_ARM64)        ? 2  :
                                       (ws->isa == ISA_RISCV64)      ? 12 : 2;
                if (ws->regs[abi_sz_reg].int_overflow_taint &&
                    !ws->regs[abi_sz_reg].int_overflow_checked) {
                    size_check_reg = abi_sz_reg;
                }
            }

            if (size_check_reg >= 0 &&
                ws->regs[size_check_reg].int_overflow_taint &&
                !ws->regs[size_check_reg].int_overflow_checked) {
                char evid[96];
                ksnprintf(evid, sizeof(evid),
                          "Unchecked parameter scaling (%s) flows into %s size arg without bounds check",
                          ws->regs[size_check_reg].overflow_op[0]
                              ? ws->regs[size_check_reg].overflow_op
                              : "mul/shl",
                          callee_label[0] ? strip_func_prefix(callee_label) : "sink");
                emit_finding_dedup(
                    rep,
                    "CWE-190",
                    "IntegerOverflowToSinkSize",
                    VULN_SEV_HIGH,
                    78U,
                    in.addr,
                    fn.name,
                    evid,
                    "Validate count <= MAX_BYTES / elem_size before shift/multiply");
            }

            if (is_call_op || is_sys_op) {
                clobber_caller_saved_regs(ws);
            }
            pending_cmp_reg_a = -1;
            pending_cmp_reg_b = -1;
            last_scaled_reg   = -1;
            continue;
        }

        // --------------------------------------------------------------------
        // Intra-Procedural Register Dataflow Transfer Functions
        // --------------------------------------------------------------------
        // Special 1-operand x86 `mul src` / `imul src` (implicitly multiplies RAX by src -> RDX:RAX)
        if ((ws->isa == ISA_X86_64_SYSV || ws->isa == ISA_X86_64_WIN64) &&
            (kstrcmp(in.mnemonic, "mul") == 0 || kstrcmp(in.mnemonic, "imul") == 0) && np == 1) {
            const int sreg = parse_reg_token(ws->isa, parts[0], nullptr, nullptr);
            const bool tainted = ws->regs[0].from_param || ws->regs[0].int_overflow_taint ||
                                 (sreg >= 0 && (ws->regs[sreg].from_param || ws->regs[sreg].int_overflow_taint));
            clear_reg_flow(&ws->regs[0]);
            clear_reg_flow(&ws->regs[2]);
            if (tainted) {
                ws->regs[0].from_param           = true;
                ws->regs[0].int_overflow_taint   = true;
                ws->regs[0].int_overflow_checked = false;
                ws->regs[0].overflow_addr        = in.addr;
                ksnprintf(ws->regs[0].overflow_op, sizeof(ws->regs[0].overflow_op),
                          "%s %s", in.mnemonic, parts[0]);
                last_scaled_reg = 0;
            }
            continue;
        }

        if (np < 1) {
            continue;
        }

        // Ignore store-first instructions where parts[0] is a source register (`str`, `stp`, `sd`, `sw`, `sb`)
        if (kstrncmp(in.mnemonic, "st", 2) == 0 ||
            kstrcmp(in.mnemonic, "sd") == 0 || kstrcmp(in.mnemonic, "sw") == 0 ||
            kstrcmp(in.mnemonic, "sh") == 0 || kstrcmp(in.mnemonic, "sb") == 0 ||
            kstrcmp(in.mnemonic, "c.sd") == 0 || kstrcmp(in.mnemonic, "c.sw") == 0 ||
            kstrcmp(in.mnemonic, "c.sdsp") == 0 || kstrcmp(in.mnemonic, "c.swsp") == 0 ||
            kstrcmp(in.mnemonic, "push") == 0) {
            continue;
        }

        const int dst_reg = parse_reg_token(ws->isa, parts[0], nullptr, nullptr);
        if (dst_reg < 0 || dst_reg >= 32 || dst_reg == sp_reg) {
            continue;
        }

        // 1. x86_64 `xor reg, reg` -> constant 0
        if (kstrcmp(in.mnemonic, "xor") == 0 && np == 2) {
            const int sreg = parse_reg_token(ws->isa, parts[1], nullptr, nullptr);
            if (sreg == dst_reg) {
                clear_reg_flow(&ws->regs[dst_reg]);
                ws->regs[dst_reg].has_imm = true;
                ws->regs[dst_reg].imm_val = 0;
                continue;
            }
        }

        // 2. Move / Sign- or Zero-Extend / Immediate Load
        if (kstrcmp(in.mnemonic, "mov") == 0 ||
            kstrcmp(in.mnemonic, "movabs") == 0 ||
            kstrcmp(in.mnemonic, "movzx") == 0 ||
            kstrcmp(in.mnemonic, "movsx") == 0 ||
            kstrcmp(in.mnemonic, "movsxd") == 0 ||
            kstrcmp(in.mnemonic, "movz") == 0 ||
            kstrcmp(in.mnemonic, "uxtw") == 0 ||
            kstrcmp(in.mnemonic, "sxtw") == 0 ||
            kstrcmp(in.mnemonic, "mv") == 0 ||
            kstrcmp(in.mnemonic, "c.mv") == 0 ||
            kstrcmp(in.mnemonic, "li") == 0 ||
            kstrcmp(in.mnemonic, "c.li") == 0) {
            if (np >= 2) {
                int64_t imm = 0;
                bool src_zero = false;
                const int sreg = parse_reg_token(ws->isa, parts[1], &src_zero, nullptr);

                if (parse_imm_i64(parts[1], &imm)) {
                    if (np == 3 && str_contains_ci(parts[2], "lsl #")) {
                        const char *hash = kstrchr(parts[2], '#');
                        int64_t sh = 0;
                        if (hash && parse_imm_i64(hash + 1, &sh) && sh >= 0 && sh < 64) {
                            imm = (int64_t)((uint64_t)imm << (unsigned)sh);
                        }
                    }
                    clear_reg_flow(&ws->regs[dst_reg]);
                    ws->regs[dst_reg].has_imm = true;
                    ws->regs[dst_reg].imm_val = imm;
                } else if (src_zero) {
                    clear_reg_flow(&ws->regs[dst_reg]);
                    ws->regs[dst_reg].has_imm = true;
                    ws->regs[dst_reg].imm_val = 0;
                } else if (sreg >= 0) {
                    ws->regs[dst_reg] = ws->regs[sreg];
                } else {
                    clear_reg_flow(&ws->regs[dst_reg]);
                    if (ws->isa == ISA_X86_64_WIN64 && in.has_target) {
                        ws->regs[dst_reg].iat_idx = find_import_by_addr(in.target_addr);
                    }
                }
            }
            continue;
        }

        // 3. x86_64 `lea dst, [base + idx*scale + disp]`
        if (kstrcmp(in.mnemonic, "lea") == 0 && np >= 2) {
            mem_op_info_t mem;
            if (parse_mem_operand(ws->isa, parts[1], &mem) && mem.is_mem) {
                if (mem.has_base && ws->regs[mem.base_reg].is_stack_ptr) {
                    const int64_t prev_off = ws->regs[mem.base_reg].stack_offset;
                    clear_reg_flow(&ws->regs[dst_reg]);
                    ws->regs[dst_reg].is_stack_ptr = true;
                    ws->regs[dst_reg].stack_offset = prev_off + mem.disp;
                    continue;
                }
                if (mem.has_index && mem.scale > 1U &&
                    (ws->regs[mem.index_reg].from_param || ws->regs[mem.index_reg].int_overflow_taint)) {
                    clear_reg_flow(&ws->regs[dst_reg]);
                    ws->regs[dst_reg].from_param           = true;
                    ws->regs[dst_reg].int_overflow_taint   = true;
                    ws->regs[dst_reg].int_overflow_checked = false;
                    ws->regs[dst_reg].overflow_addr        = in.addr;
                    ksnprintf(ws->regs[dst_reg].overflow_op, sizeof(ws->regs[dst_reg].overflow_op),
                              "lea *%u", (unsigned)mem.scale);
                    last_scaled_reg = dst_reg;
                    continue;
                }
            }
            clear_reg_flow(&ws->regs[dst_reg]);
            continue;
        }

        // 4. Multiplication & Left-Shift Scaling (Pass 2: CWE-190 source->scale tracking)
        const bool is_shift_or_mul =
            (kstrcmp(in.mnemonic, "shl") == 0 ||
             kstrcmp(in.mnemonic, "sal") == 0 ||
             kstrcmp(in.mnemonic, "imul") == 0 ||
             kstrcmp(in.mnemonic, "mul") == 0 ||
             kstrcmp(in.mnemonic, "madd") == 0 ||
             kstrcmp(in.mnemonic, "umull") == 0 ||
             kstrcmp(in.mnemonic, "smull") == 0 ||
             kstrcmp(in.mnemonic, "umaddl") == 0 ||
             kstrcmp(in.mnemonic, "smaddl") == 0 ||
             kstrcmp(in.mnemonic, "lsl") == 0 ||
             kstrcmp(in.mnemonic, "slli") == 0 ||
             kstrcmp(in.mnemonic, "slliw") == 0 ||
             kstrcmp(in.mnemonic, "c.slli") == 0 ||
             kstrcmp(in.mnemonic, "sll") == 0 ||
             kstrcmp(in.mnemonic, "sllw") == 0 ||
             kstrcmp(in.mnemonic, "mulw") == 0);

        if (is_shift_or_mul) {
            bool param_involved = false;
            bool non_trivial    = true;

            if (np == 2) {
                // 2-op: `shl edi, 0x7`, `c.slli a0, 4`, `imul edi, esi`
                param_involved = ws->regs[dst_reg].from_param || ws->regs[dst_reg].int_overflow_taint;
                int64_t imm = 0;
                if (parse_imm_i64(parts[1], &imm)) {
                    if (imm == 0) {
                        non_trivial = false;
                    }
                } else {
                    const int sr = parse_reg_token(ws->isa, parts[1], nullptr, nullptr);
                    if (sr >= 0 && (ws->regs[sr].from_param || ws->regs[sr].int_overflow_taint)) {
                        param_involved = true;
                    }
                }
            } else if (np >= 3) {
                // 3-op: `imul edx, edi, 128`, `lsl x2, x0, #7`, `slli a2, a0, 7`, `mul x2, x0, x1`
                const int sr1 = parse_reg_token(ws->isa, parts[1], nullptr, nullptr);
                const int sr2 = parse_reg_token(ws->isa, parts[2], nullptr, nullptr);
                if (sr1 >= 0 && (ws->regs[sr1].from_param || ws->regs[sr1].int_overflow_taint)) {
                    param_involved = true;
                }
                if (sr2 >= 0 && (ws->regs[sr2].from_param || ws->regs[sr2].int_overflow_taint)) {
                    param_involved = true;
                }
                int64_t imm = 0;
                if (parse_imm_i64(parts[2], &imm)) {
                    const bool is_mul_op = (kstrncmp(in.mnemonic, "imul", 4) == 0 ||
                                            kstrncmp(in.mnemonic, "mul", 3) == 0);
                    if (imm == 0 || (is_mul_op && imm == 1)) {
                        non_trivial = false;
                    }
                }
            }

            clear_reg_flow(&ws->regs[dst_reg]);
            if (param_involved && non_trivial) {
                ws->regs[dst_reg].from_param           = true;
                ws->regs[dst_reg].int_overflow_taint   = true;
                ws->regs[dst_reg].int_overflow_checked = false;
                ws->regs[dst_reg].overflow_addr        = in.addr;
                ksnprintf(ws->regs[dst_reg].overflow_op, sizeof(ws->regs[dst_reg].overflow_op),
                          "%s", in.mnemonic);
                last_scaled_reg = dst_reg;
            }
            continue;
        }

        // 5. Pointer / Integer Addition & Subtraction (Stack-Pointer Offset & Taint Propagation)
        if (kstrcmp(in.mnemonic, "add") == 0 ||
            kstrcmp(in.mnemonic, "sub") == 0 ||
            kstrcmp(in.mnemonic, "addi") == 0 ||
            kstrcmp(in.mnemonic, "addiw") == 0 ||
            kstrcmp(in.mnemonic, "addw") == 0 ||
            kstrcmp(in.mnemonic, "c.add") == 0 ||
            kstrcmp(in.mnemonic, "c.addi") == 0 ||
            kstrcmp(in.mnemonic, "c.addiw") == 0 ||
            kstrcmp(in.mnemonic, "c.addi4spn") == 0) {
            const bool is_sub = (kstrcmp(in.mnemonic, "sub") == 0);
            const int  src_r  = (np >= 3)
                                    ? parse_reg_token(ws->isa, parts[1], nullptr, nullptr)
                                    : dst_reg;
            const char *rhs_tok = (np >= 3) ? parts[2] : ((np == 2) ? parts[1] : "");

            int64_t imm = 0;
            const bool has_rhs_imm = parse_imm_i64(rhs_tok, &imm);
            const int  rhs_r       = has_rhs_imm ? -1 : parse_reg_token(ws->isa, rhs_tok, nullptr, nullptr);

            // ARM64 shifted register `add x2, x1, x0, lsl #3`
            if (ws->isa == ISA_ARM64 && np == 4 && rhs_r >= 0 &&
                str_contains_ci(parts[3], "lsl #") &&
                (ws->regs[rhs_r].from_param || ws->regs[rhs_r].int_overflow_taint)) {
                clear_reg_flow(&ws->regs[dst_reg]);
                ws->regs[dst_reg].from_param           = true;
                ws->regs[dst_reg].int_overflow_taint   = true;
                ws->regs[dst_reg].int_overflow_checked = false;
                ws->regs[dst_reg].overflow_addr        = in.addr;
                copy_str_safe(ws->regs[dst_reg].overflow_op, sizeof(ws->regs[dst_reg].overflow_op), "add-lsl");
                last_scaled_reg = dst_reg;
                continue;
            }

            if (src_r >= 0 && ws->regs[src_r].is_stack_ptr) {
                const int64_t base_off = ws->regs[src_r].stack_offset;
                clear_reg_flow(&ws->regs[dst_reg]);
                ws->regs[dst_reg].is_stack_ptr = true;
                ws->regs[dst_reg].stack_offset = has_rhs_imm
                                                     ? (is_sub ? (base_off - imm) : (base_off + imm))
                                                     : base_off;
                continue;
            }

            reg_flow_t next;
            clear_reg_flow(&next);
            if (src_r >= 0) {
                if (ws->regs[src_r].has_imm && has_rhs_imm) {
                    next.has_imm = true;
                    next.imm_val = is_sub ? (ws->regs[src_r].imm_val - imm)
                                          : (ws->regs[src_r].imm_val + imm);
                }
                if (ws->regs[src_r].from_param) {
                    next.from_param = true;
                }
                if (ws->regs[src_r].int_overflow_taint) {
                    next.int_overflow_taint   = true;
                    next.int_overflow_checked = ws->regs[src_r].int_overflow_checked;
                    next.overflow_addr        = ws->regs[src_r].overflow_addr;
                    copy_str_safe(next.overflow_op, sizeof(next.overflow_op), ws->regs[src_r].overflow_op);
                }
            }
            if (rhs_r >= 0) {
                if (ws->regs[rhs_r].from_param) {
                    next.from_param = true;
                }
                if (ws->regs[rhs_r].int_overflow_taint) {
                    next.int_overflow_taint   = true;
                    next.int_overflow_checked = ws->regs[rhs_r].int_overflow_checked;
                    next.overflow_addr        = ws->regs[rhs_r].overflow_addr;
                    copy_str_safe(next.overflow_op, sizeof(next.overflow_op), ws->regs[rhs_r].overflow_op);
                }
            }
            ws->regs[dst_reg] = next;
            continue;
        }

        // 6. Bitwise `and` with a small positive mask acts as a range clamp on `dst_reg`
        if ((kstrcmp(in.mnemonic, "and") == 0 ||
             kstrcmp(in.mnemonic, "andi") == 0 ||
             kstrcmp(in.mnemonic, "c.andi") == 0) && np >= 2) {
            const char *mask_tok = (np >= 3) ? parts[2] : parts[1];
            int64_t mask_val = 0;
            if (parse_imm_i64(mask_tok, &mask_val) && mask_val >= 0 && mask_val <= 0xFFFF) {
                ws->regs[dst_reg].int_overflow_checked = true;
                continue;
            }
        }

        // Default: destination register overwritten by non-tracked instruction (load, right-shift, etc.)
        clear_reg_flow(&ws->regs[dst_reg]);
    }

    // Pass 4 (In-Function): CWE-327 Weak Single-Byte / Short-Key XOR Loop Detection
    detect_cwe327_xor_loop_in_fn(ws, fn, rep);
}

// ============================================================================
// Pass 4 (Global): CWE-798 Hardcoded / Obfuscated Embedded Secrets
// ============================================================================

bool is_secret_symbol_name(const char *name) {
    if (!name || name[0] == '\0') {
        return false;
    }
    // Exclude guard padding, public crypto S-Boxes/constants, and UI strings
    if (str_contains_ci(name, "GUARD") ||
        str_contains_ci(name, "SBOX") ||
        str_contains_ci(name, "SIGMA") ||
        str_contains_ci(name, "DELTA") ||
        str_starts_with_ci(name, "MSG_") ||
        str_starts_with_ci(name, "STR_") ||
        str_contains_ci(name, "BANNER") ||
        str_eq_ci(name, "g_vault_cfg")) {
        return false;
    }
    if (str_starts_with_ci(name, "ENC_")) {
        return true;
    }
    if (str_contains_ci(name, "_KEY") ||
        str_contains_ci(name, "_SECRET") ||
        str_contains_ci(name, "_PIN") ||
        str_contains_ci(name, "_TOKEN") ||
        str_contains_ci(name, "_PASS") ||
        str_contains_ci(name, "_CRED")) {
        return true;
    }
    return false;
}

void audit_global_secrets_and_posture(vuln_report_t *rep) {
    // ------------------------------------------------------------------------
    // Pass 4 — CWE-798: Hardcoded / Obfuscated Key Symbols, [DEOBF] & High-Entropy Blobs
    // ------------------------------------------------------------------------
    for (int i = 0; i < g_target.symbol_count; ++i) {
        const re_symbol_t &sym = g_target.symbols[i];
        if (sym.type == 2U || sym.vaddr == 0ULL) { // Skip STT_FUNC code symbols
            continue;
        }
        const re_section_t *sec = re_section_for_vaddr(sym.vaddr);
        if (sec && (sec->sh_flags & SHF_EXEC_BIT) != 0ULL && sym.type != 1U) {
            continue;
        }
        if (is_secret_symbol_name(sym.name)) {
            char evid[96];
            if (sym.size > 0ULL) {
                ksnprintf(evid, sizeof(evid),
                          "Embedded obfuscated/hardcoded secret symbol '%s' in %s (%llu B)",
                          sym.name,
                          (sec && sec->name[0]) ? sec->name : "image",
                          (unsigned long long)sym.size);
            } else {
                ksnprintf(evid, sizeof(evid),
                          "Embedded obfuscated/hardcoded secret symbol '%s' in %s",
                          sym.name,
                          (sec && sec->name[0]) ? sec->name : "image");
            }
            emit_finding_dedup(
                rep,
                "CWE-798",
                "HardcodedObfuscatedSecret",
                VULN_SEV_HIGH,
                75U,
                sym.vaddr,
                sym.name,
                evid,
                "Remove hardcoded keys from binary; provision secrets via secure vault/KMS");
        }
    }

    for (int i = 0; i < g_target.comment_count; ++i) {
        const re_comment_t &cm = g_target.comments[i];
        if (kstrncmp(cm.text, "[DEOBF]", 7) == 0) {
            char loc_name[48];
            loc_name[0] = '\0';
            uint64_t delta = 0;
            if (!re_symbol_at(cm.vaddr, loc_name, sizeof(loc_name), &delta) || loc_name[0] == '\0') {
                const re_section_t *sec = re_section_for_vaddr(cm.vaddr);
                ksnprintf(loc_name, sizeof(loc_name), "%s+0x%llx",
                          (sec && sec->name[0]) ? sec->name : "data",
                          (unsigned long long)cm.vaddr);
            }
            char evid[96];
            ksnprintf(evid, sizeof(evid),
                      "Static deobfuscator recovered embedded secret artifact (%s)",
                      cm.text);
            emit_finding_dedup(
                rep,
                "CWE-798",
                "HardcodedObfuscatedSecret",
                VULN_SEV_HIGH,
                75U,
                cm.vaddr,
                loc_name,
                evid,
                "Eliminate XOR-obfuscated credentials/URIs from static data sections");
        }
    }

    for (int i = 0; i < g_target.section_count; ++i) {
        const re_section_t &sec = g_target.sections[i];
        if ((sec.sh_flags & SHF_ALLOC_BIT) != 0ULL &&
            (sec.sh_flags & SHF_EXEC_BIT) == 0ULL &&
            sec.size >= 32ULL &&
            sec.entropy_hundredths >= 740U) {
            char evid[96];
            ksnprintf(evid, sizeof(evid),
                      "High-entropy embedded secret/payload section '%s' (%u.%02u bits/byte, %llu B)",
                      sec.name[0] ? sec.name : ".blob",
                      (unsigned)(sec.entropy_hundredths / 100U),
                      (unsigned)(sec.entropy_hundredths % 100U),
                      (unsigned long long)sec.size);
            emit_finding_dedup(
                rep,
                "CWE-798",
                "HardcodedObfuscatedSecret",
                VULN_SEV_HIGH,
                75U,
                sec.vaddr,
                sec.name[0] ? sec.name : "(high_entropy_blob)",
                evid,
                "Audit high-entropy blob and externalize encrypted key/payload material");
        }
    }

    // ------------------------------------------------------------------------
    // Pass 5 — CWE-693: W^X RWX Sections & NX / PIE Exploit Mitigation Posture
    // ------------------------------------------------------------------------
    bool found_rwx = false;
    for (int i = 0; i < g_target.section_count; ++i) {
        const re_section_t &sec = g_target.sections[i];
        if (sec.size > 0ULL &&
            (sec.sh_flags & SHF_WRITE_BIT) != 0ULL &&
            (sec.sh_flags & SHF_EXEC_BIT) != 0ULL) {
            found_rwx = true;
            char evid[96];
            ksnprintf(evid, sizeof(evid),
                      "Section '%s' violates W^X memory protection (WRITE + EXEC enabled)",
                      sec.name[0] ? sec.name : "(rwx)");
            emit_finding_dedup(
                rep,
                "CWE-693",
                "ExploitMitigationPosture",
                VULN_SEV_MEDIUM,
                53U,
                sec.vaddr,
                sec.name[0] ? sec.name : "(rwx_section)",
                evid,
                "Split writable data and executable code into strict W^X sections");
        }
    }

    if (!found_rwx && g_target.section_count == 0) {
        for (int i = 0; i < g_target.segment_count; ++i) {
            const re_segment_t &seg = g_target.segments[i];
            if (seg.p_type == PT_LOAD_VAL && seg.memsz > 0ULL &&
                (seg.p_flags & PF_W_BIT) != 0U &&
                (seg.p_flags & PF_X_BIT) != 0U) {
                emit_finding_dedup(
                    rep,
                    "CWE-693",
                    "ExploitMitigationPosture",
                    VULN_SEV_MEDIUM,
                    53U,
                    seg.vaddr,
                    "(pt_load_rwx)",
                    "PT_LOAD segment maps simultaneous PF_W + PF_X permissions (W^X violation)",
                    "Link segments with separated RX and RW PT_LOAD program headers");
                break;
            }
        }
    }

    const bool is_reloc_obj = (!g_target.is_pe64 && g_target.elf_type == ELF_ET_REL);
    if (!is_reloc_obj && (!g_target.has_nx || !g_target.is_pie)) {
        const uint64_t hdr_addr = g_target.entry_vaddr ? g_target.entry_vaddr : g_target.base_vaddr;
        if (!g_target.has_nx && !g_target.is_pie) {
            emit_finding_dedup(
                rep,
                "CWE-693",
                "ExploitMitigationPosture",
                VULN_SEV_MEDIUM,
                43U,
                hdr_addr,
                "(image_posture)",
                "NX/DEP stack protection disabled and fixed non-PIE base weakens ASLR",
                "Link with -Wl,-z,noexecstack and -fPIE -pie (or /NXCOMPAT /DYNAMICBASE)");
        } else if (!g_target.has_nx) {
            emit_finding_dedup(
                rep,
                "CWE-693",
                "ExploitMitigationPosture",
                VULN_SEV_MEDIUM,
                43U,
                hdr_addr,
                "(image_posture)",
                "NX/DEP non-executable stack mitigation disabled (executable stack)",
                "Enable PT_GNU_STACK RW (-Wl,-z,noexecstack) or PE /NXCOMPAT");
        } else {
            emit_finding_dedup(
                rep,
                "CWE-693",
                "ExploitMitigationPosture",
                VULN_SEV_LOW,
                43U,
                hdr_addr,
                "(image_posture)",
                "Fixed virtual base address (!PIE / !DYNAMIC_BASE weakens ASLR)",
                "Compile and link with -fPIE -pie (ELF64) or /DYNAMICBASE (PE32+)");
        }
    }
}

const char *severity_badge(vuln_severity_t sev) {
    switch (sev) {
        case VULN_SEV_CRITICAL: return "CRIT";
        case VULN_SEV_HIGH:     return "HIGH";
        case VULN_SEV_MEDIUM:   return "MED ";
        case VULN_SEV_LOW:      return "LOW ";
        case VULN_SEV_INFO:
        default:                return "INFO";
    }
}

uint32_t severity_color_argb(vuln_severity_t sev, const char **out_ansi) {
    switch (sev) {
        case VULN_SEV_CRITICAL:
            if (out_ansi) *out_ansi = "\x1b[91m";
            return COLOR_NEON_RED;
        case VULN_SEV_HIGH:
            if (out_ansi) *out_ansi = "\x1b[95m";
            return COLOR_NEON_MAGENTA;
        case VULN_SEV_MEDIUM:
            if (out_ansi) *out_ansi = "\x1b[93m";
            return COLOR_NEON_AMBER;
        case VULN_SEV_LOW:
            if (out_ansi) *out_ansi = "\x1b[96m";
            return COLOR_NEON_CYAN;
        case VULN_SEV_INFO:
        default:
            if (out_ansi) *out_ansi = "\x1b[90m";
            return COLOR_FG_DIM;
    }
}

const char *sarif_level_for_severity(vuln_severity_t sev) {
    switch (sev) {
        case VULN_SEV_CRITICAL:
        case VULN_SEV_HIGH:
            return "error";
        case VULN_SEV_MEDIUM:
            return "warning";
        case VULN_SEV_LOW:
        case VULN_SEV_INFO:
        default:
            return "note";
    }
}

int sarif_rule_index_for_cwe(const char *cwe_id) {
    if (!cwe_id) {
        return -1;
    }
    for (int i = 0; i < kSarifRuleCount; ++i) {
        if (kstrcmp(kSarifRules[i].id, cwe_id) == 0) {
            return i;
        }
    }
    return -1;
}

} // namespace

// ============================================================================
// Public Extern "C" API Implementation
// ============================================================================

EXTERN_C_BEGIN

int re_vuln_audit_analyze(vuln_report_t *out_report, bool annotate_target) {
    if (out_report) {
        kmemset(out_report, 0, sizeof(*out_report));
    }
    if (!g_target.loaded || !out_report) {
        return -1;
    }

    audit_workspace_t *ws = static_cast<audit_workspace_t *>(kzalloc(sizeof(audit_workspace_t)));
    if (!ws) {
        return -1;
    }

    init_function_metadata(ws);

    // Passes 1..5 across all discovered functions
    for (int f = 0; f < ws->fn_count; ++f) {
        audit_single_function(ws, f, out_report);
    }

    // Pass 4 & Pass 5 binary-wide data symbols, [DEOBF], entropy & W^X / NX / PIE checks
    audit_global_secrets_and_posture(out_report);

    sort_and_score_report(out_report);

    if (annotate_target) {
        for (int i = 0; i < out_report->count; ++i) {
            const vuln_finding_t &f = out_report->items[i];
            if ((f.severity == VULN_SEV_CRITICAL || f.severity == VULN_SEV_HIGH) &&
                f.vaddr != 0ULL) {
                re_add_bookmark(f.vaddr, f.cwe_id);
                const char *existing = re_get_comment(f.vaddr);
                if (!existing || kstrncmp(existing, "[DEOBF]", 7) != 0) {
                    char cmt[80];
                    ksnprintf(cmt, sizeof(cmt), "[AUDIT] %s %s: %s",
                              f.cwe_id, f.rule_name, f.evidence);
                    re_add_comment(f.vaddr, cmt);
                }
            }
        }
    }

    kfree(ws);
    return out_report->count;
}

void re_vuln_audit_print(void) {
    if (!g_target.loaded) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[AUDIT] No target binary loaded. Run 'open <sample>' first.\n");
        return;
    }

    vuln_report_t *rep = static_cast<vuln_report_t *>(kzalloc(sizeof(vuln_report_t)));
    if (!rep) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[AUDIT] Out of kernel heap allocating vulnerability report.\n");
        return;
    }

    const int total = re_vuln_audit_analyze(rep, true);
    if (total < 0) {
        kfree(rep);
        return;
    }

    const char *arch_str = cross_arch_name(g_target.elf_machine, g_target.is_pe64);

    uint32_t    risk_col  = COLOR_NEON_GREEN;
    const char *risk_ansi = "\x1b[92m";
    const char *risk_lbl  = "HARDENED";
    if (rep->risk_score_100 >= 70U) {
        risk_col  = COLOR_NEON_RED;
        risk_ansi = "\x1b[91m";
        risk_lbl  = "CRITICAL EXPOSURE";
    } else if (rep->risk_score_100 >= 40U) {
        risk_col  = COLOR_NEON_AMBER;
        risk_ansi = "\x1b[93m";
        risk_lbl  = "ELEVATED RISK";
    } else if (rep->risk_score_100 >= 15U) {
        risk_col  = COLOR_NEON_YELLOW;
        risk_ansi = "\x1b[33m";
        risk_lbl  = "MODERATE POSTURE";
    }

    kprintf_color(COLOR_NEON_CYAN, "\x1b[96m",
                  "\n=== [NEXUS v6.0 ZENITH // CWE Vulnerability & Taint Sink Audit Report] ===\n");
    kprintf_color(COLOR_FG_PRIMARY, "\x1b[97m",
                  "  Target : %s  |  ISA: %s  |  NX: %s  |  PIE: %s\n",
                  g_target.filepath,
                  arch_str,
                  g_target.has_nx ? "ON" : "OFF",
                  g_target.is_pie ? "ON" : "OFF");
    kprintf_color(risk_col, risk_ansi,
                  "  Risk Score : %u/100 [%s]  |  Breakdown: CRIT=%u  HIGH=%u  MED=%u  LOW=%u  (Findings=%d)\n",
                  (unsigned)rep->risk_score_100,
                  risk_lbl,
                  (unsigned)rep->critical_count,
                  (unsigned)rep->high_count,
                  (unsigned)rep->medium_count,
                  (unsigned)rep->low_info_count,
                  rep->count);

    kprintf_color(COLOR_NEON_CYAN, "\x1b[96m",
                  "  ---------------------------------------------------------------------------------------------------------\n");
    kprintf_color(COLOR_NEON_CYAN, "\x1b[96m",
                  "  #  | SEV (CVSS) | CWE-ID  | VADDR      | FUNCTION                     | EVIDENCE & REMEDIATION\n");
    kprintf_color(COLOR_NEON_CYAN, "\x1b[96m",
                  "  ---------------------------------------------------------------------------------------------------------\n");

    if (rep->count == 0) {
        kprintf_color(COLOR_NEON_GREEN, "\x1b[92m",
                      "  [CLEAN] Zero CWE vulnerability sinks or mitigation posture weaknesses detected.\n");
    } else {
        for (int i = 0; i < rep->count; ++i) {
            const vuln_finding_t &f = rep->items[i];
            const char *ansi = "\x1b[97m";
            const uint32_t col = severity_color_argb(f.severity, &ansi);

            kprintf_color(col, ansi,
                          "  %-2d | %s (%u.%u) | %-7s | 0x%08llx | %-28.28s | %s\n",
                          i + 1,
                          severity_badge(f.severity),
                          (unsigned)(f.cvss_tenths / 10U),
                          (unsigned)(f.cvss_tenths % 10U),
                          f.cwe_id,
                          (unsigned long long)f.vaddr,
                          f.func_name,
                          f.evidence);
            kprintf_color(COLOR_FG_DIM, "\x1b[90m",
                          "     |            | %-7s | %-10.10s | %-28.28s | -> Fix: %s\n",
                          "",
                          "",
                          f.rule_name,
                          f.remediation);
        }
    }

    kprintf_color(COLOR_NEON_CYAN, "\x1b[96m",
                  "  -----------------------------------------------------------------------------------------------------\n");

    kfree(rep);
}

bool re_vuln_export_sarif(const char *dest_filename) {
    if (!g_target.loaded) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[SARIF] No target binary loaded. Run 'open <sample>' first.\n");
        return false;
    }

    char clean_name[52];
    normalize_sarif_filename(dest_filename, clean_name, sizeof(clean_name));

    vuln_report_t *rep = static_cast<vuln_report_t *>(kzalloc(sizeof(vuln_report_t)));
    if (!rep) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[SARIF] Out of kernel heap allocating vulnerability report.\n");
        return false;
    }

    if (re_vuln_audit_analyze(rep, true) < 0) {
        kfree(rep);
        return false;
    }

    char *buf = static_cast<char *>(kmalloc(SARIF_BUF_CAP));
    if (!buf) {
        kfree(rep);
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[SARIF] Out of kernel heap allocating %llu-byte SARIF JSON buffer.\n",
                      (unsigned long long)SARIF_BUF_CAP);
        return false;
    }
    buf[0] = '\0';

    json_writer_t w;
    w.buf       = buf;
    w.cap       = SARIF_BUF_CAP;
    w.len       = 0;
    w.truncated = false;

    char esc_uri[192];
    char esc_arch[48];
    json_escape_str(g_target.filepath[0] ? g_target.filepath : "target.bin",
                    esc_uri, sizeof(esc_uri));
    json_escape_str(cross_arch_name(g_target.elf_machine, g_target.is_pe64),
                    esc_arch, sizeof(esc_arch));

    json_printf(&w, "{\n");
    json_printf(&w, "  \"$schema\": \"https://json.schemastore.org/sarif-2.1.0.json\",\n");
    json_printf(&w, "  \"version\": \"2.1.0\",\n");
    json_printf(&w, "  \"runs\": [\n");
    json_printf(&w, "    {\n");
    json_printf(&w, "      \"tool\": {\n");
    json_printf(&w, "        \"driver\": {\n");
    json_printf(&w, "          \"name\": \"NEXUS-RE OS v6.0 ZENITH CWE Auditor\",\n");
    json_printf(&w, "          \"version\": \"6.0.0\",\n");
    json_printf(&w, "          \"informationUri\": \"https://cwe.mitre.org/\",\n");
    json_printf(&w, "          \"rules\": [\n");

    for (int r = 0; r < kSarifRuleCount; ++r) {
        const sarif_rule_def_t &rd = kSarifRules[r];
        json_printf(&w, "            {\n");
        json_printf(&w, "              \"id\": \"%s\",\n", rd.id);
        json_printf(&w, "              \"name\": \"%s\",\n", rd.name);
        json_printf(&w, "              \"shortDescription\": { \"text\": \"%s\" },\n", rd.short_desc);
        json_printf(&w, "              \"help\": { \"text\": \"%s\" },\n", rd.help_text);
        json_printf(&w, "              \"defaultConfiguration\": { \"level\": \"%s\" },\n", rd.default_level);
        json_printf(&w, "              \"properties\": { \"security-severity\": \"%s\" }\n", rd.sec_severity);
        json_printf(&w, "            }%s\n", (r + 1 < kSarifRuleCount) ? "," : "");
    }

    json_printf(&w, "          ]\n");
    json_printf(&w, "        }\n");
    json_printf(&w, "      },\n");
    json_printf(&w, "      \"artifacts\": [\n");
    json_printf(&w, "        {\n");
    json_printf(&w, "          \"location\": { \"uri\": \"%s\" },\n", esc_uri);
    json_printf(&w, "          \"length\": %llu\n", (unsigned long long)g_target.raw_size);
    json_printf(&w, "        }\n");
    json_printf(&w, "      ],\n");
    json_printf(&w, "      \"results\": [\n");

    int emitted_results = 0;
    for (int i = 0; i < rep->count; ++i) {
        if (w.len + 1024U >= w.cap) {
            break;
        }
        const vuln_finding_t &f = rep->items[i];

        char esc_cwe[32];
        char esc_func[96];
        char raw_msg[240];
        char esc_msg[384];

        json_escape_str(f.cwe_id, esc_cwe, sizeof(esc_cwe));
        json_escape_str(f.func_name, esc_func, sizeof(esc_func));
        ksnprintf(raw_msg, sizeof(raw_msg),
                  "[%s | CVSS %u.%u] %s. Remediation: %s",
                  f.rule_name,
                  (unsigned)(f.cvss_tenths / 10U),
                  (unsigned)(f.cvss_tenths % 10U),
                  f.evidence,
                  f.remediation);
        json_escape_str(raw_msg, esc_msg, sizeof(esc_msg));

        if (emitted_results > 0) {
            json_printf(&w, ",\n");
        }
        ++emitted_results;

        const int rule_idx = sarif_rule_index_for_cwe(f.cwe_id);
        json_printf(&w, "        {\n");
        json_printf(&w, "          \"ruleId\": \"%s\",\n", esc_cwe);
        if (rule_idx >= 0) {
            json_printf(&w, "          \"ruleIndex\": %d,\n", rule_idx);
        }
        json_printf(&w, "          \"level\": \"%s\",\n", sarif_level_for_severity(f.severity));
        json_printf(&w, "          \"message\": { \"text\": \"%s\" },\n", esc_msg);
        json_printf(&w, "          \"locations\": [\n");
        json_printf(&w, "            {\n");
        json_printf(&w, "              \"physicalLocation\": {\n");
        json_printf(&w, "                \"artifactLocation\": { \"uri\": \"%s\", \"index\": 0 },\n", esc_uri);
        json_printf(&w, "                \"address\": {\n");
        json_printf(&w, "                  \"absoluteAddress\": %llu,\n", (unsigned long long)f.vaddr);
        json_printf(&w, "                  \"fullyQualifiedName\": \"%s\"\n", esc_func);
        json_printf(&w, "                }\n");
        json_printf(&w, "              }\n");
        json_printf(&w, "            }\n");
        json_printf(&w, "          ],\n");
        json_printf(&w, "          \"properties\": {\n");
        json_printf(&w, "            \"ruleName\": \"%s\",\n", f.rule_name);
        json_printf(&w, "            \"cvssScore\": \"%u.%u\"\n",
                    (unsigned)(f.cvss_tenths / 10U),
                    (unsigned)(f.cvss_tenths % 10U));
        json_printf(&w, "          }\n");
        json_printf(&w, "        }");
    }

    if (emitted_results > 0) {
        json_printf(&w, "\n");
    }
    json_printf(&w, "      ],\n");
    json_printf(&w, "      \"properties\": {\n");
    json_printf(&w, "        \"architecture\": \"%s\",\n", esc_arch);
    json_printf(&w, "        \"riskScore100\": %u,\n", (unsigned)rep->risk_score_100);
    json_printf(&w, "        \"criticalCount\": %u,\n", (unsigned)rep->critical_count);
    json_printf(&w, "        \"highCount\": %u,\n", (unsigned)rep->high_count);
    json_printf(&w, "        \"mediumCount\": %u,\n", (unsigned)rep->medium_count);
    json_printf(&w, "        \"lowInfoCount\": %u\n", (unsigned)rep->low_info_count);
    json_printf(&w, "      }\n");
    json_printf(&w, "    }\n");
    json_printf(&w, "  ]\n");
    json_printf(&w, "}\n");

    const uint32_t sarif_crc = kcrc32(w.buf, w.len);

    char tar_path[96];
    ksnprintf(tar_path, sizeof(tar_path), "disk/%s", clean_name);

    bool persisted_ata = false;
    if (ata_disk_is_present() && nxfs_write_file(clean_name, w.buf, w.len)) {
        persisted_ata = true;
    }
    const bool persisted_tar = tarfs_write_file(tar_path, w.buf, w.len);
    const bool persisted_ok  = persisted_ata || persisted_tar;

    if (persisted_ok) {
        kprintf_color(COLOR_NEON_GREEN, "\x1b[92m",
                      "[SARIF] Exported OASIS SARIF v2.1.0 -> /disk/%s (%llu bytes, CRC32=0x%08x, %d findings, %s)\n",
                      clean_name,
                      (unsigned long long)w.len,
                      (unsigned)sarif_crc,
                      emitted_results,
                      persisted_ata ? "ATA NXFS + TarFS" : "TarFS RAM mirror");
    } else {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[SARIF] Failed to persist '/disk/%s' (%llu bytes) to NXFS or TarFS.\n",
                      clean_name,
                      (unsigned long long)w.len);
    }

    kfree(buf);
    kfree(rep);
    return persisted_ok;
}

EXTERN_C_END
