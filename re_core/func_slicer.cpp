#include "func_slicer.h"
#include "ata_disk.h"
#include "exec_trace.h"
#include "klibc.h"
#include "memory.h"
#include "re_core.h"
#include "scale_index.h"
#include "tarfs.h"
#include "ui_shell.h"

extern "C" bool sandbox_call_function(uint64_t func_vaddr,
                                      uint64_t arg0,
                                      uint64_t arg1,
                                      uint64_t arg2,
                                      uint64_t arg3,
                                      uint64_t *out_rax,
                                      uint32_t max_insns);

namespace {

constexpr const char *kAnsiCyan    = "\x1b[96m";
constexpr const char *kAnsiGreen   = "\x1b[92m";
constexpr const char *kAnsiAmber   = "\x1b[93m";
constexpr const char *kAnsiMagenta = "\x1b[95m";
constexpr const char *kAnsiRed     = "\x1b[91m";

constexpr uint16_t kElfEmX86_64        = 62U;
constexpr uint64_t kShfExecInstr       = 0x4ULL;
constexpr uint32_t kElfPtLoad          = 1U;
constexpr uint32_t kElfPfX             = 0x1U;

constexpr uint32_t kMaxRootInsns       = 1024U;
constexpr uint32_t kMaxHelperFuncs     = 6U;
constexpr uint32_t kMaxHelperInsns     = 384U;
constexpr uint32_t kMaxLeaders         = 256U;
constexpr uint32_t kMaxWorklist        = 256U;
constexpr uint32_t kMaxSwitchTargets   = 64U;
constexpr uint32_t kMaxRodataRegions   = 16U;
constexpr uint32_t kMaxRodataPool      = 32768U;
constexpr uint32_t kMaxVectors         = 1000U;
constexpr uint32_t kVectorCap          = 1024U;
constexpr size_t   kCBufCap            = 393216U;

constexpr uint64_t kNxStackBase        = 0x7FFF0000ULL;
constexpr uint64_t kNxStackSize        = 8192ULL;
constexpr uint64_t kNxInitRsp          = 0x7FFF1DF8ULL;
constexpr uint64_t kNxRetSentinel      = 0xDEAD0000DEAD0000ULL;
constexpr uint64_t kNxFsCanary0x28     = 0x4E58544C5343414EULL;
constexpr uint64_t kNxChkFailRet       = 0xDEADCAFEULL;
constexpr uint64_t kSplitMixSeed       = 0x4E45585553563131ULL;
constexpr uint32_t kHwMaxInsns         = 200000U;
constexpr uint32_t kIrMaxSteps         = 200000U;
constexpr uint32_t kMaxCallDepth       = 5U;

enum SegOverride : uint8_t {
    SEG_NONE = 0,
    SEG_FS   = 1,
    SEG_GS   = 2
};

enum OpLoc : uint8_t {
    LOC_NONE = 0,
    LOC_GPR  = 1,
    LOC_XMM  = 2,
    LOC_MEM  = 3,
    LOC_IMM  = 4
};

enum InsnKind : uint8_t {
    IK_NOP = 0,
    IK_MOV,
    IK_MOVZX,
    IK_MOVSX,
    IK_LEA,
    IK_XCHG,
    IK_PUSH,
    IK_POP,
    IK_ENTER,
    IK_LEAVE,
    IK_CBW_CWDE_CDQE,
    IK_CWD_CDQ_CQO,
    IK_BSWAP,
    IK_ALU,             // subop 0..7: ADD, OR, ADC, SBB, AND, SUB, XOR, CMP
    IK_TEST,
    IK_INC,
    IK_DEC,
    IK_NEG,
    IK_NOT,
    IK_IMUL23,
    IK_MUL1,
    IK_IMUL1,
    IK_DIV1,
    IK_IDIV1,
    IK_SHIFT,           // subop 0..7: ROL, ROR, RCL, RCR, SHL, SHR, SAL, SAR
    IK_SHLD,
    IK_SHRD,
    IK_BTX,             // subop 0..3: BT, BTS, BTR, BTC
    IK_BSF_TZCNT,
    IK_BSR_LZCNT,
    IK_POPCNT,
    IK_CRC32,
    IK_SETCC,
    IK_CMOVCC,
    IK_CMPXCHG,
    IK_XADD,
    IK_FLAG_OP,         // subop: 0=CLC, 1=STC, 2=CMC, 3=CLD, 4=STD
    IK_STR_STOS,
    IK_STR_MOVS,
    IK_STR_LODS,
    IK_RDTSC,
    IK_JMP,
    IK_JMP_IND,
    IK_JCC,
    IK_LOOP,            // subop: 0=LOOP, 1=LOOPE, 2=LOOPNE, 3=JRCXZ
    IK_CALL_HELPER,
    IK_CALL_PIC_NEXT,
    IK_CALL_EXT_STUB,
    IK_RET,
    IK_TRAP_CHK_FAIL,
    IK_TRAP_HALT,

    // SSE2 / SSSE3 / SSE4.1 128-bit Vector Operations
    IK_SSE_MOV128,
    IK_SSE_MOVSS,
    IK_SSE_MOVSD,
    IK_SSE_MOVQ_LOAD,
    IK_SSE_MOVQ_STORE,
    IK_SSE_MOV_GPR2X,
    IK_SSE_MOV_X2GPR,
    IK_SSE_MOVL,        // subop: 0=MOVLPS/LPD/HLPS load, 1=MOVLPS/LPD store, 2=MOVDDUP
    IK_SSE_MOVH,        // subop: 0=MOVHPS/HPD/LHPS load, 1=MOVHPS/HPD store
    IK_SSE_LOGIC,       // subop: 0=PXOR, 1=POR, 2=PAND, 3=PANDN
    IK_SSE_PADD,        // subop: 0=B, 1=W, 2=D, 3=Q, 4=USB, 5=USW
    IK_SSE_PSUB,        // subop: 0=B, 1=W, 2=D, 3=Q, 4=USB, 5=USW
    IK_SSE_PMUL,        // subop: 0=PMULLW, 1=PMULUDQ, 2=PMULLD
    IK_SSE_PMINMAX,     // subop: 0=PMINUB, 1=PMAXUB, 2=PMINSW, 3=PMAXSW, 4=PAVGB, 5=PAVGW, 6=PSADBW
    IK_SSE_PSHUF,       // subop: 0=PSHUFD, 1=PSHUFHW, 2=PSHUFLW, 3=SHUFPS, 4=SHUFPD
    IK_SSE_PSHUFB,
    IK_SSE_PALIGNR,
    IK_SSE_PSHIFT_IMM,  // op_bits: 16/32/64, subop: 2=SRL, 3=SRLDQ, 4=SRA, 6=SLL, 7=SLLDQ
    IK_SSE_PSHIFT_XMM,  // op_bits: 16/32/64, subop: 2=SRL, 4=SRA, 6=SLL
    IK_SSE_PUNPCK,      // subop: 0..3 LBW/LWD/LDQ/LQDQ, 4..7 HBW/HWD/HDQ/HQDQ
    IK_SSE_PCMP,        // subop: 0..2 PCMPEQB/W/D, 3..5 PCMPGTB/W/D
    IK_SSE_PTEST,
    IK_SSE_PMOVMSKB,
    IK_SSE_PINSR,       // op_bits: 8/16/32/64
    IK_SSE_PEXTR        // op_bits: 8/16/32/64
};

struct MemOpDesc {
    bool        is_rip_rel;
    bool        has_base;
    bool        has_index;
    bool        addr32;
    SegOverride seg;
    uint8_t     base_reg;
    uint8_t     index_reg;
    uint8_t     scale;
    int64_t     disp;
    uint64_t    rip_va;
};

struct OperandDesc {
    OpLoc   loc;
    uint8_t reg;
    uint8_t bits;
    bool    high8;
};

struct SlicedInsn {
    uint64_t    va;
    uint8_t     len;
    InsnKind    kind;
    uint8_t     subop;
    uint8_t     op_bits;
    bool        aux_flag;
    int8_t      helper_idx;
    OperandDesc dst;
    OperandDesc src1;
    OperandDesc src2;
    MemOpDesc   mem;
    uint64_t    imm;
    uint64_t    target_va;
    char        comment[64];
};

struct SlicedFunc {
    bool        valid;
    char        raw_name[48];
    char        c_ident[56];
    uint64_t    start_addr;
    uint64_t    end_addr;
    uint32_t    insn_cap;
    uint32_t    insn_count;
    SlicedInsn *insns;
    uint32_t    leader_count;
    uint64_t    leaders[kMaxLeaders];
    bool        leader_is_loop_hdr[kMaxLeaders];
    bool        leader_is_jump_tgt[kMaxLeaders];
    uint32_t    block_count;
    uint32_t    loop_backedges;
    uint32_t    simd_insns;
    bool        has_indirect_jmp;
};

struct RawRodataReq {
    uint64_t start_va;
    uint64_t end_va;
};

struct RodataRegion {
    uint64_t start_va;
    uint32_t size;
    uint32_t pool_offset;
    char     sym_label[48];
};

struct GoldenVector {
    uint64_t arg0;
    uint64_t arg1;
    uint64_t hw_ret;
    uint64_t ir_ret;
    bool     hw_ok;
    bool     ir_ok;
    bool     matched;
};

struct IrXmm {
    union {
        uint8_t  u8[16];
        uint16_t u16[8];
        uint32_t u32[4];
        uint64_t u64[2];
    };
};

struct IrFlags {
    bool cf;
    bool zf;
    bool sf;
    bool of;
    bool pf;
    bool df;
};

struct IrCpuFrame {
    IrFlags fl;
};

struct SlicerWorkspace {
    SlicedInsn    root_insns[kMaxRootInsns];
    SlicedInsn    helper_insns[kMaxHelperFuncs][kMaxHelperInsns];
    SlicedFunc    root_fn;
    uint32_t      helper_count;
    SlicedFunc    helpers[kMaxHelperFuncs];

    uint32_t      worklist_head;
    uint32_t      worklist_tail;
    uint64_t      worklist[kMaxWorklist];

    uint32_t      raw_req_count;
    RawRodataReq  raw_reqs[128];

    uint32_t      rodata_count;
    uint32_t      rodata_total_bytes;
    RodataRegion  rodata[kMaxRodataRegions];
    uint8_t       rodata_pool[kMaxRodataPool];

    uint32_t      vector_count;
    GoldenVector  vectors[kVectorCap];

    // In-kernel IR micro-interpreter state (zero stack bloat)
    uint64_t      ir_r[16];
    IrXmm         ir_xmm[16];
    IrCpuFrame    ir_frames[kMaxCallDepth + 1U];
    uint8_t       ir_stack[kNxStackSize];

    // Scratch buffers (kept off kernel stack)
    uint8_t       dec_bytes[16];
    nexus_insn_t  dec_disasm;
    char          sym_buf[64];
    char          norm_path[96];
    char          disk_path[112];
    char          ea_buf[128];
    char          op1_buf[160];
    char          op2_buf[160];
    char          op3_buf[160];
    char          stmt_buf[512];
    char          preview_line[160];
    uint64_t      sw_targets[kMaxSwitchTargets];

    size_t        c_len;
    char          c_buf[kCBufCap];
};

SlicerWorkspace *g_ws = nullptr;
bool             g_ws_from_enterprise = false;
slice_report_t   g_last_report;

// ============================================================================
// Workspace Allocation & String Utilities
// ============================================================================

SlicerWorkspace *ensure_workspace(void) {
    if (g_ws) {
        return g_ws;
    }
    g_ws = static_cast<SlicerWorkspace *>(enterprise_zalloc(sizeof(SlicerWorkspace)));
    if (g_ws) {
        g_ws_from_enterprise = true;
        return g_ws;
    }
    g_ws = static_cast<SlicerWorkspace *>(kzalloc(sizeof(SlicerWorkspace)));
    g_ws_from_enterprise = false;
    return g_ws;
}

void copy_str(char *dst, size_t cap, const char *src) {
    if (!dst || cap == 0U) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t i = 0U;
    while (src[i] != '\0' && i + 1U < cap) {
        dst[i] = src[i];
        ++i;
    }
    dst[i] = '\0';
}

bool ends_with_ci(const char *s, const char *suffix) {
    if (!s || !suffix) return false;
    const size_t slen = kstrlen(s);
    const size_t xlen = kstrlen(suffix);
    if (slen < xlen) return false;
    return kstrcasecmp(s + (slen - xlen), suffix) == 0;
}

bool is_c_keyword(const char *s) {
    static const char *const kw[] = {
        "auto", "break", "case", "char", "const", "continue", "default", "do",
        "double", "else", "enum", "extern", "float", "for", "goto", "if",
        "inline", "int", "long", "register", "restrict", "return", "short",
        "signed", "sizeof", "static", "struct", "switch", "typedef", "union",
        "unsigned", "void", "volatile", "while", "_Bool", "_Complex", NULL
    };
    for (size_t i = 0U; kw[i] != nullptr; ++i) {
        if (kstrcmp(s, kw[i]) == 0) return true;
    }
    return false;
}

void sanitize_c_ident(const char *raw, uint64_t fallback_va, char *out, size_t cap) {
    if (!out || cap < 8U) return;
    char tmp[52];
    size_t ti = 0U;
    if (raw && raw[0] != '\0') {
        for (size_t i = 0U; raw[i] != '\0' && ti + 1U < sizeof(tmp); ++i) {
            const char c = raw[i];
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                (c >= '0' && c <= '9') || c == '_') {
                tmp[ti++] = c;
            } else {
                tmp[ti++] = '_';
            }
        }
    }
    tmp[ti] = '\0';
    if (ti == 0U) {
        ksnprintf(out, cap, "sub_0x%08llx", (unsigned long long)fallback_va);
        return;
    }
    if ((tmp[0] >= '0' && tmp[0] <= '9') || is_c_keyword(tmp)) {
        ksnprintf(out, cap, "fn_%s", tmp);
        return;
    }
    copy_str(out, cap, tmp);
}

void normalize_out_path(const char *raw, char *out, size_t cap) {
    if (!out || cap == 0U) return;
    out[0] = '\0';
    if (!raw) return;
    const char *p = raw;
    while (kisspace(*p)) ++p;
    while (p[0] == '/' || (p[0] == '.' && p[1] == '/')) {
        p += (p[0] == '/') ? 1 : 2;
    }
    copy_str(out, cap, p);
    size_t n = kstrlen(out);
    while (n > 0U && kisspace(out[n - 1U])) {
        out[--n] = '\0';
    }
}

bool persist_output_buffer(SlicerWorkspace *ws,
                           const char *raw_path,
                           const char *data,
                           size_t len,
                           char *out_saved_path,
                           size_t saved_cap,
                           bool *out_ata_saved) {
    if (out_ata_saved) *out_ata_saved = false;
    if (out_saved_path && saved_cap > 0U) out_saved_path[0] = '\0';
    if (!ws || !raw_path || raw_path[0] == '\0' || !data) return false;

    normalize_out_path(raw_path, ws->norm_path, sizeof(ws->norm_path));
    if (ws->norm_path[0] == '\0') return false;

    const bool tar_ok = tarfs_write_file(ws->norm_path, data, len);
    bool ata_ok = false;
    if (kstrncmp(ws->norm_path, "disk/", 5U) == 0 && ws->norm_path[5] != '\0') {
        if (ata_disk_is_present()) {
            ata_ok = nxfs_write_file(ws->norm_path + 5U, data, len);
        }
    }
    if (out_ata_saved) *out_ata_saved = ata_ok;
    if ((tar_ok || ata_ok) && out_saved_path && saved_cap > 0U) {
        copy_str(out_saved_path, saved_cap, ws->norm_path);
    }
    return tar_ok || ata_ok;
}

void cbuf_reset(SlicerWorkspace *ws) {
    ws->c_len = 0U;
    ws->c_buf[0] = '\0';
}

void cbuf_puts(SlicerWorkspace *ws, const char *s) {
    if (!ws || !s) return;
    size_t pos = ws->c_len;
    while (*s != '\0' && pos + 1U < kCBufCap) {
        ws->c_buf[pos++] = *s++;
    }
    ws->c_buf[pos] = '\0';
    ws->c_len = pos;
}

void cbuf_printf(SlicerWorkspace *ws, const char *fmt, ...) {
    if (!ws || !fmt || ws->c_len + 2U >= kCBufCap) return;
    va_list ap;
    va_start(ap, fmt);
    const size_t avail = kCBufCap - ws->c_len;
    const int n = kvsnprintf(ws->c_buf + ws->c_len, avail, fmt, ap);
    va_end(ap);
    if (n > 0) {
        const size_t adv = ((size_t)n < avail) ? (size_t)n : (avail - 1U);
        ws->c_len += adv;
    }
}

// ============================================================================
// Pure Integer Arithmetic & x86_64 Flag Primitives (Zero Host FPU/SSE)
// ============================================================================

uint64_t u64_mask(uint8_t bits) {
    return (bits >= 64U) ? ~0ULL : ((1ULL << bits) - 1ULL);
}

uint64_t u64_sign_bit(uint8_t bits) {
    return 1ULL << (bits - 1U);
}

uint64_t u64_sign_ext(uint64_t val, uint8_t bits) {
    if (bits >= 64U) return val;
    const uint64_t m = u64_mask(bits);
    const uint64_t s = u64_sign_bit(bits);
    val &= m;
    return (val & s) ? (val | ~m) : val;
}

bool calc_parity8(uint64_t v) {
    uint8_t p = (uint8_t)(v & 0xFFU);
    p ^= (uint8_t)(p >> 4);
    p ^= (uint8_t)(p >> 2);
    p ^= (uint8_t)(p >> 1);
    return ((p & 1U) == 0U);
}

void set_szp(IrFlags *fl, uint8_t bits, uint64_t res) {
    const uint64_t m = u64_mask(bits);
    const uint64_t r = res & m;
    fl->zf = (r == 0ULL);
    fl->sf = ((r & u64_sign_bit(bits)) != 0ULL);
    fl->pf = calc_parity8(r);
}

uint64_t umul128_pure(uint64_t a, uint64_t b, uint64_t *out_hi) {
    const uint64_t a0  = (uint32_t)a;
    const uint64_t a1  = a >> 32;
    const uint64_t b0  = (uint32_t)b;
    const uint64_t b1  = b >> 32;
    const uint64_t p00 = a0 * b0;
    const uint64_t p01 = a0 * b1;
    const uint64_t p10 = a1 * b0;
    const uint64_t p11 = a1 * b1;
    const uint64_t mid = (p00 >> 32) + (uint32_t)p01 + (uint32_t)p10;
    *out_hi = p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32);
    return (mid << 32) | (uint32_t)p00;
}

uint64_t smul128_pure(uint64_t a, uint64_t b, uint64_t *out_hi) {
    uint64_t uhi = 0ULL;
    const uint64_t lo = umul128_pure(a, b, &uhi);
    if (a & (1ULL << 63)) uhi -= b;
    if (b & (1ULL << 63)) uhi -= a;
    *out_hi = uhi;
    return lo;
}

void udiv128_64_pure(uint64_t hi, uint64_t lo, uint64_t d, uint64_t *out_q, uint64_t *out_r) {
    if (d == 0ULL) {
        *out_q = 0ULL;
        *out_r = 0ULL;
        return;
    }
    if (hi == 0ULL) {
        *out_q = lo / d;
        *out_r = lo % d;
        return;
    }
    if (hi >= d) {
        hi %= d;
    }
    uint64_t q   = 0ULL;
    uint64_t rem = hi;
    for (int i = 63; i >= 0; --i) {
        const uint64_t top = rem >> 63;
        rem = (rem << 1) | ((lo >> i) & 1ULL);
        if (top != 0ULL || rem >= d) {
            rem -= d;
            q |= (1ULL << i);
        }
    }
    *out_q = q;
    *out_r = rem;
}

void sdiv128_64_pure(uint64_t hi, uint64_t lo, uint64_t d, uint64_t *out_q, uint64_t *out_r) {
    if (d == 0ULL) {
        *out_q = 0ULL;
        *out_r = 0ULL;
        return;
    }
    const bool neg_n = ((hi & (1ULL << 63)) != 0ULL);
    const bool neg_d = ((d & (1ULL << 63)) != 0ULL);
    if (neg_n) {
        lo = ~lo + 1ULL;
        hi = ~hi + ((lo == 0ULL) ? 1ULL : 0ULL);
    }
    const uint64_t ud = neg_d ? (0ULL - d) : d;
    uint64_t uq = 0ULL;
    uint64_t ur = 0ULL;
    udiv128_64_pure(hi, lo, ud, &uq, &ur);
    *out_q = (neg_n != neg_d) ? (0ULL - uq) : uq;
    *out_r = neg_n ? (0ULL - ur) : ur;
}

uint64_t ir_alu_add(IrFlags *fl, uint8_t bits, uint64_t a, uint64_t b) {
    const uint64_t m   = u64_mask(bits);
    const uint64_t sb  = u64_sign_bit(bits);
    a &= m;
    b &= m;
    const uint64_t res = (a + b) & m;
    fl->cf = (res < a);
    fl->of = (((~(a ^ b)) & (a ^ res) & sb) != 0ULL);
    set_szp(fl, bits, res);
    return res;
}

uint64_t ir_alu_adc(IrFlags *fl, uint8_t bits, uint64_t a, uint64_t b) {
    const uint64_t m   = u64_mask(bits);
    const uint64_t sb  = u64_sign_bit(bits);
    const uint64_t cin = fl->cf ? 1ULL : 0ULL;
    a &= m;
    b &= m;
    const uint64_t res = (a + b + cin) & m;
    fl->cf = (cin != 0ULL) ? (res <= a) : (res < a);
    fl->of = (((~(a ^ b)) & (a ^ res) & sb) != 0ULL);
    set_szp(fl, bits, res);
    return res;
}

uint64_t ir_alu_sub(IrFlags *fl, uint8_t bits, uint64_t a, uint64_t b) {
    const uint64_t m   = u64_mask(bits);
    const uint64_t sb  = u64_sign_bit(bits);
    a &= m;
    b &= m;
    const uint64_t res = (a - b) & m;
    fl->cf = (a < b);
    fl->of = (((a ^ b) & (a ^ res) & sb) != 0ULL);
    set_szp(fl, bits, res);
    return res;
}

uint64_t ir_alu_sbb(IrFlags *fl, uint8_t bits, uint64_t a, uint64_t b) {
    const uint64_t m   = u64_mask(bits);
    const uint64_t sb  = u64_sign_bit(bits);
    const uint64_t cin = fl->cf ? 1ULL : 0ULL;
    a &= m;
    b &= m;
    const uint64_t res = (a - b - cin) & m;
    fl->cf = (cin != 0ULL) ? (a <= b) : (a < b);
    fl->of = (((a ^ b) & (a ^ res) & sb) != 0ULL);
    set_szp(fl, bits, res);
    return res;
}

uint64_t ir_alu_logic(IrFlags *fl, uint8_t bits, uint64_t res) {
    const uint64_t r = res & u64_mask(bits);
    fl->cf = false;
    fl->of = false;
    set_szp(fl, bits, r);
    return r;
}

uint64_t ir_alu_inc(IrFlags *fl, uint8_t bits, uint64_t a) {
    const uint64_t m   = u64_mask(bits);
    const uint64_t sb  = u64_sign_bit(bits);
    a &= m;
    const uint64_t res = (a + 1ULL) & m;
    fl->of = (a == (sb - 1ULL));
    set_szp(fl, bits, res);
    return res;
}

uint64_t ir_alu_dec(IrFlags *fl, uint8_t bits, uint64_t a) {
    const uint64_t m   = u64_mask(bits);
    const uint64_t sb  = u64_sign_bit(bits);
    a &= m;
    const uint64_t res = (a - 1ULL) & m;
    fl->of = (a == sb);
    set_szp(fl, bits, res);
    return res;
}

uint64_t ir_alu_neg(IrFlags *fl, uint8_t bits, uint64_t a) {
    const uint64_t m   = u64_mask(bits);
    const uint64_t sb  = u64_sign_bit(bits);
    a &= m;
    const uint64_t res = (0ULL - a) & m;
    fl->cf = (a != 0ULL);
    fl->of = (a == sb);
    set_szp(fl, bits, res);
    return res;
}

uint64_t ir_imul23(IrFlags *fl, uint8_t bits, uint64_t a, uint64_t b) {
    const uint64_t sa = u64_sign_ext(a, bits);
    const uint64_t sb = u64_sign_ext(b, bits);
    uint64_t hi = 0ULL;
    const uint64_t lo = smul128_pure(sa, sb, &hi);
    const uint64_t m  = u64_mask(bits);
    const uint64_t r  = lo & m;
    bool ovf = false;
    if (bits == 64U) {
        const uint64_t exp_hi = (lo & (1ULL << 63)) ? ~0ULL : 0ULL;
        ovf = (hi != exp_hi);
    } else {
        ovf = (u64_sign_ext(r, bits) != lo);
    }
    fl->cf = ovf;
    fl->of = ovf;
    return r;
}

uint64_t ir_shift_op(IrFlags *fl, uint8_t subop, uint8_t bits, uint64_t val, uint64_t raw_cnt) {
    const uint64_t m    = u64_mask(bits);
    const uint64_t sb   = u64_sign_bit(bits);
    const uint32_t mask = (bits == 64U) ? 63U : 31U;
    const uint32_t cnt  = (uint32_t)(raw_cnt & mask);
    val &= m;
    if (cnt == 0U) {
        return val;
    }

    uint64_t res = val;
    if (subop == 0U) { // ROL
        const uint32_t eff = cnt % bits;
        if (eff != 0U) {
            res = ((val << eff) | (val >> (bits - eff))) & m;
        }
        fl->cf = ((res & 1ULL) != 0ULL);
        if (cnt == 1U) {
            fl->of = ((((res >> (bits - 1U)) & 1ULL) != (fl->cf ? 1ULL : 0ULL)));
        }
        return res;
    }
    if (subop == 1U) { // ROR
        const uint32_t eff = cnt % bits;
        if (eff != 0U) {
            res = ((val >> eff) | (val << (bits - eff))) & m;
        }
        fl->cf = ((res & sb) != 0ULL);
        if (cnt == 1U) {
            fl->of = ((((res >> (bits - 1U)) ^ (res >> (bits - 2U))) & 1ULL) != 0ULL);
        }
        return res;
    }
    if (subop == 2U) { // RCL
        const uint32_t mod_w = (bits == 64U) ? 65U : ((uint32_t)bits + 1U);
        const uint32_t eff   = cnt % mod_w;
        uint64_t cur = val;
        bool c = fl->cf;
        for (uint32_t i = 0U; i < eff; ++i) {
            const bool next_c = ((cur & sb) != 0ULL);
            cur = ((cur << 1) | (c ? 1ULL : 0ULL)) & m;
            c = next_c;
        }
        fl->cf = c;
        if (cnt == 1U) {
            fl->of = ((((cur >> (bits - 1U)) & 1ULL) != (c ? 1ULL : 0ULL)));
        }
        return cur;
    }
    if (subop == 3U) { // RCR
        const uint32_t mod_w = (bits == 64U) ? 65U : ((uint32_t)bits + 1U);
        const uint32_t eff   = cnt % mod_w;
        uint64_t cur = val;
        bool c = fl->cf;
        for (uint32_t i = 0U; i < eff; ++i) {
            const bool next_c = ((cur & 1ULL) != 0ULL);
            cur = (cur >> 1) | (c ? sb : 0ULL);
            c = next_c;
        }
        fl->cf = c;
        if (cnt == 1U) {
            fl->of = ((((cur >> (bits - 1U)) ^ (cur >> (bits - 2U))) & 1ULL) != 0ULL);
        }
        return cur;
    }
    if (subop == 4U || subop == 6U) { // SHL / SAL
        if (cnt >= bits) {
            res = 0ULL;
            fl->cf = (cnt == bits) ? ((val & 1ULL) != 0ULL) : false;
        } else {
            res = (val << cnt) & m;
            fl->cf = (((val >> (bits - cnt)) & 1ULL) != 0ULL);
        }
        if (cnt == 1U) {
            fl->of = ((((res >> (bits - 1U)) & 1ULL) != (fl->cf ? 1ULL : 0ULL)));
        }
        set_szp(fl, bits, res);
        return res;
    }
    if (subop == 5U) { // SHR
        if (cnt >= bits) {
            res = 0ULL;
            fl->cf = (cnt == bits) ? ((val & sb) != 0ULL) : false;
        } else {
            res = (val >> cnt) & m;
            fl->cf = (((val >> (cnt - 1U)) & 1ULL) != 0ULL);
        }
        if (cnt == 1U) {
            fl->of = ((val & sb) != 0ULL);
        }
        set_szp(fl, bits, res);
        return res;
    }
    // SAR (subop == 7)
    const bool neg = ((val & sb) != 0ULL);
    if (cnt >= bits) {
        res = neg ? m : 0ULL;
        fl->cf = neg;
    } else {
        res = (val >> cnt);
        if (neg) {
            res |= ((m << (bits - cnt)) & m);
        }
        res &= m;
        fl->cf = (((val >> (cnt - 1U)) & 1ULL) != 0ULL);
    }
    if (cnt == 1U) {
        fl->of = false;
    }
    set_szp(fl, bits, res);
    return res;
}

uint64_t ir_shld_op(IrFlags *fl, uint8_t bits, uint64_t dst, uint64_t src, uint64_t raw_cnt) {
    const uint64_t m   = u64_mask(bits);
    const uint32_t cnt = (uint32_t)(raw_cnt & ((bits == 64U) ? 63U : 31U));
    dst &= m;
    src &= m;
    if (cnt == 0U) return dst;
    uint64_t res = 0ULL;
    if (cnt < bits) {
        res = ((dst << cnt) | (src >> (bits - cnt))) & m;
        fl->cf = (((dst >> (bits - cnt)) & 1ULL) != 0ULL);
    } else if (cnt == bits) {
        res = src;
        fl->cf = ((dst & 1ULL) != 0ULL);
    } else {
        const uint32_t sub = cnt - bits;
        res = (src << sub) & m;
        fl->cf = (((src >> (bits - sub)) & 1ULL) != 0ULL);
    }
    if (cnt == 1U) {
        fl->of = ((((res >> (bits - 1U)) & 1ULL) != (fl->cf ? 1ULL : 0ULL)));
    }
    set_szp(fl, bits, res);
    return res;
}

uint64_t ir_shrd_op(IrFlags *fl, uint8_t bits, uint64_t dst, uint64_t src, uint64_t raw_cnt) {
    const uint64_t m   = u64_mask(bits);
    const uint32_t cnt = (uint32_t)(raw_cnt & ((bits == 64U) ? 63U : 31U));
    dst &= m;
    src &= m;
    if (cnt == 0U) return dst;
    uint64_t res = 0ULL;
    if (cnt < bits) {
        res = ((dst >> cnt) | (src << (bits - cnt))) & m;
        fl->cf = (((dst >> (cnt - 1U)) & 1ULL) != 0ULL);
    } else if (cnt == bits) {
        res = src;
        fl->cf = ((dst & u64_sign_bit(bits)) != 0ULL);
    } else {
        const uint32_t sub = cnt - bits;
        res = (src >> sub) & m;
        fl->cf = (((src >> (sub - 1U)) & 1ULL) != 0ULL);
    }
    if (cnt == 1U) {
        fl->of = ((((res >> (bits - 1U)) ^ (dst >> (bits - 1U))) & 1ULL) != 0ULL);
    }
    set_szp(fl, bits, res);
    return res;
}

bool ir_eval_cc(const IrFlags *fl, uint8_t cc) {
    switch (cc & 0x0FU) {
        case 0x0U: return fl->of;
        case 0x1U: return !fl->of;
        case 0x2U: return fl->cf;
        case 0x3U: return !fl->cf;
        case 0x4U: return fl->zf;
        case 0x5U: return !fl->zf;
        case 0x6U: return fl->cf || fl->zf;
        case 0x7U: return !fl->cf && !fl->zf;
        case 0x8U: return fl->sf;
        case 0x9U: return !fl->sf;
        case 0xAU: return fl->pf;
        case 0xBU: return !fl->pf;
        case 0xCU: return fl->sf != fl->of;
        case 0xDU: return fl->sf == fl->of;
        case 0xEU: return fl->zf || (fl->sf != fl->of);
        case 0xFU: return !fl->zf && (fl->sf == fl->of);
        default:   return false;
    }
}

uint64_t bswap_u64(uint64_t x) {
    return ((x & 0x00000000000000FFULL) << 56) |
           ((x & 0x000000000000FF00ULL) << 40) |
           ((x & 0x0000000000FF0000ULL) << 24) |
           ((x & 0x00000000FF000000ULL) << 8)  |
           ((x & 0x000000FF00000000ULL) >> 8)  |
           ((x & 0x0000FF0000000000ULL) >> 24) |
           ((x & 0x00FF000000000000ULL) >> 40) |
           ((x & 0xFF00000000000000ULL) >> 56);
}

uint32_t bswap_u32(uint32_t x) {
    return ((x & 0x000000FFU) << 24) |
           ((x & 0x0000FF00U) << 8)  |
           ((x & 0x00FF0000U) >> 8)  |
           ((x & 0xFF000000U) >> 24);
}

uint32_t crc32c_step_u8(uint32_t crc, uint8_t v) {
    crc ^= (uint32_t)v;
    for (int i = 0; i < 8; ++i) {
        crc = (crc & 1U) ? ((crc >> 1) ^ 0x82F63B78U) : (crc >> 1);
    }
    return crc;
}

uint32_t crc32c_update(uint32_t crc, uint64_t val, uint8_t bits) {
    const uint32_t nbytes = bits / 8U;
    for (uint32_t i = 0U; i < nbytes; ++i) {
        crc = crc32c_step_u8(crc, (uint8_t)((val >> (i * 8U)) & 0xFFU));
    }
    return crc;
}

// ============================================================================
// Target Symbol, Section, & Constant Data Discovery
// ============================================================================

bool is_exec_vaddr(uint64_t va) {
    const re_section_t *sec = re_section_for_vaddr(va);
    if (sec) {
        return (sec->sh_flags & kShfExecInstr) != 0ULL;
    }
    for (int i = 0; i < g_target.segment_count; ++i) {
        const re_segment_t &seg = g_target.segments[i];
        if (seg.p_type == kElfPtLoad && va >= seg.vaddr && va < seg.vaddr + seg.memsz) {
            return (seg.p_flags & kElfPfX) != 0U;
        }
    }
    return false;
}

bool is_data_vaddr(uint64_t va, uint64_t *out_region_end) {
    if (!g_target.loaded) return false;
    const re_section_t *sec = re_section_for_vaddr(va);
    if (sec) {
        if ((sec->sh_flags & kShfExecInstr) != 0ULL) {
            return false;
        }
        if (out_region_end) *out_region_end = sec->vaddr + sec->size;
        return true;
    }
    for (int i = 0; i < g_target.segment_count; ++i) {
        const re_segment_t &seg = g_target.segments[i];
        if (seg.p_type == kElfPtLoad && va >= seg.vaddr && va < seg.vaddr + seg.memsz) {
            if ((seg.p_flags & kElfPfX) == 0U) {
                if (out_region_end) *out_region_end = seg.vaddr + seg.memsz;
                return true;
            }
        }
    }
    return false;
}

bool mapped_avail_end(uint64_t va, uint64_t *out_end) {
    const re_section_t *sec = re_section_for_vaddr(va);
    if (sec && va >= sec->vaddr && va < sec->vaddr + sec->size) {
        if (out_end) *out_end = sec->vaddr + sec->size;
        return true;
    }
    for (int i = 0; i < g_target.segment_count; ++i) {
        const re_segment_t &seg = g_target.segments[i];
        if (va >= seg.vaddr && va < seg.vaddr + seg.memsz) {
            if (out_end) *out_end = seg.vaddr + seg.memsz;
            return true;
        }
    }
    if (va >= g_target.base_vaddr && va < g_target.end_vaddr) {
        if (out_end) *out_end = g_target.end_vaddr;
        return true;
    }
    return false;
}

bool find_containing_data_symbol(uint64_t va,
                                 uint64_t *out_sym_va,
                                 uint64_t *out_sym_sz,
                                 char *out_name,
                                 size_t name_cap) {
    for (int i = 0; i < g_target.symbol_count; ++i) {
        const re_symbol_t &s = g_target.symbols[i];
        if (s.size > 0ULL && va >= s.vaddr && va < s.vaddr + s.size) {
            if (out_sym_va) *out_sym_va = s.vaddr;
            if (out_sym_sz) *out_sym_sz = s.size;
            if (out_name) copy_str(out_name, name_cap, s.name);
            return true;
        }
    }
    if (scale_index_is_ready()) {
        const uint32_t cnt = scale_symbol_count();
        for (uint32_t i = 0U; i < cnt; ++i) {
            const scale_sym_entry_t *s = scale_get_symbol(i);
            if (s && s->size > 0ULL && va >= s->vaddr && va < s->vaddr + s->size) {
                if (out_sym_va) *out_sym_va = s->vaddr;
                if (out_sym_sz) *out_sym_sz = s->size;
                if (out_name) copy_str(out_name, name_cap, s->name);
                return true;
            }
        }
    }
    for (int i = 0; i < g_target.symbol_count; ++i) {
        const re_symbol_t &s = g_target.symbols[i];
        if (s.vaddr == va && s.name[0] != '\0') {
            if (out_sym_va) *out_sym_va = s.vaddr;
            if (out_sym_sz) *out_sym_sz = s.size;
            if (out_name) copy_str(out_name, name_cap, s.name);
            return true;
        }
    }
    return false;
}

void record_rodata_candidate(SlicerWorkspace *ws, uint64_t cand_va, uint32_t min_bytes, bool allow_exec_seg) {
    if (!ws || !g_target.loaded || ws->raw_req_count >= 128U) return;
    if (cand_va < g_target.base_vaddr || cand_va >= g_target.end_vaddr) return;

    uint64_t sec_end = 0ULL;
    if (!allow_exec_seg) {
        if (!is_data_vaddr(cand_va, &sec_end)) {
            return;
        }
    } else {
        if (!mapped_avail_end(cand_va, &sec_end)) {
            return;
        }
    }

    uint8_t probe = 0U;
    if (!re_read_vmem(cand_va, &probe, 1U)) {
        return;
    }

    uint64_t start_va = cand_va;
    uint64_t span     = (min_bytes > 0U) ? (uint64_t)min_bytes : 256ULL;
    uint64_t sym_va   = 0ULL;
    uint64_t sym_sz   = 0ULL;
    if (find_containing_data_symbol(cand_va, &sym_va, &sym_sz, nullptr, 0U)) {
        start_va = sym_va;
        if (sym_sz > 0ULL) {
            span = (sym_sz > 4096ULL) ? 4096ULL : sym_sz;
            if (cand_va + min_bytes > start_va + span) {
                span = (cand_va + min_bytes) - start_va;
            }
        } else {
            span = 1024ULL;
        }
    } else {
        if (span < 1024ULL && min_bytes >= 64U) {
            span = 1024ULL;
        }
    }

    uint64_t end_va = start_va + span;
    if (sec_end > start_va && end_va > sec_end) {
        end_va = sec_end;
    }
    if (end_va > start_va + 4096ULL) {
        end_va = start_va + 4096ULL;
    }
    if (end_va <= start_va) {
        return;
    }

    // Merge immediately if overlapping an existing raw request
    for (uint32_t i = 0U; i < ws->raw_req_count; ++i) {
        RawRodataReq &r = ws->raw_reqs[i];
        if (!(end_va < r.start_va || start_va > r.end_va)) {
            if (start_va < r.start_va) r.start_va = start_va;
            if (end_va > r.end_va) r.end_va = end_va;
            if (r.end_va - r.start_va > 4096ULL) {
                r.end_va = r.start_va + 4096ULL;
            }
            return;
        }
    }

    ws->raw_reqs[ws->raw_req_count].start_va = start_va;
    ws->raw_reqs[ws->raw_req_count].end_va   = end_va;
    ws->raw_req_count++;
}

void finalize_rodata_closure(SlicerWorkspace *ws) {
    ws->rodata_count       = 0U;
    ws->rodata_total_bytes = 0U;
    if (ws->raw_req_count == 0U) return;

    // Insertion sort raw requests by start_va
    for (uint32_t i = 1U; i < ws->raw_req_count; ++i) {
        const RawRodataReq key = ws->raw_reqs[i];
        uint32_t j = i;
        while (j > 0U && ws->raw_reqs[j - 1U].start_va > key.start_va) {
            ws->raw_reqs[j] = ws->raw_reqs[j - 1U];
            --j;
        }
        ws->raw_reqs[j] = key;
    }

    // Merge overlapping / adjacent intervals
    uint32_t merged_cnt = 0U;
    for (uint32_t i = 0U; i < ws->raw_req_count; ++i) {
        const RawRodataReq cur = ws->raw_reqs[i];
        if (merged_cnt > 0U &&
            cur.start_va <= ws->raw_reqs[merged_cnt - 1U].end_va &&
            (cur.end_va - ws->raw_reqs[merged_cnt - 1U].start_va) <= 4096ULL) {
            if (cur.end_va > ws->raw_reqs[merged_cnt - 1U].end_va) {
                ws->raw_reqs[merged_cnt - 1U].end_va = cur.end_va;
            }
        } else {
            ws->raw_reqs[merged_cnt++] = cur;
        }
    }

    for (uint32_t i = 0U; i < merged_cnt && ws->rodata_count < kMaxRodataRegions; ++i) {
        const uint64_t sva = ws->raw_reqs[i].start_va;
        uint64_t eva       = ws->raw_reqs[i].end_va;
        if (eva <= sva) continue;

        uint32_t len = (uint32_t)(eva - sva);
        if (ws->rodata_total_bytes + len > kMaxRodataPool) {
            if (ws->rodata_total_bytes >= kMaxRodataPool) break;
            len = kMaxRodataPool - ws->rodata_total_bytes;
        }

        // Read readable prefix from target virtual memory
        uint32_t actual = 0U;
        uint8_t *dst = ws->rodata_pool + ws->rodata_total_bytes;
        while (actual < len) {
            const uint32_t chunk = ((len - actual) > 64U) ? 64U : (len - actual);
            if (re_read_vmem(sva + actual, dst + actual, chunk)) {
                actual += chunk;
            } else if (re_read_vmem(sva + actual, dst + actual, 1U)) {
                actual += 1U;
            } else {
                break;
            }
        }
        if (actual == 0U) continue;

        RodataRegion &reg = ws->rodata[ws->rodata_count++];
        reg.start_va      = sva;
        reg.size          = actual;
        reg.pool_offset   = ws->rodata_total_bytes;
        reg.sym_label[0]  = '\0';

        uint64_t delta = 0ULL;
        if (!re_symbol_at(sva, reg.sym_label, sizeof(reg.sym_label), &delta) || delta != 0ULL) {
            if (!scale_index_is_ready() ||
                !scale_symbol_at_ologn(sva, reg.sym_label, sizeof(reg.sym_label), &delta) ||
                delta != 0ULL) {
                reg.sym_label[0] = '\0';
            }
        }
        ws->rodata_total_bytes += actual;
    }
}

bool resolve_function_target(SlicerWorkspace *ws,
                             const char *sym_or_addr,
                             uint64_t *out_va,
                             char *out_name,
                             size_t name_cap) {
    if (!g_target.loaded || !out_va) return false;

    uint64_t va = 0ULL;
    bool found  = false;

    if (!sym_or_addr || sym_or_addr[0] == '\0' ||
        kstrcmp(sym_or_addr, ".") == 0 || kstrcasecmp(sym_or_addr, "cursor") == 0) {
        va = (g_ui.disasm_cursor != 0ULL) ? g_ui.disasm_cursor : g_target.entry_vaddr;
        found = (va != 0ULL);
    }

    if (!found && sym_or_addr) {
        if (re_find_symbol(sym_or_addr, &va)) {
            found = true;
        }
        if (!found && scale_index_is_ready()) {
            if (scale_find_symbol_o1(sym_or_addr, &va, nullptr)) {
                found = true;
            }
        }
        if (!found) {
            for (int i = 0; i < g_target.symbol_count; ++i) {
                if (kstrcasecmp(g_target.symbols[i].name, sym_or_addr) == 0) {
                    va = g_target.symbols[i].vaddr;
                    found = true;
                    break;
                }
            }
        }
        if (!found) {
            for (int i = 0; i < g_target.function_count; ++i) {
                if (kstrcasecmp(g_target.functions[i].name, sym_or_addr) == 0) {
                    va = g_target.functions[i].start_addr;
                    found = true;
                    break;
                }
            }
        }
        if (!found && scale_index_is_ready()) {
            const uint32_t fcnt = scale_function_count();
            for (uint32_t i = 0U; i < fcnt; ++i) {
                const scale_func_entry_t *fn = scale_get_function(i);
                if (fn && kstrcasecmp(fn->name, sym_or_addr) == 0) {
                    va = fn->start_addr;
                    found = true;
                    break;
                }
            }
        }
        if (!found) {
            const char *endp = nullptr;
            uint64_t parsed = kstrtoull(sym_or_addr, &endp, 0);
            if (endp && endp != sym_or_addr && *endp == '\0') {
                va = parsed;
                found = true;
            } else {
                parsed = kstrtoull(sym_or_addr, &endp, 16);
                if (endp && endp != sym_or_addr && *endp == '\0') {
                    va = parsed;
                    found = true;
                }
            }
        }
    }

    if (!found || !re_read_vmem(va, ws->dec_bytes, 1U)) {
        return false;
    }

    *out_va = va;
    if (out_name && name_cap > 0U) {
        out_name[0] = '\0';
        uint64_t delta = 0ULL;
        if (re_symbol_at(va, ws->sym_buf, sizeof(ws->sym_buf), &delta) && delta == 0ULL) {
            copy_str(out_name, name_cap, ws->sym_buf);
        } else if (scale_index_is_ready() &&
                   scale_symbol_at_ologn(va, ws->sym_buf, sizeof(ws->sym_buf), &delta) &&
                   delta == 0ULL) {
            copy_str(out_name, name_cap, ws->sym_buf);
        } else {
            for (int i = 0; i < g_target.function_count; ++i) {
                if (g_target.functions[i].start_addr == va) {
                    copy_str(out_name, name_cap, g_target.functions[i].name);
                    break;
                }
            }
        }
        if (out_name[0] == '\0') {
            ksnprintf(out_name, name_cap, "sub_0x%08llx", (unsigned long long)va);
        }
    }
    return true;
}

enum CallTargetClass : uint8_t {
    CTC_INTERNAL_HELPER = 0,
    CTC_STACK_CHK_FAIL  = 1,
    CTC_NORETURN_EXIT   = 2,
    CTC_EXTERNAL_STUB   = 3
};

CallTargetClass classify_call_target(SlicerWorkspace *ws, uint64_t target_va) {
    // Check Win64 IAT thunks first
    if (g_target.is_pe64) {
        for (int i = 0; i < g_target.import_count; ++i) {
            if (g_target.imports[i].thunk_vaddr == target_va ||
                g_target.imports[i].iat_vaddr == target_va) {
                if (kstrstr(g_target.imports[i].func_name, "ExitProcess") != nullptr ||
                    kstrstr(g_target.imports[i].func_name, "abort") != nullptr) {
                    return CTC_NORETURN_EXIT;
                }
                return CTC_EXTERNAL_STUB;
            }
        }
    }

    // Check symbol name at target_va
    uint64_t delta = 0ULL;
    ws->sym_buf[0] = '\0';
    if (!re_symbol_at(target_va, ws->sym_buf, sizeof(ws->sym_buf), &delta) || delta != 0ULL) {
        if (scale_index_is_ready()) {
            if (!scale_symbol_at_ologn(target_va, ws->sym_buf, sizeof(ws->sym_buf), &delta) ||
                delta != 0ULL) {
                ws->sym_buf[0] = '\0';
            }
        } else {
            ws->sym_buf[0] = '\0';
        }
    }

    if (ws->sym_buf[0] != '\0') {
        if (kstrstr(ws->sym_buf, "stack_chk_fail") != nullptr) {
            return CTC_STACK_CHK_FAIL;
        }
        if (kstrcmp(ws->sym_buf, "abort") == 0 ||
            kstrcmp(ws->sym_buf, "exit") == 0 ||
            kstrcmp(ws->sym_buf, "_exit") == 0 ||
            kstrcmp(ws->sym_buf, "sys_exit") == 0 ||
            kstrstr(ws->sym_buf, "ExitProcess") != nullptr ||
            kstrstr(ws->sym_buf, "__assert_fail") != nullptr) {
            return CTC_NORETURN_EXIT;
        }
        if (kstrstr(ws->sym_buf, "@plt") != nullptr) {
            return CTC_EXTERNAL_STUB;
        }
    }

    const re_section_t *tsec = re_section_for_vaddr(target_va);
    if (tsec) {
        if (kstrncmp(tsec->name, ".plt", 4U) == 0) {
            return CTC_EXTERNAL_STUB;
        }
        if ((tsec->sh_flags & kShfExecInstr) == 0ULL) {
            return CTC_EXTERNAL_STUB;
        }
    } else if (!is_exec_vaddr(target_va)) {
        return CTC_EXTERNAL_STUB;
    }

    // Inspect raw stub bytes to detect stripped PLT trampolines (jmp [rip+got])
    uint8_t stub[12];
    if (!re_read_vmem(target_va, stub, 6U)) {
        return CTC_EXTERNAL_STUB;
    }
    if (stub[0] == 0xFFU && stub[1] == 0x25U) {
        return CTC_EXTERNAL_STUB;
    }
    if (re_read_vmem(target_va, stub, 11U)) {
        if (stub[0] == 0xF3U && stub[1] == 0x0FU && stub[2] == 0x1EU && stub[3] == 0xFAU) {
            if (stub[4] == 0xFFU && stub[5] == 0x25U) return CTC_EXTERNAL_STUB;
            if (stub[4] == 0xF2U && stub[5] == 0xFFU && stub[6] == 0x25U) return CTC_EXTERNAL_STUB;
        }
    }
    return CTC_INTERNAL_HELPER;
}

// ============================================================================
// Exact Raw x86_64 Instruction Byte Decoder (Integer + Flags + RIP + SSE2)
// ============================================================================

OperandDesc make_gpr_op(uint8_t reg_code, uint8_t bits, bool has_rex) {
    OperandDesc op;
    op.loc   = LOC_GPR;
    op.bits  = bits;
    op.high8 = (!has_rex && bits == 8U && reg_code >= 4U && reg_code <= 7U);
    op.reg   = op.high8 ? (uint8_t)(reg_code - 4U) : (uint8_t)(reg_code & 15U);
    return op;
}

OperandDesc make_xmm_op(uint8_t reg_code) {
    OperandDesc op;
    op.loc   = LOC_XMM;
    op.reg   = (uint8_t)(reg_code & 15U);
    op.bits  = 128U;
    op.high8 = false;
    return op;
}

OperandDesc make_mem_op(uint8_t bits) {
    OperandDesc op;
    op.loc   = LOC_MEM;
    op.reg   = 0U;
    op.bits  = bits;
    op.high8 = false;
    return op;
}

OperandDesc make_imm_op(uint8_t bits) {
    OperandDesc op;
    op.loc   = LOC_IMM;
    op.reg   = 0U;
    op.bits  = bits;
    op.high8 = false;
    return op;
}

uint16_t rd_le16(const uint8_t *b) {
    return (uint16_t)b[0] | ((uint16_t)b[1] << 8);
}

uint32_t rd_le32(const uint8_t *b) {
    return (uint32_t)b[0] | ((uint32_t)b[1] << 8) |
           ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
}

uint64_t rd_le64(const uint8_t *b) {
    return (uint64_t)rd_le32(b) | ((uint64_t)rd_le32(b + 4) << 32);
}

struct ModRmDecode {
    bool        is_reg;
    uint8_t     reg_op;     // ((modrm >> 3) & 7) | (rex_r << 3)
    uint8_t     subop;      // (modrm >> 3) & 7
    uint8_t     rm_reg;     // (modrm & 7) | (rex_b << 3)
    MemOpDesc   mem;
};

bool decode_modrm(const uint8_t *b,
                  uint8_t avail,
                  uint8_t *io_pos,
                  uint8_t rex,
                  bool pfx_67,
                  SegOverride seg,
                  ModRmDecode *out) {
    uint8_t p = *io_pos;
    if (p >= avail) return false;

    const uint8_t modrm  = b[p++];
    const uint8_t mod    = (uint8_t)((modrm >> 6) & 3U);
    const uint8_t reg3   = (uint8_t)((modrm >> 3) & 7U);
    const uint8_t rm_low = (uint8_t)(modrm & 7U);
    const uint8_t rex_r  = (uint8_t)((rex >> 2) & 1U);
    const uint8_t rex_x  = (uint8_t)((rex >> 1) & 1U);
    const uint8_t rex_b  = (uint8_t)(rex & 1U);

    kmemset(out, 0, sizeof(*out));
    out->subop     = reg3;
    out->reg_op    = (uint8_t)(reg3 | (rex_r << 3));
    out->rm_reg    = (uint8_t)(rm_low | (rex_b << 3));
    out->mem.seg   = seg;
    out->mem.addr32= pfx_67;
    out->mem.scale = 1U;

    if (mod == 3U) {
        out->is_reg = true;
        *io_pos = p;
        return true;
    }

    out->is_reg = false;
    if (rm_low == 4U) {
        if (p >= avail) return false;
        const uint8_t sib      = b[p++];
        const uint8_t sc_shift = (uint8_t)((sib >> 6) & 3U);
        const uint8_t idx_low  = (uint8_t)((sib >> 3) & 7U);
        const uint8_t base_low = (uint8_t)(sib & 7U);
        const uint8_t idx_reg  = (uint8_t)(idx_low | (rex_x << 3));
        const uint8_t base_reg = (uint8_t)(base_low | (rex_b << 3));

        out->mem.scale = (uint8_t)(1U << sc_shift);
        if (idx_reg != 4U) {
            out->mem.has_index = true;
            out->mem.index_reg = idx_reg;
        }
        if (mod == 0U && base_low == 5U) {
            if (p + 4U > avail) return false;
            out->mem.has_base = false;
            out->mem.disp     = (int64_t)(int32_t)rd_le32(b + p);
            p += 4U;
        } else {
            out->mem.has_base = true;
            out->mem.base_reg = base_reg;
            if (mod == 1U) {
                if (p + 1U > avail) return false;
                out->mem.disp = (int64_t)(int8_t)b[p++];
            } else if (mod == 2U) {
                if (p + 4U > avail) return false;
                out->mem.disp = (int64_t)(int32_t)rd_le32(b + p);
                p += 4U;
            }
        }
    } else if (mod == 0U && rm_low == 5U) {
        if (p + 4U > avail) return false;
        out->mem.is_rip_rel = true;
        out->mem.disp       = (int64_t)(int32_t)rd_le32(b + p);
        p += 4U;
    } else {
        out->mem.has_base = true;
        out->mem.base_reg = out->rm_reg;
        if (mod == 1U) {
            if (p + 1U > avail) return false;
            out->mem.disp = (int64_t)(int8_t)b[p++];
        } else if (mod == 2U) {
            if (p + 4U > avail) return false;
            out->mem.disp = (int64_t)(int32_t)rd_le32(b + p);
            p += 4U;
        }
    }

    *io_pos = p;
    return true;
}

OperandDesc rm_as_gpr_or_mem(const ModRmDecode &m, uint8_t bits, bool has_rex, SlicedInsn *insn) {
    if (m.is_reg) {
        return make_gpr_op(m.rm_reg, bits, has_rex);
    }
    insn->mem = m.mem;
    return make_mem_op(bits);
}

OperandDesc rm_as_xmm_or_mem(const ModRmDecode &m, uint8_t mem_bits, SlicedInsn *insn) {
    if (m.is_reg) {
        return make_xmm_op(m.rm_reg);
    }
    insn->mem = m.mem;
    return make_mem_op(mem_bits);
}

bool decode_one_x86_64(SlicerWorkspace *ws, uint64_t va, SlicedInsn *out) {
    kmemset(out, 0, sizeof(*out));
    out->va         = va;
    out->helper_idx = -1;

    uint8_t avail = 15U;
    while (avail > 0U && !re_read_vmem(va, ws->dec_bytes, avail)) {
        --avail;
    }
    if (avail == 0U) return false;

    const uint8_t *b = ws->dec_bytes;
    uint8_t p = 0U;

    bool        pfx_66  = false;
    bool        pfx_67  = false;
    bool        pfx_f2  = false;
    bool        pfx_f3  = false;
    bool        has_rex = false;
    uint8_t     rex     = 0U;
    SegOverride seg     = SEG_NONE;

    while (p < avail) {
        const uint8_t c = b[p];
        if (c == 0x66U) { pfx_66 = true; has_rex = false; rex = 0U; ++p; }
        else if (c == 0x67U) { pfx_67 = true; has_rex = false; rex = 0U; ++p; }
        else if (c == 0xF2U) { pfx_f2 = true; pfx_f3 = false; has_rex = false; rex = 0U; ++p; }
        else if (c == 0xF3U) { pfx_f3 = true; pfx_f2 = false; has_rex = false; rex = 0U; ++p; }
        else if (c == 0xF0U) { has_rex = false; rex = 0U; ++p; }
        else if (c == 0x64U) { seg = SEG_FS; has_rex = false; rex = 0U; ++p; }
        else if (c == 0x65U) { seg = SEG_GS; has_rex = false; rex = 0U; ++p; }
        else if (c == 0x2EU || c == 0x3EU || c == 0x26U || c == 0x36U) { has_rex = false; rex = 0U; ++p; }
        else if (c >= 0x40U && c <= 0x4FU) { has_rex = true; rex = c; ++p; }
        else { break; }
    }

    if (p >= avail) return false;

    const bool    rex_w  = ((rex & 0x08U) != 0U);
    const uint8_t rex_b  = (uint8_t)(rex & 0x01U);
    const uint8_t v_bits = rex_w ? 64U : (pfx_66 ? 16U : 32U);
    const uint8_t op     = b[p++];

    ModRmDecode m;
    bool has_mem_operand = false;

    auto read_imm_iz = [&](uint64_t *dst_imm) -> bool {
        if (v_bits == 16U) {
            if (p + 2U > avail) return false;
            *dst_imm = (uint64_t)rd_le16(b + p);
            p += 2U;
            return true;
        }
        if (p + 4U > avail) return false;
        *dst_imm = (uint64_t)(int64_t)(int32_t)rd_le32(b + p);
        p += 4U;
        return true;
    };

    // 1. Standard 8 ALU families: 0x00..0x3D
    if (op <= 0x3DU && ((op & 7U) <= 5U)) {
        const uint8_t alu_idx = (uint8_t)((op >> 3) & 7U);
        const uint8_t form    = (uint8_t)(op & 7U);
        out->kind  = IK_ALU;
        out->subop = alu_idx;
        if (form == 0U || form == 2U) {
            if (!decode_modrm(b, avail, &p, rex, pfx_67, seg, &m)) return false;
            out->op_bits = 8U;
            has_mem_operand = !m.is_reg;
            if (form == 0U) {
                out->dst  = rm_as_gpr_or_mem(m, 8U, has_rex, out);
                out->src1 = out->dst;
                out->src2 = make_gpr_op(m.reg_op, 8U, has_rex);
            } else {
                out->dst  = make_gpr_op(m.reg_op, 8U, has_rex);
                out->src1 = out->dst;
                out->src2 = rm_as_gpr_or_mem(m, 8U, has_rex, out);
            }
        } else if (form == 1U || form == 3U) {
            if (!decode_modrm(b, avail, &p, rex, pfx_67, seg, &m)) return false;
            out->op_bits = v_bits;
            has_mem_operand = !m.is_reg;
            if (form == 1U) {
                out->dst  = rm_as_gpr_or_mem(m, v_bits, has_rex, out);
                out->src1 = out->dst;
                out->src2 = make_gpr_op(m.reg_op, v_bits, has_rex);
            } else {
                out->dst  = make_gpr_op(m.reg_op, v_bits, has_rex);
                out->src1 = out->dst;
                out->src2 = rm_as_gpr_or_mem(m, v_bits, has_rex, out);
            }
        } else if (form == 4U) {
            if (p + 1U > avail) return false;
            out->op_bits = 8U;
            out->dst     = make_gpr_op(0U, 8U, true);
            out->src1    = out->dst;
            out->src2    = make_imm_op(8U);
            out->imm     = (uint64_t)b[p++];
        } else {
            if (!read_imm_iz(&out->imm)) return false;
            out->op_bits = v_bits;
            out->dst     = make_gpr_op(0U, v_bits, true);
            out->src1    = out->dst;
            out->src2    = make_imm_op(v_bits);
        }
    }
    // 2. PUSH / POP reg (0x50..0x5F)
    else if (op >= 0x50U && op <= 0x57U) {
        const uint8_t sbits = (pfx_66 && !rex_w) ? 16U : 64U;
        out->kind    = IK_PUSH;
        out->op_bits = sbits;
        out->src1    = make_gpr_op((uint8_t)((op & 7U) | (rex_b << 3)), sbits, true);
    }
    else if (op >= 0x58U && op <= 0x5FU) {
        const uint8_t sbits = (pfx_66 && !rex_w) ? 16U : 64U;
        out->kind    = IK_POP;
        out->op_bits = sbits;
        out->dst     = make_gpr_op((uint8_t)((op & 7U) | (rex_b << 3)), sbits, true);
    }
    // 3. MOVSXD (0x63)
    else if (op == 0x63U) {
        if (!decode_modrm(b, avail, &p, rex, pfx_67, seg, &m)) return false;
        has_mem_operand = !m.is_reg;
        if (rex_w) {
            out->kind    = IK_MOVSX;
            out->op_bits = 64U;
            out->dst     = make_gpr_op(m.reg_op, 64U, true);
            out->src1    = rm_as_gpr_or_mem(m, 32U, true, out);
        } else {
            out->kind    = IK_MOV;
            out->op_bits = v_bits;
            out->dst     = make_gpr_op(m.reg_op, v_bits, true);
            out->src1    = rm_as_gpr_or_mem(m, v_bits, true, out);
        }
    }
    // 4. PUSH imm (0x68, 0x6A) & 3-op IMUL (0x69, 0x6B)
    else if (op == 0x68U) {
        const uint8_t sbits = (pfx_66 && !rex_w) ? 16U : 64U;
        if (sbits == 16U) {
            if (p + 2U > avail) return false;
            out->imm = (uint64_t)rd_le16(b + p);
            p += 2U;
        } else {
            if (p + 4U > avail) return false;
            out->imm = (uint64_t)(int64_t)(int32_t)rd_le32(b + p);
            p += 4U;
        }
        out->kind    = IK_PUSH;
        out->op_bits = sbits;
        out->src1    = make_imm_op(sbits);
    }
    else if (op == 0x6AU) {
        if (p + 1U > avail) return false;
        const uint8_t sbits = (pfx_66 && !rex_w) ? 16U : 64U;
        out->kind    = IK_PUSH;
        out->op_bits = sbits;
        out->src1    = make_imm_op(sbits);
        out->imm     = (uint64_t)(int64_t)(int8_t)b[p++];
    }
    else if (op == 0x69U || op == 0x6BU) {
        if (!decode_modrm(b, avail, &p, rex, pfx_67, seg, &m)) return false;
        has_mem_operand = !m.is_reg;
        if (op == 0x69U) {
            if (!read_imm_iz(&out->imm)) return false;
        } else {
            if (p + 1U > avail) return false;
            out->imm = (uint64_t)(int64_t)(int8_t)b[p++];
        }
        out->kind    = IK_IMUL23;
        out->op_bits = v_bits;
        out->dst     = make_gpr_op(m.reg_op, v_bits, true);
        out->src1    = rm_as_gpr_or_mem(m, v_bits, true, out);
        out->src2    = make_imm_op(v_bits);
    }
    // 5. Jcc rel8 (0x70..0x7F)
    else if (op >= 0x70U && op <= 0x7FU) {
        if (p + 1U > avail) return false;
        const int8_t rel8 = (int8_t)b[p++];
        out->kind      = IK_JCC;
        out->subop     = (uint8_t)(op & 0x0FU);
        out->target_va = va + (uint64_t)p + (uint64_t)(int64_t)rel8;
    }
    // 6. Group 1 ALU imm (0x80..0x83)
    else if (op >= 0x80U && op <= 0x83U) {
        if (!decode_modrm(b, avail, &p, rex, pfx_67, seg, &m)) return false;
        has_mem_operand = !m.is_reg;
        out->kind  = IK_ALU;
        out->subop = m.subop;
        if (op == 0x80U || op == 0x82U) {
            if (p + 1U > avail) return false;
            out->op_bits = 8U;
            out->dst     = rm_as_gpr_or_mem(m, 8U, has_rex, out);
            out->src1    = out->dst;
            out->src2    = make_imm_op(8U);
            out->imm     = (uint64_t)b[p++];
        } else if (op == 0x81U) {
            if (!read_imm_iz(&out->imm)) return false;
            out->op_bits = v_bits;
            out->dst     = rm_as_gpr_or_mem(m, v_bits, has_rex, out);
            out->src1    = out->dst;
            out->src2    = make_imm_op(v_bits);
        } else {
            if (p + 1U > avail) return false;
            out->op_bits = v_bits;
            out->dst     = rm_as_gpr_or_mem(m, v_bits, has_rex, out);
            out->src1    = out->dst;
            out->src2    = make_imm_op(v_bits);
            out->imm     = (uint64_t)(int64_t)(int8_t)b[p++];
        }
    }
    // 7. TEST & XCHG (0x84..0x87)
    else if (op == 0x84U || op == 0x85U) {
        if (!decode_modrm(b, avail, &p, rex, pfx_67, seg, &m)) return false;
        has_mem_operand = !m.is_reg;
        const uint8_t w = (op == 0x84U) ? 8U : v_bits;
        out->kind    = IK_TEST;
        out->op_bits = w;
        out->src1    = rm_as_gpr_or_mem(m, w, has_rex, out);
        out->src2    = make_gpr_op(m.reg_op, w, has_rex);
    }
    else if (op == 0x86U || op == 0x87U) {
        if (!decode_modrm(b, avail, &p, rex, pfx_67, seg, &m)) return false;
        has_mem_operand = !m.is_reg;
        const uint8_t w = (op == 0x86U) ? 8U : v_bits;
        out->kind    = IK_XCHG;
        out->op_bits = w;
        out->dst     = rm_as_gpr_or_mem(m, w, has_rex, out);
        out->src1    = make_gpr_op(m.reg_op, w, has_rex);
    }
    // 8. MOV & LEA & POP r/m (0x88..0x8F)
    else if (op >= 0x88U && op <= 0x8BU) {
        if (!decode_modrm(b, avail, &p, rex, pfx_67, seg, &m)) return false;
        has_mem_operand = !m.is_reg;
        const uint8_t w = ((op & 1U) == 0U) ? 8U : v_bits;
        out->kind    = IK_MOV;
        out->op_bits = w;
        if ((op & 2U) == 0U) {
            out->dst  = rm_as_gpr_or_mem(m, w, has_rex, out);
            out->src1 = make_gpr_op(m.reg_op, w, has_rex);
        } else {
            out->dst  = make_gpr_op(m.reg_op, w, has_rex);
            out->src1 = rm_as_gpr_or_mem(m, w, has_rex, out);
        }
    }
    else if (op == 0x8DU) {
        if (!decode_modrm(b, avail, &p, rex, pfx_67, seg, &m) || m.is_reg) return false;
        out->kind    = IK_LEA;
        out->op_bits = v_bits;
        out->dst     = make_gpr_op(m.reg_op, v_bits, true);
        out->mem     = m.mem;
    }
    else if (op == 0x8FU) {
        if (!decode_modrm(b, avail, &p, rex, pfx_67, seg, &m) || m.subop != 0U) return false;
        has_mem_operand = !m.is_reg;
        const uint8_t sbits = (pfx_66 && !rex_w) ? 16U : 64U;
        out->kind    = IK_POP;
        out->op_bits = sbits;
        out->dst     = rm_as_gpr_or_mem(m, sbits, true, out);
    }
    // 9. NOP / XCHG rAX (0x90..0x97), CBW/CWDE/CDQE (0x98), CWD/CDQ/CQO (0x99)
    else if (op >= 0x90U && op <= 0x97U) {
        if (op == 0x90U && rex_b == 0U) {
            out->kind = IK_NOP;
        } else {
            out->kind    = IK_XCHG;
            out->op_bits = v_bits;
            out->dst     = make_gpr_op((uint8_t)((op & 7U) | (rex_b << 3)), v_bits, true);
            out->src1    = make_gpr_op(0U, v_bits, true);
        }
    }
    else if (op == 0x98U) {
        out->kind    = IK_CBW_CWDE_CDQE;
        out->op_bits = v_bits;
    }
    else if (op == 0x99U) {
        out->kind    = IK_CWD_CDQ_CQO;
        out->op_bits = v_bits;
    }
    // 10. MOV moffs (0xA0..0xA3), String Ops (0xA4..0xAD), TEST imm (0xA8..0xA9)
    else if (op >= 0xA0U && op <= 0xA3U) {
        const uint8_t addr_bytes = pfx_67 ? 4U : 8U;
        if (p + addr_bytes > avail) return false;
        const uint64_t moffs = (addr_bytes == 4U) ? (uint64_t)rd_le32(b + p) : rd_le64(b + p);
        p += addr_bytes;
        const uint8_t w = ((op & 1U) == 0U) ? 8U : v_bits;
        out->kind        = IK_MOV;
        out->op_bits     = w;
        out->mem.seg     = seg;
        out->mem.disp    = (int64_t)moffs;
        has_mem_operand  = true;
        if (op <= 0xA1U) {
            out->dst  = make_gpr_op(0U, w, true);
            out->src1 = make_mem_op(w);
        } else {
            out->dst  = make_mem_op(w);
            out->src1 = make_gpr_op(0U, w, true);
        }
    }
    else if (op == 0xA4U || op == 0xA5U) {
        out->kind     = IK_STR_MOVS;
        out->op_bits  = (op == 0xA4U) ? 8U : v_bits;
        out->aux_flag = pfx_f3 || pfx_f2;
    }
    else if (op == 0xAAU || op == 0xABU) {
        out->kind     = IK_STR_STOS;
        out->op_bits  = (op == 0xAAU) ? 8U : v_bits;
        out->aux_flag = pfx_f3 || pfx_f2;
    }
    else if (op == 0xACU || op == 0xADU) {
        out->kind     = IK_STR_LODS;
        out->op_bits  = (op == 0xACU) ? 8U : v_bits;
        out->aux_flag = pfx_f3 || pfx_f2;
    }
    else if (op == 0xA8U) {
        if (p + 1U > avail) return false;
        out->kind    = IK_TEST;
        out->op_bits = 8U;
        out->src1    = make_gpr_op(0U, 8U, true);
        out->src2    = make_imm_op(8U);
        out->imm     = (uint64_t)b[p++];
    }
    else if (op == 0xA9U) {
        if (!read_imm_iz(&out->imm)) return false;
        out->kind    = IK_TEST;
        out->op_bits = v_bits;
        out->src1    = make_gpr_op(0U, v_bits, true);
        out->src2    = make_imm_op(v_bits);
    }
    // 11. MOV reg, imm (0xB0..0xBF)
    else if (op >= 0xB0U && op <= 0xB7U) {
        if (p + 1U > avail) return false;
        out->kind    = IK_MOV;
        out->op_bits = 8U;
        out->dst     = make_gpr_op((uint8_t)((op & 7U) | (rex_b << 3)), 8U, has_rex);
        out->src1    = make_imm_op(8U);
        out->imm     = (uint64_t)b[p++];
    }
    else if (op >= 0xB8U && op <= 0xBFU) {
        out->kind    = IK_MOV;
        out->op_bits = v_bits;
        out->dst     = make_gpr_op((uint8_t)((op & 7U) | (rex_b << 3)), v_bits, true);
        out->src1    = make_imm_op(v_bits);
        if (rex_w) {
            if (p + 8U > avail) return false;
            out->imm = rd_le64(b + p);
            p += 8U;
        } else if (v_bits == 16U) {
            if (p + 2U > avail) return false;
            out->imm = (uint64_t)rd_le16(b + p);
            p += 2U;
        } else {
            if (p + 4U > avail) return false;
            out->imm = (uint64_t)rd_le32(b + p);
            p += 4U;
        }
    }
    // 12. Shifts / Rotates (0xC0, 0xC1, 0xD0..0xD3)
    else if (op == 0xC0U || op == 0xC1U || (op >= 0xD0U && op <= 0xD3U)) {
        if (!decode_modrm(b, avail, &p, rex, pfx_67, seg, &m)) return false;
        has_mem_operand = !m.is_reg;
        const uint8_t w = ((op & 1U) == 0U) ? 8U : v_bits;
        out->kind    = IK_SHIFT;
        out->subop   = m.subop;
        out->op_bits = w;
        out->dst     = rm_as_gpr_or_mem(m, w, has_rex, out);
        out->src1    = out->dst;
        if (op == 0xC0U || op == 0xC1U) {
            if (p + 1U > avail) return false;
            out->imm      = (uint64_t)b[p++];
            out->aux_flag = false;
        } else if (op == 0xD0U || op == 0xD1U) {
            out->imm      = 1ULL;
            out->aux_flag = false;
        } else {
            out->imm      = 0ULL;
            out->aux_flag = true; // count in CL
        }
    }
    // 13. RET (0xC2, 0xC3), MOV r/m, imm (0xC6, 0xC7), ENTER/LEAVE (0xC8, 0xC9)
    else if (op == 0xC2U) {
        if (p + 2U > avail) return false;
        out->kind = IK_RET;
        out->imm  = (uint64_t)rd_le16(b + p);
        p += 2U;
    }
    else if (op == 0xC3U) {
        out->kind = IK_RET;
        out->imm  = 0ULL;
    }
    else if (op == 0xC6U || op == 0xC7U) {
        if (!decode_modrm(b, avail, &p, rex, pfx_67, seg, &m)) return false;
        if (m.subop != 0U) return false;
        has_mem_operand = !m.is_reg;
        const uint8_t w = (op == 0xC6U) ? 8U : v_bits;
        out->kind    = IK_MOV;
        out->op_bits = w;
        out->dst     = rm_as_gpr_or_mem(m, w, has_rex, out);
        out->src1    = make_imm_op(w);
        if (op == 0xC6U) {
            if (p + 1U > avail) return false;
            out->imm = (uint64_t)b[p++];
        } else {
            if (!read_imm_iz(&out->imm)) return false;
        }
    }
    else if (op == 0xC8U) {
        if (p + 3U > avail) return false;
        out->kind  = IK_ENTER;
        out->imm   = (uint64_t)rd_le16(b + p);
        out->subop = (uint8_t)(b[p + 2U] & 0x1FU);
        p += 3U;
    }
    else if (op == 0xC9U) {
        out->kind = IK_LEAVE;
    }
    else if (op == 0xCCU) {
        out->kind = IK_TRAP_HALT;
    }
    else if (op == 0xCDU) {
        if (p + 1U > avail) return false;
        ++p;
        out->kind = IK_TRAP_HALT;
    }
    // 14. LOOP / JRCXZ / CALL / JMP (0xE0..0xEB)
    else if (op >= 0xE0U && op <= 0xE3U) {
        if (p + 1U > avail) return false;
        const int8_t rel8 = (int8_t)b[p++];
        out->kind = IK_LOOP;
        if (op == 0xE2U) out->subop = 0U;      // LOOP
        else if (op == 0xE1U) out->subop = 1U; // LOOPE
        else if (op == 0xE0U) out->subop = 2U; // LOOPNE
        else out->subop = 3U;                  // JRCXZ
        out->target_va = va + (uint64_t)p + (uint64_t)(int64_t)rel8;
    }
    else if (op == 0xE8U) {
        if (p + 4U > avail) return false;
        const int32_t rel32 = (int32_t)rd_le32(b + p);
        p += 4U;
        const uint64_t next_ip = va + (uint64_t)p;
        const uint64_t tgt     = next_ip + (uint64_t)(int64_t)rel32;
        out->target_va = tgt;
        if (tgt == next_ip) {
            out->kind = IK_CALL_PIC_NEXT;
            out->imm  = next_ip;
        } else {
            const CallTargetClass ctc = classify_call_target(ws, tgt);
            if (ctc == CTC_STACK_CHK_FAIL) {
                out->kind = IK_TRAP_CHK_FAIL;
            } else if (ctc == CTC_NORETURN_EXIT) {
                out->kind = IK_TRAP_HALT;
            } else if (ctc == CTC_EXTERNAL_STUB) {
                out->kind = IK_CALL_EXT_STUB;
            } else {
                out->kind = IK_CALL_HELPER;
                out->imm  = next_ip;
            }
        }
    }
    else if (op == 0xE9U) {
        if (p + 4U > avail) return false;
        const int32_t rel32 = (int32_t)rd_le32(b + p);
        p += 4U;
        out->kind      = IK_JMP;
        out->target_va = va + (uint64_t)p + (uint64_t)(int64_t)rel32;
    }
    else if (op == 0xEBU) {
        if (p + 1U > avail) return false;
        const int8_t rel8 = (int8_t)b[p++];
        out->kind      = IK_JMP;
        out->target_va = va + (uint64_t)p + (uint64_t)(int64_t)rel8;
    }
    // 15. Flag ops (0xF5, 0xF8, 0xF9, 0xFC, 0xFD)
    else if (op == 0xF8U) { out->kind = IK_FLAG_OP; out->subop = 0U; }
    else if (op == 0xF9U) { out->kind = IK_FLAG_OP; out->subop = 1U; }
    else if (op == 0xF5U) { out->kind = IK_FLAG_OP; out->subop = 2U; }
    else if (op == 0xFCU) { out->kind = IK_FLAG_OP; out->subop = 3U; }
    else if (op == 0xFDU) { out->kind = IK_FLAG_OP; out->subop = 4U; }
    // 16. Group 3 Unary / Mul / Div / Test (0xF6, 0xF7)
    else if (op == 0xF6U || op == 0xF7U) {
        if (!decode_modrm(b, avail, &p, rex, pfx_67, seg, &m)) return false;
        has_mem_operand = !m.is_reg;
        const uint8_t w = (op == 0xF6U) ? 8U : v_bits;
        out->op_bits = w;
        if (m.subop == 0U || m.subop == 1U) {
            out->kind = IK_TEST;
            out->src1 = rm_as_gpr_or_mem(m, w, has_rex, out);
            out->src2 = make_imm_op(w);
            if (op == 0xF6U) {
                if (p + 1U > avail) return false;
                out->imm = (uint64_t)b[p++];
            } else {
                if (!read_imm_iz(&out->imm)) return false;
            }
        } else if (m.subop == 2U) {
            out->kind = IK_NOT;
            out->dst  = rm_as_gpr_or_mem(m, w, has_rex, out);
            out->src1 = out->dst;
        } else if (m.subop == 3U) {
            out->kind = IK_NEG;
            out->dst  = rm_as_gpr_or_mem(m, w, has_rex, out);
            out->src1 = out->dst;
        } else if (m.subop == 4U) {
            out->kind = IK_MUL1;
            out->src1 = rm_as_gpr_or_mem(m, w, has_rex, out);
        } else if (m.subop == 5U) {
            out->kind = IK_IMUL1;
            out->src1 = rm_as_gpr_or_mem(m, w, has_rex, out);
        } else if (m.subop == 6U) {
            out->kind = IK_DIV1;
            out->src1 = rm_as_gpr_or_mem(m, w, has_rex, out);
        } else {
            out->kind = IK_IDIV1;
            out->src1 = rm_as_gpr_or_mem(m, w, has_rex, out);
        }
    }
    // 17. Group 4/5 INC / DEC / CALL / JMP / PUSH (0xFE, 0xFF)
    else if (op == 0xFEU) {
        if (!decode_modrm(b, avail, &p, rex, pfx_67, seg, &m)) return false;
        if (m.subop > 1U) return false;
        has_mem_operand = !m.is_reg;
        out->kind    = (m.subop == 0U) ? IK_INC : IK_DEC;
        out->op_bits = 8U;
        out->dst     = rm_as_gpr_or_mem(m, 8U, has_rex, out);
        out->src1    = out->dst;
    }
    else if (op == 0xFFU) {
        if (!decode_modrm(b, avail, &p, rex, pfx_67, seg, &m)) return false;
        has_mem_operand = !m.is_reg;
        if (m.subop == 0U || m.subop == 1U) {
            out->kind    = (m.subop == 0U) ? IK_INC : IK_DEC;
            out->op_bits = v_bits;
            out->dst     = rm_as_gpr_or_mem(m, v_bits, has_rex, out);
            out->src1    = out->dst;
        } else if (m.subop == 2U) {
            out->kind = IK_CALL_EXT_STUB;
            if (!m.is_reg) out->mem = m.mem;
            has_mem_operand = false; // IAT/GOT pointer slot, not .rodata data slice
        } else if (m.subop == 4U) {
            out->kind    = IK_JMP_IND;
            out->op_bits = 64U;
            out->src1    = rm_as_gpr_or_mem(m, 64U, true, out);
        } else if (m.subop == 6U) {
            const uint8_t sbits = (pfx_66 && !rex_w) ? 16U : 64U;
            out->kind    = IK_PUSH;
            out->op_bits = sbits;
            out->src1    = rm_as_gpr_or_mem(m, sbits, true, out);
        } else {
            return false;
        }
    }
    // 18. Two-Byte & Three-Byte Escape (0x0F ...)
    else if (op == 0x0FU) {
        if (p >= avail) return false;
        const uint8_t op2 = b[p++];

        if (op2 == 0x05U || op2 == 0x0BU || op2 == 0x34U) {
            out->kind = IK_TRAP_HALT;
        }
        else if (op2 == 0x18U || op2 == 0x1EU || op2 == 0x1FU || op2 == 0x0DU) {
            // Prefetch / endbr64 / multi-byte NOP
            if (!decode_modrm(b, avail, &p, rex, pfx_67, seg, &m)) return false;
            out->kind = IK_NOP;
        }
        else if (op2 == 0x31U) {
            out->kind = IK_RDTSC;
        }
        // SSE moves: 0F 10, 0F 11, 0F 12, 0F 13, 0F 16, 0F 17, 0F 28, 0F 29
        else if (op2 == 0x10U || op2 == 0x11U) {
            if (!decode_modrm(b, avail, &p, rex, pfx_67, seg, &m)) return false;
            has_mem_operand = !m.is_reg;
            if (pfx_f3) {
                out->kind    = IK_SSE_MOVSS;
                out->op_bits = 32U;
                if (op2 == 0x10U) {
                    out->dst  = make_xmm_op(m.reg_op);
                    out->src1 = rm_as_xmm_or_mem(m, 32U, out);
                } else {
                    out->dst  = rm_as_xmm_or_mem(m, 32U, out);
                    out->src1 = make_xmm_op(m.reg_op);
                }
            } else if (pfx_f2) {
                out->kind    = IK_SSE_MOVSD;
                out->op_bits = 64U;
                if (op2 == 0x10U) {
                    out->dst  = make_xmm_op(m.reg_op);
                    out->src1 = rm_as_xmm_or_mem(m, 64U, out);
                } else {
                    out->dst  = rm_as_xmm_or_mem(m, 64U, out);
                    out->src1 = make_xmm_op(m.reg_op);
                }
            } else {
                out->kind    = IK_SSE_MOV128;
                out->op_bits = 128U;
                if (op2 == 0x10U) {
                    out->dst  = make_xmm_op(m.reg_op);
                    out->src1 = rm_as_xmm_or_mem(m, 128U, out);
                } else {
                    out->dst  = rm_as_xmm_or_mem(m, 128U, out);
                    out->src1 = make_xmm_op(m.reg_op);
                }
            }
        }
        else if (op2 == 0x12U || op2 == 0x13U) {
            if (!decode_modrm(b, avail, &p, rex, pfx_67, seg, &m)) return false;
            has_mem_operand = !m.is_reg;
            out->kind    = IK_SSE_MOVL;
            out->op_bits = 64U;
            if (op2 == 0x12U) {
                out->subop = pfx_f2 ? 2U : 0U;
                out->dst   = make_xmm_op(m.reg_op);
                out->src1  = rm_as_xmm_or_mem(m, 64U, out);
            } else {
                if (m.is_reg) return false;
                out->subop = 1U;
                out->dst   = rm_as_xmm_or_mem(m, 64U, out);
                out->src1  = make_xmm_op(m.reg_op);
            }
        }
        else if (op2 == 0x16U || op2 == 0x17U) {
            if (!decode_modrm(b, avail, &p, rex, pfx_67, seg, &m)) return false;
            has_mem_operand = !m.is_reg;
            out->kind    = IK_SSE_MOVH;
            out->op_bits = 64U;
            if (op2 == 0x16U) {
                out->subop = 0U;
                out->dst   = make_xmm_op(m.reg_op);
                out->src1  = rm_as_xmm_or_mem(m, 64U, out);
            } else {
                if (m.is_reg) return false;
                out->subop = 1U;
                out->dst   = rm_as_xmm_or_mem(m, 64U, out);
                out->src1  = make_xmm_op(m.reg_op);
            }
        }
        else if (op2 == 0x28U || op2 == 0x29U || op2 == 0x6FU || op2 == 0x7FU) {
            if (!decode_modrm(b, avail, &p, rex, pfx_67, seg, &m)) return false;
            has_mem_operand = !m.is_reg;
            out->kind    = IK_SSE_MOV128;
            out->op_bits = 128U;
            if (op2 == 0x28U || op2 == 0x6FU) {
                out->dst  = make_xmm_op(m.reg_op);
                out->src1 = rm_as_xmm_or_mem(m, 128U, out);
            } else {
                out->dst  = rm_as_xmm_or_mem(m, 128U, out);
                out->src1 = make_xmm_op(m.reg_op);
            }
        }
        // CMOVcc (0F 40..4F)
        else if (op2 >= 0x40U && op2 <= 0x4FU) {
            if (!decode_modrm(b, avail, &p, rex, pfx_67, seg, &m)) return false;
            has_mem_operand = !m.is_reg;
            out->kind    = IK_CMOVCC;
            out->subop   = (uint8_t)(op2 & 0x0FU);
            out->op_bits = v_bits;
            out->dst     = make_gpr_op(m.reg_op, v_bits, true);
            out->src1    = rm_as_gpr_or_mem(m, v_bits, true, out);
        }
        // ANDPS/ANDNPS/ORPS/XORPS (0F 54..57)
        else if (op2 >= 0x54U && op2 <= 0x57U) {
            if (!decode_modrm(b, avail, &p, rex, pfx_67, seg, &m)) return false;
            has_mem_operand = !m.is_reg;
            out->kind    = IK_SSE_LOGIC;
            out->op_bits = 128U;
            if (op2 == 0x57U) out->subop = 0U;      // XOR
            else if (op2 == 0x56U) out->subop = 1U; // OR
            else if (op2 == 0x54U) out->subop = 2U; // AND
            else out->subop = 3U;                   // ANDN
            out->dst  = make_xmm_op(m.reg_op);
            out->src1 = rm_as_xmm_or_mem(m, 128U, out);
        }
        // PUNPCK* & PCMPGT* & PCMPEQ* & MOVD/MOVQ & PSHUF* & PSLL/PSRL/PSRA imm
        else if ((op2 >= 0x60U && op2 <= 0x62U) || (op2 >= 0x68U && op2 <= 0x6AU) ||
                 op2 == 0x6CU || op2 == 0x6DU) {
            if (!decode_modrm(b, avail, &p, rex, pfx_67, seg, &m)) return false;
            has_mem_operand = !m.is_reg;
            out->kind    = IK_SSE_PUNPCK;
            out->op_bits = 128U;
            if (op2 == 0x60U) out->subop = 0U;
            else if (op2 == 0x61U) out->subop = 1U;
            else if (op2 == 0x62U) out->subop = 2U;
            else if (op2 == 0x6CU) out->subop = 3U;
            else if (op2 == 0x68U) out->subop = 4U;
            else if (op2 == 0x69U) out->subop = 5U;
            else if (op2 == 0x6AU) out->subop = 6U;
            else out->subop = 7U;
            out->dst  = make_xmm_op(m.reg_op);
            out->src1 = rm_as_xmm_or_mem(m, 128U, out);
        }
        else if (op2 >= 0x64U && op2 <= 0x66U) {
            if (!decode_modrm(b, avail, &p, rex, pfx_67, seg, &m)) return false;
            has_mem_operand = !m.is_reg;
            out->kind    = IK_SSE_PCMP;
            out->subop   = (uint8_t)(3U + (op2 - 0x64U)); // PCMPGTB/W/D
            out->op_bits = 128U;
            out->dst     = make_xmm_op(m.reg_op);
            out->src1    = rm_as_xmm_or_mem(m, 128U, out);
        }
        else if (op2 >= 0x74U && op2 <= 0x76U) {
            if (!decode_modrm(b, avail, &p, rex, pfx_67, seg, &m)) return false;
            has_mem_operand = !m.is_reg;
            out->kind    = IK_SSE_PCMP;
            out->subop   = (uint8_t)(op2 - 0x74U); // PCMPEQB/W/D
            out->op_bits = 128U;
            out->dst     = make_xmm_op(m.reg_op);
            out->src1    = rm_as_xmm_or_mem(m, 128U, out);
        }
        else if (op2 == 0x6EU) {
            if (!decode_modrm(b, avail, &p, rex, pfx_67, seg, &m)) return false;
            has_mem_operand = !m.is_reg;
            const uint8_t w = rex_w ? 64U : 32U;
            out->kind    = IK_SSE_MOV_GPR2X;
            out->op_bits = w;
            out->dst     = make_xmm_op(m.reg_op);
            out->src1    = rm_as_gpr_or_mem(m, w, true, out);
        }
        else if (op2 == 0x7EU) {
            if (!decode_modrm(b, avail, &p, rex, pfx_67, seg, &m)) return false;
            has_mem_operand = !m.is_reg;
            if (pfx_f3) {
                out->kind    = IK_SSE_MOVQ_LOAD;
                out->op_bits = 64U;
                out->dst     = make_xmm_op(m.reg_op);
                out->src1    = rm_as_xmm_or_mem(m, 64U, out);
            } else {
                const uint8_t w = rex_w ? 64U : 32U;
                out->kind    = IK_SSE_MOV_X2GPR;
                out->op_bits = w;
                out->dst     = rm_as_gpr_or_mem(m, w, true, out);
                out->src1    = make_xmm_op(m.reg_op);
            }
        }
        else if (op2 == 0xD6U) {
            if (!decode_modrm(b, avail, &p, rex, pfx_67, seg, &m)) return false;
            has_mem_operand = !m.is_reg;
            out->kind    = IK_SSE_MOVQ_STORE;
            out->op_bits = 64U;
            out->dst     = rm_as_xmm_or_mem(m, 64U, out);
            out->src1    = make_xmm_op(m.reg_op);
        }
        else if (op2 == 0x70U || op2 == 0xC6U) {
            if (!decode_modrm(b, avail, &p, rex, pfx_67, seg, &m)) return false;
            if (p + 1U > avail) return false;
            has_mem_operand = !m.is_reg;
            out->kind    = IK_SSE_PSHUF;
            out->op_bits = 128U;
            if (op2 == 0x70U) {
                out->subop = pfx_f3 ? 1U : (pfx_f2 ? 2U : 0U);
            } else {
                out->subop = pfx_66 ? 4U : 3U;
            }
            out->dst  = make_xmm_op(m.reg_op);
            out->src1 = rm_as_xmm_or_mem(m, 128U, out);
            out->imm  = (uint64_t)b[p++];
        }
        else if (op2 == 0x71U || op2 == 0x72U || op2 == 0x73U) {
            if (!decode_modrm(b, avail, &p, rex, pfx_67, seg, &m) || !m.is_reg) return false;
            if (p + 1U > avail) return false;
            out->kind    = IK_SSE_PSHIFT_IMM;
            out->subop   = m.subop;
            out->op_bits = (op2 == 0x71U) ? 16U : ((op2 == 0x72U) ? 32U : 64U);
            out->dst     = make_xmm_op(m.rm_reg);
            out->src1    = out->dst;
            out->imm     = (uint64_t)b[p++];
        }
        // Jcc rel32 (0F 80..8F)
        else if (op2 >= 0x80U && op2 <= 0x8FU) {
            if (p + 4U > avail) return false;
            const int32_t rel32 = (int32_t)rd_le32(b + p);
            p += 4U;
            out->kind      = IK_JCC;
            out->subop     = (uint8_t)(op2 & 0x0FU);
            out->target_va = va + (uint64_t)p + (uint64_t)(int64_t)rel32;
        }
        // SETcc (0F 90..9F)
        else if (op2 >= 0x90U && op2 <= 0x9FU) {
            if (!decode_modrm(b, avail, &p, rex, pfx_67, seg, &m)) return false;
            has_mem_operand = !m.is_reg;
            out->kind    = IK_SETCC;
            out->subop   = (uint8_t)(op2 & 0x0FU);
            out->op_bits = 8U;
            out->dst     = rm_as_gpr_or_mem(m, 8U, has_rex, out);
        }
        // BT / BTS / BTR / BTC / SHLD / SHRD / IMUL
        else if (op2 == 0xA3U || op2 == 0xABU || op2 == 0xB3U || op2 == 0xBBU) {
            if (!decode_modrm(b, avail, &p, rex, pfx_67, seg, &m)) return false;
            has_mem_operand = !m.is_reg;
            out->kind    = IK_BTX;
            out->subop   = (op2 == 0xA3U) ? 0U : ((op2 == 0xABU) ? 1U : ((op2 == 0xB3U) ? 2U : 3U));
            out->op_bits = v_bits;
            out->dst     = rm_as_gpr_or_mem(m, v_bits, true, out);
            out->src1    = out->dst;
            out->src2    = make_gpr_op(m.reg_op, v_bits, true);
        }
        else if (op2 == 0xBAU) {
            if (!decode_modrm(b, avail, &p, rex, pfx_67, seg, &m) || m.subop < 4U) return false;
            if (p + 1U > avail) return false;
            has_mem_operand = !m.is_reg;
            out->kind    = IK_BTX;
            out->subop   = (uint8_t)(m.subop - 4U);
            out->op_bits = v_bits;
            out->dst     = rm_as_gpr_or_mem(m, v_bits, true, out);
            out->src1    = out->dst;
            out->src2    = make_imm_op(8U);
            out->imm     = (uint64_t)b[p++];
        }
        else if (op2 == 0xA4U || op2 == 0xA5U || op2 == 0xACU || op2 == 0xADU) {
            if (!decode_modrm(b, avail, &p, rex, pfx_67, seg, &m)) return false;
            has_mem_operand = !m.is_reg;
            out->kind     = (op2 == 0xA4U || op2 == 0xA5U) ? IK_SHLD : IK_SHRD;
            out->op_bits  = v_bits;
            out->dst      = rm_as_gpr_or_mem(m, v_bits, true, out);
            out->src1     = out->dst;
            out->src2     = make_gpr_op(m.reg_op, v_bits, true);
            out->aux_flag = (op2 == 0xA5U || op2 == 0xADU);
            if (!out->aux_flag) {
                if (p + 1U > avail) return false;
                out->imm = (uint64_t)b[p++];
            }
        }
        else if (op2 == 0xAFU) {
            if (!decode_modrm(b, avail, &p, rex, pfx_67, seg, &m)) return false;
            has_mem_operand = !m.is_reg;
            out->kind    = IK_IMUL23;
            out->op_bits = v_bits;
            out->dst     = make_gpr_op(m.reg_op, v_bits, true);
            out->src1    = out->dst;
            out->src2    = rm_as_gpr_or_mem(m, v_bits, true, out);
        }
        else if (op2 == 0xB0U || op2 == 0xB1U) {
            if (!decode_modrm(b, avail, &p, rex, pfx_67, seg, &m)) return false;
            has_mem_operand = !m.is_reg;
            const uint8_t w = (op2 == 0xB0U) ? 8U : v_bits;
            out->kind    = IK_CMPXCHG;
            out->op_bits = w;
            out->dst     = rm_as_gpr_or_mem(m, w, has_rex, out);
            out->src1    = make_gpr_op(m.reg_op, w, has_rex);
        }
        else if (op2 == 0xB6U || op2 == 0xB7U) {
            if (!decode_modrm(b, avail, &p, rex, pfx_67, seg, &m)) return false;
            has_mem_operand = !m.is_reg;
            const uint8_t sw = (op2 == 0xB6U) ? 8U : 16U;
            out->kind    = IK_MOVZX;
            out->op_bits = v_bits;
            out->dst     = make_gpr_op(m.reg_op, v_bits, true);
            out->src1    = rm_as_gpr_or_mem(m, sw, has_rex, out);
        }
        else if (op2 == 0xBEU || op2 == 0xBFU) {
            if (!decode_modrm(b, avail, &p, rex, pfx_67, seg, &m)) return false;
            has_mem_operand = !m.is_reg;
            const uint8_t sw = (op2 == 0xBEU) ? 8U : 16U;
            out->kind    = IK_MOVSX;
            out->op_bits = v_bits;
            out->dst     = make_gpr_op(m.reg_op, v_bits, true);
            out->src1    = rm_as_gpr_or_mem(m, sw, has_rex, out);
        }
        else if (op2 == 0xB8U && pfx_f3) {
            if (!decode_modrm(b, avail, &p, rex, pfx_67, seg, &m)) return false;
            has_mem_operand = !m.is_reg;
            out->kind    = IK_POPCNT;
            out->op_bits = v_bits;
            out->dst     = make_gpr_op(m.reg_op, v_bits, true);
            out->src1    = rm_as_gpr_or_mem(m, v_bits, true, out);
        }
        else if (op2 == 0xBCU || op2 == 0xBDU) {
            if (!decode_modrm(b, avail, &p, rex, pfx_67, seg, &m)) return false;
            has_mem_operand = !m.is_reg;
            out->kind     = (op2 == 0xBCU) ? IK_BSF_TZCNT : IK_BSR_LZCNT;
            out->aux_flag = pfx_f3;
            out->op_bits  = v_bits;
            out->dst      = make_gpr_op(m.reg_op, v_bits, true);
            out->src1     = rm_as_gpr_or_mem(m, v_bits, true, out);
        }
        else if (op2 == 0xC0U || op2 == 0xC1U) {
            if (!decode_modrm(b, avail, &p, rex, pfx_67, seg, &m)) return false;
            has_mem_operand = !m.is_reg;
            const uint8_t w = (op2 == 0xC0U) ? 8U : v_bits;
            out->kind    = IK_XADD;
            out->op_bits = w;
            out->dst     = rm_as_gpr_or_mem(m, w, has_rex, out);
            out->src1    = make_gpr_op(m.reg_op, w, has_rex);
        }
        else if (op2 == 0xC4U) {
            if (!decode_modrm(b, avail, &p, rex, pfx_67, seg, &m)) return false;
            if (p + 1U > avail) return false;
            has_mem_operand = !m.is_reg;
            out->kind    = IK_SSE_PINSR;
            out->op_bits = 16U;
            out->dst     = make_xmm_op(m.reg_op);
            out->src1    = m.is_reg ? make_gpr_op(m.rm_reg, 32U, true) : rm_as_gpr_or_mem(m, 16U, true, out);
            out->imm     = (uint64_t)b[p++];
        }
        else if (op2 == 0xC5U) {
            if (!decode_modrm(b, avail, &p, rex, pfx_67, seg, &m) || !m.is_reg) return false;
            if (p + 1U > avail) return false;
            out->kind    = IK_SSE_PEXTR;
            out->op_bits = 16U;
            out->dst     = make_gpr_op(m.reg_op, 32U, true);
            out->src1    = make_xmm_op(m.rm_reg);
            out->imm     = (uint64_t)b[p++];
        }
        else if (op2 >= 0xC8U && op2 <= 0xCFU) {
            const uint8_t bw = rex_w ? 64U : 32U;
            out->kind    = IK_BSWAP;
            out->op_bits = bw;
            out->dst     = make_gpr_op((uint8_t)((op2 & 7U) | (rex_b << 3)), bw, true);
            out->src1    = out->dst;
        }
        // SSE2 Integer Packed Logic, Shifts, Add, Sub, Mul, Mask (0F D1..FF)
        else if (op2 == 0xDBU || op2 == 0xDFU || op2 == 0xEBU || op2 == 0xEFU) {
            if (!decode_modrm(b, avail, &p, rex, pfx_67, seg, &m)) return false;
            has_mem_operand = !m.is_reg;
            out->kind    = IK_SSE_LOGIC;
            out->op_bits = 128U;
            if (op2 == 0xEFU) out->subop = 0U;      // PXOR
            else if (op2 == 0xEBU) out->subop = 1U; // POR
            else if (op2 == 0xDBU) out->subop = 2U; // PAND
            else out->subop = 3U;                   // PANDN
            out->dst  = make_xmm_op(m.reg_op);
            out->src1 = rm_as_xmm_or_mem(m, 128U, out);
        }
        else if (op2 == 0xFCU || op2 == 0xFDU || op2 == 0xFEU || op2 == 0xD4U ||
                 op2 == 0xDCU || op2 == 0xDDU) {
            if (!decode_modrm(b, avail, &p, rex, pfx_67, seg, &m)) return false;
            has_mem_operand = !m.is_reg;
            out->kind    = IK_SSE_PADD;
            out->op_bits = 128U;
            if (op2 == 0xFCU) out->subop = 0U;
            else if (op2 == 0xFDU) out->subop = 1U;
            else if (op2 == 0xFEU) out->subop = 2U;
            else if (op2 == 0xD4U) out->subop = 3U;
            else if (op2 == 0xDCU) out->subop = 4U;
            else out->subop = 5U;
            out->dst  = make_xmm_op(m.reg_op);
            out->src1 = rm_as_xmm_or_mem(m, 128U, out);
        }
        else if (op2 == 0xF8U || op2 == 0xF9U || op2 == 0xFAU || op2 == 0xFBU ||
                 op2 == 0xD8U || op2 == 0xD9U) {
            if (!decode_modrm(b, avail, &p, rex, pfx_67, seg, &m)) return false;
            has_mem_operand = !m.is_reg;
            out->kind    = IK_SSE_PSUB;
            out->op_bits = 128U;
            if (op2 == 0xF8U) out->subop = 0U;
            else if (op2 == 0xF9U) out->subop = 1U;
            else if (op2 == 0xFAU) out->subop = 2U;
            else if (op2 == 0xFBU) out->subop = 3U;
            else if (op2 == 0xD8U) out->subop = 4U;
            else out->subop = 5U;
            out->dst  = make_xmm_op(m.reg_op);
            out->src1 = rm_as_xmm_or_mem(m, 128U, out);
        }
        else if (op2 == 0xD5U || op2 == 0xF4U) {
            if (!decode_modrm(b, avail, &p, rex, pfx_67, seg, &m)) return false;
            has_mem_operand = !m.is_reg;
            out->kind    = IK_SSE_PMUL;
            out->subop   = (op2 == 0xD5U) ? 0U : 1U;
            out->op_bits = 128U;
            out->dst     = make_xmm_op(m.reg_op);
            out->src1    = rm_as_xmm_or_mem(m, 128U, out);
        }
        else if (op2 == 0xDAU || op2 == 0xDEU || op2 == 0xEAU || op2 == 0xEEU ||
                 op2 == 0xE0U || op2 == 0xE3U || op2 == 0xF6U) {
            if (!decode_modrm(b, avail, &p, rex, pfx_67, seg, &m)) return false;
            has_mem_operand = !m.is_reg;
            out->kind    = IK_SSE_PMINMAX;
            out->op_bits = 128U;
            if (op2 == 0xDAU) out->subop = 0U;
            else if (op2 == 0xDEU) out->subop = 1U;
            else if (op2 == 0xEAU) out->subop = 2U;
            else if (op2 == 0xEEU) out->subop = 3U;
            else if (op2 == 0xE0U) out->subop = 4U;
            else if (op2 == 0xE3U) out->subop = 5U;
            else out->subop = 6U;
            out->dst  = make_xmm_op(m.reg_op);
            out->src1 = rm_as_xmm_or_mem(m, 128U, out);
        }
        else if (op2 == 0xD1U || op2 == 0xD2U || op2 == 0xD3U ||
                 op2 == 0xE1U || op2 == 0xE2U ||
                 op2 == 0xF1U || op2 == 0xF2U || op2 == 0xF3U) {
            if (!decode_modrm(b, avail, &p, rex, pfx_67, seg, &m)) return false;
            has_mem_operand = !m.is_reg;
            out->kind = IK_SSE_PSHIFT_XMM;
            if (op2 <= 0xD3U) {
                out->subop   = 2U;
                out->op_bits = (op2 == 0xD1U) ? 16U : ((op2 == 0xD2U) ? 32U : 64U);
            } else if (op2 <= 0xE2U) {
                out->subop   = 4U;
                out->op_bits = (op2 == 0xE1U) ? 16U : 32U;
            } else {
                out->subop   = 6U;
                out->op_bits = (op2 == 0xF1U) ? 16U : ((op2 == 0xF2U) ? 32U : 64U);
            }
            out->dst  = make_xmm_op(m.reg_op);
            out->src1 = rm_as_xmm_or_mem(m, 128U, out);
        }
        else if (op2 == 0xD7U) {
            if (!decode_modrm(b, avail, &p, rex, pfx_67, seg, &m) || !m.is_reg) return false;
            out->kind    = IK_SSE_PMOVMSKB;
            out->op_bits = 32U;
            out->dst     = make_gpr_op(m.reg_op, 32U, true);
            out->src1    = make_xmm_op(m.rm_reg);
        }
        // 3-Byte 0F 38 xx
        else if (op2 == 0x38U) {
            if (p >= avail) return false;
            const uint8_t op3 = b[p++];
            if (op3 == 0x00U) {
                if (!decode_modrm(b, avail, &p, rex, pfx_67, seg, &m)) return false;
                has_mem_operand = !m.is_reg;
                out->kind    = IK_SSE_PSHUFB;
                out->op_bits = 128U;
                out->dst     = make_xmm_op(m.reg_op);
                out->src1    = rm_as_xmm_or_mem(m, 128U, out);
            } else if (op3 == 0x17U) {
                if (!decode_modrm(b, avail, &p, rex, pfx_67, seg, &m)) return false;
                has_mem_operand = !m.is_reg;
                out->kind    = IK_SSE_PTEST;
                out->op_bits = 128U;
                out->src1    = make_xmm_op(m.reg_op);
                out->src2    = rm_as_xmm_or_mem(m, 128U, out);
            } else if (op3 == 0x40U) {
                if (!decode_modrm(b, avail, &p, rex, pfx_67, seg, &m)) return false;
                has_mem_operand = !m.is_reg;
                out->kind    = IK_SSE_PMUL;
                out->subop   = 2U;
                out->op_bits = 128U;
                out->dst     = make_xmm_op(m.reg_op);
                out->src1    = rm_as_xmm_or_mem(m, 128U, out);
            } else if ((op3 == 0xF0U || op3 == 0xF1U) && pfx_f2) {
                if (!decode_modrm(b, avail, &p, rex, pfx_67, seg, &m)) return false;
                has_mem_operand = !m.is_reg;
                const uint8_t sw = (op3 == 0xF0U) ? 8U : v_bits;
                out->kind    = IK_CRC32;
                out->op_bits = sw;
                out->dst     = make_gpr_op(m.reg_op, 32U, true);
                out->src1    = rm_as_gpr_or_mem(m, sw, has_rex, out);
            } else {
                return false;
            }
        }
        // 3-Byte 0F 3A xx
        else if (op2 == 0x3AU) {
            if (p >= avail) return false;
            const uint8_t op3 = b[p++];
            if (op3 == 0x0FU) {
                if (!decode_modrm(b, avail, &p, rex, pfx_67, seg, &m)) return false;
                if (p + 1U > avail) return false;
                has_mem_operand = !m.is_reg;
                out->kind    = IK_SSE_PALIGNR;
                out->op_bits = 128U;
                out->dst     = make_xmm_op(m.reg_op);
                out->src1    = rm_as_xmm_or_mem(m, 128U, out);
                out->imm     = (uint64_t)b[p++];
            } else if (op3 >= 0x14U && op3 <= 0x16U) {
                if (!decode_modrm(b, avail, &p, rex, pfx_67, seg, &m)) return false;
                if (p + 1U > avail) return false;
                has_mem_operand = !m.is_reg;
                const uint8_t ew = (op3 == 0x14U) ? 8U : ((op3 == 0x15U) ? 16U : (rex_w ? 64U : 32U));
                out->kind    = IK_SSE_PEXTR;
                out->op_bits = ew;
                out->dst     = m.is_reg ? make_gpr_op(m.rm_reg, (ew == 64U) ? 64U : 32U, true)
                                        : rm_as_gpr_or_mem(m, ew, has_rex, out);
                out->src1    = make_xmm_op(m.reg_op);
                out->imm     = (uint64_t)b[p++];
            } else if (op3 == 0x20U || op3 == 0x22U) {
                if (!decode_modrm(b, avail, &p, rex, pfx_67, seg, &m)) return false;
                if (p + 1U > avail) return false;
                has_mem_operand = !m.is_reg;
                const uint8_t ew = (op3 == 0x20U) ? 8U : (rex_w ? 64U : 32U);
                out->kind    = IK_SSE_PINSR;
                out->op_bits = ew;
                out->dst     = make_xmm_op(m.reg_op);
                out->src1    = m.is_reg ? make_gpr_op(m.rm_reg, (ew == 64U) ? 64U : 32U, true)
                                        : rm_as_gpr_or_mem(m, ew, has_rex, out);
                out->imm     = (uint64_t)b[p++];
            } else {
                return false;
            }
        } else {
            return false;
        }
    } else {
        return false;
    }

    out->len = p;

    // Finalize RIP-relative address now that full instruction byte length `p` is known
    if ((out->kind == IK_LEA || has_mem_operand) && out->mem.is_rip_rel) {
        out->mem.rip_va = va + (uint64_t)p + (uint64_t)out->mem.disp;
    }

    // Attach clean disassembly comment
    if (re_disasm_buffer(b, p, va, &ws->dec_disasm) > 0) {
        if (ws->dec_disasm.operands[0] != '\0') {
            ksnprintf(out->comment, sizeof(out->comment), "%s %s",
                      ws->dec_disasm.mnemonic, ws->dec_disasm.operands);
        } else {
            copy_str(out->comment, sizeof(out->comment), ws->dec_disasm.mnemonic);
        }
        for (size_t i = 0U; out->comment[i] != '\0'; ++i) {
            if (out->comment[i] == '*' && out->comment[i + 1U] == '/') {
                out->comment[i] = '_';
            }
        }
    } else {
        copy_str(out->comment, sizeof(out->comment), "insn");
    }

    // Automatic .rodata / .data closure candidates
    if (out->kind == IK_LEA && out->mem.is_rip_rel) {
        record_rodata_candidate(ws, out->mem.rip_va, 1024U, true);
    } else if (has_mem_operand && out->mem.seg == SEG_NONE) {
        if (out->mem.is_rip_rel) {
            const uint32_t acc_bytes = (out->op_bits >= 8U) ? (uint32_t)(out->op_bits / 8U) : 16U;
            record_rodata_candidate(ws, out->mem.rip_va, (acc_bytes < 64U) ? 64U : acc_bytes, true);
        } else if (out->mem.disp > 0) {
            const uint64_t cand = (uint64_t)out->mem.disp;
            record_rodata_candidate(ws, cand, 1024U, true);
        }
    }
    if (out->src1.loc == LOC_IMM || out->src2.loc == LOC_IMM) {
        if (out->imm >= g_target.base_vaddr && out->imm < g_target.end_vaddr) {
            record_rodata_candidate(ws, out->imm, 1024U, false);
        }
    }

    return true;
}

bool is_simd_kind(InsnKind k) {
    return k >= IK_SSE_MOV128 && k <= IK_SSE_PEXTR;
}

// ============================================================================
// Multi-Block CFG Worklist Slicer + Switch Table & Helper Function Closure
// ============================================================================

int find_decoded_insn_linear(const SlicedFunc *fn, uint64_t va) {
    for (uint32_t i = 0U; i < fn->insn_count; ++i) {
        if (fn->insns[i].va == va) return (int)i;
    }
    return -1;
}

void add_func_leader(SlicedFunc *fn, uint64_t va, bool is_loop_hdr, bool is_jump_tgt = false) {
    for (uint32_t i = 0U; i < fn->leader_count; ++i) {
        if (fn->leaders[i] == va) {
            if (is_loop_hdr) fn->leader_is_loop_hdr[i] = true;
            if (is_jump_tgt) fn->leader_is_jump_tgt[i] = true;
            return;
        }
    }
    if (fn->leader_count < kMaxLeaders) {
        fn->leaders[fn->leader_count]             = va;
        fn->leader_is_loop_hdr[fn->leader_count]  = is_loop_hdr;
        fn->leader_is_jump_tgt[fn->leader_count]  = is_jump_tgt;
        fn->leader_count++;
    }
}

void push_worklist(SlicerWorkspace *ws, uint64_t va) {
    if (ws->worklist_tail < kMaxWorklist) {
        for (uint32_t i = 0U; i < ws->worklist_tail; ++i) {
            if (ws->worklist[i] == va) return;
        }
        ws->worklist[ws->worklist_tail++] = va;
    }
}

int register_helper_func(SlicerWorkspace *ws, uint64_t callee_va) {
    for (uint32_t i = 0U; i < ws->helper_count; ++i) {
        if (ws->helpers[i].start_addr == callee_va) {
            return (int)i;
        }
    }
    if (ws->helper_count >= kMaxHelperFuncs) {
        return -1;
    }
    const uint32_t idx = ws->helper_count++;
    SlicedFunc &hf     = ws->helpers[idx];
    kmemset(&hf, 0, sizeof(hf));
    hf.insns      = ws->helper_insns[idx];
    hf.insn_cap   = kMaxHelperInsns;
    hf.start_addr = callee_va;
    ksnprintf(hf.raw_name, sizeof(hf.raw_name), "helper_0x%08llx", (unsigned long long)callee_va);
    ksnprintf(hf.c_ident, sizeof(hf.c_ident), "sliced_helper_0x%08llx", (unsigned long long)callee_va);
    return (int)idx;
}

uint32_t discover_switch_targets(SlicerWorkspace *ws, const SlicedFunc *fn, const SlicedInsn &jmp_insn) {
    uint32_t found = 0U;
    const re_section_t *code_sec = re_section_for_vaddr(fn->start_addr);
    const uint64_t code_lo = code_sec ? code_sec->vaddr : fn->start_addr;
    const uint64_t code_hi = code_sec ? (code_sec->vaddr + code_sec->size) : (fn->start_addr + 0x4000ULL);

    // Case A: non-PIC direct table `jmp qword ptr [idx*8 + disp32]`
    if (jmp_insn.src1.loc == LOC_MEM && !jmp_insn.mem.has_base &&
        jmp_insn.mem.has_index && jmp_insn.mem.scale == 8U && jmp_insn.mem.disp > 0) {
        const uint64_t tbl_va = (uint64_t)jmp_insn.mem.disp;
        for (uint32_t i = 0U; i < kMaxSwitchTargets; ++i) {
            uint8_t raw8[8];
            if (!re_read_vmem(tbl_va + (uint64_t)i * 8ULL, raw8, 8U)) break;
            const uint64_t entry = rd_le64(raw8);
            if (entry < code_lo || entry >= code_hi) break;
            if (entry < fn->start_addr || entry > fn->start_addr + 0x4000ULL) break;
            ws->sw_targets[found++] = entry;
        }
        if (found > 0U) {
            record_rodata_candidate(ws, tbl_va, found * 8U, true);
        }
        return found;
    }

    // Case B: PIC relative table `lea rBase, [rip + tbl]; movsxd rOff, [rBase + rIdx*4]; add rOff, rBase; jmp rOff`
    if (jmp_insn.src1.loc == LOC_GPR) {
        uint64_t tbl_va = 0ULL;
        const uint32_t start_scan = (fn->insn_count > 10U) ? (fn->insn_count - 10U) : 0U;
        for (uint32_t i = fn->insn_count; i > start_scan; --i) {
            const SlicedInsn &prev = fn->insns[i - 1U];
            if (prev.kind == IK_LEA && prev.mem.is_rip_rel) {
                tbl_va = prev.mem.rip_va;
                break;
            }
        }
        if (tbl_va != 0ULL) {
            for (uint32_t i = 0U; i < kMaxSwitchTargets; ++i) {
                uint8_t raw4[4];
                if (!re_read_vmem(tbl_va + (uint64_t)i * 4ULL, raw4, 4U)) break;
                const int32_t rel = (int32_t)rd_le32(raw4);
                const uint64_t entry = tbl_va + (uint64_t)(int64_t)rel;
                if (entry < code_lo || entry >= code_hi) break;
                if (entry < fn->start_addr || entry > fn->start_addr + 0x4000ULL) break;
                ws->sw_targets[found++] = entry;
            }
            if (found > 0U) {
                record_rodata_candidate(ws, tbl_va, found * 4U, true);
            }
        }
    }
    return found;
}

bool slice_cfg_function(SlicerWorkspace *ws, SlicedFunc *fn) {
    fn->valid            = false;
    fn->insn_count       = 0U;
    fn->leader_count     = 0U;
    fn->block_count      = 0U;
    fn->loop_backedges   = 0U;
    fn->simd_insns       = 0U;
    fn->has_indirect_jmp = false;

    ws->worklist_head = 0U;
    ws->worklist_tail = 0U;

    add_func_leader(fn, fn->start_addr, false, false);
    push_worklist(ws, fn->start_addr);

    while (ws->worklist_head < ws->worklist_tail && fn->insn_count < fn->insn_cap) {
        uint64_t cur_va = ws->worklist[ws->worklist_head++];

        while (fn->insn_count < fn->insn_cap) {
            if (find_decoded_insn_linear(fn, cur_va) >= 0) {
                add_func_leader(fn, cur_va, false, false);
                break;
            }

            SlicedInsn &slot = fn->insns[fn->insn_count];
            if (!decode_one_x86_64(ws, cur_va, &slot) || slot.len == 0U) {
                // Emit safe halt terminator if undecodable byte encountered on cold path
                kmemset(&slot, 0, sizeof(slot));
                slot.va         = cur_va;
                slot.len        = 1U;
                slot.kind       = IK_TRAP_HALT;
                slot.helper_idx = -1;
                copy_str(slot.comment, sizeof(slot.comment), "unhandled_opcode_halt");
                fn->insn_count++;
                break;
            }

            fn->insn_count++;
            if (is_simd_kind(slot.kind)) {
                fn->simd_insns++;
            }

            const uint64_t next_va = cur_va + (uint64_t)slot.len;

            if (slot.kind == IK_JCC || slot.kind == IK_LOOP) {
                const bool is_back = (slot.target_va <= cur_va);
                if (is_back) fn->loop_backedges++;
                add_func_leader(fn, slot.target_va, is_back, true);
                add_func_leader(fn, next_va, false, false);
                push_worklist(ws, slot.target_va);
                push_worklist(ws, next_va);
                break;
            }
            if (slot.kind == IK_JMP) {
                const CallTargetClass ctc = classify_call_target(ws, slot.target_va);
                if (ctc == CTC_STACK_CHK_FAIL) {
                    slot.kind = IK_TRAP_CHK_FAIL;
                    break;
                }
                if (ctc == CTC_NORETURN_EXIT || ctc == CTC_EXTERNAL_STUB) {
                    slot.kind = IK_TRAP_HALT;
                    break;
                }
                const bool is_back = (slot.target_va <= cur_va);
                if (is_back) fn->loop_backedges++;
                add_func_leader(fn, slot.target_va, is_back, true);
                push_worklist(ws, slot.target_va);
                break;
            }
            if (slot.kind == IK_CALL_HELPER) {
                const int hidx = register_helper_func(ws, slot.target_va);
                if (hidx >= 0) {
                    slot.helper_idx = (int8_t)hidx;
                } else {
                    slot.kind = IK_CALL_EXT_STUB;
                }
                cur_va = next_va;
                continue;
            }
            if (slot.kind == IK_JMP_IND) {
                fn->has_indirect_jmp = true;
                const uint32_t sw_cnt = discover_switch_targets(ws, fn, slot);
                for (uint32_t s = 0U; s < sw_cnt; ++s) {
                    add_func_leader(fn, ws->sw_targets[s], ws->sw_targets[s] <= cur_va, true);
                    push_worklist(ws, ws->sw_targets[s]);
                }
                break;
            }
            if (slot.kind == IK_RET || slot.kind == IK_TRAP_CHK_FAIL || slot.kind == IK_TRAP_HALT) {
                break;
            }

            cur_va = next_va;
        }
    }

    if (fn->insn_count == 0U) {
        return false;
    }

    // Sort decoded instructions by ascending virtual address
    for (uint32_t i = 1U; i < fn->insn_count; ++i) {
        const SlicedInsn key = fn->insns[i];
        uint32_t j = i;
        while (j > 0U && fn->insns[j - 1U].va > key.va) {
            fn->insns[j] = fn->insns[j - 1U];
            --j;
        }
        fn->insns[j] = key;
    }

    // Ensure non-contiguous decoded instructions are also marked as leaders
    for (uint32_t i = 1U; i < fn->insn_count; ++i) {
        const SlicedInsn &prev = fn->insns[i - 1U];
        const bool prev_term = (prev.kind == IK_JMP || prev.kind == IK_JMP_IND ||
                                prev.kind == IK_RET || prev.kind == IK_TRAP_CHK_FAIL || prev.kind == IK_TRAP_HALT);
        const uint64_t prev_fall = prev.va + (uint64_t)prev.len;
        if (prev_fall != fn->insns[i].va) {
            add_func_leader(fn, fn->insns[i].va, false, false);
            if (!prev_term) {
                add_func_leader(fn, prev_fall, false, true);
            }
        } else if (prev_term) {
            add_func_leader(fn, fn->insns[i].va, false, false);
        }
    }

    // Count exact basic blocks matching decoded instruction leaders
    uint32_t bbs = 0U;
    for (uint32_t i = 0U; i < fn->insn_count; ++i) {
        const uint64_t iva = fn->insns[i].va;
        for (uint32_t l = 0U; l < fn->leader_count; ++l) {
            if (fn->leaders[l] == iva) {
                ++bbs;
                break;
            }
        }
    }

    fn->block_count = (bbs > 0U) ? bbs : 1U;
    fn->end_addr    = fn->insns[fn->insn_count - 1U].va + (uint64_t)fn->insns[fn->insn_count - 1U].len;
    fn->valid       = true;
    return true;
}

bool build_full_function_slice(SlicerWorkspace *ws, const char *func_sym_or_addr, slice_report_t *out_rep) {
    if (!g_target.loaded) {
        kprintf_color(COLOR_NEON_RED, kAnsiRed, "[SLICE] No binary target loaded.\n");
        return false;
    }
    if (!g_target.is_pe64 && g_target.elf_machine != 0U && g_target.elf_machine != kElfEmX86_64) {
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[SLICE] Target architecture is not x86_64 (machine=%u).\n",
                      (unsigned)g_target.elf_machine);
        return false;
    }

    uint64_t start_va = 0ULL;
    char     fn_name[48];
    if (!resolve_function_target(ws, func_sym_or_addr, &start_va, fn_name, sizeof(fn_name))) {
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[SLICE] Could not resolve function '%s'.\n",
                      func_sym_or_addr ? func_sym_or_addr : "");
        return false;
    }

    ws->helper_count  = 0U;
    ws->raw_req_count = 0U;
    ws->rodata_count  = 0U;
    ws->rodata_total_bytes = 0U;

    kmemset(&ws->root_fn, 0, sizeof(ws->root_fn));
    ws->root_fn.insns      = ws->root_insns;
    ws->root_fn.insn_cap   = kMaxRootInsns;
    ws->root_fn.start_addr = start_va;
    copy_str(ws->root_fn.raw_name, sizeof(ws->root_fn.raw_name), fn_name);
    sanitize_c_ident(fn_name, start_va, ws->root_fn.c_ident, sizeof(ws->root_fn.c_ident));

    if (!slice_cfg_function(ws, &ws->root_fn)) {
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[SLICE] Failed to decode x86_64 CFG at 0x%08llx.\n",
                      (unsigned long long)start_va);
        return false;
    }

    // Iteratively slice all discovered internal helper functions
    for (uint32_t h = 0U; h < ws->helper_count; ++h) {
        (void)slice_cfg_function(ws, &ws->helpers[h]);
    }

    finalize_rodata_closure(ws);

    uint32_t total_simd = ws->root_fn.simd_insns;
    for (uint32_t h = 0U; h < ws->helper_count; ++h) {
        if (ws->helpers[h].valid) {
            total_simd += ws->helpers[h].simd_insns;
        }
    }

    if (out_rep) {
        kmemset(out_rep, 0, sizeof(*out_rep));
        out_rep->valid          = true;
        copy_str(out_rep->func_name, sizeof(out_rep->func_name), ws->root_fn.raw_name);
        out_rep->start_addr     = ws->root_fn.start_addr;
        out_rep->end_addr       = ws->root_fn.end_addr;
        out_rep->is_win64_abi   = g_target.is_pe64;
        out_rep->block_count    = ws->root_fn.block_count;
        out_rep->insn_count     = ws->root_fn.insn_count;
        out_rep->loop_backedges = ws->root_fn.loop_backedges;
        out_rep->rodata_regions = ws->rodata_count;
        out_rep->rodata_bytes   = ws->rodata_total_bytes;
        out_rep->simd_insns     = total_simd;
        out_rep->helper_funcs   = ws->helper_count;
    }
    return true;
}

// ============================================================================
// In-Kernel Lifted IR Micro-Interpreter (Differential Verification Engine)
// ============================================================================

uint8_t ir_mem_read8(const SlicerWorkspace *ws, uint64_t addr) {
    if (addr >= kNxStackBase && addr < kNxStackBase + kNxStackSize) {
        return ws->ir_stack[addr - kNxStackBase];
    }
    for (uint32_t i = 0U; i < ws->rodata_count; ++i) {
        const RodataRegion &reg = ws->rodata[i];
        if (addr >= reg.start_va && addr < reg.start_va + (uint64_t)reg.size) {
            return ws->rodata_pool[reg.pool_offset + (uint32_t)(addr - reg.start_va)];
        }
    }
    return 0U;
}

void ir_mem_write8(SlicerWorkspace *ws, uint64_t addr, uint8_t val) {
    if (addr >= kNxStackBase && addr < kNxStackBase + kNxStackSize) {
        ws->ir_stack[addr - kNxStackBase] = val;
    }
}

uint64_t ir_mem_read_n(const SlicerWorkspace *ws, uint64_t addr, uint8_t bits) {
    const uint32_t nbytes = bits / 8U;
    uint64_t v = 0ULL;
    for (uint32_t i = 0U; i < nbytes; ++i) {
        v |= ((uint64_t)ir_mem_read8(ws, addr + i)) << (i * 8U);
    }
    return v;
}

void ir_mem_write_n(SlicerWorkspace *ws, uint64_t addr, uint8_t bits, uint64_t val) {
    const uint32_t nbytes = bits / 8U;
    for (uint32_t i = 0U; i < nbytes; ++i) {
        ir_mem_write8(ws, addr + i, (uint8_t)((val >> (i * 8U)) & 0xFFU));
    }
}

IrXmm ir_mem_read128(const SlicerWorkspace *ws, uint64_t addr) {
    IrXmm x;
    x.u64[0] = ir_mem_read_n(ws, addr, 64U);
    x.u64[1] = ir_mem_read_n(ws, addr + 8ULL, 64U);
    return x;
}

void ir_mem_write128(SlicerWorkspace *ws, uint64_t addr, const IrXmm &x) {
    ir_mem_write_n(ws, addr, 64U, x.u64[0]);
    ir_mem_write_n(ws, addr + 8ULL, 64U, x.u64[1]);
}

uint64_t ir_eval_ea(const SlicerWorkspace *ws, const MemOpDesc &m) {
    if (m.is_rip_rel) {
        return m.rip_va;
    }
    uint64_t ea = (uint64_t)m.disp;
    if (m.has_base) {
        ea += ws->ir_r[m.base_reg & 15U];
    }
    if (m.has_index) {
        ea += ws->ir_r[m.index_reg & 15U] * (uint64_t)m.scale;
    }
    if (m.addr32) {
        ea = (uint64_t)(uint32_t)ea;
    }
    return ea;
}

uint64_t ir_read_op(const SlicerWorkspace *ws, const SlicedInsn &in, const OperandDesc &op, uint64_t cached_ea, bool has_ea) {
    if (op.loc == LOC_IMM) {
        return in.imm & u64_mask(op.bits);
    }
    if (op.loc == LOC_GPR) {
        const uint64_t rv = ws->ir_r[op.reg & 15U];
        if (op.bits == 64U) return rv;
        if (op.bits == 32U) return (uint64_t)(uint32_t)rv;
        if (op.bits == 16U) return (uint64_t)(uint16_t)rv;
        if (op.high8) return (uint64_t)(uint8_t)((rv >> 8) & 0xFFU);
        return (uint64_t)(uint8_t)(rv & 0xFFU);
    }
    if (op.loc == LOC_MEM) {
        const uint64_t ea = has_ea ? cached_ea : ir_eval_ea(ws, in.mem);
        if (in.mem.seg == SEG_FS) {
            return (ea == 0x28ULL) ? (kNxFsCanary0x28 & u64_mask(op.bits)) : 0ULL;
        }
        if (in.mem.seg == SEG_GS) {
            return 0ULL;
        }
        return ir_mem_read_n(ws, ea, op.bits);
    }
    return 0ULL;
}

void ir_write_op(SlicerWorkspace *ws, const SlicedInsn &in, const OperandDesc &op, uint64_t val, uint64_t cached_ea, bool has_ea) {
    if (op.loc == LOC_GPR) {
        uint64_t &dst = ws->ir_r[op.reg & 15U];
        if (op.bits == 64U) {
            dst = val;
        } else if (op.bits == 32U) {
            dst = (uint64_t)(uint32_t)val;
        } else if (op.bits == 16U) {
            dst = (dst & ~0xFFFFULL) | (uint64_t)(uint16_t)val;
        } else if (op.high8) {
            dst = (dst & ~0xFF00ULL) | (((uint64_t)(uint8_t)val) << 8);
        } else {
            dst = (dst & ~0xFFULL) | (uint64_t)(uint8_t)val;
        }
        return;
    }
    if (op.loc == LOC_MEM) {
        if (in.mem.seg != SEG_NONE) return;
        const uint64_t ea = has_ea ? cached_ea : ir_eval_ea(ws, in.mem);
        ir_mem_write_n(ws, ea, op.bits, val);
    }
}

IrXmm ir_read_xmm_op(const SlicerWorkspace *ws, const SlicedInsn &in, const OperandDesc &op) {
    if (op.loc == LOC_XMM) {
        return ws->ir_xmm[op.reg & 15U];
    }
    IrXmm z;
    z.u64[0] = 0ULL;
    z.u64[1] = 0ULL;
    if (op.loc == LOC_MEM) {
        const uint64_t ea = ir_eval_ea(ws, in.mem);
        if (op.bits == 32U) {
            z.u32[0] = (uint32_t)ir_mem_read_n(ws, ea, 32U);
        } else if (op.bits == 64U) {
            z.u64[0] = ir_mem_read_n(ws, ea, 64U);
        } else {
            return ir_mem_read128(ws, ea);
        }
    }
    return z;
}

int bsearch_insn(const SlicedFunc *fn, uint64_t va) {
    int lo = 0;
    int hi = (int)fn->insn_count - 1;
    while (lo <= hi) {
        const int mid = lo + ((hi - lo) >> 1);
        const uint64_t mva = fn->insns[mid].va;
        if (mva == va) return mid;
        if (mva < va) lo = mid + 1;
        else hi = mid - 1;
    }
    return -1;
}

bool exec_ir_func(SlicerWorkspace *ws,
                  const SlicedFunc *fn,
                  uint64_t expected_ret_va,
                  uint32_t depth,
                  uint32_t *io_steps) {
    if (!fn || !fn->valid || depth > kMaxCallDepth) return false;
    IrFlags *fl = &ws->ir_frames[depth].fl;
    kmemset(fl, 0, sizeof(*fl));

    int idx = bsearch_insn(fn, fn->start_addr);
    if (idx < 0) return false;

    while (idx >= 0 && (uint32_t)idx < fn->insn_count) {
        if (++(*io_steps) > kIrMaxSteps) {
            return false;
        }
        const SlicedInsn &in = fn->insns[idx];
        const bool need_ea = (in.dst.loc == LOC_MEM || in.src1.loc == LOC_MEM || in.src2.loc == LOC_MEM) &&
                             in.kind != IK_POP;
        const uint64_t ea = need_ea ? ir_eval_ea(ws, in.mem) : 0ULL;
        bool jumped = false;
        uint64_t jump_va = 0ULL;

        switch (in.kind) {
            case IK_NOP:
                break;
            case IK_MOV:
                ir_write_op(ws, in, in.dst, ir_read_op(ws, in, in.src1, ea, need_ea), ea, need_ea);
                break;
            case IK_MOVZX:
                ir_write_op(ws, in, in.dst, ir_read_op(ws, in, in.src1, ea, need_ea), ea, need_ea);
                break;
            case IK_MOVSX: {
                const uint64_t sv = u64_sign_ext(ir_read_op(ws, in, in.src1, ea, need_ea), in.src1.bits);
                ir_write_op(ws, in, in.dst, sv & u64_mask(in.dst.bits), ea, need_ea);
                break;
            }
            case IK_LEA:
                ir_write_op(ws, in, in.dst, ir_eval_ea(ws, in.mem), 0ULL, false);
                break;
            case IK_XCHG: {
                const uint64_t v1 = ir_read_op(ws, in, in.dst, ea, need_ea);
                const uint64_t v2 = ir_read_op(ws, in, in.src1, ea, need_ea);
                ir_write_op(ws, in, in.dst, v2, ea, need_ea);
                ir_write_op(ws, in, in.src1, v1, ea, need_ea);
                break;
            }
            case IK_PUSH: {
                const uint64_t v = (in.src1.loc == LOC_IMM) ? in.imm : ir_read_op(ws, in, in.src1, ea, need_ea);
                const uint64_t step = (uint64_t)(in.op_bits / 8U);
                ws->ir_r[4] -= step;
                ir_mem_write_n(ws, ws->ir_r[4], in.op_bits, v);
                break;
            }
            case IK_POP: {
                const uint64_t step = (uint64_t)(in.op_bits / 8U);
                const uint64_t v = ir_mem_read_n(ws, ws->ir_r[4], in.op_bits);
                ws->ir_r[4] += step;
                ir_write_op(ws, in, in.dst, v, 0ULL, false);
                break;
            }
            case IK_ENTER: {
                ws->ir_r[4] -= 8ULL;
                ir_mem_write_n(ws, ws->ir_r[4], 64U, ws->ir_r[5]);
                ws->ir_r[5] = ws->ir_r[4];
                ws->ir_r[4] -= in.imm;
                break;
            }
            case IK_LEAVE: {
                ws->ir_r[4] = ws->ir_r[5];
                ws->ir_r[5] = ir_mem_read_n(ws, ws->ir_r[4], 64U);
                ws->ir_r[4] += 8ULL;
                break;
            }
            case IK_CBW_CWDE_CDQE: {
                if (in.op_bits == 16U) {
                    const uint64_t sx = u64_sign_ext(ws->ir_r[0] & 0xFFULL, 8U) & 0xFFFFULL;
                    ws->ir_r[0] = (ws->ir_r[0] & ~0xFFFFULL) | sx;
                } else if (in.op_bits == 32U) {
                    ws->ir_r[0] = (uint64_t)(uint32_t)u64_sign_ext(ws->ir_r[0] & 0xFFFFULL, 16U);
                } else {
                    ws->ir_r[0] = u64_sign_ext(ws->ir_r[0] & 0xFFFFFFFFULL, 32U);
                }
                break;
            }
            case IK_CWD_CDQ_CQO: {
                if (in.op_bits == 16U) {
                    const uint64_t fill = (ws->ir_r[0] & 0x8000ULL) ? 0xFFFFULL : 0ULL;
                    ws->ir_r[2] = (ws->ir_r[2] & ~0xFFFFULL) | fill;
                } else if (in.op_bits == 32U) {
                    ws->ir_r[2] = (ws->ir_r[0] & 0x80000000ULL) ? 0xFFFFFFFFULL : 0ULL;
                } else {
                    ws->ir_r[2] = (ws->ir_r[0] & (1ULL << 63)) ? ~0ULL : 0ULL;
                }
                break;
            }
            case IK_BSWAP: {
                const uint64_t v = ir_read_op(ws, in, in.src1, 0ULL, false);
                const uint64_t r = (in.op_bits == 64U) ? bswap_u64(v) : (uint64_t)bswap_u32((uint32_t)v);
                ir_write_op(ws, in, in.dst, r, 0ULL, false);
                break;
            }
            case IK_ALU: {
                const uint64_t a = ir_read_op(ws, in, in.src1, ea, need_ea);
                const uint64_t b = (in.src2.loc == LOC_IMM) ? (in.imm & u64_mask(in.op_bits))
                                                            : ir_read_op(ws, in, in.src2, ea, need_ea);
                uint64_t r = 0ULL;
                switch (in.subop) {
                    case 0U: r = ir_alu_add(fl, in.op_bits, a, b); break;
                    case 1U: r = ir_alu_logic(fl, in.op_bits, a | b); break;
                    case 2U: r = ir_alu_adc(fl, in.op_bits, a, b); break;
                    case 3U: r = ir_alu_sbb(fl, in.op_bits, a, b); break;
                    case 4U: r = ir_alu_logic(fl, in.op_bits, a & b); break;
                    case 5U: r = ir_alu_sub(fl, in.op_bits, a, b); break;
                    case 6U: r = ir_alu_logic(fl, in.op_bits, a ^ b); break;
                    case 7U: (void)ir_alu_sub(fl, in.op_bits, a, b); break;
                    default: break;
                }
                if (in.subop != 7U) {
                    ir_write_op(ws, in, in.dst, r, ea, need_ea);
                }
                break;
            }
            case IK_TEST: {
                const uint64_t a = ir_read_op(ws, in, in.src1, ea, need_ea);
                const uint64_t b = (in.src2.loc == LOC_IMM) ? (in.imm & u64_mask(in.op_bits))
                                                            : ir_read_op(ws, in, in.src2, ea, need_ea);
                (void)ir_alu_logic(fl, in.op_bits, a & b);
                break;
            }
            case IK_INC:
                ir_write_op(ws, in, in.dst, ir_alu_inc(fl, in.op_bits, ir_read_op(ws, in, in.src1, ea, need_ea)), ea, need_ea);
                break;
            case IK_DEC:
                ir_write_op(ws, in, in.dst, ir_alu_dec(fl, in.op_bits, ir_read_op(ws, in, in.src1, ea, need_ea)), ea, need_ea);
                break;
            case IK_NEG:
                ir_write_op(ws, in, in.dst, ir_alu_neg(fl, in.op_bits, ir_read_op(ws, in, in.src1, ea, need_ea)), ea, need_ea);
                break;
            case IK_NOT:
                ir_write_op(ws, in, in.dst, (~ir_read_op(ws, in, in.src1, ea, need_ea)) & u64_mask(in.op_bits), ea, need_ea);
                break;
            case IK_IMUL23: {
                const uint64_t a = ir_read_op(ws, in, in.src1, ea, need_ea);
                const uint64_t b = (in.src2.loc == LOC_IMM) ? in.imm : ir_read_op(ws, in, in.src2, ea, need_ea);
                ir_write_op(ws, in, in.dst, ir_imul23(fl, in.op_bits, a, b), 0ULL, false);
                break;
            }
            case IK_MUL1: {
                const uint64_t s = ir_read_op(ws, in, in.src1, ea, need_ea);
                if (in.op_bits == 8U) {
                    const uint64_t p = (ws->ir_r[0] & 0xFFULL) * (s & 0xFFULL);
                    ws->ir_r[0] = (ws->ir_r[0] & ~0xFFFFULL) | (p & 0xFFFFULL);
                    fl->cf = fl->of = ((p >> 8) != 0ULL);
                } else if (in.op_bits == 16U) {
                    const uint64_t p = (ws->ir_r[0] & 0xFFFFULL) * (s & 0xFFFFULL);
                    ws->ir_r[0] = (ws->ir_r[0] & ~0xFFFFULL) | (p & 0xFFFFULL);
                    ws->ir_r[2] = (ws->ir_r[2] & ~0xFFFFULL) | ((p >> 16) & 0xFFFFULL);
                    fl->cf = fl->of = ((p >> 16) != 0ULL);
                } else if (in.op_bits == 32U) {
                    const uint64_t p = (uint64_t)(uint32_t)ws->ir_r[0] * (uint64_t)(uint32_t)s;
                    ws->ir_r[0] = (uint64_t)(uint32_t)p;
                    ws->ir_r[2] = (uint64_t)(uint32_t)(p >> 32);
                    fl->cf = fl->of = ((p >> 32) != 0ULL);
                } else {
                    uint64_t hi = 0ULL;
                    ws->ir_r[0] = umul128_pure(ws->ir_r[0], s, &hi);
                    ws->ir_r[2] = hi;
                    fl->cf = fl->of = (hi != 0ULL);
                }
                break;
            }
            case IK_IMUL1: {
                const uint64_t s = u64_sign_ext(ir_read_op(ws, in, in.src1, ea, need_ea), in.op_bits);
                const uint64_t a = u64_sign_ext(ws->ir_r[0], in.op_bits);
                uint64_t hi = 0ULL;
                const uint64_t lo = smul128_pure(a, s, &hi);
                if (in.op_bits == 8U) {
                    ws->ir_r[0] = (ws->ir_r[0] & ~0xFFFFULL) | (lo & 0xFFFFULL);
                    fl->cf = fl->of = (u64_sign_ext(lo & 0xFFULL, 8U) != lo);
                } else if (in.op_bits == 16U) {
                    ws->ir_r[0] = (ws->ir_r[0] & ~0xFFFFULL) | (lo & 0xFFFFULL);
                    ws->ir_r[2] = (ws->ir_r[2] & ~0xFFFFULL) | ((lo >> 16) & 0xFFFFULL);
                    fl->cf = fl->of = (u64_sign_ext(lo & 0xFFFFULL, 16U) != lo);
                } else if (in.op_bits == 32U) {
                    ws->ir_r[0] = (uint64_t)(uint32_t)lo;
                    ws->ir_r[2] = (uint64_t)(uint32_t)(lo >> 32);
                    fl->cf = fl->of = (u64_sign_ext(lo & 0xFFFFFFFFULL, 32U) != lo);
                } else {
                    ws->ir_r[0] = lo;
                    ws->ir_r[2] = hi;
                    fl->cf = fl->of = (hi != ((lo & (1ULL << 63)) ? ~0ULL : 0ULL));
                }
                break;
            }
            case IK_DIV1: {
                const uint64_t d = ir_read_op(ws, in, in.src1, ea, need_ea);
                if (d == 0ULL) break;
                if (in.op_bits == 8U) {
                    const uint64_t n = ws->ir_r[0] & 0xFFFFULL;
                    ws->ir_r[0] = (ws->ir_r[0] & ~0xFFFFULL) | ((n / d) & 0xFFULL) | (((n % d) & 0xFFULL) << 8);
                } else if (in.op_bits == 16U) {
                    const uint64_t n = ((ws->ir_r[2] & 0xFFFFULL) << 16) | (ws->ir_r[0] & 0xFFFFULL);
                    ws->ir_r[0] = (ws->ir_r[0] & ~0xFFFFULL) | ((n / d) & 0xFFFFULL);
                    ws->ir_r[2] = (ws->ir_r[2] & ~0xFFFFULL) | ((n % d) & 0xFFFFULL);
                } else if (in.op_bits == 32U) {
                    const uint64_t n = ((uint64_t)(uint32_t)ws->ir_r[2] << 32) | (uint64_t)(uint32_t)ws->ir_r[0];
                    ws->ir_r[0] = (uint64_t)(uint32_t)(n / d);
                    ws->ir_r[2] = (uint64_t)(uint32_t)(n % d);
                } else {
                    uint64_t q = 0ULL, rem = 0ULL;
                    udiv128_64_pure(ws->ir_r[2], ws->ir_r[0], d, &q, &rem);
                    ws->ir_r[0] = q;
                    ws->ir_r[2] = rem;
                }
                break;
            }
            case IK_IDIV1: {
                const uint64_t d_raw = ir_read_op(ws, in, in.src1, ea, need_ea);
                if (d_raw == 0ULL) break;
                const uint64_t ds = u64_sign_ext(d_raw, in.op_bits);
                if (in.op_bits == 8U) {
                    const uint64_t ns = u64_sign_ext(ws->ir_r[0] & 0xFFFFULL, 16U);
                    uint64_t q = 0ULL, rem = 0ULL;
                    sdiv128_64_pure((ns & (1ULL << 63)) ? ~0ULL : 0ULL, ns, ds, &q, &rem);
                    ws->ir_r[0] = (ws->ir_r[0] & ~0xFFFFULL) | (q & 0xFFULL) | ((rem & 0xFFULL) << 8);
                } else if (in.op_bits == 16U) {
                    const uint64_t n32 = ((ws->ir_r[2] & 0xFFFFULL) << 16) | (ws->ir_r[0] & 0xFFFFULL);
                    const uint64_t ns  = u64_sign_ext(n32, 32U);
                    uint64_t q = 0ULL, rem = 0ULL;
                    sdiv128_64_pure((ns & (1ULL << 63)) ? ~0ULL : 0ULL, ns, ds, &q, &rem);
                    ws->ir_r[0] = (ws->ir_r[0] & ~0xFFFFULL) | (q & 0xFFFFULL);
                    ws->ir_r[2] = (ws->ir_r[2] & ~0xFFFFULL) | (rem & 0xFFFFULL);
                } else if (in.op_bits == 32U) {
                    const uint64_t ns = ((uint64_t)(uint32_t)ws->ir_r[2] << 32) | (uint64_t)(uint32_t)ws->ir_r[0];
                    uint64_t q = 0ULL, rem = 0ULL;
                    sdiv128_64_pure((ns & (1ULL << 63)) ? ~0ULL : 0ULL, ns, ds, &q, &rem);
                    ws->ir_r[0] = (uint64_t)(uint32_t)q;
                    ws->ir_r[2] = (uint64_t)(uint32_t)rem;
                } else {
                    uint64_t q = 0ULL, rem = 0ULL;
                    sdiv128_64_pure(ws->ir_r[2], ws->ir_r[0], ds, &q, &rem);
                    ws->ir_r[0] = q;
                    ws->ir_r[2] = rem;
                }
                break;
            }
            case IK_SHIFT: {
                const uint64_t cnt = in.aux_flag ? (ws->ir_r[1] & 0xFFULL) : in.imm;
                const uint64_t v   = ir_read_op(ws, in, in.src1, ea, need_ea);
                ir_write_op(ws, in, in.dst, ir_shift_op(fl, in.subop, in.op_bits, v, cnt), ea, need_ea);
                break;
            }
            case IK_SHLD: {
                const uint64_t cnt = in.aux_flag ? (ws->ir_r[1] & 0xFFULL) : in.imm;
                const uint64_t d   = ir_read_op(ws, in, in.src1, ea, need_ea);
                const uint64_t s   = ir_read_op(ws, in, in.src2, ea, need_ea);
                ir_write_op(ws, in, in.dst, ir_shld_op(fl, in.op_bits, d, s, cnt), ea, need_ea);
                break;
            }
            case IK_SHRD: {
                const uint64_t cnt = in.aux_flag ? (ws->ir_r[1] & 0xFFULL) : in.imm;
                const uint64_t d   = ir_read_op(ws, in, in.src1, ea, need_ea);
                const uint64_t s   = ir_read_op(ws, in, in.src2, ea, need_ea);
                ir_write_op(ws, in, in.dst, ir_shrd_op(fl, in.op_bits, d, s, cnt), ea, need_ea);
                break;
            }
            case IK_BTX: {
                const uint64_t bit_raw = (in.src2.loc == LOC_IMM) ? in.imm : ir_read_op(ws, in, in.src2, ea, need_ea);
                if (in.dst.loc == LOC_MEM && in.src2.loc == LOC_GPR) {
                    const int64_t sbit = (int64_t)u64_sign_ext(bit_raw, in.op_bits);
                    const int64_t byte_off = (sbit >= 0) ? (sbit / 8) : -(((-sbit) + 7) / 8);
                    const uint32_t bit_in_b = (uint32_t)(sbit - byte_off * 8) & 7U;
                    const uint64_t b_ea = ea + (uint64_t)byte_off;
                    uint8_t bv = ir_mem_read8(ws, b_ea);
                    fl->cf = (((bv >> bit_in_b) & 1U) != 0U);
                    if (in.subop == 1U) ir_mem_write8(ws, b_ea, (uint8_t)(bv | (1U << bit_in_b)));
                    else if (in.subop == 2U) ir_mem_write8(ws, b_ea, (uint8_t)(bv & ~(1U << bit_in_b)));
                    else if (in.subop == 3U) ir_mem_write8(ws, b_ea, (uint8_t)(bv ^ (1U << bit_in_b)));
                } else {
                    const uint32_t bidx = (uint32_t)(bit_raw & (in.op_bits - 1U));
                    uint64_t v = ir_read_op(ws, in, in.src1, ea, need_ea);
                    fl->cf = (((v >> bidx) & 1ULL) != 0ULL);
                    if (in.subop == 1U) { v |= (1ULL << bidx); ir_write_op(ws, in, in.dst, v, ea, need_ea); }
                    else if (in.subop == 2U) { v &= ~(1ULL << bidx); ir_write_op(ws, in, in.dst, v, ea, need_ea); }
                    else if (in.subop == 3U) { v ^= (1ULL << bidx); ir_write_op(ws, in, in.dst, v, ea, need_ea); }
                }
                break;
            }
            case IK_BSF_TZCNT: {
                const uint64_t v = ir_read_op(ws, in, in.src1, ea, need_ea) & u64_mask(in.op_bits);
                if (v == 0ULL) {
                    fl->zf = !in.aux_flag;
                    fl->cf = in.aux_flag;
                    if (in.aux_flag) ir_write_op(ws, in, in.dst, in.op_bits, 0ULL, false);
                } else {
                    uint32_t c = 0U;
                    while (((v >> c) & 1ULL) == 0ULL) ++c;
                    fl->zf = false;
                    fl->cf = false;
                    ir_write_op(ws, in, in.dst, c, 0ULL, false);
                }
                break;
            }
            case IK_BSR_LZCNT: {
                const uint64_t v = ir_read_op(ws, in, in.src1, ea, need_ea) & u64_mask(in.op_bits);
                if (v == 0ULL) {
                    fl->zf = !in.aux_flag;
                    fl->cf = in.aux_flag;
                    if (in.aux_flag) ir_write_op(ws, in, in.dst, in.op_bits, 0ULL, false);
                } else {
                    uint32_t msb = in.op_bits - 1U;
                    while (((v >> msb) & 1ULL) == 0ULL) --msb;
                    fl->zf = false;
                    fl->cf = false;
                    const uint32_t res = in.aux_flag ? ((in.op_bits - 1U) - msb) : msb;
                    ir_write_op(ws, in, in.dst, res, 0ULL, false);
                }
                break;
            }
            case IK_POPCNT: {
                uint64_t v = ir_read_op(ws, in, in.src1, ea, need_ea) & u64_mask(in.op_bits);
                uint32_t c = 0U;
                while (v != 0ULL) { v &= (v - 1ULL); ++c; }
                fl->cf = fl->of = fl->sf = fl->pf = false;
                fl->zf = (c == 0U);
                ir_write_op(ws, in, in.dst, c, 0ULL, false);
                break;
            }
            case IK_CRC32: {
                const uint32_t cur = (uint32_t)ws->ir_r[in.dst.reg & 15U];
                const uint64_t val = ir_read_op(ws, in, in.src1, ea, need_ea);
                ws->ir_r[in.dst.reg & 15U] = (uint64_t)crc32c_update(cur, val, in.op_bits);
                break;
            }
            case IK_SETCC:
                ir_write_op(ws, in, in.dst, ir_eval_cc(fl, in.subop) ? 1ULL : 0ULL, ea, need_ea);
                break;
            case IK_CMOVCC: {
                if (ir_eval_cc(fl, in.subop)) {
                    ir_write_op(ws, in, in.dst, ir_read_op(ws, in, in.src1, ea, need_ea), 0ULL, false);
                } else if (in.op_bits == 32U && in.dst.loc == LOC_GPR) {
                    ws->ir_r[in.dst.reg & 15U] = (uint64_t)(uint32_t)ws->ir_r[in.dst.reg & 15U];
                }
                break;
            }
            case IK_CMPXCHG: {
                const uint64_t acc = ir_read_op(ws, in, make_gpr_op(0U, in.op_bits, true), 0ULL, false);
                const uint64_t cur = ir_read_op(ws, in, in.dst, ea, need_ea);
                (void)ir_alu_sub(fl, in.op_bits, acc, cur);
                if (acc == cur) {
                    ir_write_op(ws, in, in.dst, ir_read_op(ws, in, in.src1, 0ULL, false), ea, need_ea);
                } else {
                    ir_write_op(ws, in, make_gpr_op(0U, in.op_bits, true), cur, 0ULL, false);
                }
                break;
            }
            case IK_XADD: {
                const uint64_t a   = ir_read_op(ws, in, in.dst, ea, need_ea);
                const uint64_t b   = ir_read_op(ws, in, in.src1, 0ULL, false);
                const uint64_t sum = ir_alu_add(fl, in.op_bits, a, b);
                ir_write_op(ws, in, in.src1, a, 0ULL, false);
                ir_write_op(ws, in, in.dst, sum, ea, need_ea);
                break;
            }
            case IK_FLAG_OP:
                if (in.subop == 0U) fl->cf = false;
                else if (in.subop == 1U) fl->cf = true;
                else if (in.subop == 2U) fl->cf = !fl->cf;
                else if (in.subop == 3U) fl->df = false;
                else if (in.subop == 4U) fl->df = true;
                break;
            case IK_STR_STOS: {
                const uint64_t step = (uint64_t)(in.op_bits / 8U);
                uint64_t cnt = in.aux_flag ? ws->ir_r[1] : 1ULL;
                if (cnt > 4096ULL) cnt = 4096ULL;
                while (cnt > 0ULL) {
                    ir_mem_write_n(ws, ws->ir_r[7], in.op_bits, ws->ir_r[0]);
                    ws->ir_r[7] = fl->df ? (ws->ir_r[7] - step) : (ws->ir_r[7] + step);
                    if (in.aux_flag) ws->ir_r[1]--;
                    --cnt;
                }
                break;
            }
            case IK_STR_MOVS: {
                const uint64_t step = (uint64_t)(in.op_bits / 8U);
                uint64_t cnt = in.aux_flag ? ws->ir_r[1] : 1ULL;
                if (cnt > 4096ULL) cnt = 4096ULL;
                while (cnt > 0ULL) {
                    const uint64_t v = ir_mem_read_n(ws, ws->ir_r[6], in.op_bits);
                    ir_mem_write_n(ws, ws->ir_r[7], in.op_bits, v);
                    ws->ir_r[6] = fl->df ? (ws->ir_r[6] - step) : (ws->ir_r[6] + step);
                    ws->ir_r[7] = fl->df ? (ws->ir_r[7] - step) : (ws->ir_r[7] + step);
                    if (in.aux_flag) ws->ir_r[1]--;
                    --cnt;
                }
                break;
            }
            case IK_STR_LODS: {
                const uint64_t step = (uint64_t)(in.op_bits / 8U);
                const uint64_t v = ir_mem_read_n(ws, ws->ir_r[6], in.op_bits);
                ir_write_op(ws, in, make_gpr_op(0U, in.op_bits, true), v, 0ULL, false);
                ws->ir_r[6] = fl->df ? (ws->ir_r[6] - step) : (ws->ir_r[6] + step);
                break;
            }
            case IK_RDTSC:
                ws->ir_r[0] = 0x1000ULL;
                ws->ir_r[2] = 0ULL;
                break;
            case IK_JMP:
                jumped  = true;
                jump_va = in.target_va;
                break;
            case IK_JMP_IND:
                jumped  = true;
                jump_va = ir_read_op(ws, in, in.src1, ea, need_ea);
                break;
            case IK_JCC:
                if (ir_eval_cc(fl, in.subop)) {
                    jumped  = true;
                    jump_va = in.target_va;
                }
                break;
            case IK_LOOP: {
                if (in.subop == 3U) {
                    if (ws->ir_r[1] == 0ULL) { jumped = true; jump_va = in.target_va; }
                } else {
                    ws->ir_r[1]--;
                    bool take = (ws->ir_r[1] != 0ULL);
                    if (in.subop == 1U) take = take && fl->zf;
                    else if (in.subop == 2U) take = take && !fl->zf;
                    if (take) { jumped = true; jump_va = in.target_va; }
                }
                break;
            }
            case IK_CALL_HELPER: {
                if (in.helper_idx >= 0 && (uint32_t)in.helper_idx < ws->helper_count) {
                    ws->ir_r[4] -= 8ULL;
                    ir_mem_write_n(ws, ws->ir_r[4], 64U, in.imm);
                    if (!exec_ir_func(ws, &ws->helpers[(uint32_t)in.helper_idx], in.imm, depth + 1U, io_steps)) {
                        return false;
                    }
                }
                break;
            }
            case IK_CALL_PIC_NEXT:
                ws->ir_r[4] -= 8ULL;
                ir_mem_write_n(ws, ws->ir_r[4], 64U, in.imm);
                break;
            case IK_CALL_EXT_STUB:
                ws->ir_r[0] = 0ULL;
                break;
            case IK_RET: {
                const uint64_t ret_va = ir_mem_read_n(ws, ws->ir_r[4], 64U);
                ws->ir_r[4] += 8ULL + in.imm;
                if (ret_va == expected_ret_va || ret_va == kNxRetSentinel) {
                    return true;
                }
                jumped  = true;
                jump_va = ret_va;
                break;
            }
            case IK_TRAP_CHK_FAIL:
                ws->ir_r[0] = kNxChkFailRet;
                return true;
            case IK_TRAP_HALT:
                return true;

            // ---------------- SSE2 / Vector Execution ----------------
            case IK_SSE_MOV128: {
                const IrXmm v = ir_read_xmm_op(ws, in, in.src1);
                if (in.dst.loc == LOC_XMM) ws->ir_xmm[in.dst.reg & 15U] = v;
                else ir_mem_write128(ws, ea, v);
                break;
            }
            case IK_SSE_MOVSS: {
                if (in.dst.loc == LOC_XMM) {
                    IrXmm &d = ws->ir_xmm[in.dst.reg & 15U];
                    if (in.src1.loc == LOC_XMM) {
                        d.u32[0] = ws->ir_xmm[in.src1.reg & 15U].u32[0];
                    } else {
                        d.u64[0] = (uint32_t)ir_mem_read_n(ws, ea, 32U);
                        d.u64[1] = 0ULL;
                    }
                } else {
                    ir_mem_write_n(ws, ea, 32U, ws->ir_xmm[in.src1.reg & 15U].u32[0]);
                }
                break;
            }
            case IK_SSE_MOVSD: {
                if (in.dst.loc == LOC_XMM) {
                    IrXmm &d = ws->ir_xmm[in.dst.reg & 15U];
                    if (in.src1.loc == LOC_XMM) {
                        d.u64[0] = ws->ir_xmm[in.src1.reg & 15U].u64[0];
                    } else {
                        d.u64[0] = ir_mem_read_n(ws, ea, 64U);
                        d.u64[1] = 0ULL;
                    }
                } else {
                    ir_mem_write_n(ws, ea, 64U, ws->ir_xmm[in.src1.reg & 15U].u64[0]);
                }
                break;
            }
            case IK_SSE_MOVQ_LOAD: {
                IrXmm &d = ws->ir_xmm[in.dst.reg & 15U];
                d.u64[0] = (in.src1.loc == LOC_XMM) ? ws->ir_xmm[in.src1.reg & 15U].u64[0]
                                                    : ir_mem_read_n(ws, ea, 64U);
                d.u64[1] = 0ULL;
                break;
            }
            case IK_SSE_MOVQ_STORE: {
                const uint64_t v = ws->ir_xmm[in.src1.reg & 15U].u64[0];
                if (in.dst.loc == LOC_XMM) {
                    ws->ir_xmm[in.dst.reg & 15U].u64[0] = v;
                    ws->ir_xmm[in.dst.reg & 15U].u64[1] = 0ULL;
                } else {
                    ir_mem_write_n(ws, ea, 64U, v);
                }
                break;
            }
            case IK_SSE_MOV_GPR2X: {
                IrXmm &d = ws->ir_xmm[in.dst.reg & 15U];
                d.u64[0] = ir_read_op(ws, in, in.src1, ea, need_ea);
                d.u64[1] = 0ULL;
                break;
            }
            case IK_SSE_MOV_X2GPR: {
                const IrXmm &s = ws->ir_xmm[in.src1.reg & 15U];
                const uint64_t v = (in.op_bits == 64U) ? s.u64[0] : (uint64_t)s.u32[0];
                ir_write_op(ws, in, in.dst, v, ea, need_ea);
                break;
            }
            case IK_SSE_MOVL: {
                if (in.subop == 1U) {
                    ir_mem_write_n(ws, ea, 64U, ws->ir_xmm[in.src1.reg & 15U].u64[0]);
                } else if (in.subop == 2U) {
                    const uint64_t v = (in.src1.loc == LOC_XMM) ? ws->ir_xmm[in.src1.reg & 15U].u64[0]
                                                                : ir_mem_read_n(ws, ea, 64U);
                    ws->ir_xmm[in.dst.reg & 15U].u64[0] = v;
                    ws->ir_xmm[in.dst.reg & 15U].u64[1] = v;
                } else {
                    if (in.src1.loc == LOC_XMM) {
                        ws->ir_xmm[in.dst.reg & 15U].u64[0] = ws->ir_xmm[in.src1.reg & 15U].u64[1];
                    } else {
                        ws->ir_xmm[in.dst.reg & 15U].u64[0] = ir_mem_read_n(ws, ea, 64U);
                    }
                }
                break;
            }
            case IK_SSE_MOVH: {
                if (in.subop == 1U) {
                    ir_mem_write_n(ws, ea, 64U, ws->ir_xmm[in.src1.reg & 15U].u64[1]);
                } else {
                    if (in.src1.loc == LOC_XMM) {
                        ws->ir_xmm[in.dst.reg & 15U].u64[1] = ws->ir_xmm[in.src1.reg & 15U].u64[0];
                    } else {
                        ws->ir_xmm[in.dst.reg & 15U].u64[1] = ir_mem_read_n(ws, ea, 64U);
                    }
                }
                break;
            }
            case IK_SSE_LOGIC: {
                IrXmm &d       = ws->ir_xmm[in.dst.reg & 15U];
                const IrXmm s  = ir_read_xmm_op(ws, in, in.src1);
                if (in.subop == 0U) { d.u64[0] ^= s.u64[0]; d.u64[1] ^= s.u64[1]; }
                else if (in.subop == 1U) { d.u64[0] |= s.u64[0]; d.u64[1] |= s.u64[1]; }
                else if (in.subop == 2U) { d.u64[0] &= s.u64[0]; d.u64[1] &= s.u64[1]; }
                else { d.u64[0] = (~d.u64[0]) & s.u64[0]; d.u64[1] = (~d.u64[1]) & s.u64[1]; }
                break;
            }
            case IK_SSE_PADD: {
                IrXmm &d      = ws->ir_xmm[in.dst.reg & 15U];
                const IrXmm s = ir_read_xmm_op(ws, in, in.src1);
                if (in.subop == 0U) { for (int i = 0; i < 16; ++i) d.u8[i] = (uint8_t)(d.u8[i] + s.u8[i]); }
                else if (in.subop == 1U) { for (int i = 0; i < 8; ++i) d.u16[i] = (uint16_t)(d.u16[i] + s.u16[i]); }
                else if (in.subop == 2U) { for (int i = 0; i < 4; ++i) d.u32[i] = (uint32_t)(d.u32[i] + s.u32[i]); }
                else if (in.subop == 3U) { d.u64[0] += s.u64[0]; d.u64[1] += s.u64[1]; }
                else if (in.subop == 4U) {
                    for (int i = 0; i < 16; ++i) {
                        const uint32_t v = (uint32_t)d.u8[i] + (uint32_t)s.u8[i];
                        d.u8[i] = (v > 255U) ? 255U : (uint8_t)v;
                    }
                } else {
                    for (int i = 0; i < 8; ++i) {
                        const uint32_t v = (uint32_t)d.u16[i] + (uint32_t)s.u16[i];
                        d.u16[i] = (v > 65535U) ? 65535U : (uint16_t)v;
                    }
                }
                break;
            }
            case IK_SSE_PSUB: {
                IrXmm &d      = ws->ir_xmm[in.dst.reg & 15U];
                const IrXmm s = ir_read_xmm_op(ws, in, in.src1);
                if (in.subop == 0U) { for (int i = 0; i < 16; ++i) d.u8[i] = (uint8_t)(d.u8[i] - s.u8[i]); }
                else if (in.subop == 1U) { for (int i = 0; i < 8; ++i) d.u16[i] = (uint16_t)(d.u16[i] - s.u16[i]); }
                else if (in.subop == 2U) { for (int i = 0; i < 4; ++i) d.u32[i] = (uint32_t)(d.u32[i] - s.u32[i]); }
                else if (in.subop == 3U) { d.u64[0] -= s.u64[0]; d.u64[1] -= s.u64[1]; }
                else if (in.subop == 4U) {
                    for (int i = 0; i < 16; ++i) d.u8[i] = (d.u8[i] > s.u8[i]) ? (uint8_t)(d.u8[i] - s.u8[i]) : 0U;
                } else {
                    for (int i = 0; i < 8; ++i) d.u16[i] = (d.u16[i] > s.u16[i]) ? (uint16_t)(d.u16[i] - s.u16[i]) : 0U;
                }
                break;
            }
            case IK_SSE_PMUL: {
                IrXmm &d      = ws->ir_xmm[in.dst.reg & 15U];
                const IrXmm s = ir_read_xmm_op(ws, in, in.src1);
                if (in.subop == 0U) {
                    for (int i = 0; i < 8; ++i) d.u16[i] = (uint16_t)((uint32_t)d.u16[i] * (uint32_t)s.u16[i]);
                } else if (in.subop == 1U) {
                    const uint64_t p0 = (uint64_t)d.u32[0] * (uint64_t)s.u32[0];
                    const uint64_t p1 = (uint64_t)d.u32[2] * (uint64_t)s.u32[2];
                    d.u64[0] = p0;
                    d.u64[1] = p1;
                } else {
                    for (int i = 0; i < 4; ++i) d.u32[i] = (uint32_t)((uint64_t)d.u32[i] * (uint64_t)s.u32[i]);
                }
                break;
            }
            case IK_SSE_PMINMAX: {
                IrXmm &d      = ws->ir_xmm[in.dst.reg & 15U];
                const IrXmm s = ir_read_xmm_op(ws, in, in.src1);
                if (in.subop == 0U) { for (int i = 0; i < 16; ++i) if (s.u8[i] < d.u8[i]) d.u8[i] = s.u8[i]; }
                else if (in.subop == 1U) { for (int i = 0; i < 16; ++i) if (s.u8[i] > d.u8[i]) d.u8[i] = s.u8[i]; }
                else if (in.subop == 2U) { for (int i = 0; i < 8; ++i) if ((int16_t)s.u16[i] < (int16_t)d.u16[i]) d.u16[i] = s.u16[i]; }
                else if (in.subop == 3U) { for (int i = 0; i < 8; ++i) if ((int16_t)s.u16[i] > (int16_t)d.u16[i]) d.u16[i] = s.u16[i]; }
                else if (in.subop == 4U) { for (int i = 0; i < 16; ++i) d.u8[i] = (uint8_t)(((uint32_t)d.u8[i] + (uint32_t)s.u8[i] + 1U) >> 1); }
                else if (in.subop == 5U) { for (int i = 0; i < 8; ++i) d.u16[i] = (uint16_t)(((uint32_t)d.u16[i] + (uint32_t)s.u16[i] + 1U) >> 1); }
                else {
                    uint64_t lo = 0ULL, hi = 0ULL;
                    for (int i = 0; i < 8; ++i) {
                        lo += (d.u8[i] >= s.u8[i]) ? (d.u8[i] - s.u8[i]) : (s.u8[i] - d.u8[i]);
                        hi += (d.u8[i + 8] >= s.u8[i + 8]) ? (d.u8[i + 8] - s.u8[i + 8]) : (s.u8[i + 8] - d.u8[i + 8]);
                    }
                    d.u64[0] = lo;
                    d.u64[1] = hi;
                }
                break;
            }
            case IK_SSE_PSHUF: {
                const IrXmm s    = ir_read_xmm_op(ws, in, in.src1);
                const uint8_t im = (uint8_t)in.imm;
                IrXmm r          = ws->ir_xmm[in.dst.reg & 15U];
                if (in.subop == 0U) {
                    for (int i = 0; i < 4; ++i) r.u32[i] = s.u32[(im >> (i * 2)) & 3U];
                } else if (in.subop == 1U) {
                    r = s;
                    for (int i = 0; i < 4; ++i) r.u16[4 + i] = s.u16[4 + ((im >> (i * 2)) & 3U)];
                } else if (in.subop == 2U) {
                    r = s;
                    for (int i = 0; i < 4; ++i) r.u16[i] = s.u16[(im >> (i * 2)) & 3U];
                } else if (in.subop == 3U) {
                    const IrXmm d0 = r;
                    r.u32[0] = d0.u32[im & 3U];
                    r.u32[1] = d0.u32[(im >> 2) & 3U];
                    r.u32[2] = s.u32[(im >> 4) & 3U];
                    r.u32[3] = s.u32[(im >> 6) & 3U];
                } else {
                    const IrXmm d0 = r;
                    r.u64[0] = d0.u64[im & 1U];
                    r.u64[1] = s.u64[(im >> 1) & 1U];
                }
                ws->ir_xmm[in.dst.reg & 15U] = r;
                break;
            }
            case IK_SSE_PSHUFB: {
                const IrXmm d0 = ws->ir_xmm[in.dst.reg & 15U];
                const IrXmm s  = ir_read_xmm_op(ws, in, in.src1);
                IrXmm r;
                for (int i = 0; i < 16; ++i) {
                    r.u8[i] = (s.u8[i] & 0x80U) ? 0U : d0.u8[s.u8[i] & 0x0FU];
                }
                ws->ir_xmm[in.dst.reg & 15U] = r;
                break;
            }
            case IK_SSE_PALIGNR: {
                const IrXmm d0   = ws->ir_xmm[in.dst.reg & 15U];
                const IrXmm s    = ir_read_xmm_op(ws, in, in.src1);
                const uint32_t k = (uint32_t)(in.imm & 0xFFULL);
                IrXmm r;
                for (uint32_t i = 0U; i < 16U; ++i) {
                    const uint32_t pos = k + i;
                    if (pos < 16U) r.u8[i] = s.u8[pos];
                    else if (pos < 32U) r.u8[i] = d0.u8[pos - 16U];
                    else r.u8[i] = 0U;
                }
                ws->ir_xmm[in.dst.reg & 15U] = r;
                break;
            }
            case IK_SSE_PSHIFT_IMM:
            case IK_SSE_PSHIFT_XMM: {
                IrXmm &d = ws->ir_xmm[in.dst.reg & 15U];
                const uint64_t cnt = (in.kind == IK_SSE_PSHIFT_IMM)
                                         ? (in.imm & 0xFFULL)
                                         : ir_read_xmm_op(ws, in, in.src1).u64[0];
                if (in.kind == IK_SSE_PSHIFT_IMM && (in.subop == 3U || in.subop == 7U)) {
                    const IrXmm old = d;
                    const uint32_t bc = (cnt > 16ULL) ? 16U : (uint32_t)cnt;
                    if (in.subop == 3U) { // PSRLDQ
                        for (uint32_t i = 0U; i < 16U; ++i) d.u8[i] = (i + bc < 16U) ? old.u8[i + bc] : 0U;
                    } else { // PSLLDQ
                        for (uint32_t i = 0U; i < 16U; ++i) d.u8[i] = (i >= bc) ? old.u8[i - bc] : 0U;
                    }
                } else if (in.op_bits == 16U) {
                    for (int i = 0; i < 8; ++i) {
                        if (in.subop == 2U) d.u16[i] = (cnt >= 16ULL) ? 0U : (uint16_t)(d.u16[i] >> cnt);
                        else if (in.subop == 6U) d.u16[i] = (cnt >= 16ULL) ? 0U : (uint16_t)(d.u16[i] << cnt);
                        else {
                            const uint32_t sc = (cnt >= 15ULL) ? 15U : (uint32_t)cnt;
                            const uint16_t v  = d.u16[i];
                            d.u16[i] = (v & 0x8000U) ? (uint16_t)((v >> sc) | ((sc == 0U) ? 0U : (uint16_t)(0xFFFFU << (16U - sc))))
                                                     : (uint16_t)(v >> sc);
                        }
                    }
                } else if (in.op_bits == 32U) {
                    for (int i = 0; i < 4; ++i) {
                        if (in.subop == 2U) d.u32[i] = (cnt >= 32ULL) ? 0U : (d.u32[i] >> cnt);
                        else if (in.subop == 6U) d.u32[i] = (cnt >= 32ULL) ? 0U : (d.u32[i] << cnt);
                        else {
                            const uint32_t sc = (cnt >= 31ULL) ? 31U : (uint32_t)cnt;
                            const uint32_t v  = d.u32[i];
                            d.u32[i] = (v & 0x80000000U) ? ((v >> sc) | ((sc == 0U) ? 0U : (0xFFFFFFFFU << (32U - sc))))
                                                         : (v >> sc);
                        }
                    }
                } else {
                    for (int i = 0; i < 2; ++i) {
                        if (in.subop == 2U) d.u64[i] = (cnt >= 64ULL) ? 0ULL : (d.u64[i] >> cnt);
                        else if (in.subop == 6U) d.u64[i] = (cnt >= 64ULL) ? 0ULL : (d.u64[i] << cnt);
                    }
                }
                break;
            }
            case IK_SSE_PUNPCK: {
                const IrXmm d0 = ws->ir_xmm[in.dst.reg & 15U];
                const IrXmm s  = ir_read_xmm_op(ws, in, in.src1);
                IrXmm r;
                if (in.subop == 0U) { for (int i = 0; i < 8; ++i) { r.u8[2 * i] = d0.u8[i]; r.u8[2 * i + 1] = s.u8[i]; } }
                else if (in.subop == 1U) { for (int i = 0; i < 4; ++i) { r.u16[2 * i] = d0.u16[i]; r.u16[2 * i + 1] = s.u16[i]; } }
                else if (in.subop == 2U) { r.u32[0] = d0.u32[0]; r.u32[1] = s.u32[0]; r.u32[2] = d0.u32[1]; r.u32[3] = s.u32[1]; }
                else if (in.subop == 3U) { r.u64[0] = d0.u64[0]; r.u64[1] = s.u64[0]; }
                else if (in.subop == 4U) { for (int i = 0; i < 8; ++i) { r.u8[2 * i] = d0.u8[8 + i]; r.u8[2 * i + 1] = s.u8[8 + i]; } }
                else if (in.subop == 5U) { for (int i = 0; i < 4; ++i) { r.u16[2 * i] = d0.u16[4 + i]; r.u16[2 * i + 1] = s.u16[4 + i]; } }
                else if (in.subop == 6U) { r.u32[0] = d0.u32[2]; r.u32[1] = s.u32[2]; r.u32[2] = d0.u32[3]; r.u32[3] = s.u32[3]; }
                else { r.u64[0] = d0.u64[1]; r.u64[1] = s.u64[1]; }
                ws->ir_xmm[in.dst.reg & 15U] = r;
                break;
            }
            case IK_SSE_PCMP: {
                IrXmm &d      = ws->ir_xmm[in.dst.reg & 15U];
                const IrXmm s = ir_read_xmm_op(ws, in, in.src1);
                if (in.subop == 0U) { for (int i = 0; i < 16; ++i) d.u8[i] = (d.u8[i] == s.u8[i]) ? 0xFFU : 0U; }
                else if (in.subop == 1U) { for (int i = 0; i < 8; ++i) d.u16[i] = (d.u16[i] == s.u16[i]) ? 0xFFFFU : 0U; }
                else if (in.subop == 2U) { for (int i = 0; i < 4; ++i) d.u32[i] = (d.u32[i] == s.u32[i]) ? 0xFFFFFFFFU : 0U; }
                else if (in.subop == 3U) { for (int i = 0; i < 16; ++i) d.u8[i] = ((int8_t)d.u8[i] > (int8_t)s.u8[i]) ? 0xFFU : 0U; }
                else if (in.subop == 4U) { for (int i = 0; i < 8; ++i) d.u16[i] = ((int16_t)d.u16[i] > (int16_t)s.u16[i]) ? 0xFFFFU : 0U; }
                else { for (int i = 0; i < 4; ++i) d.u32[i] = ((int32_t)d.u32[i] > (int32_t)s.u32[i]) ? 0xFFFFFFFFU : 0U; }
                break;
            }
            case IK_SSE_PTEST: {
                const IrXmm a = ir_read_xmm_op(ws, in, in.src1);
                const IrXmm b = ir_read_xmm_op(ws, in, in.src2);
                fl->zf = (((a.u64[0] & b.u64[0]) | (a.u64[1] & b.u64[1])) == 0ULL);
                fl->cf = (((~a.u64[0] & b.u64[0]) | (~a.u64[1] & b.u64[1])) == 0ULL);
                fl->of = fl->sf = fl->pf = false;
                break;
            }
            case IK_SSE_PMOVMSKB: {
                const IrXmm &s = ws->ir_xmm[in.src1.reg & 15U];
                uint32_t mask = 0U;
                for (uint32_t i = 0U; i < 16U; ++i) {
                    if (s.u8[i] & 0x80U) mask |= (1U << i);
                }
                ws->ir_r[in.dst.reg & 15U] = (uint64_t)mask;
                break;
            }
            case IK_SSE_PINSR: {
                IrXmm &d = ws->ir_xmm[in.dst.reg & 15U];
                const uint64_t v = ir_read_op(ws, in, in.src1, ea, need_ea);
                if (in.op_bits == 8U) d.u8[in.imm & 15ULL] = (uint8_t)v;
                else if (in.op_bits == 16U) d.u16[in.imm & 7ULL] = (uint16_t)v;
                else if (in.op_bits == 32U) d.u32[in.imm & 3ULL] = (uint32_t)v;
                else d.u64[in.imm & 1ULL] = v;
                break;
            }
            case IK_SSE_PEXTR: {
                const IrXmm &s = ws->ir_xmm[in.src1.reg & 15U];
                uint64_t v = 0ULL;
                if (in.op_bits == 8U) v = s.u8[in.imm & 15ULL];
                else if (in.op_bits == 16U) v = s.u16[in.imm & 7ULL];
                else if (in.op_bits == 32U) v = s.u32[in.imm & 3ULL];
                else v = s.u64[in.imm & 1ULL];
                ir_write_op(ws, in, in.dst, v, ea, need_ea);
                break;
            }
        }

        if (jumped) {
            idx = bsearch_insn(fn, jump_va);
            if (idx < 0) return false;
        } else {
            const uint64_t next_va = in.va + (uint64_t)in.len;
            if ((uint32_t)(idx + 1) < fn->insn_count && fn->insns[idx + 1].va == next_va) {
                ++idx;
            } else {
                idx = bsearch_insn(fn, next_va);
                if (idx < 0) return true;
            }
        }
    }
    return true;
}

bool eval_sliced_ir(SlicerWorkspace *ws,
                    uint64_t arg0,
                    uint64_t arg1,
                    uint64_t arg2,
                    uint64_t arg3,
                    uint64_t *out_rax) {
    if (!ws || !ws->root_fn.valid || !out_rax) return false;

    kmemset(ws->ir_r, 0, sizeof(ws->ir_r));
    kmemset(ws->ir_xmm, 0, sizeof(ws->ir_xmm));
    kmemset(ws->ir_stack, 0, sizeof(ws->ir_stack));

    ws->ir_r[4] = kNxInitRsp;
    ir_mem_write_n(ws, kNxInitRsp, 64U, kNxRetSentinel);

    if (g_target.is_pe64) {
        ws->ir_r[1] = arg0;
        ws->ir_r[2] = arg1;
        ws->ir_r[8] = arg2;
        ws->ir_r[9] = arg3;
    } else {
        ws->ir_r[7] = arg0;
        ws->ir_r[6] = arg1;
        ws->ir_r[2] = arg2;
        ws->ir_r[1] = arg3;
    }

    uint32_t steps = 0U;
    const bool ok = exec_ir_func(ws, &ws->root_fn, kNxRetSentinel, 0U, &steps);
    *out_rax = ws->ir_r[0];
    return ok;
}

// ============================================================================
// Standalone Dependency-Free Compilable C99 Emitter
// ============================================================================

void fmt_ea_c99(const MemOpDesc &m, char *out, size_t cap) {
    if (m.is_rip_rel) {
        ksnprintf(out, cap, "0x%016llxULL", (unsigned long long)m.rip_va);
        return;
    }
    char core[104];
    size_t pos = 0U;
    core[0] = '\0';

    if (m.has_base) {
        pos += (size_t)ksnprintf(core + pos, sizeof(core) - pos, "r[%u]", (unsigned)(m.base_reg & 15U));
    }
    if (m.has_index) {
        if (pos > 0U) {
            pos += (size_t)ksnprintf(core + pos, sizeof(core) - pos, " + ");
        }
        if (m.scale > 1U) {
            pos += (size_t)ksnprintf(core + pos, sizeof(core) - pos, "(r[%u] * %uULL)",
                                     (unsigned)(m.index_reg & 15U), (unsigned)m.scale);
        } else {
            pos += (size_t)ksnprintf(core + pos, sizeof(core) - pos, "r[%u]",
                                     (unsigned)(m.index_reg & 15U));
        }
    }
    if (m.disp != 0 || pos == 0U) {
        if (m.disp >= 0) {
            if (pos > 0U) {
                ksnprintf(core + pos, sizeof(core) - pos, " + 0x%llxULL", (unsigned long long)m.disp);
            } else {
                ksnprintf(core + pos, sizeof(core) - pos, "0x%llxULL", (unsigned long long)m.disp);
            }
        } else {
            const uint64_t mag = 0ULL - (uint64_t)m.disp;
            if (pos > 0U) {
                ksnprintf(core + pos, sizeof(core) - pos, " - 0x%llxULL", (unsigned long long)mag);
            } else {
                ksnprintf(core + pos, sizeof(core) - pos, "(0ULL - 0x%llxULL)", (unsigned long long)mag);
            }
        }
    }

    if (m.addr32) {
        ksnprintf(out, cap, "((uint64_t)(uint32_t)(%s))", core);
    } else {
        ksnprintf(out, cap, "(%s)", core);
    }
}

void fmt_read_c99(const SlicedInsn &in, const OperandDesc &op, const char *ea_expr, char *out, size_t cap) {
    if (op.loc == LOC_IMM) {
        ksnprintf(out, cap, "0x%llxULL", (unsigned long long)(in.imm & u64_mask(op.bits)));
        return;
    }
    if (op.loc == LOC_GPR) {
        const unsigned reg = (unsigned)(op.reg & 15U);
        if (op.bits == 64U) ksnprintf(out, cap, "r[%u]", reg);
        else if (op.bits == 32U) ksnprintf(out, cap, "((uint64_t)(uint32_t)r[%u])", reg);
        else if (op.bits == 16U) ksnprintf(out, cap, "((uint64_t)(uint16_t)r[%u])", reg);
        else if (op.high8) ksnprintf(out, cap, "((uint64_t)(uint8_t)(r[%u] >> 8))", reg);
        else ksnprintf(out, cap, "((uint64_t)(uint8_t)r[%u])", reg);
        return;
    }
    if (op.loc == LOC_MEM) {
        if (in.mem.seg == SEG_FS) {
            ksnprintf(out, cap, "nx_read_fs(%uU, %s)", (unsigned)op.bits, ea_expr);
        } else if (in.mem.seg == SEG_GS) {
            copy_str(out, cap, "0ULL");
        } else if (op.bits == 8U) {
            ksnprintf(out, cap, "((uint64_t)nx_read8(%s, stack))", ea_expr);
        } else if (op.bits == 16U) {
            ksnprintf(out, cap, "((uint64_t)nx_read16(%s, stack))", ea_expr);
        } else if (op.bits == 32U) {
            ksnprintf(out, cap, "((uint64_t)nx_read32(%s, stack))", ea_expr);
        } else {
            ksnprintf(out, cap, "nx_read64(%s, stack)", ea_expr);
        }
        return;
    }
    copy_str(out, cap, "0ULL");
}

void fmt_write_c99(const SlicedInsn &in,
                   const OperandDesc &op,
                   const char *ea_expr,
                   const char *val_expr,
                   char *out,
                   size_t cap) {
    if (op.loc == LOC_GPR) {
        const unsigned reg = (unsigned)(op.reg & 15U);
        if (op.bits == 64U) {
            ksnprintf(out, cap, "r[%u] = (uint64_t)(%s);", reg, val_expr);
        } else if (op.bits == 32U) {
            ksnprintf(out, cap, "r[%u] = (uint64_t)(uint32_t)(%s);", reg, val_expr);
        } else if (op.bits == 16U) {
            ksnprintf(out, cap, "r[%u] = (r[%u] & ~0xFFFFULL) | ((uint64_t)(uint16_t)(%s));",
                      reg, reg, val_expr);
        } else if (op.high8) {
            ksnprintf(out, cap, "r[%u] = (r[%u] & ~0xFF00ULL) | (((uint64_t)(uint8_t)(%s)) << 8);",
                      reg, reg, val_expr);
        } else {
            ksnprintf(out, cap, "r[%u] = (r[%u] & ~0xFFULL) | ((uint64_t)(uint8_t)(%s));",
                      reg, reg, val_expr);
        }
        return;
    }
    if (op.loc == LOC_MEM) {
        if (in.mem.seg != SEG_NONE) {
            ksnprintf(out, cap, "(void)(%s);", val_expr);
        } else if (op.bits == 8U) {
            ksnprintf(out, cap, "nx_write8(%s, (uint8_t)(%s), stack);", ea_expr, val_expr);
        } else if (op.bits == 16U) {
            ksnprintf(out, cap, "nx_write16(%s, (uint16_t)(%s), stack);", ea_expr, val_expr);
        } else if (op.bits == 32U) {
            ksnprintf(out, cap, "nx_write32(%s, (uint32_t)(%s), stack);", ea_expr, val_expr);
        } else {
            ksnprintf(out, cap, "nx_write64(%s, (uint64_t)(%s), stack);", ea_expr, val_expr);
        }
        return;
    }
    ksnprintf(out, cap, "(void)(%s);", val_expr);
}

void fmt_read_xmm_c99(const OperandDesc &op, const char *ea_expr, char *out, size_t cap) {
    if (op.loc == LOC_XMM) {
        ksnprintf(out, cap, "xmm[%u]", (unsigned)(op.reg & 15U));
    } else if (op.bits == 32U) {
        ksnprintf(out, cap, "nx_xmm_from_u32(nx_read32(%s, stack))", ea_expr);
    } else if (op.bits == 64U) {
        ksnprintf(out, cap, "nx_xmm_from_u64(nx_read64(%s, stack))", ea_expr);
    } else {
        ksnprintf(out, cap, "nx_read128(%s, stack)", ea_expr);
    }
}

void emit_c99_runtime_preamble(SlicerWorkspace *ws) {
    cbuf_printf(ws,
        "/*\n"
        " * Generated by NEXUS-RE OS v11.0 Multi-Block Binary-to-C99 Translating Slicer\n"
        " * Target   : %s (%s)\n"
        " * Function : %s @ 0x%08llx .. 0x%08llx (%u blocks, %u insns, %u backedges, %u SSE2)\n"
        " */\n\n"
        "#include <stdint.h>\n"
        "#include <stddef.h>\n"
        "#include <stdbool.h>\n"
        "#include <string.h>\n\n"
        "#define NX_STACK_BASE        0x%08llxULL\n"
        "#define NX_STACK_SIZE        %lluULL\n"
        "#define NX_INIT_RSP          0x%08llxULL\n"
        "#define NX_RET_SENTINEL      0x%016llxULL\n"
        "#define NX_FS_CANARY_0x28    0x%016llxULL\n"
        "#define NX_CHK_FAIL_RET      0x%08llxULL\n"
        "#define NX_MAX_LOOP_STEPS    2000000U\n\n"
        "typedef union {\n"
        "    uint8_t  u8[16];\n"
        "    uint16_t u16[8];\n"
        "    uint32_t u32[4];\n"
        "    uint64_t u64[2];\n"
        "} nx_xmm_t;\n\n"
        "typedef struct {\n"
        "    bool cf, zf, sf, of, pf, df;\n"
        "} nx_flags_t;\n\n",
        g_target.filepath,
        g_target.is_pe64 ? "Win64 PE32+ MS-x64 ABI" : "ELF64 x86_64 SysV ABI",
        ws->root_fn.raw_name,
        (unsigned long long)ws->root_fn.start_addr,
        (unsigned long long)ws->root_fn.end_addr,
        (unsigned)ws->root_fn.block_count,
        (unsigned)ws->root_fn.insn_count,
        (unsigned)ws->root_fn.loop_backedges,
        (unsigned)ws->root_fn.simd_insns,
        (unsigned long long)kNxStackBase,
        (unsigned long long)kNxStackSize,
        (unsigned long long)kNxInitRsp,
        (unsigned long long)kNxRetSentinel,
        (unsigned long long)kNxFsCanary0x28,
        (unsigned long long)kNxChkFailRet);

    // Emit captured .rodata / .data constant closure arrays verbatim
    if (ws->rodata_count > 0U) {
        cbuf_puts(ws, "/* Captured .rodata / .data constant lookup closure */\n");
        for (uint32_t r = 0U; r < ws->rodata_count; ++r) {
            const RodataRegion &reg = ws->rodata[r];
            const uint8_t *bytes    = ws->rodata_pool + reg.pool_offset;
            if (reg.sym_label[0] != '\0') {
                cbuf_printf(ws, "/* Symbol: %s @ 0x%08llx (%u bytes) */\n",
                            reg.sym_label, (unsigned long long)reg.start_va, (unsigned)reg.size);
            }
            cbuf_printf(ws, "static const uint8_t g_rodata_0x%08llx[%u] = {\n",
                        (unsigned long long)reg.start_va, (unsigned)reg.size);
            for (uint32_t i = 0U; i < reg.size; ++i) {
                if ((i & 15U) == 0U) cbuf_puts(ws, "    ");
                cbuf_printf(ws, "0x%02xU%s", (unsigned)bytes[i], (i + 1U < reg.size) ? "," : "");
                if ((i & 15U) == 15U || i + 1U == reg.size) cbuf_puts(ws, "\n");
                else cbuf_puts(ws, " ");
            }
            cbuf_puts(ws, "};\n\n");
        }
    }

    // Emit memory helpers (stack + .rodata closure + fs:[0x28])
    cbuf_puts(ws,
        "static inline uint8_t nx_read8(uint64_t addr, const uint8_t *stack) {\n"
        "    if (addr >= NX_STACK_BASE && addr < (NX_STACK_BASE + NX_STACK_SIZE)) {\n"
        "        return stack[addr - NX_STACK_BASE];\n"
        "    }\n");
    for (uint32_t r = 0U; r < ws->rodata_count; ++r) {
        const RodataRegion &reg = ws->rodata[r];
        cbuf_printf(ws,
            "    if (addr >= 0x%08llxULL && addr < (0x%08llxULL + %uULL)) {\n"
            "        return g_rodata_0x%08llx[addr - 0x%08llxULL];\n"
            "    }\n",
            (unsigned long long)reg.start_va,
            (unsigned long long)reg.start_va,
            (unsigned)reg.size,
            (unsigned long long)reg.start_va,
            (unsigned long long)reg.start_va);
    }
    cbuf_puts(ws,
        "#ifdef NX_ALLOW_HOST_PTRS\n"
        "    if (addr >= 0x100000000ULL) return *(const uint8_t *)(uintptr_t)addr;\n"
        "#endif\n"
        "    return 0U;\n"
        "}\n\n"
        "static inline void nx_write8(uint64_t addr, uint8_t val, uint8_t *stack) {\n"
        "    if (addr >= NX_STACK_BASE && addr < (NX_STACK_BASE + NX_STACK_SIZE)) {\n"
        "        stack[addr - NX_STACK_BASE] = val;\n"
        "        return;\n"
        "    }\n"
        "#ifdef NX_ALLOW_HOST_PTRS\n"
        "    if (addr >= 0x100000000ULL) *(uint8_t *)(uintptr_t)addr = val;\n"
        "#endif\n"
        "}\n\n"
        "static inline uint16_t nx_read16(uint64_t a, const uint8_t *s) {\n"
        "    return (uint16_t)nx_read8(a, s) | ((uint16_t)nx_read8(a + 1ULL, s) << 8);\n"
        "}\n"
        "static inline uint32_t nx_read32(uint64_t a, const uint8_t *s) {\n"
        "    return (uint32_t)nx_read16(a, s) | ((uint32_t)nx_read16(a + 2ULL, s) << 16);\n"
        "}\n"
        "static inline uint64_t nx_read64(uint64_t a, const uint8_t *s) {\n"
        "    return (uint64_t)nx_read32(a, s) | ((uint64_t)nx_read32(a + 4ULL, s) << 32);\n"
        "}\n"
        "static inline nx_xmm_t nx_read128(uint64_t a, const uint8_t *s) {\n"
        "    nx_xmm_t v;\n"
        "    v.u64[0] = nx_read64(a, s);\n"
        "    v.u64[1] = nx_read64(a + 8ULL, s);\n"
        "    return v;\n"
        "}\n"
        "static inline void nx_write16(uint64_t a, uint16_t v, uint8_t *s) {\n"
        "    nx_write8(a, (uint8_t)v, s);\n"
        "    nx_write8(a + 1ULL, (uint8_t)(v >> 8), s);\n"
        "}\n"
        "static inline void nx_write32(uint64_t a, uint32_t v, uint8_t *s) {\n"
        "    nx_write16(a, (uint16_t)v, s);\n"
        "    nx_write16(a + 2ULL, (uint16_t)(v >> 16), s);\n"
        "}\n"
        "static inline void nx_write64(uint64_t a, uint64_t v, uint8_t *s) {\n"
        "    nx_write32(a, (uint32_t)v, s);\n"
        "    nx_write32(a + 4ULL, (uint32_t)(v >> 32), s);\n"
        "}\n"
        "static inline void nx_write128(uint64_t a, nx_xmm_t v, uint8_t *s) {\n"
        "    nx_write64(a, v.u64[0], s);\n"
        "    nx_write64(a + 8ULL, v.u64[1], s);\n"
        "}\n"
        "static inline uint64_t nx_mask(uint32_t bits) {\n"
        "    return (bits >= 64U) ? ~0ULL : ((1ULL << bits) - 1ULL);\n"
        "}\n"
        "static inline uint64_t nx_sbit(uint32_t bits) {\n"
        "    return 1ULL << (bits - 1U);\n"
        "}\n"
        "static inline uint64_t nx_sext(uint64_t v, uint32_t bits) {\n"
        "    uint64_t m, s;\n"
        "    if (bits >= 64U) return v;\n"
        "    m = nx_mask(bits); s = nx_sbit(bits); v &= m;\n"
        "    return (v & s) ? (v | ~m) : v;\n"
        "}\n"
        "static inline uint64_t nx_read_fs(uint32_t bits, uint64_t off) {\n"
        "    return (off == 0x28ULL) ? (NX_FS_CANARY_0x28 & nx_mask(bits)) : 0ULL;\n"
        "}\n\n");

    // Emit exact ALU, Flag, Multiply/Divide, Bitwise & Condition Code helpers
    cbuf_puts(ws,
        "static inline void nx_szp(nx_flags_t *fl, uint32_t bits, uint64_t res) {\n"
        "    uint64_t r = res & nx_mask(bits);\n"
        "    uint8_t p = (uint8_t)(r & 0xFFU);\n"
        "    p ^= (uint8_t)(p >> 4); p ^= (uint8_t)(p >> 2); p ^= (uint8_t)(p >> 1);\n"
        "    fl->zf = (r == 0ULL);\n"
        "    fl->sf = ((r & nx_sbit(bits)) != 0ULL);\n"
        "    fl->pf = ((p & 1U) == 0U);\n"
        "}\n"
        "static inline uint64_t nx_add(nx_flags_t *fl, uint32_t bits, uint64_t a, uint64_t b) {\n"
        "    uint64_t m = nx_mask(bits), sb = nx_sbit(bits), r;\n"
        "    a &= m; b &= m; r = (a + b) & m;\n"
        "    fl->cf = (r < a);\n"
        "    fl->of = (((~(a ^ b)) & (a ^ r) & sb) != 0ULL);\n"
        "    nx_szp(fl, bits, r);\n"
        "    return r;\n"
        "}\n"
        "static inline uint64_t nx_adc(nx_flags_t *fl, uint32_t bits, uint64_t a, uint64_t b) {\n"
        "    uint64_t m = nx_mask(bits), sb = nx_sbit(bits), cin = fl->cf ? 1ULL : 0ULL, r;\n"
        "    a &= m; b &= m; r = (a + b + cin) & m;\n"
        "    fl->cf = cin ? (r <= a) : (r < a);\n"
        "    fl->of = (((~(a ^ b)) & (a ^ r) & sb) != 0ULL);\n"
        "    nx_szp(fl, bits, r);\n"
        "    return r;\n"
        "}\n"
        "static inline uint64_t nx_sub(nx_flags_t *fl, uint32_t bits, uint64_t a, uint64_t b) {\n"
        "    uint64_t m = nx_mask(bits), sb = nx_sbit(bits), r;\n"
        "    a &= m; b &= m; r = (a - b) & m;\n"
        "    fl->cf = (a < b);\n"
        "    fl->of = (((a ^ b) & (a ^ r) & sb) != 0ULL);\n"
        "    nx_szp(fl, bits, r);\n"
        "    return r;\n"
        "}\n"
        "static inline uint64_t nx_sbb(nx_flags_t *fl, uint32_t bits, uint64_t a, uint64_t b) {\n"
        "    uint64_t m = nx_mask(bits), sb = nx_sbit(bits), cin = fl->cf ? 1ULL : 0ULL, r;\n"
        "    a &= m; b &= m; r = (a - b - cin) & m;\n"
        "    fl->cf = cin ? (a <= b) : (a < b);\n"
        "    fl->of = (((a ^ b) & (a ^ r) & sb) != 0ULL);\n"
        "    nx_szp(fl, bits, r);\n"
        "    return r;\n"
        "}\n"
        "static inline uint64_t nx_logic(nx_flags_t *fl, uint32_t bits, uint64_t v) {\n"
        "    uint64_t r = v & nx_mask(bits);\n"
        "    fl->cf = false; fl->of = false;\n"
        "    nx_szp(fl, bits, r);\n"
        "    return r;\n"
        "}\n"
        "static inline uint64_t nx_inc(nx_flags_t *fl, uint32_t bits, uint64_t a) {\n"
        "    uint64_t m = nx_mask(bits), sb = nx_sbit(bits), r;\n"
        "    a &= m; r = (a + 1ULL) & m;\n"
        "    fl->of = (a == (sb - 1ULL));\n"
        "    nx_szp(fl, bits, r);\n"
        "    return r;\n"
        "}\n"
        "static inline uint64_t nx_dec(nx_flags_t *fl, uint32_t bits, uint64_t a) {\n"
        "    uint64_t m = nx_mask(bits), sb = nx_sbit(bits), r;\n"
        "    a &= m; r = (a - 1ULL) & m;\n"
        "    fl->of = (a == sb);\n"
        "    nx_szp(fl, bits, r);\n"
        "    return r;\n"
        "}\n"
        "static inline uint64_t nx_neg(nx_flags_t *fl, uint32_t bits, uint64_t a) {\n"
        "    uint64_t m = nx_mask(bits), sb = nx_sbit(bits), r;\n"
        "    a &= m; r = (0ULL - a) & m;\n"
        "    fl->cf = (a != 0ULL); fl->of = (a == sb);\n"
        "    nx_szp(fl, bits, r);\n"
        "    return r;\n"
        "}\n"
        "static inline uint64_t nx_umul128(uint64_t a, uint64_t b, uint64_t *hi) {\n"
        "    uint64_t a0 = (uint32_t)a, a1 = a >> 32, b0 = (uint32_t)b, b1 = b >> 32;\n"
        "    uint64_t p00 = a0 * b0, p01 = a0 * b1, p10 = a1 * b0, p11 = a1 * b1;\n"
        "    uint64_t mid = (p00 >> 32) + (uint32_t)p01 + (uint32_t)p10;\n"
        "    *hi = p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32);\n"
        "    return (mid << 32) | (uint32_t)p00;\n"
        "}\n"
        "static inline uint64_t nx_smul128(uint64_t a, uint64_t b, uint64_t *hi) {\n"
        "    uint64_t uhi = 0ULL, lo = nx_umul128(a, b, &uhi);\n"
        "    if (a & (1ULL << 63)) uhi -= b;\n"
        "    if (b & (1ULL << 63)) uhi -= a;\n"
        "    *hi = uhi;\n"
        "    return lo;\n"
        "}\n"
        "static inline void nx_udiv128(uint64_t hi, uint64_t lo, uint64_t d, uint64_t *q, uint64_t *r) {\n"
        "    uint64_t qq = 0ULL, rem; int i;\n"
        "    if (d == 0ULL) { *q = 0ULL; *r = 0ULL; return; }\n"
        "    if (hi == 0ULL) { *q = lo / d; *r = lo % d; return; }\n"
        "    if (hi >= d) hi %= d;\n"
        "    rem = hi;\n"
        "    for (i = 63; i >= 0; --i) {\n"
        "        uint64_t top = rem >> 63;\n"
        "        rem = (rem << 1) | ((lo >> i) & 1ULL);\n"
        "        if (top || rem >= d) { rem -= d; qq |= (1ULL << i); }\n"
        "    }\n"
        "    *q = qq; *r = rem;\n"
        "}\n"
        "static inline void nx_sdiv128(uint64_t hi, uint64_t lo, uint64_t d, uint64_t *q, uint64_t *r) {\n"
        "    bool nn, nd; uint64_t ud, uq = 0ULL, ur = 0ULL;\n"
        "    if (d == 0ULL) { *q = 0ULL; *r = 0ULL; return; }\n"
        "    nn = ((hi & (1ULL << 63)) != 0ULL); nd = ((d & (1ULL << 63)) != 0ULL);\n"
        "    if (nn) { lo = ~lo + 1ULL; hi = ~hi + ((lo == 0ULL) ? 1ULL : 0ULL); }\n"
        "    ud = nd ? (0ULL - d) : d;\n"
        "    nx_udiv128(hi, lo, ud, &uq, &ur);\n"
        "    *q = (nn != nd) ? (0ULL - uq) : uq;\n"
        "    *r = nn ? (0ULL - ur) : ur;\n"
        "}\n"
        "static inline uint64_t nx_imul23(nx_flags_t *fl, uint32_t bits, uint64_t a, uint64_t b) {\n"
        "    uint64_t hi = 0ULL, lo = nx_smul128(nx_sext(a, bits), nx_sext(b, bits), &hi);\n"
        "    uint64_t r = lo & nx_mask(bits);\n"
        "    bool ovf = (bits == 64U) ? (hi != ((lo & (1ULL << 63)) ? ~0ULL : 0ULL)) : (nx_sext(r, bits) != lo);\n"
        "    fl->cf = ovf; fl->of = ovf;\n"
        "    return r;\n"
        "}\n"
        "static inline uint64_t nx_shift(nx_flags_t *fl, uint32_t op, uint32_t bits, uint64_t v, uint64_t rc) {\n"
        "    uint64_t m = nx_mask(bits), sb = nx_sbit(bits), res = v & m;\n"
        "    uint32_t cnt = (uint32_t)(rc & ((bits == 64U) ? 63ULL : 31ULL));\n"
        "    if (cnt == 0U) return res;\n"
        "    if (op == 0U) {\n"
        "        uint32_t e = cnt % bits;\n"
        "        if (e) res = ((res << e) | (res >> (bits - e))) & m;\n"
        "        fl->cf = ((res & 1ULL) != 0ULL);\n"
        "        if (cnt == 1U) fl->of = ((((res >> (bits - 1U)) & 1ULL) != (fl->cf ? 1ULL : 0ULL)));\n"
        "        return res;\n"
        "    }\n"
        "    if (op == 1U) {\n"
        "        uint32_t e = cnt % bits;\n"
        "        if (e) res = ((res >> e) | (res << (bits - e))) & m;\n"
        "        fl->cf = ((res & sb) != 0ULL);\n"
        "        if (cnt == 1U) fl->of = ((((res >> (bits - 1U)) ^ (res >> (bits - 2U))) & 1ULL) != 0ULL);\n"
        "        return res;\n"
        "    }\n"
        "    if (op == 2U || op == 3U) {\n"
        "        uint32_t mw = (bits == 64U) ? 65U : (bits + 1U), e = cnt % mw, i;\n"
        "        bool c = fl->cf;\n"
        "        for (i = 0U; i < e; ++i) {\n"
        "            if (op == 2U) { bool nc = ((res & sb) != 0ULL); res = ((res << 1) | (c ? 1ULL : 0ULL)) & m; c = nc; }\n"
        "            else { bool nc = ((res & 1ULL) != 0ULL); res = (res >> 1) | (c ? sb : 0ULL); c = nc; }\n"
        "        }\n"
        "        fl->cf = c;\n"
        "        return res;\n"
        "    }\n"
        "    if (op == 4U || op == 6U) {\n"
        "        if (cnt >= bits) { fl->cf = (cnt == bits) ? ((res & 1ULL) != 0ULL) : false; res = 0ULL; }\n"
        "        else { fl->cf = (((res >> (bits - cnt)) & 1ULL) != 0ULL); res = (res << cnt) & m; }\n"
        "        if (cnt == 1U) fl->of = ((((res >> (bits - 1U)) & 1ULL) != (fl->cf ? 1ULL : 0ULL)));\n"
        "        nx_szp(fl, bits, res);\n"
        "        return res;\n"
        "    }\n"
        "    if (op == 5U) {\n"
        "        if (cnt >= bits) { fl->cf = (cnt == bits) ? ((res & sb) != 0ULL) : false; res = 0ULL; }\n"
        "        else { fl->cf = (((res >> (cnt - 1U)) & 1ULL) != 0ULL); res = (res >> cnt) & m; }\n"
        "        if (cnt == 1U) fl->of = (((v & m) & sb) != 0ULL);\n"
        "        nx_szp(fl, bits, res);\n"
        "        return res;\n"
        "    }\n"
        "    {\n"
        "        bool neg = ((res & sb) != 0ULL);\n"
        "        if (cnt >= bits) { fl->cf = neg; res = neg ? m : 0ULL; }\n"
        "        else { fl->cf = (((res >> (cnt - 1U)) & 1ULL) != 0ULL); res = (res >> cnt) | (neg ? ((m << (bits - cnt)) & m) : 0ULL); }\n"
        "        if (cnt == 1U) fl->of = false;\n"
        "        nx_szp(fl, bits, res);\n"
        "        return res;\n"
        "    }\n"
        "}\n"
        "static inline uint64_t nx_shld(nx_flags_t *fl, uint32_t bits, uint64_t d, uint64_t s, uint64_t rc) {\n"
        "    uint64_t m = nx_mask(bits), r = 0ULL; uint32_t c = (uint32_t)(rc & ((bits == 64U) ? 63ULL : 31ULL));\n"
        "    d &= m; s &= m; if (c == 0U) return d;\n"
        "    if (c < bits) { r = ((d << c) | (s >> (bits - c))) & m; fl->cf = (((d >> (bits - c)) & 1ULL) != 0ULL); }\n"
        "    else if (c == bits) { r = s; fl->cf = ((d & 1ULL) != 0ULL); }\n"
        "    else { r = (s << (c - bits)) & m; fl->cf = (((s >> (2U * bits - c)) & 1ULL) != 0ULL); }\n"
        "    nx_szp(fl, bits, r); return r;\n"
        "}\n"
        "static inline uint64_t nx_shrd(nx_flags_t *fl, uint32_t bits, uint64_t d, uint64_t s, uint64_t rc) {\n"
        "    uint64_t m = nx_mask(bits), r = 0ULL; uint32_t c = (uint32_t)(rc & ((bits == 64U) ? 63ULL : 31ULL));\n"
        "    d &= m; s &= m; if (c == 0U) return d;\n"
        "    if (c < bits) { r = ((d >> c) | (s << (bits - c))) & m; fl->cf = (((d >> (c - 1U)) & 1ULL) != 0ULL); }\n"
        "    else if (c == bits) { r = s; fl->cf = ((d & nx_sbit(bits)) != 0ULL); }\n"
        "    else { r = (s >> (c - bits)) & m; fl->cf = (((s >> (c - bits - 1U)) & 1ULL) != 0ULL); }\n"
        "    nx_szp(fl, bits, r); return r;\n"
        "}\n"
        "static inline bool nx_cc(const nx_flags_t *fl, uint32_t cc) {\n"
        "    switch (cc & 15U) {\n"
        "        case 0U: return fl->of; case 1U: return !fl->of;\n"
        "        case 2U: return fl->cf; case 3U: return !fl->cf;\n"
        "        case 4U: return fl->zf; case 5U: return !fl->zf;\n"
        "        case 6U: return fl->cf || fl->zf; case 7U: return !fl->cf && !fl->zf;\n"
        "        case 8U: return fl->sf; case 9U: return !fl->sf;\n"
        "        case 10U: return fl->pf; case 11U: return !fl->pf;\n"
        "        case 12U: return fl->sf != fl->of; case 13U: return fl->sf == fl->of;\n"
        "        case 14U: return fl->zf || (fl->sf != fl->of); default: return !fl->zf && (fl->sf == fl->of);\n"
        "    }\n"
        "}\n"
        "static inline uint32_t nx_bswap32(uint32_t x) {\n"
        "    return ((x & 0xFFU) << 24) | ((x & 0xFF00U) << 8) | ((x >> 8) & 0xFF00U) | ((x >> 24) & 0xFFU);\n"
        "}\n"
        "static inline uint64_t nx_bswap64(uint64_t x) {\n"
        "    return ((uint64_t)nx_bswap32((uint32_t)x) << 32) | (uint64_t)nx_bswap32((uint32_t)(x >> 32));\n"
        "}\n"
        "static inline uint32_t nx_crc32c(uint32_t crc, uint64_t val, uint32_t bits) {\n"
        "    uint32_t i, b, nb = bits / 8U;\n"
        "    for (i = 0U; i < nb; ++i) {\n"
        "        crc ^= (uint32_t)((val >> (i * 8U)) & 0xFFU);\n"
        "        for (b = 0U; b < 8U; ++b) crc = (crc & 1U) ? ((crc >> 1) ^ 0x82F63B78U) : (crc >> 1);\n"
        "    }\n"
        "    return crc;\n"
        "}\n\n");

    // Portable C99 SSE2 vector runtime helpers (compile on x86_64, ARM64, RISC-V)
    cbuf_puts(ws,
        "static inline nx_xmm_t nx_xmm_from_u32(uint32_t v) { nx_xmm_t x; x.u64[0] = v; x.u64[1] = 0ULL; return x; }\n"
        "static inline nx_xmm_t nx_xmm_from_u64(uint64_t v) { nx_xmm_t x; x.u64[0] = v; x.u64[1] = 0ULL; return x; }\n"
        "static inline nx_xmm_t nx_xmm_logic(uint32_t op, nx_xmm_t d, nx_xmm_t s) {\n"
        "    if (op == 0U) { d.u64[0] ^= s.u64[0]; d.u64[1] ^= s.u64[1]; }\n"
        "    else if (op == 1U) { d.u64[0] |= s.u64[0]; d.u64[1] |= s.u64[1]; }\n"
        "    else if (op == 2U) { d.u64[0] &= s.u64[0]; d.u64[1] &= s.u64[1]; }\n"
        "    else { d.u64[0] = (~d.u64[0]) & s.u64[0]; d.u64[1] = (~d.u64[1]) & s.u64[1]; }\n"
        "    return d;\n"
        "}\n"
        "static inline nx_xmm_t nx_xmm_padd(uint32_t op, nx_xmm_t d, nx_xmm_t s) {\n"
        "    int i;\n"
        "    if (op == 0U) { for (i = 0; i < 16; ++i) d.u8[i] = (uint8_t)(d.u8[i] + s.u8[i]); }\n"
        "    else if (op == 1U) { for (i = 0; i < 8; ++i) d.u16[i] = (uint16_t)(d.u16[i] + s.u16[i]); }\n"
        "    else if (op == 2U) { for (i = 0; i < 4; ++i) d.u32[i] = (uint32_t)(d.u32[i] + s.u32[i]); }\n"
        "    else if (op == 3U) { d.u64[0] += s.u64[0]; d.u64[1] += s.u64[1]; }\n"
        "    else if (op == 4U) { for (i = 0; i < 16; ++i) { uint32_t v = (uint32_t)d.u8[i] + s.u8[i]; d.u8[i] = (v > 255U) ? 255U : (uint8_t)v; } }\n"
        "    else { for (i = 0; i < 8; ++i) { uint32_t v = (uint32_t)d.u16[i] + s.u16[i]; d.u16[i] = (v > 65535U) ? 65535U : (uint16_t)v; } }\n"
        "    return d;\n"
        "}\n"
        "static inline nx_xmm_t nx_xmm_psub(uint32_t op, nx_xmm_t d, nx_xmm_t s) {\n"
        "    int i;\n"
        "    if (op == 0U) { for (i = 0; i < 16; ++i) d.u8[i] = (uint8_t)(d.u8[i] - s.u8[i]); }\n"
        "    else if (op == 1U) { for (i = 0; i < 8; ++i) d.u16[i] = (uint16_t)(d.u16[i] - s.u16[i]); }\n"
        "    else if (op == 2U) { for (i = 0; i < 4; ++i) d.u32[i] = (uint32_t)(d.u32[i] - s.u32[i]); }\n"
        "    else if (op == 3U) { d.u64[0] -= s.u64[0]; d.u64[1] -= s.u64[1]; }\n"
        "    else if (op == 4U) { for (i = 0; i < 16; ++i) d.u8[i] = (d.u8[i] > s.u8[i]) ? (uint8_t)(d.u8[i] - s.u8[i]) : 0U; }\n"
        "    else { for (i = 0; i < 8; ++i) d.u16[i] = (d.u16[i] > s.u16[i]) ? (uint16_t)(d.u16[i] - s.u16[i]) : 0U; }\n"
        "    return d;\n"
        "}\n"
        "static inline nx_xmm_t nx_xmm_pmul(uint32_t op, nx_xmm_t d, nx_xmm_t s) {\n"
        "    int i;\n"
        "    if (op == 0U) { for (i = 0; i < 8; ++i) d.u16[i] = (uint16_t)((uint32_t)d.u16[i] * s.u16[i]); }\n"
        "    else if (op == 1U) { uint64_t p0 = (uint64_t)d.u32[0] * s.u32[0], p1 = (uint64_t)d.u32[2] * s.u32[2]; d.u64[0] = p0; d.u64[1] = p1; }\n"
        "    else { for (i = 0; i < 4; ++i) d.u32[i] = (uint32_t)((uint64_t)d.u32[i] * s.u32[i]); }\n"
        "    return d;\n"
        "}\n"
        "static inline nx_xmm_t nx_xmm_pminmax(uint32_t op, nx_xmm_t d, nx_xmm_t s) {\n"
        "    int i;\n"
        "    if (op == 0U) { for (i = 0; i < 16; ++i) if (s.u8[i] < d.u8[i]) d.u8[i] = s.u8[i]; }\n"
        "    else if (op == 1U) { for (i = 0; i < 16; ++i) if (s.u8[i] > d.u8[i]) d.u8[i] = s.u8[i]; }\n"
        "    else if (op == 2U) { for (i = 0; i < 8; ++i) if ((int16_t)s.u16[i] < (int16_t)d.u16[i]) d.u16[i] = s.u16[i]; }\n"
        "    else if (op == 3U) { for (i = 0; i < 8; ++i) if ((int16_t)s.u16[i] > (int16_t)d.u16[i]) d.u16[i] = s.u16[i]; }\n"
        "    else if (op == 4U) { for (i = 0; i < 16; ++i) d.u8[i] = (uint8_t)(((uint32_t)d.u8[i] + s.u8[i] + 1U) >> 1); }\n"
        "    else if (op == 5U) { for (i = 0; i < 8; ++i) d.u16[i] = (uint16_t)(((uint32_t)d.u16[i] + s.u16[i] + 1U) >> 1); }\n"
        "    else {\n"
        "        uint64_t lo = 0ULL, hi = 0ULL;\n"
        "        for (i = 0; i < 8; ++i) {\n"
        "            lo += (d.u8[i] >= s.u8[i]) ? (d.u8[i] - s.u8[i]) : (s.u8[i] - d.u8[i]);\n"
        "            hi += (d.u8[i + 8] >= s.u8[i + 8]) ? (d.u8[i + 8] - s.u8[i + 8]) : (s.u8[i + 8] - d.u8[i + 8]);\n"
        "        }\n"
        "        d.u64[0] = lo; d.u64[1] = hi;\n"
        "    }\n"
        "    return d;\n"
        "}\n"
        "static inline nx_xmm_t nx_xmm_pshuf(uint32_t op, nx_xmm_t d, nx_xmm_t s, uint8_t im) {\n"
        "    nx_xmm_t r = d; int i;\n"
        "    if (op == 0U) { for (i = 0; i < 4; ++i) r.u32[i] = s.u32[(im >> (i * 2)) & 3U]; }\n"
        "    else if (op == 1U) { r = s; for (i = 0; i < 4; ++i) r.u16[4 + i] = s.u16[4 + ((im >> (i * 2)) & 3U)]; }\n"
        "    else if (op == 2U) { r = s; for (i = 0; i < 4; ++i) r.u16[i] = s.u16[(im >> (i * 2)) & 3U]; }\n"
        "    else if (op == 3U) { r.u32[0] = d.u32[im & 3U]; r.u32[1] = d.u32[(im >> 2) & 3U]; r.u32[2] = s.u32[(im >> 4) & 3U]; r.u32[3] = s.u32[(im >> 6) & 3U]; }\n"
        "    else { r.u64[0] = d.u64[im & 1U]; r.u64[1] = s.u64[(im >> 1) & 1U]; }\n"
        "    return r;\n"
        "}\n"
        "static inline nx_xmm_t nx_xmm_pshufb(nx_xmm_t d, nx_xmm_t s) {\n"
        "    nx_xmm_t r; int i;\n"
        "    for (i = 0; i < 16; ++i) r.u8[i] = (s.u8[i] & 0x80U) ? 0U : d.u8[s.u8[i] & 15U];\n"
        "    return r;\n"
        "}\n"
        "static inline nx_xmm_t nx_xmm_palignr(nx_xmm_t d, nx_xmm_t s, uint32_t k) {\n"
        "    nx_xmm_t r; uint32_t i;\n"
        "    for (i = 0U; i < 16U; ++i) {\n"
        "        uint32_t p = k + i;\n"
        "        r.u8[i] = (p < 16U) ? s.u8[p] : ((p < 32U) ? d.u8[p - 16U] : 0U);\n"
        "    }\n"
        "    return r;\n"
        "}\n"
        "static inline nx_xmm_t nx_xmm_pshift(uint32_t op, uint32_t ebits, nx_xmm_t d, uint64_t cnt) {\n"
        "    int i;\n"
        "    if (op == 3U || op == 7U) {\n"
        "        nx_xmm_t old = d; uint32_t bc = (cnt > 16ULL) ? 16U : (uint32_t)cnt, u;\n"
        "        for (u = 0U; u < 16U; ++u) d.u8[u] = (op == 3U) ? ((u + bc < 16U) ? old.u8[u + bc] : 0U) : ((u >= bc) ? old.u8[u - bc] : 0U);\n"
        "        return d;\n"
        "    }\n"
        "    if (ebits == 16U) {\n"
        "        for (i = 0; i < 8; ++i) {\n"
        "            if (op == 2U) d.u16[i] = (cnt >= 16ULL) ? 0U : (uint16_t)(d.u16[i] >> cnt);\n"
        "            else if (op == 6U) d.u16[i] = (cnt >= 16ULL) ? 0U : (uint16_t)(d.u16[i] << cnt);\n"
        "            else { uint32_t sc = (cnt >= 15ULL) ? 15U : (uint32_t)cnt; uint16_t v = d.u16[i]; d.u16[i] = (v & 0x8000U) ? (uint16_t)((v >> sc) | (sc ? (uint16_t)(0xFFFFU << (16U - sc)) : 0U)) : (uint16_t)(v >> sc); }\n"
        "        }\n"
        "    } else if (ebits == 32U) {\n"
        "        for (i = 0; i < 4; ++i) {\n"
        "            if (op == 2U) d.u32[i] = (cnt >= 32ULL) ? 0U : (d.u32[i] >> cnt);\n"
        "            else if (op == 6U) d.u32[i] = (cnt >= 32ULL) ? 0U : (d.u32[i] << cnt);\n"
        "            else { uint32_t sc = (cnt >= 31ULL) ? 31U : (uint32_t)cnt; uint32_t v = d.u32[i]; d.u32[i] = (v & 0x80000000U) ? ((v >> sc) | (sc ? (0xFFFFFFFFU << (32U - sc)) : 0U)) : (v >> sc); }\n"
        "        }\n"
        "    } else {\n"
        "        for (i = 0; i < 2; ++i) {\n"
        "            if (op == 2U) d.u64[i] = (cnt >= 64ULL) ? 0ULL : (d.u64[i] >> cnt);\n"
        "            else if (op == 6U) d.u64[i] = (cnt >= 64ULL) ? 0ULL : (d.u64[i] << cnt);\n"
        "        }\n"
        "    }\n"
        "    return d;\n"
        "}\n"
        "static inline nx_xmm_t nx_xmm_punpck(uint32_t op, nx_xmm_t d, nx_xmm_t s) {\n"
        "    nx_xmm_t r; int i;\n"
        "    if (op == 0U) { for (i = 0; i < 8; ++i) { r.u8[2 * i] = d.u8[i]; r.u8[2 * i + 1] = s.u8[i]; } }\n"
        "    else if (op == 1U) { for (i = 0; i < 4; ++i) { r.u16[2 * i] = d.u16[i]; r.u16[2 * i + 1] = s.u16[i]; } }\n"
        "    else if (op == 2U) { r.u32[0] = d.u32[0]; r.u32[1] = s.u32[0]; r.u32[2] = d.u32[1]; r.u32[3] = s.u32[1]; }\n"
        "    else if (op == 3U) { r.u64[0] = d.u64[0]; r.u64[1] = s.u64[0]; }\n"
        "    else if (op == 4U) { for (i = 0; i < 8; ++i) { r.u8[2 * i] = d.u8[8 + i]; r.u8[2 * i + 1] = s.u8[8 + i]; } }\n"
        "    else if (op == 5U) { for (i = 0; i < 4; ++i) { r.u16[2 * i] = d.u16[4 + i]; r.u16[2 * i + 1] = s.u16[4 + i]; } }\n"
        "    else if (op == 6U) { r.u32[0] = d.u32[2]; r.u32[1] = s.u32[2]; r.u32[2] = d.u32[3]; r.u32[3] = s.u32[3]; }\n"
        "    else { r.u64[0] = d.u64[1]; r.u64[1] = s.u64[1]; }\n"
        "    return r;\n"
        "}\n"
        "static inline nx_xmm_t nx_xmm_pcmp(uint32_t op, nx_xmm_t d, nx_xmm_t s) {\n"
        "    int i;\n"
        "    if (op == 0U) { for (i = 0; i < 16; ++i) d.u8[i] = (d.u8[i] == s.u8[i]) ? 0xFFU : 0U; }\n"
        "    else if (op == 1U) { for (i = 0; i < 8; ++i) d.u16[i] = (d.u16[i] == s.u16[i]) ? 0xFFFFU : 0U; }\n"
        "    else if (op == 2U) { for (i = 0; i < 4; ++i) d.u32[i] = (d.u32[i] == s.u32[i]) ? 0xFFFFFFFFU : 0U; }\n"
        "    else if (op == 3U) { for (i = 0; i < 16; ++i) d.u8[i] = ((int8_t)d.u8[i] > (int8_t)s.u8[i]) ? 0xFFU : 0U; }\n"
        "    else if (op == 4U) { for (i = 0; i < 8; ++i) d.u16[i] = ((int16_t)d.u16[i] > (int16_t)s.u16[i]) ? 0xFFFFU : 0U; }\n"
        "    else { for (i = 0; i < 4; ++i) d.u32[i] = ((int32_t)d.u32[i] > (int32_t)s.u32[i]) ? 0xFFFFFFFFU : 0U; }\n"
        "    return d;\n"
        "}\n"
        "static inline uint32_t nx_xmm_pmovmskb(nx_xmm_t s) {\n"
        "    uint32_t m = 0U, i;\n"
        "    for (i = 0U; i < 16U; ++i) if (s.u8[i] & 0x80U) m |= (1U << i);\n"
        "    return m;\n"
        "}\n\n");
}

bool check_leader_info(const SlicedFunc *fn, uint64_t va, bool *out_is_loop, bool *out_is_jmp_tgt) {
    for (uint32_t i = 0U; i < fn->leader_count; ++i) {
        if (fn->leaders[i] == va) {
            if (out_is_loop) *out_is_loop = fn->leader_is_loop_hdr[i];
            if (out_is_jmp_tgt) *out_is_jmp_tgt = fn->leader_is_jump_tgt[i];
            return true;
        }
    }
    return false;
}

bool has_decoded_va(const SlicedFunc *fn, uint64_t va) {
    return bsearch_insn(fn, va) >= 0;
}

void emit_c99_func_insns(SlicerWorkspace *ws, const SlicedFunc *fn, bool is_helper) {
    const char *ret_stmt = is_helper ? "return;" : "return r[0];";

    for (uint32_t i = 0U; i < fn->insn_count; ++i) {
        const SlicedInsn &in = fn->insns[i];
        bool is_loop_hdr = false;
        bool is_jmp_tgt  = false;
        if (check_leader_info(fn, in.va, &is_loop_hdr, &is_jmp_tgt)) {
            if (is_jmp_tgt || fn->has_indirect_jmp) {
                cbuf_printf(ws, "L_0x%08llx: ;\n", (unsigned long long)in.va);
                if (is_loop_hdr) {
                    cbuf_printf(ws, "    if (++_nx_steps > NX_MAX_LOOP_STEPS) %s\n", ret_stmt);
                }
            }
        }

        const bool has_mem = (in.dst.loc == LOC_MEM || in.src1.loc == LOC_MEM || in.src2.loc == LOC_MEM || in.kind == IK_LEA);
        if (has_mem) {
            fmt_ea_c99(in.mem, ws->ea_buf, sizeof(ws->ea_buf));
        } else {
            copy_str(ws->ea_buf, sizeof(ws->ea_buf), "0ULL");
        }

        const bool rmw_mem = (in.dst.loc == LOC_MEM && in.src1.loc == LOC_MEM);
        const char *ea_use = rmw_mem ? "_ea" : ws->ea_buf;

        cbuf_printf(ws, "    /* 0x%08llx: %s */\n", (unsigned long long)in.va, in.comment);
        if (rmw_mem) {
            cbuf_printf(ws, "    { uint64_t _ea = %s;\n  ", ws->ea_buf);
        }

        switch (in.kind) {
            case IK_NOP:
                cbuf_puts(ws, "    (void)0;\n");
                break;
            case IK_MOV:
            case IK_MOVZX:
                fmt_read_c99(in, in.src1, ea_use, ws->op1_buf, sizeof(ws->op1_buf));
                fmt_write_c99(in, in.dst, ea_use, ws->op1_buf, ws->stmt_buf, sizeof(ws->stmt_buf));
                cbuf_printf(ws, "    %s\n", ws->stmt_buf);
                break;
            case IK_MOVSX:
                fmt_read_c99(in, in.src1, ea_use, ws->op1_buf, sizeof(ws->op1_buf));
                ksnprintf(ws->op2_buf, sizeof(ws->op2_buf), "nx_sext(%s, %uU)",
                          ws->op1_buf, (unsigned)in.src1.bits);
                fmt_write_c99(in, in.dst, ea_use, ws->op2_buf, ws->stmt_buf, sizeof(ws->stmt_buf));
                cbuf_printf(ws, "    %s\n", ws->stmt_buf);
                break;
            case IK_LEA:
                fmt_write_c99(in, in.dst, "0ULL", ws->ea_buf, ws->stmt_buf, sizeof(ws->stmt_buf));
                cbuf_printf(ws, "    %s\n", ws->stmt_buf);
                break;
            case IK_XCHG:
                fmt_read_c99(in, in.dst, ea_use, ws->op1_buf, sizeof(ws->op1_buf));
                fmt_read_c99(in, in.src1, ea_use, ws->op2_buf, sizeof(ws->op2_buf));
                cbuf_printf(ws, "    { uint64_t _t1 = %s, _t2 = %s; ", ws->op1_buf, ws->op2_buf);
                fmt_write_c99(in, in.dst, ea_use, "_t2", ws->stmt_buf, sizeof(ws->stmt_buf));
                cbuf_printf(ws, "%s ", ws->stmt_buf);
                fmt_write_c99(in, in.src1, ea_use, "_t1", ws->stmt_buf, sizeof(ws->stmt_buf));
                cbuf_printf(ws, "%s }\n", ws->stmt_buf);
                break;
            case IK_PUSH:
                if (in.src1.loc == LOC_IMM) {
                    ksnprintf(ws->op1_buf, sizeof(ws->op1_buf), "0x%llxULL", (unsigned long long)in.imm);
                } else {
                    fmt_read_c99(in, in.src1, ea_use, ws->op1_buf, sizeof(ws->op1_buf));
                }
                if (in.op_bits == 16U) {
                    cbuf_printf(ws, "    { uint64_t _pv = %s; r[4] -= 2ULL; nx_write16(r[4], (uint16_t)_pv, stack); }\n",
                                ws->op1_buf);
                } else {
                    cbuf_printf(ws, "    { uint64_t _pv = %s; r[4] -= 8ULL; nx_write64(r[4], _pv, stack); }\n",
                                ws->op1_buf);
                }
                break;
            case IK_POP:
                if (in.op_bits == 16U) {
                    cbuf_puts(ws, "    { uint64_t _pv = nx_read16(r[4], stack); r[4] += 2ULL; ");
                } else {
                    cbuf_puts(ws, "    { uint64_t _pv = nx_read64(r[4], stack); r[4] += 8ULL; ");
                }
                fmt_write_c99(in, in.dst, ws->ea_buf, "_pv", ws->stmt_buf, sizeof(ws->stmt_buf));
                cbuf_printf(ws, "%s }\n", ws->stmt_buf);
                break;
            case IK_ENTER:
                cbuf_printf(ws, "    r[4] -= 8ULL; nx_write64(r[4], r[5], stack); r[5] = r[4]; r[4] -= 0x%llxULL;\n",
                            (unsigned long long)in.imm);
                break;
            case IK_LEAVE:
                cbuf_puts(ws, "    r[4] = r[5]; r[5] = nx_read64(r[4], stack); r[4] += 8ULL;\n");
                break;
            case IK_CBW_CWDE_CDQE:
                if (in.op_bits == 16U) cbuf_puts(ws, "    r[0] = (r[0] & ~0xFFFFULL) | (nx_sext(r[0] & 0xFFULL, 8U) & 0xFFFFULL);\n");
                else if (in.op_bits == 32U) cbuf_puts(ws, "    r[0] = (uint64_t)(uint32_t)nx_sext(r[0] & 0xFFFFULL, 16U);\n");
                else cbuf_puts(ws, "    r[0] = nx_sext(r[0] & 0xFFFFFFFFULL, 32U);\n");
                break;
            case IK_CWD_CDQ_CQO:
                if (in.op_bits == 16U) cbuf_puts(ws, "    r[2] = (r[2] & ~0xFFFFULL) | ((r[0] & 0x8000ULL) ? 0xFFFFULL : 0ULL);\n");
                else if (in.op_bits == 32U) cbuf_puts(ws, "    r[2] = (r[0] & 0x80000000ULL) ? 0xFFFFFFFFULL : 0ULL;\n");
                else cbuf_puts(ws, "    r[2] = (r[0] & (1ULL << 63)) ? ~0ULL : 0ULL;\n");
                break;
            case IK_BSWAP:
                fmt_read_c99(in, in.src1, ea_use, ws->op1_buf, sizeof(ws->op1_buf));
                if (in.op_bits == 64U) ksnprintf(ws->op2_buf, sizeof(ws->op2_buf), "nx_bswap64(%s)", ws->op1_buf);
                else ksnprintf(ws->op2_buf, sizeof(ws->op2_buf), "nx_bswap32((uint32_t)%s)", ws->op1_buf);
                fmt_write_c99(in, in.dst, ea_use, ws->op2_buf, ws->stmt_buf, sizeof(ws->stmt_buf));
                cbuf_printf(ws, "    %s\n", ws->stmt_buf);
                break;
            case IK_ALU: {
                fmt_read_c99(in, in.src1, ea_use, ws->op1_buf, sizeof(ws->op1_buf));
                fmt_read_c99(in, in.src2, ea_use, ws->op2_buf, sizeof(ws->op2_buf));
                const unsigned b = (unsigned)in.op_bits;
                if (in.subop == 7U) { // CMP
                    cbuf_printf(ws, "    (void)nx_sub(&fl, %uU, %s, %s);\n", b, ws->op1_buf, ws->op2_buf);
                } else {
                    if (in.subop == 0U) ksnprintf(ws->op3_buf, sizeof(ws->op3_buf), "nx_add(&fl, %uU, %s, %s)", b, ws->op1_buf, ws->op2_buf);
                    else if (in.subop == 1U) ksnprintf(ws->op3_buf, sizeof(ws->op3_buf), "nx_logic(&fl, %uU, (%s) | (%s))", b, ws->op1_buf, ws->op2_buf);
                    else if (in.subop == 2U) ksnprintf(ws->op3_buf, sizeof(ws->op3_buf), "nx_adc(&fl, %uU, %s, %s)", b, ws->op1_buf, ws->op2_buf);
                    else if (in.subop == 3U) ksnprintf(ws->op3_buf, sizeof(ws->op3_buf), "nx_sbb(&fl, %uU, %s, %s)", b, ws->op1_buf, ws->op2_buf);
                    else if (in.subop == 4U) ksnprintf(ws->op3_buf, sizeof(ws->op3_buf), "nx_logic(&fl, %uU, (%s) & (%s))", b, ws->op1_buf, ws->op2_buf);
                    else if (in.subop == 5U) ksnprintf(ws->op3_buf, sizeof(ws->op3_buf), "nx_sub(&fl, %uU, %s, %s)", b, ws->op1_buf, ws->op2_buf);
                    else ksnprintf(ws->op3_buf, sizeof(ws->op3_buf), "nx_logic(&fl, %uU, (%s) ^ (%s))", b, ws->op1_buf, ws->op2_buf);
                    fmt_write_c99(in, in.dst, ea_use, ws->op3_buf, ws->stmt_buf, sizeof(ws->stmt_buf));
                    cbuf_printf(ws, "    %s\n", ws->stmt_buf);
                }
                break;
            }
            case IK_TEST:
                fmt_read_c99(in, in.src1, ea_use, ws->op1_buf, sizeof(ws->op1_buf));
                fmt_read_c99(in, in.src2, ea_use, ws->op2_buf, sizeof(ws->op2_buf));
                cbuf_printf(ws, "    (void)nx_logic(&fl, %uU, (%s) & (%s));\n",
                            (unsigned)in.op_bits, ws->op1_buf, ws->op2_buf);
                break;
            case IK_INC:
            case IK_DEC:
            case IK_NEG:
            case IK_NOT: {
                fmt_read_c99(in, in.src1, ea_use, ws->op1_buf, sizeof(ws->op1_buf));
                const unsigned b = (unsigned)in.op_bits;
                if (in.kind == IK_INC) ksnprintf(ws->op2_buf, sizeof(ws->op2_buf), "nx_inc(&fl, %uU, %s)", b, ws->op1_buf);
                else if (in.kind == IK_DEC) ksnprintf(ws->op2_buf, sizeof(ws->op2_buf), "nx_dec(&fl, %uU, %s)", b, ws->op1_buf);
                else if (in.kind == IK_NEG) ksnprintf(ws->op2_buf, sizeof(ws->op2_buf), "nx_neg(&fl, %uU, %s)", b, ws->op1_buf);
                else ksnprintf(ws->op2_buf, sizeof(ws->op2_buf), "(~(%s)) & nx_mask(%uU)", ws->op1_buf, b);
                fmt_write_c99(in, in.dst, ea_use, ws->op2_buf, ws->stmt_buf, sizeof(ws->stmt_buf));
                cbuf_printf(ws, "    %s\n", ws->stmt_buf);
                break;
            }
            case IK_IMUL23:
                fmt_read_c99(in, in.src1, ea_use, ws->op1_buf, sizeof(ws->op1_buf));
                if (in.src2.loc == LOC_IMM) {
                    ksnprintf(ws->op2_buf, sizeof(ws->op2_buf), "0x%llxULL", (unsigned long long)in.imm);
                } else {
                    fmt_read_c99(in, in.src2, ea_use, ws->op2_buf, sizeof(ws->op2_buf));
                }
                ksnprintf(ws->op3_buf, sizeof(ws->op3_buf), "nx_imul23(&fl, %uU, %s, %s)",
                          (unsigned)in.op_bits, ws->op1_buf, ws->op2_buf);
                fmt_write_c99(in, in.dst, "0ULL", ws->op3_buf, ws->stmt_buf, sizeof(ws->stmt_buf));
                cbuf_printf(ws, "    %s\n", ws->stmt_buf);
                break;
            case IK_MUL1:
                fmt_read_c99(in, in.src1, ea_use, ws->op1_buf, sizeof(ws->op1_buf));
                if (in.op_bits == 8U) {
                    cbuf_printf(ws, "    { uint64_t _p = (r[0] & 0xFFULL) * (%s & 0xFFULL); r[0] = (r[0] & ~0xFFFFULL) | (_p & 0xFFFFULL); fl.cf = fl.of = ((_p >> 8) != 0ULL); }\n", ws->op1_buf);
                } else if (in.op_bits == 16U) {
                    cbuf_printf(ws, "    { uint64_t _p = (r[0] & 0xFFFFULL) * (%s & 0xFFFFULL); r[0] = (r[0] & ~0xFFFFULL) | (_p & 0xFFFFULL); r[2] = (r[2] & ~0xFFFFULL) | ((_p >> 16) & 0xFFFFULL); fl.cf = fl.of = ((_p >> 16) != 0ULL); }\n", ws->op1_buf);
                } else if (in.op_bits == 32U) {
                    cbuf_printf(ws, "    { uint64_t _p = (uint64_t)(uint32_t)r[0] * (uint64_t)(uint32_t)(%s); r[0] = (uint64_t)(uint32_t)_p; r[2] = (uint64_t)(uint32_t)(_p >> 32); fl.cf = fl.of = ((_p >> 32) != 0ULL); }\n", ws->op1_buf);
                } else {
                    cbuf_printf(ws, "    { uint64_t _hi = 0ULL; r[0] = nx_umul128(r[0], %s, &_hi); r[2] = _hi; fl.cf = fl.of = (_hi != 0ULL); }\n", ws->op1_buf);
                }
                break;
            case IK_IMUL1:
                fmt_read_c99(in, in.src1, ea_use, ws->op1_buf, sizeof(ws->op1_buf));
                if (in.op_bits == 8U) {
                    cbuf_printf(ws, "    { uint64_t _hi = 0ULL, _lo = nx_smul128(nx_sext(r[0], 8U), nx_sext(%s, 8U), &_hi); r[0] = (r[0] & ~0xFFFFULL) | (_lo & 0xFFFFULL); fl.cf = fl.of = (nx_sext(_lo & 0xFFULL, 8U) != _lo); }\n", ws->op1_buf);
                } else if (in.op_bits == 16U) {
                    cbuf_printf(ws, "    { uint64_t _hi = 0ULL, _lo = nx_smul128(nx_sext(r[0], 16U), nx_sext(%s, 16U), &_hi); r[0] = (r[0] & ~0xFFFFULL) | (_lo & 0xFFFFULL); r[2] = (r[2] & ~0xFFFFULL) | ((_lo >> 16) & 0xFFFFULL); fl.cf = fl.of = (nx_sext(_lo & 0xFFFFULL, 16U) != _lo); }\n", ws->op1_buf);
                } else if (in.op_bits == 32U) {
                    cbuf_printf(ws, "    { uint64_t _hi = 0ULL, _lo = nx_smul128(nx_sext(r[0], 32U), nx_sext(%s, 32U), &_hi); r[0] = (uint64_t)(uint32_t)_lo; r[2] = (uint64_t)(uint32_t)(_lo >> 32); fl.cf = fl.of = (nx_sext(_lo & 0xFFFFFFFFULL, 32U) != _lo); }\n", ws->op1_buf);
                } else {
                    cbuf_printf(ws, "    { uint64_t _hi = 0ULL, _lo = nx_smul128(r[0], %s, &_hi); r[0] = _lo; r[2] = _hi; fl.cf = fl.of = (_hi != ((_lo & (1ULL << 63)) ? ~0ULL : 0ULL)); }\n", ws->op1_buf);
                }
                break;
            case IK_DIV1:
                fmt_read_c99(in, in.src1, ea_use, ws->op1_buf, sizeof(ws->op1_buf));
                if (in.op_bits == 8U) {
                    cbuf_printf(ws, "    { uint64_t _d = %s; if (_d) { uint64_t _n = r[0] & 0xFFFFULL; r[0] = (r[0] & ~0xFFFFULL) | ((_n / _d) & 0xFFULL) | (((_n %% _d) & 0xFFULL) << 8); } }\n", ws->op1_buf);
                } else if (in.op_bits == 16U) {
                    cbuf_printf(ws, "    { uint64_t _d = %s; if (_d) { uint64_t _n = ((r[2] & 0xFFFFULL) << 16) | (r[0] & 0xFFFFULL); r[0] = (r[0] & ~0xFFFFULL) | ((_n / _d) & 0xFFFFULL); r[2] = (r[2] & ~0xFFFFULL) | ((_n %% _d) & 0xFFFFULL); } }\n", ws->op1_buf);
                } else if (in.op_bits == 32U) {
                    cbuf_printf(ws, "    { uint64_t _d = %s; if (_d) { uint64_t _n = ((uint64_t)(uint32_t)r[2] << 32) | (uint32_t)r[0]; r[0] = (uint32_t)(_n / _d); r[2] = (uint32_t)(_n %% _d); } }\n", ws->op1_buf);
                } else {
                    cbuf_printf(ws, "    { uint64_t _d = %s, _q = 0ULL, _r = 0ULL; if (_d) { nx_udiv128(r[2], r[0], _d, &_q, &_r); r[0] = _q; r[2] = _r; } }\n", ws->op1_buf);
                }
                break;
            case IK_IDIV1:
                fmt_read_c99(in, in.src1, ea_use, ws->op1_buf, sizeof(ws->op1_buf));
                if (in.op_bits == 8U) {
                    cbuf_printf(ws, "    { uint64_t _dr = %s; if (_dr) { uint64_t _n = nx_sext(r[0] & 0xFFFFULL, 16U), _q = 0ULL, _r = 0ULL; nx_sdiv128((_n & (1ULL << 63)) ? ~0ULL : 0ULL, _n, nx_sext(_dr, 8U), &_q, &_r); r[0] = (r[0] & ~0xFFFFULL) | (_q & 0xFFULL) | ((_r & 0xFFULL) << 8); } }\n", ws->op1_buf);
                } else if (in.op_bits == 16U) {
                    cbuf_printf(ws, "    { uint64_t _dr = %s; if (_dr) { uint64_t _n = nx_sext(((r[2] & 0xFFFFULL) << 16) | (r[0] & 0xFFFFULL), 32U), _q = 0ULL, _r = 0ULL; nx_sdiv128((_n & (1ULL << 63)) ? ~0ULL : 0ULL, _n, nx_sext(_dr, 16U), &_q, &_r); r[0] = (r[0] & ~0xFFFFULL) | (_q & 0xFFFFULL); r[2] = (r[2] & ~0xFFFFULL) | (_r & 0xFFFFULL); } }\n", ws->op1_buf);
                } else if (in.op_bits == 32U) {
                    cbuf_printf(ws, "    { uint64_t _dr = %s; if (_dr) { uint64_t _n = ((uint64_t)(uint32_t)r[2] << 32) | (uint32_t)r[0], _q = 0ULL, _r = 0ULL; nx_sdiv128((_n & (1ULL << 63)) ? ~0ULL : 0ULL, _n, nx_sext(_dr, 32U), &_q, &_r); r[0] = (uint32_t)_q; r[2] = (uint32_t)_r; } }\n", ws->op1_buf);
                } else {
                    cbuf_printf(ws, "    { uint64_t _dr = %s, _q = 0ULL, _r = 0ULL; if (_dr) { nx_sdiv128(r[2], r[0], _dr, &_q, &_r); r[0] = _q; r[2] = _r; } }\n", ws->op1_buf);
                }
                break;
            case IK_SHIFT: {
                fmt_read_c99(in, in.src1, ea_use, ws->op1_buf, sizeof(ws->op1_buf));
                if (in.aux_flag) copy_str(ws->op2_buf, sizeof(ws->op2_buf), "(r[1] & 0xFFULL)");
                else ksnprintf(ws->op2_buf, sizeof(ws->op2_buf), "%lluULL", (unsigned long long)in.imm);
                ksnprintf(ws->op3_buf, sizeof(ws->op3_buf), "nx_shift(&fl, %uU, %uU, %s, %s)",
                          (unsigned)in.subop, (unsigned)in.op_bits, ws->op1_buf, ws->op2_buf);
                fmt_write_c99(in, in.dst, ea_use, ws->op3_buf, ws->stmt_buf, sizeof(ws->stmt_buf));
                cbuf_printf(ws, "    %s\n", ws->stmt_buf);
                break;
            }
            case IK_SHLD:
            case IK_SHRD: {
                fmt_read_c99(in, in.src1, ea_use, ws->op1_buf, sizeof(ws->op1_buf));
                fmt_read_c99(in, in.src2, ea_use, ws->op2_buf, sizeof(ws->op2_buf));
                if (in.aux_flag) {
                    ksnprintf(ws->op3_buf, sizeof(ws->op3_buf), "%s(&fl, %uU, %s, %s, r[1] & 0xFFULL)",
                              (in.kind == IK_SHLD) ? "nx_shld" : "nx_shrd",
                              (unsigned)in.op_bits, ws->op1_buf, ws->op2_buf);
                } else {
                    ksnprintf(ws->op3_buf, sizeof(ws->op3_buf), "%s(&fl, %uU, %s, %s, %lluULL)",
                              (in.kind == IK_SHLD) ? "nx_shld" : "nx_shrd",
                              (unsigned)in.op_bits, ws->op1_buf, ws->op2_buf, (unsigned long long)in.imm);
                }
                fmt_write_c99(in, in.dst, ea_use, ws->op3_buf, ws->stmt_buf, sizeof(ws->stmt_buf));
                cbuf_printf(ws, "    %s\n", ws->stmt_buf);
                break;
            }
            case IK_BTX: {
                if (in.dst.loc == LOC_MEM && in.src2.loc == LOC_GPR) {
                    fmt_read_c99(in, in.src2, ea_use, ws->op2_buf, sizeof(ws->op2_buf));
                    cbuf_printf(ws,
                        "    { int64_t _sb = (int64_t)nx_sext(%s, %uU); int64_t _bo = (_sb >= 0) ? (_sb / 8) : -(((-_sb) + 7) / 8); uint32_t _bi = (uint32_t)(_sb - _bo * 8) & 7U; uint64_t _bea = %s + (uint64_t)_bo; uint8_t _bv = nx_read8(_bea, stack); fl.cf = (((_bv >> _bi) & 1U) != 0U);",
                        ws->op2_buf, (unsigned)in.op_bits, ea_use);
                    if (in.subop == 1U) cbuf_puts(ws, " nx_write8(_bea, (uint8_t)(_bv | (1U << _bi)), stack);");
                    else if (in.subop == 2U) cbuf_puts(ws, " nx_write8(_bea, (uint8_t)(_bv & ~(1U << _bi)), stack);");
                    else if (in.subop == 3U) cbuf_puts(ws, " nx_write8(_bea, (uint8_t)(_bv ^ (1U << _bi)), stack);");
                    cbuf_puts(ws, " }\n");
                } else {
                    fmt_read_c99(in, in.src1, ea_use, ws->op1_buf, sizeof(ws->op1_buf));
                    if (in.src2.loc == LOC_IMM) ksnprintf(ws->op2_buf, sizeof(ws->op2_buf), "%lluULL", (unsigned long long)in.imm);
                    else fmt_read_c99(in, in.src2, ea_use, ws->op2_buf, sizeof(ws->op2_buf));
                    cbuf_printf(ws, "    { uint64_t _bv = %s; uint32_t _bi = (uint32_t)((%s) & %uULL); fl.cf = (((_bv >> _bi) & 1ULL) != 0ULL);",
                                ws->op1_buf, ws->op2_buf, (unsigned)(in.op_bits - 1U));
                    if (in.subop == 1U) {
                        fmt_write_c99(in, in.dst, ea_use, "_bv | (1ULL << _bi)", ws->stmt_buf, sizeof(ws->stmt_buf));
                        cbuf_printf(ws, " %s", ws->stmt_buf);
                    } else if (in.subop == 2U) {
                        fmt_write_c99(in, in.dst, ea_use, "_bv & ~(1ULL << _bi)", ws->stmt_buf, sizeof(ws->stmt_buf));
                        cbuf_printf(ws, " %s", ws->stmt_buf);
                    } else if (in.subop == 3U) {
                        fmt_write_c99(in, in.dst, ea_use, "_bv ^ (1ULL << _bi)", ws->stmt_buf, sizeof(ws->stmt_buf));
                        cbuf_printf(ws, " %s", ws->stmt_buf);
                    }
                    cbuf_puts(ws, " }\n");
                }
                break;
            }
            case IK_BSF_TZCNT:
                fmt_read_c99(in, in.src1, ea_use, ws->op1_buf, sizeof(ws->op1_buf));
                fmt_write_c99(in, in.dst, "0ULL", "_c", ws->stmt_buf, sizeof(ws->stmt_buf));
                cbuf_printf(ws,
                    "    { uint64_t _v = (%s) & nx_mask(%uU); if (!_v) { fl.zf = %s; fl.cf = %s; if (%s) { uint32_t _c = %uU; %s } } else { uint32_t _c = 0U; while (((_v >> _c) & 1ULL) == 0ULL) ++_c; fl.zf = false; fl.cf = false; %s } }\n",
                    ws->op1_buf, (unsigned)in.op_bits,
                    in.aux_flag ? "false" : "true",
                    in.aux_flag ? "true" : "false",
                    in.aux_flag ? "true" : "false",
                    (unsigned)in.op_bits,
                    ws->stmt_buf,
                    ws->stmt_buf);
                break;
            case IK_BSR_LZCNT:
                fmt_read_c99(in, in.src1, ea_use, ws->op1_buf, sizeof(ws->op1_buf));
                fmt_write_c99(in, in.dst, "0ULL", "_res", ws->stmt_buf, sizeof(ws->stmt_buf));
                cbuf_printf(ws,
                    "    { uint64_t _v = (%s) & nx_mask(%uU); if (!_v) { fl.zf = %s; fl.cf = %s; if (%s) { uint32_t _res = %uU; %s } } else { uint32_t _m = %uU; while (((_v >> _m) & 1ULL) == 0ULL) --_m; fl.zf = false; fl.cf = false; { uint32_t _res = %s ? (%uU - _m) : _m; %s } } }\n",
                    ws->op1_buf, (unsigned)in.op_bits,
                    in.aux_flag ? "false" : "true",
                    in.aux_flag ? "true" : "false",
                    in.aux_flag ? "true" : "false",
                    (unsigned)in.op_bits,
                    ws->stmt_buf,
                    (unsigned)(in.op_bits - 1U),
                    in.aux_flag ? "true" : "false",
                    (unsigned)(in.op_bits - 1U),
                    ws->stmt_buf);
                break;
            case IK_POPCNT:
                fmt_read_c99(in, in.src1, ea_use, ws->op1_buf, sizeof(ws->op1_buf));
                fmt_write_c99(in, in.dst, "0ULL", "_c", ws->stmt_buf, sizeof(ws->stmt_buf));
                cbuf_printf(ws,
                    "    { uint64_t _v = (%s) & nx_mask(%uU); uint32_t _c = 0U; while (_v) { _v &= (_v - 1ULL); ++_c; } fl.cf = fl.of = fl.sf = fl.pf = false; fl.zf = (_c == 0U); %s }\n",
                    ws->op1_buf, (unsigned)in.op_bits, ws->stmt_buf);
                break;
            case IK_CRC32:
                fmt_read_c99(in, in.src1, ea_use, ws->op1_buf, sizeof(ws->op1_buf));
                cbuf_printf(ws, "    r[%u] = (uint64_t)nx_crc32c((uint32_t)r[%u], %s, %uU);\n",
                            (unsigned)(in.dst.reg & 15U), (unsigned)(in.dst.reg & 15U),
                            ws->op1_buf, (unsigned)in.op_bits);
                break;
            case IK_SETCC:
                ksnprintf(ws->op1_buf, sizeof(ws->op1_buf), "(nx_cc(&fl, %uU) ? 1ULL : 0ULL)", (unsigned)in.subop);
                fmt_write_c99(in, in.dst, ea_use, ws->op1_buf, ws->stmt_buf, sizeof(ws->stmt_buf));
                cbuf_printf(ws, "    %s\n", ws->stmt_buf);
                break;
            case IK_CMOVCC:
                fmt_read_c99(in, in.src1, ea_use, ws->op1_buf, sizeof(ws->op1_buf));
                fmt_write_c99(in, in.dst, "0ULL", ws->op1_buf, ws->stmt_buf, sizeof(ws->stmt_buf));
                if (in.op_bits == 32U && in.dst.loc == LOC_GPR) {
                    cbuf_printf(ws, "    if (nx_cc(&fl, %uU)) { %s } else { r[%u] = (uint64_t)(uint32_t)r[%u]; }\n",
                                (unsigned)in.subop, ws->stmt_buf,
                                (unsigned)(in.dst.reg & 15U), (unsigned)(in.dst.reg & 15U));
                } else {
                    cbuf_printf(ws, "    if (nx_cc(&fl, %uU)) { %s }\n", (unsigned)in.subop, ws->stmt_buf);
                }
                break;
            case IK_CMPXCHG: {
                const OperandDesc acc_op = make_gpr_op(0U, in.op_bits, true);
                fmt_read_c99(in, acc_op, "0ULL", ws->op1_buf, sizeof(ws->op1_buf));
                fmt_read_c99(in, in.dst, ea_use, ws->op2_buf, sizeof(ws->op2_buf));
                fmt_read_c99(in, in.src1, "0ULL", ws->op3_buf, sizeof(ws->op3_buf));
                cbuf_printf(ws, "    { uint64_t _acc = %s, _cur = %s; (void)nx_sub(&fl, %uU, _acc, _cur); if (_acc == _cur) { ",
                            ws->op1_buf, ws->op2_buf, (unsigned)in.op_bits);
                fmt_write_c99(in, in.dst, ea_use, ws->op3_buf, ws->stmt_buf, sizeof(ws->stmt_buf));
                cbuf_printf(ws, "%s } else { ", ws->stmt_buf);
                fmt_write_c99(in, acc_op, "0ULL", "_cur", ws->stmt_buf, sizeof(ws->stmt_buf));
                cbuf_printf(ws, "%s } }\n", ws->stmt_buf);
                break;
            }
            case IK_XADD:
                fmt_read_c99(in, in.dst, ea_use, ws->op1_buf, sizeof(ws->op1_buf));
                fmt_read_c99(in, in.src1, "0ULL", ws->op2_buf, sizeof(ws->op2_buf));
                cbuf_printf(ws, "    { uint64_t _a = %s, _b = %s, _s = nx_add(&fl, %uU, _a, _b); ",
                            ws->op1_buf, ws->op2_buf, (unsigned)in.op_bits);
                fmt_write_c99(in, in.src1, "0ULL", "_a", ws->stmt_buf, sizeof(ws->stmt_buf));
                cbuf_printf(ws, "%s ", ws->stmt_buf);
                fmt_write_c99(in, in.dst, ea_use, "_s", ws->stmt_buf, sizeof(ws->stmt_buf));
                cbuf_printf(ws, "%s }\n", ws->stmt_buf);
                break;
            case IK_FLAG_OP:
                if (in.subop == 0U) cbuf_puts(ws, "    fl.cf = false;\n");
                else if (in.subop == 1U) cbuf_puts(ws, "    fl.cf = true;\n");
                else if (in.subop == 2U) cbuf_puts(ws, "    fl.cf = !fl.cf;\n");
                else if (in.subop == 3U) cbuf_puts(ws, "    fl.df = false;\n");
                else cbuf_puts(ws, "    fl.df = true;\n");
                break;
            case IK_STR_STOS: {
                const unsigned step = (unsigned)(in.op_bits / 8U);
                const char *wfn = (in.op_bits == 8U) ? "nx_write8" : ((in.op_bits == 16U) ? "nx_write16" : ((in.op_bits == 32U) ? "nx_write32" : "nx_write64"));
                const char *wty = (in.op_bits == 8U) ? "uint8_t" : ((in.op_bits == 16U) ? "uint16_t" : ((in.op_bits == 32U) ? "uint32_t" : "uint64_t"));
                if (in.aux_flag) {
                    cbuf_printf(ws, "    { uint64_t _n = (r[1] > 4096ULL) ? 4096ULL : r[1]; while (_n--) { %s(r[7], (%s)r[0], stack); r[7] = fl.df ? (r[7] - %uULL) : (r[7] + %uULL); r[1]--; } }\n",
                                wfn, wty, step, step);
                } else {
                    cbuf_printf(ws, "    %s(r[7], (%s)r[0], stack); r[7] = fl.df ? (r[7] - %uULL) : (r[7] + %uULL);\n",
                                wfn, wty, step, step);
                }
                break;
            }
            case IK_STR_MOVS: {
                const unsigned step = (unsigned)(in.op_bits / 8U);
                const char *rfn = (in.op_bits == 8U) ? "nx_read8" : ((in.op_bits == 16U) ? "nx_read16" : ((in.op_bits == 32U) ? "nx_read32" : "nx_read64"));
                const char *wfn = (in.op_bits == 8U) ? "nx_write8" : ((in.op_bits == 16U) ? "nx_write16" : ((in.op_bits == 32U) ? "nx_write32" : "nx_write64"));
                if (in.aux_flag) {
                    cbuf_printf(ws, "    { uint64_t _n = (r[1] > 4096ULL) ? 4096ULL : r[1]; while (_n--) { %s(r[7], %s(r[6], stack), stack); r[6] = fl.df ? (r[6] - %uULL) : (r[6] + %uULL); r[7] = fl.df ? (r[7] - %uULL) : (r[7] + %uULL); r[1]--; } }\n",
                                wfn, rfn, step, step, step, step);
                } else {
                    cbuf_printf(ws, "    %s(r[7], %s(r[6], stack), stack); r[6] = fl.df ? (r[6] - %uULL) : (r[6] + %uULL); r[7] = fl.df ? (r[7] - %uULL) : (r[7] + %uULL);\n",
                                wfn, rfn, step, step, step, step);
                }
                break;
            }
            case IK_STR_LODS: {
                const unsigned step = (unsigned)(in.op_bits / 8U);
                const OperandDesc acc_op = make_gpr_op(0U, in.op_bits, true);
                const char *rfn = (in.op_bits == 8U) ? "nx_read8(r[6], stack)" : ((in.op_bits == 16U) ? "nx_read16(r[6], stack)" : ((in.op_bits == 32U) ? "nx_read32(r[6], stack)" : "nx_read64(r[6], stack)"));
                fmt_write_c99(in, acc_op, "0ULL", rfn, ws->stmt_buf, sizeof(ws->stmt_buf));
                cbuf_printf(ws, "    %s r[6] = fl.df ? (r[6] - %uULL) : (r[6] + %uULL);\n",
                            ws->stmt_buf, step, step);
                break;
            }
            case IK_RDTSC:
                cbuf_puts(ws, "    r[0] = 0x1000ULL; r[2] = 0ULL;\n");
                break;
            case IK_JMP:
                if (has_decoded_va(fn, in.target_va)) {
                    cbuf_printf(ws, "    goto L_0x%08llx;\n", (unsigned long long)in.target_va);
                } else {
                    cbuf_printf(ws, "    %s\n", ret_stmt);
                }
                break;
            case IK_JMP_IND:
                fmt_read_c99(in, in.src1, ea_use, ws->op1_buf, sizeof(ws->op1_buf));
                cbuf_printf(ws, "    switch (%s) {\n", ws->op1_buf);
                for (uint32_t l = 0U; l < fn->leader_count; ++l) {
                    if (has_decoded_va(fn, fn->leaders[l])) {
                        cbuf_printf(ws, "        case 0x%08llxULL: goto L_0x%08llx;\n",
                                    (unsigned long long)fn->leaders[l], (unsigned long long)fn->leaders[l]);
                    }
                }
                cbuf_printf(ws, "        default: %s\n    }\n", ret_stmt);
                break;
            case IK_JCC:
                if (has_decoded_va(fn, in.target_va)) {
                    cbuf_printf(ws, "    if (nx_cc(&fl, %uU)) goto L_0x%08llx;\n",
                                (unsigned)in.subop, (unsigned long long)in.target_va);
                }
                break;
            case IK_LOOP:
                if (has_decoded_va(fn, in.target_va)) {
                    if (in.subop == 3U) {
                        cbuf_printf(ws, "    if (r[1] == 0ULL) goto L_0x%08llx;\n", (unsigned long long)in.target_va);
                    } else if (in.subop == 0U) {
                        cbuf_printf(ws, "    if (--r[1] != 0ULL) goto L_0x%08llx;\n", (unsigned long long)in.target_va);
                    } else if (in.subop == 1U) {
                        cbuf_printf(ws, "    if (--r[1] != 0ULL && fl.zf) goto L_0x%08llx;\n", (unsigned long long)in.target_va);
                    } else {
                        cbuf_printf(ws, "    if (--r[1] != 0ULL && !fl.zf) goto L_0x%08llx;\n", (unsigned long long)in.target_va);
                    }
                }
                break;
            case IK_CALL_HELPER:
                if (in.helper_idx >= 0 && (uint32_t)in.helper_idx < ws->helper_count &&
                    ws->helpers[(uint32_t)in.helper_idx].valid) {
                    cbuf_printf(ws, "    r[4] -= 8ULL; nx_write64(r[4], 0x%08llxULL, stack); %s(r, xmm, stack, 0x%08llxULL);\n",
                                (unsigned long long)in.imm,
                                ws->helpers[(uint32_t)in.helper_idx].c_ident,
                                (unsigned long long)in.imm);
                } else {
                    cbuf_puts(ws, "    r[0] = 0ULL;\n");
                }
                break;
            case IK_CALL_PIC_NEXT:
                cbuf_printf(ws, "    r[4] -= 8ULL; nx_write64(r[4], 0x%08llxULL, stack);\n",
                            (unsigned long long)in.imm);
                break;
            case IK_CALL_EXT_STUB:
                cbuf_puts(ws, "    r[0] = 0ULL;\n");
                break;
            case IK_RET:
                if (is_helper) {
                    cbuf_printf(ws, "    { uint64_t _rv = nx_read64(r[4], stack); r[4] += %lluULL; if (_rv == _caller_ret_va || _rv == NX_RET_SENTINEL) return; }\n",
                                (unsigned long long)(8ULL + in.imm));
                    cbuf_puts(ws, "    return;\n");
                } else {
                    cbuf_printf(ws, "    { uint64_t _rv = nx_read64(r[4], stack); r[4] += %lluULL; if (_rv == NX_RET_SENTINEL) return r[0]; }\n",
                                (unsigned long long)(8ULL + in.imm));
                    cbuf_puts(ws, "    return r[0];\n");
                }
                break;
            case IK_TRAP_CHK_FAIL:
                if (is_helper) cbuf_puts(ws, "    r[0] = NX_CHK_FAIL_RET; return;\n");
                else cbuf_puts(ws, "    return NX_CHK_FAIL_RET;\n");
                break;
            case IK_TRAP_HALT:
                cbuf_printf(ws, "    %s\n", ret_stmt);
                break;

            // ---------------- SSE2 / Vector Emission ----------------
            case IK_SSE_MOV128:
                fmt_read_xmm_c99(in.src1, ea_use, ws->op1_buf, sizeof(ws->op1_buf));
                if (in.dst.loc == LOC_XMM) {
                    cbuf_printf(ws, "    xmm[%u] = %s;\n", (unsigned)(in.dst.reg & 15U), ws->op1_buf);
                } else {
                    cbuf_printf(ws, "    nx_write128(%s, %s, stack);\n", ea_use, ws->op1_buf);
                }
                break;
            case IK_SSE_MOVSS:
                if (in.dst.loc == LOC_XMM) {
                    if (in.src1.loc == LOC_XMM) {
                        cbuf_printf(ws, "    xmm[%u].u32[0] = xmm[%u].u32[0];\n",
                                    (unsigned)(in.dst.reg & 15U), (unsigned)(in.src1.reg & 15U));
                    } else {
                        cbuf_printf(ws, "    xmm[%u] = nx_xmm_from_u32(nx_read32(%s, stack));\n",
                                    (unsigned)(in.dst.reg & 15U), ea_use);
                    }
                } else {
                    cbuf_printf(ws, "    nx_write32(%s, xmm[%u].u32[0], stack);\n",
                                ea_use, (unsigned)(in.src1.reg & 15U));
                }
                break;
            case IK_SSE_MOVSD:
                if (in.dst.loc == LOC_XMM) {
                    if (in.src1.loc == LOC_XMM) {
                        cbuf_printf(ws, "    xmm[%u].u64[0] = xmm[%u].u64[0];\n",
                                    (unsigned)(in.dst.reg & 15U), (unsigned)(in.src1.reg & 15U));
                    } else {
                        cbuf_printf(ws, "    xmm[%u] = nx_xmm_from_u64(nx_read64(%s, stack));\n",
                                    (unsigned)(in.dst.reg & 15U), ea_use);
                    }
                } else {
                    cbuf_printf(ws, "    nx_write64(%s, xmm[%u].u64[0], stack);\n",
                                ea_use, (unsigned)(in.src1.reg & 15U));
                }
                break;
            case IK_SSE_MOVQ_LOAD:
                if (in.src1.loc == LOC_XMM) {
                    cbuf_printf(ws, "    xmm[%u] = nx_xmm_from_u64(xmm[%u].u64[0]);\n",
                                (unsigned)(in.dst.reg & 15U), (unsigned)(in.src1.reg & 15U));
                } else {
                    cbuf_printf(ws, "    xmm[%u] = nx_xmm_from_u64(nx_read64(%s, stack));\n",
                                (unsigned)(in.dst.reg & 15U), ea_use);
                }
                break;
            case IK_SSE_MOVQ_STORE:
                if (in.dst.loc == LOC_XMM) {
                    cbuf_printf(ws, "    xmm[%u] = nx_xmm_from_u64(xmm[%u].u64[0]);\n",
                                (unsigned)(in.dst.reg & 15U), (unsigned)(in.src1.reg & 15U));
                } else {
                    cbuf_printf(ws, "    nx_write64(%s, xmm[%u].u64[0], stack);\n",
                                ea_use, (unsigned)(in.src1.reg & 15U));
                }
                break;
            case IK_SSE_MOV_GPR2X:
                fmt_read_c99(in, in.src1, ea_use, ws->op1_buf, sizeof(ws->op1_buf));
                cbuf_printf(ws, "    xmm[%u] = nx_xmm_from_u64(%s);\n",
                            (unsigned)(in.dst.reg & 15U), ws->op1_buf);
                break;
            case IK_SSE_MOV_X2GPR:
                if (in.op_bits == 64U) {
                    ksnprintf(ws->op1_buf, sizeof(ws->op1_buf), "xmm[%u].u64[0]", (unsigned)(in.src1.reg & 15U));
                } else {
                    ksnprintf(ws->op1_buf, sizeof(ws->op1_buf), "((uint64_t)xmm[%u].u32[0])", (unsigned)(in.src1.reg & 15U));
                }
                fmt_write_c99(in, in.dst, ea_use, ws->op1_buf, ws->stmt_buf, sizeof(ws->stmt_buf));
                cbuf_printf(ws, "    %s\n", ws->stmt_buf);
                break;
            case IK_SSE_MOVL:
                if (in.subop == 1U) {
                    cbuf_printf(ws, "    nx_write64(%s, xmm[%u].u64[0], stack);\n",
                                ea_use, (unsigned)(in.src1.reg & 15U));
                } else if (in.subop == 2U) {
                    if (in.src1.loc == LOC_XMM) {
                        cbuf_printf(ws, "    { uint64_t _d = xmm[%u].u64[0]; xmm[%u].u64[0] = _d; xmm[%u].u64[1] = _d; }\n",
                                    (unsigned)(in.src1.reg & 15U), (unsigned)(in.dst.reg & 15U), (unsigned)(in.dst.reg & 15U));
                    } else {
                        cbuf_printf(ws, "    { uint64_t _d = nx_read64(%s, stack); xmm[%u].u64[0] = _d; xmm[%u].u64[1] = _d; }\n",
                                    ea_use, (unsigned)(in.dst.reg & 15U), (unsigned)(in.dst.reg & 15U));
                    }
                } else if (in.src1.loc == LOC_XMM) {
                    cbuf_printf(ws, "    xmm[%u].u64[0] = xmm[%u].u64[1];\n",
                                (unsigned)(in.dst.reg & 15U), (unsigned)(in.src1.reg & 15U));
                } else {
                    cbuf_printf(ws, "    xmm[%u].u64[0] = nx_read64(%s, stack);\n",
                                (unsigned)(in.dst.reg & 15U), ea_use);
                }
                break;
            case IK_SSE_MOVH:
                if (in.subop == 1U) {
                    cbuf_printf(ws, "    nx_write64(%s, xmm[%u].u64[1], stack);\n",
                                ea_use, (unsigned)(in.src1.reg & 15U));
                } else if (in.src1.loc == LOC_XMM) {
                    cbuf_printf(ws, "    xmm[%u].u64[1] = xmm[%u].u64[0];\n",
                                (unsigned)(in.dst.reg & 15U), (unsigned)(in.src1.reg & 15U));
                } else {
                    cbuf_printf(ws, "    xmm[%u].u64[1] = nx_read64(%s, stack);\n",
                                (unsigned)(in.dst.reg & 15U), ea_use);
                }
                break;
            case IK_SSE_LOGIC:
                fmt_read_xmm_c99(in.src1, ea_use, ws->op1_buf, sizeof(ws->op1_buf));
                cbuf_printf(ws, "    xmm[%u] = nx_xmm_logic(%uU, xmm[%u], %s);\n",
                            (unsigned)(in.dst.reg & 15U), (unsigned)in.subop,
                            (unsigned)(in.dst.reg & 15U), ws->op1_buf);
                break;
            case IK_SSE_PADD:
                fmt_read_xmm_c99(in.src1, ea_use, ws->op1_buf, sizeof(ws->op1_buf));
                cbuf_printf(ws, "    xmm[%u] = nx_xmm_padd(%uU, xmm[%u], %s);\n",
                            (unsigned)(in.dst.reg & 15U), (unsigned)in.subop,
                            (unsigned)(in.dst.reg & 15U), ws->op1_buf);
                break;
            case IK_SSE_PSUB:
                fmt_read_xmm_c99(in.src1, ea_use, ws->op1_buf, sizeof(ws->op1_buf));
                cbuf_printf(ws, "    xmm[%u] = nx_xmm_psub(%uU, xmm[%u], %s);\n",
                            (unsigned)(in.dst.reg & 15U), (unsigned)in.subop,
                            (unsigned)(in.dst.reg & 15U), ws->op1_buf);
                break;
            case IK_SSE_PMUL:
                fmt_read_xmm_c99(in.src1, ea_use, ws->op1_buf, sizeof(ws->op1_buf));
                cbuf_printf(ws, "    xmm[%u] = nx_xmm_pmul(%uU, xmm[%u], %s);\n",
                            (unsigned)(in.dst.reg & 15U), (unsigned)in.subop,
                            (unsigned)(in.dst.reg & 15U), ws->op1_buf);
                break;
            case IK_SSE_PMINMAX:
                fmt_read_xmm_c99(in.src1, ea_use, ws->op1_buf, sizeof(ws->op1_buf));
                cbuf_printf(ws, "    xmm[%u] = nx_xmm_pminmax(%uU, xmm[%u], %s);\n",
                            (unsigned)(in.dst.reg & 15U), (unsigned)in.subop,
                            (unsigned)(in.dst.reg & 15U), ws->op1_buf);
                break;
            case IK_SSE_PSHUF:
                fmt_read_xmm_c99(in.src1, ea_use, ws->op1_buf, sizeof(ws->op1_buf));
                cbuf_printf(ws, "    xmm[%u] = nx_xmm_pshuf(%uU, xmm[%u], %s, 0x%02xU);\n",
                            (unsigned)(in.dst.reg & 15U), (unsigned)in.subop,
                            (unsigned)(in.dst.reg & 15U), ws->op1_buf, (unsigned)(in.imm & 0xFFULL));
                break;
            case IK_SSE_PSHUFB:
                fmt_read_xmm_c99(in.src1, ea_use, ws->op1_buf, sizeof(ws->op1_buf));
                cbuf_printf(ws, "    xmm[%u] = nx_xmm_pshufb(xmm[%u], %s);\n",
                            (unsigned)(in.dst.reg & 15U), (unsigned)(in.dst.reg & 15U), ws->op1_buf);
                break;
            case IK_SSE_PALIGNR:
                fmt_read_xmm_c99(in.src1, ea_use, ws->op1_buf, sizeof(ws->op1_buf));
                cbuf_printf(ws, "    xmm[%u] = nx_xmm_palignr(xmm[%u], %s, %uU);\n",
                            (unsigned)(in.dst.reg & 15U), (unsigned)(in.dst.reg & 15U),
                            ws->op1_buf, (unsigned)(in.imm & 0xFFULL));
                break;
            case IK_SSE_PSHIFT_IMM:
                cbuf_printf(ws, "    xmm[%u] = nx_xmm_pshift(%uU, %uU, xmm[%u], %lluULL);\n",
                            (unsigned)(in.dst.reg & 15U), (unsigned)in.subop, (unsigned)in.op_bits,
                            (unsigned)(in.dst.reg & 15U), (unsigned long long)(in.imm & 0xFFULL));
                break;
            case IK_SSE_PSHIFT_XMM:
                fmt_read_xmm_c99(in.src1, ea_use, ws->op1_buf, sizeof(ws->op1_buf));
                cbuf_printf(ws, "    xmm[%u] = nx_xmm_pshift(%uU, %uU, xmm[%u], (%s).u64[0]);\n",
                            (unsigned)(in.dst.reg & 15U), (unsigned)in.subop, (unsigned)in.op_bits,
                            (unsigned)(in.dst.reg & 15U), ws->op1_buf);
                break;
            case IK_SSE_PUNPCK:
                fmt_read_xmm_c99(in.src1, ea_use, ws->op1_buf, sizeof(ws->op1_buf));
                cbuf_printf(ws, "    xmm[%u] = nx_xmm_punpck(%uU, xmm[%u], %s);\n",
                            (unsigned)(in.dst.reg & 15U), (unsigned)in.subop,
                            (unsigned)(in.dst.reg & 15U), ws->op1_buf);
                break;
            case IK_SSE_PCMP:
                fmt_read_xmm_c99(in.src1, ea_use, ws->op1_buf, sizeof(ws->op1_buf));
                cbuf_printf(ws, "    xmm[%u] = nx_xmm_pcmp(%uU, xmm[%u], %s);\n",
                            (unsigned)(in.dst.reg & 15U), (unsigned)in.subop,
                            (unsigned)(in.dst.reg & 15U), ws->op1_buf);
                break;
            case IK_SSE_PTEST:
                fmt_read_xmm_c99(in.src1, ea_use, ws->op1_buf, sizeof(ws->op1_buf));
                fmt_read_xmm_c99(in.src2, ea_use, ws->op2_buf, sizeof(ws->op2_buf));
                cbuf_printf(ws, "    { nx_xmm_t _xa = %s, _xb = %s; fl.zf = (((_xa.u64[0] & _xb.u64[0]) | (_xa.u64[1] & _xb.u64[1])) == 0ULL); fl.cf = (((~_xa.u64[0] & _xb.u64[0]) | (~_xa.u64[1] & _xb.u64[1])) == 0ULL); fl.of = fl.sf = fl.pf = false; }\n",
                            ws->op1_buf, ws->op2_buf);
                break;
            case IK_SSE_PMOVMSKB:
                cbuf_printf(ws, "    r[%u] = (uint64_t)nx_xmm_pmovmskb(xmm[%u]);\n",
                            (unsigned)(in.dst.reg & 15U), (unsigned)(in.src1.reg & 15U));
                break;
            case IK_SSE_PINSR:
                fmt_read_c99(in, in.src1, ea_use, ws->op1_buf, sizeof(ws->op1_buf));
                if (in.op_bits == 8U) cbuf_printf(ws, "    xmm[%u].u8[%u] = (uint8_t)(%s);\n", (unsigned)(in.dst.reg & 15U), (unsigned)(in.imm & 15ULL), ws->op1_buf);
                else if (in.op_bits == 16U) cbuf_printf(ws, "    xmm[%u].u16[%u] = (uint16_t)(%s);\n", (unsigned)(in.dst.reg & 15U), (unsigned)(in.imm & 7ULL), ws->op1_buf);
                else if (in.op_bits == 32U) cbuf_printf(ws, "    xmm[%u].u32[%u] = (uint32_t)(%s);\n", (unsigned)(in.dst.reg & 15U), (unsigned)(in.imm & 3ULL), ws->op1_buf);
                else cbuf_printf(ws, "    xmm[%u].u64[%u] = (uint64_t)(%s);\n", (unsigned)(in.dst.reg & 15U), (unsigned)(in.imm & 1ULL), ws->op1_buf);
                break;
            case IK_SSE_PEXTR:
                if (in.op_bits == 8U) ksnprintf(ws->op1_buf, sizeof(ws->op1_buf), "((uint64_t)xmm[%u].u8[%u])", (unsigned)(in.src1.reg & 15U), (unsigned)(in.imm & 15ULL));
                else if (in.op_bits == 16U) ksnprintf(ws->op1_buf, sizeof(ws->op1_buf), "((uint64_t)xmm[%u].u16[%u])", (unsigned)(in.src1.reg & 15U), (unsigned)(in.imm & 7ULL));
                else if (in.op_bits == 32U) ksnprintf(ws->op1_buf, sizeof(ws->op1_buf), "((uint64_t)xmm[%u].u32[%u])", (unsigned)(in.src1.reg & 15U), (unsigned)(in.imm & 3ULL));
                else ksnprintf(ws->op1_buf, sizeof(ws->op1_buf), "xmm[%u].u64[%u]", (unsigned)(in.src1.reg & 15U), (unsigned)(in.imm & 1ULL));
                fmt_write_c99(in, in.dst, ea_use, ws->op1_buf, ws->stmt_buf, sizeof(ws->stmt_buf));
                cbuf_printf(ws, "    %s\n", ws->stmt_buf);
                break;
        }

        if (rmw_mem) {
            cbuf_puts(ws, "    }\n");
        }

        const bool is_term = (in.kind == IK_JMP || in.kind == IK_JMP_IND ||
                              in.kind == IK_RET || in.kind == IK_TRAP_CHK_FAIL || in.kind == IK_TRAP_HALT);
        if (!is_term) {
            const uint64_t fall_va = in.va + (uint64_t)in.len;
            if (i + 1U >= fn->insn_count || fn->insns[i + 1U].va != fall_va) {
                if (has_decoded_va(fn, fall_va)) {
                    cbuf_printf(ws, "    goto L_0x%08llx;\n", (unsigned long long)fall_va);
                } else {
                    cbuf_printf(ws, "    %s\n", ret_stmt);
                }
            }
        }
    }
}

void emit_c99_selftest_block(SlicerWorkspace *ws, bool guard_with_ifdef) {
    if (ws->vector_count == 0U) return;

    if (guard_with_ifdef) {
        cbuf_puts(ws, "\n#ifdef NX_SLICE_SELFTEST\n");
    } else {
        cbuf_puts(ws, "\n#ifndef NX_SLICE_NO_MAIN\n");
    }

    cbuf_printf(ws,
        "#include <stdio.h>\n"
        "#include <inttypes.h>\n\n"
        "typedef struct {\n"
        "    uint64_t arg0;\n"
        "    uint64_t arg1;\n"
        "    uint64_t expected;\n"
        "} nx_golden_vec_t;\n\n"
        "static const nx_golden_vec_t g_nx_golden_vectors[%u] = {\n",
        (unsigned)ws->vector_count);

    for (uint32_t i = 0U; i < ws->vector_count; ++i) {
        const GoldenVector &gv = ws->vectors[i];
        const uint64_t exp_val = gv.hw_ok ? gv.hw_ret : gv.ir_ret;
        cbuf_printf(ws,
            "    { 0x%016llxULL, 0x%016llxULL, 0x%016llxULL }%s\n",
            (unsigned long long)gv.arg0,
            (unsigned long long)gv.arg1,
            (unsigned long long)exp_val,
            (i + 1U < ws->vector_count) ? "," : "");
    }

    cbuf_printf(ws,
        "};\n\n"
        "int main(void) {\n"
        "    uint32_t passed = 0U;\n"
        "    uint32_t i;\n"
        "    for (i = 0U; i < %uU; ++i) {\n"
        "        uint64_t got = %s_sliced(g_nx_golden_vectors[i].arg0,\n"
        "                                 g_nx_golden_vectors[i].arg1,\n"
        "                                 0ULL, 0ULL);\n"
        "        if (got == g_nx_golden_vectors[i].expected) {\n"
        "            ++passed;\n"
        "        } else if ((i - passed) < 8U) {\n"
        "            printf(\"[MISMATCH #%%u] arg0=0x%%016\" PRIx64 \" arg1=0x%%016\" PRIx64\n"
        "                   \" expected=0x%%016\" PRIx64 \" got=0x%%016\" PRIx64 \"\\n\",\n"
        "                   (unsigned)i,\n"
        "                   g_nx_golden_vectors[i].arg0,\n"
        "                   g_nx_golden_vectors[i].arg1,\n"
        "                   g_nx_golden_vectors[i].expected,\n"
        "                   got);\n"
        "        }\n"
        "    }\n"
        "    printf(\"[SLICE-SELFTEST] %s_sliced: %%u/%u hardware golden vectors matched\\n\", (unsigned)passed);\n"
        "    return (passed == %uU) ? 0 : 1;\n"
        "}\n",
        (unsigned)ws->vector_count,
        ws->root_fn.c_ident,
        ws->root_fn.c_ident,
        (unsigned)ws->vector_count,
        (unsigned)ws->vector_count);

    cbuf_puts(ws, "#endif\n");
}

void generate_full_c99_source(SlicerWorkspace *ws, bool include_selftest, bool guard_selftest_ifdef) {
    cbuf_reset(ws);
    emit_c99_runtime_preamble(ws);

    // Forward declarations for internal sliced helper functions
    for (uint32_t h = 0U; h < ws->helper_count; ++h) {
        if (ws->helpers[h].valid) {
            cbuf_printf(ws,
                "static void %s(uint64_t *r, nx_xmm_t *xmm, uint8_t *stack, uint64_t _caller_ret_va);\n",
                ws->helpers[h].c_ident);
        }
    }
    if (ws->helper_count > 0U) {
        cbuf_puts(ws, "\n");
    }

    // Definitions of internal sliced helper functions
    for (uint32_t h = 0U; h < ws->helper_count; ++h) {
        const SlicedFunc &hf = ws->helpers[h];
        if (!hf.valid) continue;
        cbuf_printf(ws,
            "static void %s(uint64_t *r, nx_xmm_t *xmm, uint8_t *stack, uint64_t _caller_ret_va) {\n"
            "    nx_flags_t fl;\n"
            "    uint32_t _nx_steps = 0U;\n"
            "    memset(&fl, 0, sizeof(fl));\n"
            "    (void)xmm; (void)stack; (void)_nx_steps;\n",
            hf.c_ident);
        emit_c99_func_insns(ws, &hf, true);
        cbuf_puts(ws, "}\n\n");
    }

    // Public root sliced function
    cbuf_printf(ws,
        "uint64_t %s_sliced(uint64_t arg0, uint64_t arg1, uint64_t arg2, uint64_t arg3) {\n"
        "    uint64_t r[16];\n"
        "    nx_xmm_t xmm[16];\n"
        "    uint8_t stack[NX_STACK_SIZE];\n"
        "    nx_flags_t fl;\n"
        "    uint32_t _nx_steps = 0U;\n"
        "    memset(r, 0, sizeof(r));\n"
        "    memset(xmm, 0, sizeof(xmm));\n"
        "    memset(stack, 0, sizeof(stack));\n"
        "    memset(&fl, 0, sizeof(fl));\n"
        "    (void)xmm; (void)fl; (void)_nx_steps;\n"
        "    r[4] = NX_INIT_RSP;\n"
        "    nx_write64(r[4], NX_RET_SENTINEL, stack);\n",
        ws->root_fn.c_ident);

    if (g_target.is_pe64) {
        cbuf_puts(ws,
            "    /* Microsoft Win64 x64 ABI: RCX, RDX, R8, R9 */\n"
            "    r[1] = arg0; r[2] = arg1; r[8] = arg2; r[9] = arg3;\n");
    } else {
        cbuf_puts(ws,
            "    /* System V AMD64 ABI: RDI, RSI, RDX, RCX */\n"
            "    r[7] = arg0; r[6] = arg1; r[2] = arg2; r[1] = arg3;\n");
    }

    emit_c99_func_insns(ws, &ws->root_fn, false);
    cbuf_puts(ws, "    return r[0];\n}\n\n");

    const bool ident_is_main = (kstrcmp(ws->root_fn.c_ident, "main") == 0);
    if (ident_is_main) {
        cbuf_puts(ws, "#if !defined(NX_NO_ORIG_ALIAS) && !defined(NX_SLICE_SELFTEST)\n");
        if (!include_selftest || guard_selftest_ifdef) {
            cbuf_printf(ws,
                "uint64_t %s(uint64_t arg0, uint64_t arg1, uint64_t arg2, uint64_t arg3) {\n"
                "    return %s_sliced(arg0, arg1, arg2, arg3);\n"
                "}\n",
                ws->root_fn.c_ident, ws->root_fn.c_ident);
        }
        cbuf_puts(ws, "#endif\n");
    } else {
        cbuf_printf(ws,
            "#ifndef NX_NO_ORIG_ALIAS\n"
            "uint64_t %s(uint64_t arg0, uint64_t arg1, uint64_t arg2, uint64_t arg3) {\n"
            "    return %s_sliced(arg0, arg1, arg2, arg3);\n"
            "}\n"
            "#endif\n",
            ws->root_fn.c_ident, ws->root_fn.c_ident);
    }

    if (include_selftest) {
        emit_c99_selftest_block(ws, guard_selftest_ifdef);
    }
}

// ============================================================================
// SplitMix64 Differential Vector Generator & Hardware vs IR Verifier
// ============================================================================

uint64_t splitmix64_next(uint64_t *state) {
    uint64_t z = (*state += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

void generate_vector_pair(uint32_t idx, uint64_t *rng_state, uint64_t *out_a0, uint64_t *out_a1) {
    if (idx == 0U) {
        *out_a0 = 0ULL;
        *out_a1 = 0ULL;
    } else if (idx == 1U) {
        *out_a0 = 1ULL;
        *out_a1 = 2ULL;
    } else if (idx == 2U) {
        *out_a0 = 0x1337CAFEBABE0001ULL;
        *out_a1 = 0x4E45585553524531ULL;
    } else if (idx == 3U) {
        *out_a0 = 0xFFFFFFFFFFFFFFFFULL;
        *out_a1 = 0x0123456789ABCDEFULL;
    } else {
        *out_a0 = splitmix64_next(rng_state);
        *out_a1 = splitmix64_next(rng_state);
    }
}

uint32_t collect_and_verify_vectors(SlicerWorkspace *ws, uint32_t count, bool verbose_log) {
    if (count == 0U) count = 64U;
    if (count > kMaxVectors) count = kMaxVectors;

    ws->vector_count = count;
    uint64_t rng = kSplitMixSeed;
    uint32_t passed = 0U;
    uint32_t mismatches_logged = 0U;

    for (uint32_t i = 0U; i < count; ++i) {
        GoldenVector &gv = ws->vectors[i];
        kmemset(&gv, 0, sizeof(gv));
        generate_vector_pair(i, &rng, &gv.arg0, &gv.arg1);

        gv.ir_ok = eval_sliced_ir(ws, gv.arg0, gv.arg1, 0ULL, 0ULL, &gv.ir_ret);

        gv.hw_ok = sandbox_call_function(ws->root_fn.start_addr,
                                         gv.arg0, gv.arg1, 0ULL, 0ULL,
                                         &gv.hw_ret, gv.ir_ok ? 0U : kHwMaxInsns);
        if (!gv.hw_ok && gv.arg1 == 0ULL) {
            exec_trace_stats_t tst;
            char fn_hex[24];
            char arg_hex[24];
            ksnprintf(fn_hex, sizeof(fn_hex), "0x%llx", (unsigned long long)ws->root_fn.start_addr);
            ksnprintf(arg_hex, sizeof(arg_hex), "0x%llx", (unsigned long long)gv.arg0);
            if (trace_run_target(fn_hex, arg_hex, kHwMaxInsns, 0U, &tst)) {
                gv.hw_ret = tst.final_ret_val;
                gv.hw_ok  = true;
            }
        }

        gv.matched = gv.hw_ok && gv.ir_ok && (gv.hw_ret == gv.ir_ret);
        if (gv.matched) {
            ++passed;
        } else if (verbose_log && mismatches_logged < 4U) {
            ++mismatches_logged;
            kprintf_color(COLOR_NEON_AMBER, kAnsiAmber,
                          "[SLICE-VERIFY] Vec #%u mismatch: a0=0x%016llx a1=0x%016llx hw=%s(0x%016llx) ir=%s(0x%016llx)\n",
                          (unsigned)i,
                          (unsigned long long)gv.arg0,
                          (unsigned long long)gv.arg1,
                          gv.hw_ok ? "ok" : "err",
                          (unsigned long long)gv.hw_ret,
                          gv.ir_ok ? "ok" : "err",
                          (unsigned long long)gv.ir_ret);
        }
    }
    return passed;
}

void generate_json_vectors(SlicerWorkspace *ws, uint32_t passed) {
    cbuf_reset(ws);
    cbuf_printf(ws,
        "{\n"
        "  \"function\": \"%s\",\n"
        "  \"start_addr\": \"0x%08llx\",\n"
        "  \"end_addr\": \"0x%08llx\",\n"
        "  \"abi\": \"%s\",\n"
        "  \"verify_total\": %u,\n"
        "  \"verify_passed\": %u,\n"
        "  \"vectors\": [\n",
        ws->root_fn.raw_name,
        (unsigned long long)ws->root_fn.start_addr,
        (unsigned long long)ws->root_fn.end_addr,
        g_target.is_pe64 ? "win64" : "sysv_amd64",
        (unsigned)ws->vector_count,
        (unsigned)passed);

    for (uint32_t i = 0U; i < ws->vector_count; ++i) {
        const GoldenVector &gv = ws->vectors[i];
        cbuf_printf(ws,
            "    {\"idx\": %u, \"arg0\": \"0x%016llx\", \"arg1\": \"0x%016llx\", "
            "\"hw_ret\": \"0x%016llx\", \"ir_ret\": \"0x%016llx\", \"match\": %s}%s\n",
            (unsigned)i,
            (unsigned long long)gv.arg0,
            (unsigned long long)gv.arg1,
            (unsigned long long)gv.hw_ret,
            (unsigned long long)gv.ir_ret,
            gv.matched ? "true" : "false",
            (i + 1U < ws->vector_count) ? "," : "");
    }
    cbuf_puts(ws, "  ]\n}\n");
}

void print_c99_preview(SlicerWorkspace *ws, uint32_t max_lines) {
    const char *p = ws->c_buf;
    uint32_t lines = 0U;
    while (*p != '\0' && lines < max_lines) {
        size_t i = 0U;
        while (p[i] != '\0' && p[i] != '\n' && i + 1U < sizeof(ws->preview_line)) {
            ws->preview_line[i] = p[i];
            ++i;
        }
        ws->preview_line[i] = '\0';
        kprintf("%s\n", ws->preview_line);
        p += i;
        while (*p != '\0' && *p != '\n') ++p;
        if (*p == '\n') ++p;
        ++lines;
    }
    if (*p != '\0') {
        kprintf_color(COLOR_FG_DIM, kAnsiCyan,
                      "/* ... (%llu total C99 bytes generated; specify [out.c] to save full source) ... */\n",
                      (unsigned long long)ws->c_len);
    }
}

void print_slice_info_table(const SlicerWorkspace *ws, const slice_report_t &rep) {
    kprintf_color(COLOR_NEON_CYAN, kAnsiCyan,
                  "[SLICE-INFO] %s @ 0x%08llx .. 0x%08llx (%llu bytes)\n",
                  rep.func_name,
                  (unsigned long long)rep.start_addr,
                  (unsigned long long)rep.end_addr,
                  (unsigned long long)(rep.end_addr - rep.start_addr));
    kprintf("  ABI            : %s\n",
            rep.is_win64_abi ? "Win64 PE32+ MS-x64 (rcx, rdx, r8, r9)" : "ELF64 SysV AMD64 (rdi, rsi, rdx, rcx)");
    kprintf("  CFG Closure    : %u basic block(s), %u instruction(s), %u loop back-edge(s)\n",
            (unsigned)rep.block_count,
            (unsigned)rep.insn_count,
            (unsigned)rep.loop_backedges);
    kprintf("  Vector & Calls : %u SSE2/SIMD instruction(s), %u sliced internal helper(s)\n",
            (unsigned)rep.simd_insns,
            (unsigned)rep.helper_funcs);
    kprintf("  Data Closure   : %u .rodata/.data region(s), %u captured byte(s)\n",
            (unsigned)rep.rodata_regions,
            (unsigned)rep.rodata_bytes);

    for (uint32_t i = 0U; i < ws->rodata_count; ++i) {
        const RodataRegion &r = ws->rodata[i];
        kprintf("    [rodata #%u] 0x%08llx .. 0x%08llx (%u B)%s%s\n",
                (unsigned)i,
                (unsigned long long)r.start_va,
                (unsigned long long)(r.start_va + r.size),
                (unsigned)r.size,
                (r.sym_label[0] != '\0') ? " sym=" : "",
                (r.sym_label[0] != '\0') ? r.sym_label : "");
    }
    for (uint32_t h = 0U; h < ws->helper_count; ++h) {
        const SlicedFunc &hf = ws->helpers[h];
        kprintf("    [helper #%u] %s @ 0x%08llx (%u blocks, %u insns)\n",
                (unsigned)h,
                hf.c_ident,
                (unsigned long long)hf.start_addr,
                (unsigned)hf.block_count,
                (unsigned)hf.insn_count);
    }
}

} // namespace

// ============================================================================
// Public C Interface
// ============================================================================

extern "C" void func_slicer_init(void) {
    kmemset(&g_last_report, 0, sizeof(g_last_report));
}

extern "C" const slice_report_t *func_slicer_last_report(void) {
    return &g_last_report;
}

extern "C" bool func_slice_to_c99(const char *func_sym_or_addr,
                                  const char *out_c_path,
                                  slice_report_t *out_report) {
    SlicerWorkspace *ws = ensure_workspace();
    if (!ws) {
        kprintf_color(COLOR_NEON_RED, kAnsiRed, "[SLICE] Out of Enterprise Arena memory.\n");
        return false;
    }

    slice_report_t rep;
    if (!build_full_function_slice(ws, func_sym_or_addr, &rep)) {
        if (out_report) kmemset(out_report, 0, sizeof(*out_report));
        return false;
    }

    // Collect 64 default golden vectors for embedded #ifdef NX_SLICE_SELFTEST
    const uint32_t passed = collect_and_verify_vectors(ws, 64U, false);
    rep.verify_total      = ws->vector_count;
    rep.verify_passed     = passed;

    generate_full_c99_source(ws, true, true);

    if (out_c_path && out_c_path[0] != '\0') {
        bool ata_saved = false;
        if (!persist_output_buffer(ws, out_c_path, ws->c_buf, ws->c_len,
                                   rep.c_out_path, sizeof(rep.c_out_path), &ata_saved)) {
            kprintf_color(COLOR_NEON_RED, kAnsiRed,
                          "[SLICE] Failed writing C99 output to '%s'.\n", out_c_path);
            if (out_report) *out_report = rep;
            g_last_report = rep;
            return false;
        }
        const uint32_t crc = kcrc32(ws->c_buf, ws->c_len);
        kprintf_color(COLOR_NEON_GREEN, kAnsiGreen,
                      "[SLICE] Lifted %s -> %s (%llu B, %u blocks, %u insns, %u rodata B, %u SSE2, CRC32=0x%08x, ATA=%s)\n",
                      rep.func_name,
                      rep.c_out_path,
                      (unsigned long long)ws->c_len,
                      (unsigned)rep.block_count,
                      (unsigned)rep.insn_count,
                      (unsigned)rep.rodata_bytes,
                      (unsigned)rep.simd_insns,
                      (unsigned)crc,
                      ata_saved ? "yes" : "no");
        ui_notify("Sliced function to C99");
        g_ui.dirty = true;
    }

    g_last_report = rep;
    if (out_report) {
        *out_report = rep;
    }
    return true;
}

extern "C" bool func_slice_verify_vectors(const char *func_sym_or_addr,
                                          uint32_t num_vectors,
                                          const char *out_harness_c_path,
                                          slice_report_t *out_report) {
    SlicerWorkspace *ws = ensure_workspace();
    if (!ws) {
        kprintf_color(COLOR_NEON_RED, kAnsiRed, "[SLICE-VERIFY] Out of Enterprise Arena memory.\n");
        return false;
    }

    slice_report_t rep;
    if (!build_full_function_slice(ws, func_sym_or_addr, &rep)) {
        if (out_report) kmemset(out_report, 0, sizeof(*out_report));
        return false;
    }

    if (num_vectors == 0U) num_vectors = 64U;
    if (num_vectors > kMaxVectors) num_vectors = kMaxVectors;

    const uint32_t passed = collect_and_verify_vectors(ws, num_vectors, true);
    rep.verify_total      = ws->vector_count;
    rep.verify_passed     = passed;

    const uint32_t permille = (rep.verify_total > 0U) ? ((passed * 1000U) / rep.verify_total) : 0U;
    kprintf_color((passed == rep.verify_total) ? COLOR_NEON_GREEN : COLOR_NEON_AMBER,
                  (passed == rep.verify_total) ? kAnsiGreen : kAnsiAmber,
                  "[SLICE-VERIFY] %s @ 0x%08llx: %u/%u vectors matched (%u.%u%% hardware vs lifted-IR equivalence)\n",
                  rep.func_name,
                  (unsigned long long)rep.start_addr,
                  (unsigned)passed,
                  (unsigned)rep.verify_total,
                  (unsigned)(permille / 10U),
                  (unsigned)(permille % 10U));

    if (out_harness_c_path && out_harness_c_path[0] != '\0') {
        const bool as_json = ends_with_ci(out_harness_c_path, ".json");
        if (as_json) {
            generate_json_vectors(ws, passed);
        } else {
            generate_full_c99_source(ws, true, false);
        }
        bool ata_saved = false;
        if (!persist_output_buffer(ws, out_harness_c_path, ws->c_buf, ws->c_len,
                                   rep.vec_out_path, sizeof(rep.vec_out_path), &ata_saved)) {
            kprintf_color(COLOR_NEON_RED, kAnsiRed,
                          "[SLICE-VERIFY] Failed exporting differential harness to '%s'.\n",
                          out_harness_c_path);
            g_last_report = rep;
            if (out_report) *out_report = rep;
            return false;
        }
        if (!as_json) {
            copy_str(rep.c_out_path, sizeof(rep.c_out_path), rep.vec_out_path);
        }
        kprintf_color(COLOR_NEON_CYAN, kAnsiCyan,
                      "[SLICE-VERIFY] Exported %u-vector %s -> %s (%llu B, ATA=%s)\n",
                      (unsigned)rep.verify_total,
                      as_json ? "JSON vector suite" : "standalone C99 differential harness",
                      rep.vec_out_path,
                      (unsigned long long)ws->c_len,
                      ata_saved ? "yes" : "no");
    }

    ui_notify((passed == rep.verify_total) ? "Slice differential verify: 100% match"
                                           : "Slice differential verify completed");
    g_ui.dirty    = true;
    g_last_report = rep;
    if (out_report) {
        *out_report = rep;
    }
    return (passed == rep.verify_total);
}

extern "C" int cmd_slice(int argc, char **argv) {
    if (argc < 2 || kstrcasecmp(argv[1], "help") == 0 || kstrcmp(argv[1], "--help") == 0) {
        kprintf_color(COLOR_NEON_CYAN, kAnsiCyan,
                      "Usage:\n"
                      "  slice info <func|addr>\n"
                      "  slice c <func|addr> [out.c]\n"
                      "  slice verify <func|addr> [num_vectors] [out_harness.c]\n");
        return (argc < 2) ? 1 : 0;
    }

    if (kstrcasecmp(argv[1], "info") == 0) {
        SlicerWorkspace *ws = ensure_workspace();
        if (!ws) return 1;
        const char *target = (argc >= 3) ? argv[2] : ".";
        slice_report_t rep;
        if (!build_full_function_slice(ws, target, &rep)) {
            return 1;
        }
        g_last_report = rep;
        print_slice_info_table(ws, rep);
        return 0;
    }

    if (kstrcasecmp(argv[1], "c") == 0) {
        if (argc < 3) {
            kprintf_color(COLOR_NEON_AMBER, kAnsiAmber, "Usage: slice c <func|addr> [out.c]\n");
            return 1;
        }
        const char *out_path = (argc >= 4) ? argv[3] : nullptr;
        slice_report_t rep;
        if (!func_slice_to_c99(argv[2], out_path, &rep)) {
            return 1;
        }
        if (!out_path && g_ws) {
            print_slice_info_table(g_ws, rep);
            print_c99_preview(g_ws, 96U);
        }
        return 0;
    }

    if (kstrcasecmp(argv[1], "verify") == 0) {
        if (argc < 3) {
            kprintf_color(COLOR_NEON_AMBER, kAnsiAmber,
                          "Usage: slice verify <func|addr> [num_vectors] [out_harness.c]\n");
            return 1;
        }
        uint32_t    nvecs    = 64U;
        const char *out_path = nullptr;
        if (argc >= 4) {
            const char *endp = nullptr;
            const uint64_t parsed = kstrtoull(argv[3], &endp, 0);
            if (endp && endp != argv[3] && *endp == '\0') {
                nvecs = (parsed > kMaxVectors) ? kMaxVectors : (uint32_t)parsed;
                if (argc >= 5) {
                    out_path = argv[4];
                }
            } else {
                out_path = argv[3];
                if (argc >= 5) {
                    const char *endp2 = nullptr;
                    const uint64_t parsed2 = kstrtoull(argv[4], &endp2, 0);
                    if (endp2 && endp2 != argv[4] && *endp2 == '\0') {
                        nvecs = (parsed2 > kMaxVectors) ? kMaxVectors : (uint32_t)parsed2;
                    }
                }
            }
        }
        slice_report_t rep;
        return func_slice_verify_vectors(argv[2], nvecs, out_path, &rep) ? 0 : 1;
    }

    kprintf_color(COLOR_NEON_AMBER, kAnsiAmber,
                  "[SLICE] Unknown subcommand '%s'. Use: slice info | slice c | slice verify\n",
                  argv[1]);
    return 1;
}
