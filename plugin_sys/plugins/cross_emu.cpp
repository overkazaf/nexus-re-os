/*
 * NEXUS-RE OS v4.0 OMEGA // Ring-0 Dynamic Plugin: cross_emu.rpl
 * In-Kernel ARM64 (AArch64) & RISC-V 64 (RV64IMAC) Instruction-Level CPU Emulator
 *
 * Commands:
 *   xemu [input_arg]           - Execute loaded ARM64 / RISC-V64 ELF64 binary
 *                                in an isolated 64-KiB virtual stack/RAM arena
 *   xtrace [steps] [input_arg] - Live instruction-by-instruction cross-arch trace
 *                                (#STEP | PC | DISASSEMBLY | KEY REGS)
 *
 * Freestanding Ring-0 constraints:
 *   -mno-sse -mno-mmx -fno-exceptions -fno-rtti -ffreestanding -mcmodel=kernel
 *   Zero floating-point types or operations.
 */

#include <nexus_plugin.h>

namespace {

constexpr uint32_t COL_CYAN    = 0xFF00F0FFU;
constexpr uint32_t COL_GREEN   = 0xFF00FF9CU;
constexpr uint32_t COL_AMBER   = 0xFFFFB000U;
constexpr uint32_t COL_MAGENTA = 0xFFFF2A85U;
constexpr uint32_t COL_PRIMARY = 0xFFD8E4F0U;
constexpr uint32_t COL_DIM     = 0xFF637B96U;
constexpr uint32_t COL_RED     = 0xFFFF3B3BU;

constexpr uint16_t EM_X86_64_ID  = 62U;
constexpr uint16_t EM_AARCH64_ID = 183U;
constexpr uint16_t EM_RISCV_ID   = 243U;

constexpr uint32_t ELF_PT_LOAD   = 1U;
constexpr uint16_t ELF_ET_DYN    = 3U;

// Isolated 64-KiB Virtual Stack Arena: [0x7FFF0000 .. 0x80000000)
constexpr uint64_t VSTACK_BASE   = 0x7FFF0000ULL;
constexpr uint64_t VSTACK_SIZE   = 0x00010000ULL; // 65,536 bytes
constexpr uint64_t VSTACK_TOP    = VSTACK_BASE + VSTACK_SIZE;
constexpr uint64_t VSTACK_INIT   = 0x7FFFFD00ULL; // 16-byte aligned initial SP
constexpr uint64_t VARG0_ADDR    = 0x7FFFFE00ULL;
constexpr uint64_t VARG1_ADDR    = 0x7FFFFE80ULL;

// Virtual brk() heap window backed by Copy-On-Write cache lines
constexpr uint64_t VHEAP_BASE    = 0x20000000ULL;
constexpr uint64_t VHEAP_LIMIT   = 0x20010000ULL;

constexpr uint32_t MAX_EMU_STEPS = 50000U;
constexpr size_t   MAX_COW_LINES = 256U; // 256 * 64B = 16 KiB writable overlay

const nexus_api_t *g_api = nullptr;

// ============================================================================
// Minimal ELF64 Wire Headers for e_machine & PT_LOAD Inspection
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

enum StopReason : uint8_t {
    STOP_NONE        = 0,
    STOP_EXITED      = 1,
    STOP_BREAKPOINT  = 2,
    STOP_MAX_STEPS   = 3,
    STOP_MEM_FAULT   = 4,
    STOP_ILLEGAL_INS = 5
};

struct CowLine64 {
    bool     used;
    uint64_t tag; // 64-byte aligned virtual address (vaddr & ~63ULL)
    uint8_t  data[64];
};

struct AArch64Cpu {
    uint64_t x[31]; // X0..X30 (X29=FP, X30=LR)
    uint64_t sp;
    uint64_t pc;
    uint64_t tpidr_el0;
    bool     n;
    bool     z;
    bool     c;
    bool     v;
};

struct Rv64Cpu {
    uint64_t x[32]; // x0..x31 (x0 hardwired 0, x1=ra, x2=sp, x10..x17=a0..a7)
    uint64_t pc;
};

struct EmuState {
    uint16_t       e_machine;
    const uint8_t *raw_elf;
    size_t         raw_sz;
    uint64_t       load_bias;

    uint8_t       *stack_ram; // 64-KiB isolated stack arena [0x7FFF0000..0x80000000)
    uint64_t       brk_cur;

    size_t         cow_used;
    CowLine64      cow_lines[MAX_COW_LINES];

    AArch64Cpu     a64;
    Rv64Cpu        rv;

    // Virtual stdin & line-buffered live [XEMU STDOUT]
    char           stdin_buf[256];
    size_t         stdin_len;
    size_t         stdin_pos;

    char           line_buf[256];
    size_t         line_len;
    size_t         total_stdout_bytes;

    StopReason     stop;
    int            exit_code;
    uint64_t       fault_addr;
    uint32_t       fault_opcode;
    uint32_t       steps;
};

// ============================================================================
// Freestanding String / Formatting Utilities (No libc / No FPU)
// ============================================================================

void mem_zero(void *dst, size_t n) {
    uint8_t *p = static_cast<uint8_t *>(dst);
    for (size_t i = 0; i < n; ++i) {
        p[i] = 0;
    }
}


bool is_pure_uint(const char *s, uint32_t *out_val) {
    if (!s || s[0] == '\0') return false;
    uint64_t v = 0;
    for (size_t i = 0; s[i] != '\0'; ++i) {
        if (s[i] < '0' || s[i] > '9') return false;
        v = v * 10ULL + (uint64_t)(s[i] - '0');
        if (v > 0xFFFFFFFFULL) v = 0xFFFFFFFFULL;
    }
    if (out_val) *out_val = (uint32_t)v;
    return true;
}

int64_t sign_ext(uint64_t val, unsigned bits) {
    if (bits == 0 || bits >= 64) return (int64_t)val;
    const uint64_t mask = (1ULL << bits) - 1ULL;
    val &= mask;
    const uint64_t sign_bit = 1ULL << (bits - 1U);
    if (val & sign_bit) {
        val |= ~mask;
    }
    return (int64_t)val;
}

void append_cstr(char *dst, size_t cap, size_t *pos, const char *src) {
    if (!dst || cap == 0 || !pos || !src) return;
    size_t p = *pos;
    for (size_t i = 0; src[i] != '\0' && p + 1 < cap; ++i) {
        dst[p++] = src[i];
    }
    dst[p] = '\0';
    *pos = p;
}

void append_hex_u64_short(char *dst, size_t cap, size_t *pos, uint64_t val) {
    static const char HEX[] = "0123456789abcdef";
    append_cstr(dst, cap, pos, "0x");
    if (val == 0) {
        if (*pos + 1 < cap) {
            dst[(*pos)++] = '0';
            dst[*pos] = '\0';
        }
        return;
    }
    char rev[16];
    int n = 0;
    while (val != 0 && n < 16) {
        rev[n++] = HEX[val & 0xFULL];
        val >>= 4;
    }
    while (n > 0 && *pos + 1 < cap) {
        dst[(*pos)++] = rev[--n];
    }
    dst[*pos] = '\0';
}

void append_hex_fixed(char *dst, size_t cap, size_t *pos, uint64_t val, int nibbles) {
    static const char HEX[] = "0123456789abcdef";
    for (int i = nibbles - 1; i >= 0 && *pos + 1 < cap; --i) {
        dst[(*pos)++] = HEX[(val >> (i * 4)) & 0xFULL];
    }
    dst[*pos] = '\0';
}

// ============================================================================
// Isolated Virtual Memory Engine (64-KiB Stack + COW Data Overlay + read_mem)
// ============================================================================

bool raw_elf_read_byte(const EmuState *st, uint64_t vaddr, uint8_t *out) {
    if (!st->raw_elf || st->raw_sz < sizeof(Elf64Ehdr)) return false;
    const Elf64Ehdr *eh = reinterpret_cast<const Elf64Ehdr *>(st->raw_elf);
    if (eh->e_phentsize < sizeof(Elf64Phdr)) return false;

    for (uint16_t i = 0; i < eh->e_phnum; ++i) {
        const uint64_t ph_off = eh->e_phoff + (uint64_t)i * (uint64_t)eh->e_phentsize;
        if (ph_off > st->raw_sz || st->raw_sz - ph_off < sizeof(Elf64Phdr)) break;
        const Elf64Phdr *ph = reinterpret_cast<const Elf64Phdr *>(st->raw_elf + ph_off);
        if (ph->p_type != ELF_PT_LOAD || ph->p_memsz == 0) continue;

        const uint64_t seg_v = ph->p_vaddr + st->load_bias;
        if (vaddr >= seg_v && vaddr < seg_v + ph->p_memsz) {
            const uint64_t off = vaddr - seg_v;
            if (off < ph->p_filesz && ph->p_offset <= st->raw_sz &&
                off < st->raw_sz - ph->p_offset) {
                *out = st->raw_elf[ph->p_offset + off];
            } else {
                *out = 0; // .bss zero-fill
            }
            return true;
        }
    }
    return false;
}

bool base_read_byte(const EmuState *st, uint64_t vaddr, uint8_t *out) {
    if (vaddr >= VHEAP_BASE && vaddr < st->brk_cur) {
        *out = 0;
        return true;
    }
    if (g_api && g_api->read_mem(vaddr, out, 1)) {
        return true;
    }
    return raw_elf_read_byte(st, vaddr, out);
}

CowLine64 *find_cow_line(EmuState *st, uint64_t tag) {
    for (size_t i = 0; i < st->cow_used; ++i) {
        if (st->cow_lines[i].used && st->cow_lines[i].tag == tag) {
            return &st->cow_lines[i];
        }
    }
    return nullptr;
}

bool vmem_read8(EmuState *st, uint64_t vaddr, uint8_t *out) {
    if (vaddr >= VSTACK_BASE && vaddr < VSTACK_TOP) {
        *out = st->stack_ram[vaddr - VSTACK_BASE];
        return true;
    }
    const uint64_t tag = vaddr & ~63ULL;
    const CowLine64 *line = find_cow_line(st, tag);
    if (line) {
        *out = line->data[vaddr & 63ULL];
        return true;
    }
    return base_read_byte(st, vaddr, out);
}

bool vmem_write8(EmuState *st, uint64_t vaddr, uint8_t val) {
    if (vaddr >= VSTACK_BASE && vaddr < VSTACK_TOP) {
        st->stack_ram[vaddr - VSTACK_BASE] = val;
        return true;
    }

    const uint64_t tag = vaddr & ~63ULL;
    CowLine64 *line = find_cow_line(st, tag);
    if (!line) {
        uint8_t probe = 0;
        const bool valid_target =
            (vaddr >= VHEAP_BASE && vaddr < VHEAP_LIMIT) ||
            base_read_byte(st, vaddr, &probe);
        if (!valid_target || st->cow_used >= MAX_COW_LINES) {
            return false;
        }
        line = &st->cow_lines[st->cow_used++];
        line->used = true;
        line->tag  = tag;
        for (uint64_t k = 0; k < 64ULL; ++k) {
            uint8_t b = 0;
            if (!base_read_byte(st, tag + k, &b)) b = 0;
            line->data[k] = b;
        }
    }
    line->data[vaddr & 63ULL] = val;
    return true;
}

bool vmem_read16(EmuState *st, uint64_t vaddr, uint16_t *out) {
    if (vaddr >= VSTACK_BASE && vaddr + 2ULL <= VSTACK_TOP) {
        const size_t o = (size_t)(vaddr - VSTACK_BASE);
        *out = (uint16_t)st->stack_ram[o] |
               ((uint16_t)st->stack_ram[o + 1] << 8);
        return true;
    }
    uint8_t b0 = 0, b1 = 0;
    if (!vmem_read8(st, vaddr, &b0) || !vmem_read8(st, vaddr + 1ULL, &b1)) return false;
    *out = (uint16_t)b0 | ((uint16_t)b1 << 8);
    return true;
}

bool vmem_read32(EmuState *st, uint64_t vaddr, uint32_t *out) {
    if (vaddr >= VSTACK_BASE && vaddr + 4ULL <= VSTACK_TOP) {
        const size_t o = (size_t)(vaddr - VSTACK_BASE);
        *out = (uint32_t)st->stack_ram[o] |
               ((uint32_t)st->stack_ram[o + 1] << 8) |
               ((uint32_t)st->stack_ram[o + 2] << 16) |
               ((uint32_t)st->stack_ram[o + 3] << 24);
        return true;
    }
    uint32_t acc = 0;
    for (unsigned i = 0; i < 4; ++i) {
        uint8_t b = 0;
        if (!vmem_read8(st, vaddr + i, &b)) return false;
        acc |= ((uint32_t)b << (i * 8U));
    }
    *out = acc;
    return true;
}

bool vmem_read64(EmuState *st, uint64_t vaddr, uint64_t *out) {
    if (vaddr >= VSTACK_BASE && vaddr + 8ULL <= VSTACK_TOP) {
        const size_t o = (size_t)(vaddr - VSTACK_BASE);
        uint64_t acc = 0;
        for (unsigned i = 0; i < 8; ++i) {
            acc |= ((uint64_t)st->stack_ram[o + i] << (i * 8U));
        }
        *out = acc;
        return true;
    }
    uint64_t acc = 0;
    for (unsigned i = 0; i < 8; ++i) {
        uint8_t b = 0;
        if (!vmem_read8(st, vaddr + i, &b)) return false;
        acc |= ((uint64_t)b << (i * 8U));
    }
    *out = acc;
    return true;
}

bool vmem_write16(EmuState *st, uint64_t vaddr, uint16_t val) {
    return vmem_write8(st, vaddr, (uint8_t)(val & 0xFFU)) &&
           vmem_write8(st, vaddr + 1ULL, (uint8_t)((val >> 8) & 0xFFU));
}

bool vmem_write32(EmuState *st, uint64_t vaddr, uint32_t val) {
    for (unsigned i = 0; i < 4; ++i) {
        if (!vmem_write8(st, vaddr + i, (uint8_t)((val >> (i * 8U)) & 0xFFU))) return false;
    }
    return true;
}

bool vmem_write64(EmuState *st, uint64_t vaddr, uint64_t val) {
    for (unsigned i = 0; i < 8; ++i) {
        if (!vmem_write8(st, vaddr + i, (uint8_t)((val >> (i * 8U)) & 0xFFU))) return false;
    }
    return true;
}

// ============================================================================
// Live [XEMU STDOUT] Stream & Linux Generic Syscall Handler (AArch64 & RV64)
// ============================================================================

void flush_stdout_line(EmuState *st) {
    if (st->line_len == 0) return;
    st->line_buf[st->line_len] = '\0';
    g_api->printf_color(COL_GREEN, "\x1b[92m", "[XEMU STDOUT] %s\n", st->line_buf);
    st->line_len = 0;
}

void emit_stdout_byte(EmuState *st, uint8_t ch) {
    st->total_stdout_bytes++;
    if (ch == '\r') return;
    if (ch == '\n') {
        st->line_buf[st->line_len] = '\0';
        g_api->printf_color(COL_GREEN, "\x1b[92m", "[XEMU STDOUT] %s\n", st->line_buf);
        st->line_len = 0;
        return;
    }
    const char safe = (ch >= 0x20U && ch <= 0x7EU) ? (char)ch : '.';
    if (st->line_len + 1 < sizeof(st->line_buf)) {
        st->line_buf[st->line_len++] = safe;
    } else {
        flush_stdout_line(st);
        st->line_buf[st->line_len++] = safe;
    }
}

// Linux asm-generic/unistd.h ABI shared identically by AArch64 (svc #0) and RISC-V64 (ecall)
uint64_t handle_linux_generic_syscall(EmuState *st, uint64_t sysno,
                                      uint64_t a0, uint64_t a1, uint64_t a2) {
    switch (sysno) {
        case 63ULL: { // SYS_read(fd, buf, count)
            if (a0 != 0ULL) return (uint64_t)(-9LL); // -EBADF
            const uint64_t cap = (a2 > 4096ULL) ? 4096ULL : a2;
            uint64_t copied = 0;
            while (copied < cap && st->stdin_pos < st->stdin_len) {
                const uint8_t ch = (uint8_t)st->stdin_buf[st->stdin_pos++];
                if (!vmem_write8(st, a1 + copied, ch)) {
                    st->stop = STOP_MEM_FAULT;
                    st->fault_addr = a1 + copied;
                    return (uint64_t)(-14LL); // -EFAULT
                }
                copied++;
                if (ch == '\n') break;
            }
            return copied;
        }
        case 64ULL: { // SYS_write(fd, buf, count)
            if (a0 != 1ULL && a0 != 2ULL) return (uint64_t)(-9LL);
            const uint64_t cap = (a2 > 4096ULL) ? 4096ULL : a2;
            for (uint64_t i = 0; i < cap; ++i) {
                uint8_t ch = 0;
                if (!vmem_read8(st, a1 + i, &ch)) {
                    st->stop = STOP_MEM_FAULT;
                    st->fault_addr = a1 + i;
                    return (uint64_t)(-14LL); // -EFAULT
                }
                emit_stdout_byte(st, ch);
            }
            return a2;
        }
        case 66ULL: { // SYS_writev(fd, iov, iovcnt)
            if (a0 != 1ULL && a0 != 2ULL) return (uint64_t)(-9LL);
            const uint64_t cnt = (a2 > 32ULL) ? 32ULL : a2;
            uint64_t total = 0;
            for (uint64_t v = 0; v < cnt; ++v) {
                uint64_t iov_base = 0, iov_len = 0;
                if (!vmem_read64(st, a1 + v * 16ULL, &iov_base) ||
                    !vmem_read64(st, a1 + v * 16ULL + 8ULL, &iov_len)) {
                    return (uint64_t)(-14LL);
                }
                const uint64_t cap = (iov_len > 2048ULL) ? 2048ULL : iov_len;
                for (uint64_t i = 0; i < cap; ++i) {
                    uint8_t ch = 0;
                    if (!vmem_read8(st, iov_base + i, &ch)) return (uint64_t)(-14LL);
                    emit_stdout_byte(st, ch);
                }
                total += iov_len;
            }
            return total;
        }
        case 93ULL:   // SYS_exit(status)
        case 94ULL: { // SYS_exit_group(status)
            flush_stdout_line(st);
            st->exit_code = (int)(int32_t)(a0 & 0xFFFFFFFFULL);
            st->stop = STOP_EXITED;
            return 0ULL;
        }
        case 29ULL:  // SYS_ioctl
            return (uint64_t)(-25LL); // -ENOTTY
        case 80ULL:  // SYS_fstat
            return 0ULL;
        case 96ULL:  // SYS_set_tid_address
        case 172ULL: // SYS_getpid
        case 178ULL: // SYS_gettid
            return 1337ULL;
        case 174ULL: // SYS_getuid
        case 175ULL: // SYS_geteuid
        case 176ULL: // SYS_getgid
        case 177ULL: // SYS_getegid
            return 0ULL;
        case 214ULL: { // SYS_brk
            if (a0 >= VHEAP_BASE && a0 <= VHEAP_LIMIT) {
                st->brk_cur = a0;
            }
            return st->brk_cur;
        }
        default:
            return (uint64_t)(-38LL); // -ENOSYS
    }
}

// ============================================================================
// ARM64 (AArch64 A64) Instruction-Level Interpreter
// ============================================================================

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
    if (r < 31U) c.x[r] = val;
}

void a64_set_w(AArch64Cpu &c, uint32_t r, uint32_t val) {
    if (r < 31U) c.x[r] = (uint64_t)val; // Zero-extends Wd into Xd
}

void a64_set_x_sp(AArch64Cpu &c, uint32_t r, uint64_t val) {
    if (r == 31U) c.sp = val;
    else c.x[r] = val;
}

void a64_set_w_sp(AArch64Cpu &c, uint32_t r, uint32_t val) {
    if (r == 31U) c.sp = (uint64_t)val;
    else c.x[r] = (uint64_t)val;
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
                cpu.c = (a >= b); // ARM carry = NOT borrow!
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
        case 0U: ext = val & 0xFFULL; break;                                   // UXTB
        case 1U: ext = val & 0xFFFFULL; break;                                 // UXTH
        case 2U: ext = val & 0xFFFFFFFFULL; break;                             // UXTW
        case 3U: ext = val; break;                                             // UXTX / LSL
        case 4U: ext = (uint64_t)(int64_t)(int8_t)(val & 0xFFULL); break;      // SXTB
        case 5U: ext = (uint64_t)(int64_t)(int16_t)(val & 0xFFFFULL); break;   // SXTH
        case 6U: ext = (uint64_t)(int64_t)(int32_t)(val & 0xFFFFFFFFULL); break; // SXTW
        default: ext = val; break;                                             // SXTX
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

bool a64_exec_load_store_single(EmuState *st, uint32_t size, uint32_t opc,
                                uint32_t rt, uint64_t addr) {
    AArch64Cpu &cpu = st->a64;
    if (opc == 0U) { // Store: STRB, STRH, STR W, STR X
        bool ok = false;
        switch (size) {
            case 0U: ok = vmem_write8(st, addr, (uint8_t)a64_get_w(cpu, rt)); break;
            case 1U: ok = vmem_write16(st, addr, (uint16_t)a64_get_w(cpu, rt)); break;
            case 2U: ok = vmem_write32(st, addr, a64_get_w(cpu, rt)); break;
            default: ok = vmem_write64(st, addr, a64_get_x(cpu, rt)); break;
        }
        if (!ok) {
            st->stop = STOP_MEM_FAULT;
            st->fault_addr = addr;
            return false;
        }
        return true;
    }

    if (opc == 1U) { // Zero-extending load: LDRB, LDRH, LDR W, LDR X
        switch (size) {
            case 0U: {
                uint8_t v = 0;
                if (!vmem_read8(st, addr, &v)) { st->stop = STOP_MEM_FAULT; st->fault_addr = addr; return false; }
                a64_set_w(cpu, rt, (uint32_t)v);
                return true;
            }
            case 1U: {
                uint16_t v = 0;
                if (!vmem_read16(st, addr, &v)) { st->stop = STOP_MEM_FAULT; st->fault_addr = addr; return false; }
                a64_set_w(cpu, rt, (uint32_t)v);
                return true;
            }
            case 2U: {
                uint32_t v = 0;
                if (!vmem_read32(st, addr, &v)) { st->stop = STOP_MEM_FAULT; st->fault_addr = addr; return false; }
                a64_set_w(cpu, rt, v);
                return true;
            }
            default: {
                uint64_t v = 0;
                if (!vmem_read64(st, addr, &v)) { st->stop = STOP_MEM_FAULT; st->fault_addr = addr; return false; }
                a64_set_x(cpu, rt, v);
                return true;
            }
        }
    }

    if (opc == 2U) { // Sign-extending load to 64-bit Xt (LDRSB X, LDRSH X, LDRSW X)
        switch (size) {
            case 0U: {
                uint8_t v = 0;
                if (!vmem_read8(st, addr, &v)) { st->stop = STOP_MEM_FAULT; st->fault_addr = addr; return false; }
                a64_set_x(cpu, rt, (uint64_t)(int64_t)(int8_t)v);
                return true;
            }
            case 1U: {
                uint16_t v = 0;
                if (!vmem_read16(st, addr, &v)) { st->stop = STOP_MEM_FAULT; st->fault_addr = addr; return false; }
                a64_set_x(cpu, rt, (uint64_t)(int64_t)(int16_t)v);
                return true;
            }
            case 2U: {
                uint32_t v = 0;
                if (!vmem_read32(st, addr, &v)) { st->stop = STOP_MEM_FAULT; st->fault_addr = addr; return false; }
                a64_set_x(cpu, rt, (uint64_t)(int64_t)(int32_t)v);
                return true;
            }
            default: // PRFM prefetch hint -> no-op
                return true;
        }
    }

    if (opc == 3U) { // Sign-extending load to 32-bit Wt (LDRSB W, LDRSH W)
        switch (size) {
            case 0U: {
                uint8_t v = 0;
                if (!vmem_read8(st, addr, &v)) { st->stop = STOP_MEM_FAULT; st->fault_addr = addr; return false; }
                a64_set_w(cpu, rt, (uint32_t)(int32_t)(int8_t)v);
                return true;
            }
            case 1U: {
                uint16_t v = 0;
                if (!vmem_read16(st, addr, &v)) { st->stop = STOP_MEM_FAULT; st->fault_addr = addr; return false; }
                a64_set_w(cpu, rt, (uint32_t)(int32_t)(int16_t)v);
                return true;
            }
            default:
                return false;
        }
    }
    return false;
}

void step_arm64(EmuState *st) {
    AArch64Cpu &cpu = st->a64;
    uint32_t insn = 0;
    if (!vmem_read32(st, cpu.pc, &insn)) {
        st->stop = STOP_MEM_FAULT;
        st->fault_addr = cpu.pc;
        return;
    }

    const uint64_t pc = cpu.pc;
    uint64_t next_pc  = pc + 4ULL;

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
        const bool     sf    = ((insn >> 31U) & 1U) != 0U;
        const bool     is_sub= ((insn >> 30U) & 1U) != 0U;
        const bool     S     = ((insn >> 29U) & 1U) != 0U;
        const uint32_t sh    = (insn >> 22U) & 3U;
        const uint32_t imm12 = (insn >> 10U) & 0xFFFU;
        const uint32_t rn    = (insn >> 5U) & 0x1FU;
        const uint32_t rd    = insn & 0x1FU;
        if (sh > 1U) { st->stop = STOP_ILLEGAL_INS; st->fault_opcode = insn; return; }

        const uint64_t imm = (sh == 1U) ? ((uint64_t)imm12 << 12U) : (uint64_t)imm12;
        const uint64_t op1 = sf ? a64_get_x_sp(cpu, rn) : (uint64_t)a64_get_w_sp(cpu, rn);
        const uint64_t res = a64_add_sub_flags(cpu, op1, imm, is_sub, S, sf);
        if (S) {
            if (sf) a64_set_x(cpu, rd, res);
            else    a64_set_w(cpu, rd, (uint32_t)res);
        } else {
            if (sf) a64_set_x_sp(cpu, rd, res);
            else    a64_set_w_sp(cpu, rd, (uint32_t)res);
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
            st->stop = STOP_ILLEGAL_INS;
            st->fault_opcode = insn;
            return;
        }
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
        if (!sf && hw >= 2U) { st->stop = STOP_ILLEGAL_INS; st->fault_opcode = insn; return; }

        const uint32_t shift = hw * 16U;
        uint64_t val = 0;
        if (opc == 0U) {        // MOVN
            val = ~(imm16 << shift);
        } else if (opc == 2U) { // MOVZ
            val = (imm16 << shift);
        } else if (opc == 3U) { // MOVK
            const uint64_t cur = sf ? a64_get_x(cpu, rd) : (uint64_t)a64_get_w(cpu, rd);
            val = (cur & ~(0xFFFFULL << shift)) | (imm16 << shift);
        } else {
            st->stop = STOP_ILLEGAL_INS;
            st->fault_opcode = insn;
            return;
        }
        if (sf) a64_set_x(cpu, rd, val);
        else    a64_set_w(cpu, rd, (uint32_t)val);
        cpu.pc = next_pc;
        return;
    }

    // 5. Bitfield: SBFM, BFM, UBFM (LSL/LSR/ASR/SXTB/SXTH/SXTW/UXTB/UXTH/BFI/UBFX)
    if ((insn & 0x1F800000U) == 0x13000000U) {
        const bool     sf   = ((insn >> 31U) & 1U) != 0U;
        const uint32_t opc  = (insn >> 29U) & 3U;
        const uint32_t immr = (insn >> 16U) & 0x3FU;
        const uint32_t imms = (insn >> 10U) & 0x3FU;
        const uint32_t rn   = (insn >> 5U) & 0x1FU;
        const uint32_t rd   = insn & 0x1FU;
        const uint32_t width = sf ? 64U : 32U;
        if (opc > 2U || immr >= width || imms >= width) {
            st->stop = STOP_ILLEGAL_INS;
            st->fault_opcode = insn;
            return;
        }
        const uint64_t src = sf ? a64_get_x(cpu, rn) : (uint64_t)a64_get_w(cpu, rn);
        const uint64_t dst = sf ? a64_get_x(cpu, rd) : (uint64_t)a64_get_w(cpu, rd);
        uint64_t res = 0;

        if (imms >= immr) {
            const uint32_t len  = imms - immr + 1U;
            const uint64_t mask = (len == 64U) ? ~0ULL : ((1ULL << len) - 1ULL);
            uint64_t bits       = (src >> immr) & mask;
            if (opc == 0U) { // SBFM
                if ((bits >> (len - 1U)) & 1ULL) bits |= ~mask;
                res = bits;
            } else if (opc == 1U) { // BFM
                res = (dst & ~mask) | bits;
            } else { // UBFM
                res = bits;
            }
        } else {
            const uint32_t lshift   = width - immr;
            const uint32_t len      = imms + 1U;
            const uint64_t low_mask = (1ULL << len) - 1ULL;
            const uint64_t dst_mask = low_mask << lshift;
            uint64_t bits           = (src & low_mask) << lshift;
            if (opc == 0U) { // SBFM
                const uint32_t top = lshift + len - 1U;
                if ((bits >> top) & 1ULL) {
                    const uint64_t ext = (top >= 63U) ? 0ULL : (~0ULL << (top + 1U));
                    bits |= ext;
                }
                res = bits;
            } else if (opc == 1U) { // BFM
                res = (dst & ~dst_mask) | bits;
            } else { // UBFM
                res = bits;
            }
        }
        if (sf) a64_set_x(cpu, rd, res);
        else    a64_set_w(cpu, rd, (uint32_t)res);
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
        cpu.pc = next_pc;
        return;
    }

    // 7. Unconditional Branch (immediate): B / BL
    if ((insn & 0x7C000000U) == 0x14000000U) {
        const bool    is_bl = ((insn >> 31U) & 1U) != 0U;
        const int64_t off   = sign_ext((uint64_t)(insn & 0x03FFFFFFU), 26U) << 2;
        if (is_bl) cpu.x[30] = pc + 4ULL;
        cpu.pc = (uint64_t)((int64_t)pc + off);
        return;
    }

    // 8. Compare & Branch: CBZ / CBNZ
    if ((insn & 0x7E000000U) == 0x34000000U) {
        const bool     sf    = ((insn >> 31U) & 1U) != 0U;
        const bool     is_nz = ((insn >> 24U) & 1U) != 0U;
        const int64_t  off   = sign_ext((uint64_t)((insn >> 5U) & 0x7FFFFU), 19U) << 2;
        const uint32_t rt    = insn & 0x1FU;
        const uint64_t val   = sf ? a64_get_x(cpu, rt) : (uint64_t)a64_get_w(cpu, rt);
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

    // 11. Exception Generation & System / Hints / Barriers / Unconditional Branch (register)
    if ((insn & 0xFF000000U) == 0xD4000000U) {
        if ((insn & 0xFFE0001FU) == 0xD4000001U) { // SVC #imm16
            const uint64_t ret = handle_linux_generic_syscall(
                st, cpu.x[8], cpu.x[0], cpu.x[1], cpu.x[2]);
            if (st->stop == STOP_NONE) {
                cpu.x[0] = ret;
                cpu.pc   = next_pc;
            }
            return;
        }
        if ((insn & 0xFFE0001FU) == 0xD4200000U || // BRK
            (insn & 0xFFE0001FU) == 0xD4400000U) { // HLT
            st->stop = STOP_BREAKPOINT;
            return;
        }
    }

    if ((insn & 0xFFC00000U) == 0xD5000000U) {
        // NOP, Hint (PACIASP/AUTIASP/BTI), Barriers (ISB/DSB/DMB), MSR/MRS TPIDR_EL0
        if (insn == 0xD53BD040U || (insn & 0xFFFFFFE0U) == 0xD53BD040U) { // MRS Xt, TPIDR_EL0
            a64_set_x(cpu, insn & 0x1FU, cpu.tpidr_el0);
        } else if ((insn & 0xFFFFFFE0U) == 0xD51BD040U) { // MSR TPIDR_EL0, Xt
            cpu.tpidr_el0 = a64_get_x(cpu, insn & 0x1FU);
        }
        cpu.pc = next_pc;
        return;
    }

    if ((insn & 0xFE1FFC1FU) == 0xD61F0000U) { // BR / BLR / RET
        const uint32_t opc    = (insn >> 21U) & 0xFU;
        const uint32_t rn     = (insn >> 5U) & 0x1FU;
        const uint64_t target = a64_get_x(cpu, rn);
        if (opc == 0U) {        // BR
            cpu.pc = target;
            return;
        } else if (opc == 1U) { // BLR
            cpu.x[30] = pc + 4ULL;
            cpu.pc    = target;
            return;
        } else if (opc == 2U) { // RET
            if (target == 0ULL) {
                st->exit_code = (int)(int32_t)a64_get_w(cpu, 0);
                st->stop      = STOP_EXITED;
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
            if (!vmem_read32(st, addr, &v)) { st->stop = STOP_MEM_FAULT; st->fault_addr = addr; return; }
            a64_set_w(cpu, rt, v);
        } else if (opc == 1U) {
            uint64_t v = 0;
            if (!vmem_read64(st, addr, &v)) { st->stop = STOP_MEM_FAULT; st->fault_addr = addr; return; }
            a64_set_x(cpu, rt, v);
        } else if (opc == 2U) {
            uint32_t v = 0;
            if (!vmem_read32(st, addr, &v)) { st->stop = STOP_MEM_FAULT; st->fault_addr = addr; return; }
            a64_set_x(cpu, rt, (uint64_t)(int64_t)(int32_t)v);
        }
        cpu.pc = next_pc;
        return;
    }

    // 13. Load/Store Pair: STP / LDP / LDPSW (no-alloc, post-index, offset, pre-index)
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

        if (!is_ld) { // STP
            bool ok = false;
            if (opc == 2U) {
                ok = vmem_write64(st, addr, a64_get_x(cpu, rt)) &&
                     vmem_write64(st, addr + 8ULL, a64_get_x(cpu, rt2));
            } else {
                ok = vmem_write32(st, addr, a64_get_w(cpu, rt)) &&
                     vmem_write32(st, addr + 4ULL, a64_get_w(cpu, rt2));
            }
            if (!ok) { st->stop = STOP_MEM_FAULT; st->fault_addr = addr; return; }
        } else { // LDP / LDPSW
            if (opc == 2U) {
                uint64_t v1 = 0, v2 = 0;
                if (!vmem_read64(st, addr, &v1) || !vmem_read64(st, addr + 8ULL, &v2)) {
                    st->stop = STOP_MEM_FAULT; st->fault_addr = addr; return;
                }
                a64_set_x(cpu, rt, v1);
                a64_set_x(cpu, rt2, v2);
            } else if (opc == 1U) { // LDPSW
                uint32_t v1 = 0, v2 = 0;
                if (!vmem_read32(st, addr, &v1) || !vmem_read32(st, addr + 4ULL, &v2)) {
                    st->stop = STOP_MEM_FAULT; st->fault_addr = addr; return;
                }
                a64_set_x(cpu, rt, (uint64_t)(int64_t)(int32_t)v1);
                a64_set_x(cpu, rt2, (uint64_t)(int64_t)(int32_t)v2);
            } else {
                uint32_t v1 = 0, v2 = 0;
                if (!vmem_read32(st, addr, &v1) || !vmem_read32(st, addr + 4ULL, &v2)) {
                    st->stop = STOP_MEM_FAULT; st->fault_addr = addr; return;
                }
                a64_set_w(cpu, rt, v1);
                a64_set_w(cpu, rt2, v2);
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
        if (!a64_exec_load_store_single(st, size, opc, rt, addr)) {
            if (st->stop == STOP_NONE) { st->stop = STOP_ILLEGAL_INS; st->fault_opcode = insn; }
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
            // Register offset: [Xn|SP, Xm, extend #amount]
            const uint32_t rm     = (insn >> 16U) & 0x1FU;
            const uint32_t option = (insn >> 13U) & 7U;
            const uint32_t S      = (insn >> 12U) & 1U;
            const uint32_t sh     = (S != 0U) ? size : 0U;
            const uint64_t off    = a64_extend_reg(a64_get_x(cpu, rm), option, sh);
            const uint64_t addr   = a64_get_x_sp(cpu, rn) + off;
            if (!a64_exec_load_store_single(st, size, opc, rt, addr)) {
                if (st->stop == STOP_NONE) { st->stop = STOP_ILLEGAL_INS; st->fault_opcode = insn; }
                return;
            }
            cpu.pc = next_pc;
            return;
        } else if (((insn >> 21U) & 1U) == 0U) {
            // Unscaled 9-bit immediate: LDUR/STUR (mode=0), post-index (mode=1), pre-index (mode=3)
            const uint32_t mode = (insn >> 10U) & 3U;
            const int64_t  imm9 = sign_ext((uint64_t)((insn >> 12U) & 0x1FFU), 9U);
            const uint64_t base = a64_get_x_sp(cpu, rn);
            const uint64_t addr = (mode == 1U) ? base : (uint64_t)((int64_t)base + imm9);
            if (!a64_exec_load_store_single(st, size, opc, rt, addr)) {
                if (st->stop == STOP_NONE) { st->stop = STOP_ILLEGAL_INS; st->fault_opcode = insn; }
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
        const bool     o2    = ((insn >> 23U) & 1U) != 0U; // 1 = non-exclusive LDAR/STLR
        const uint32_t rs    = (insn >> 16U) & 0x1FU;
        const uint32_t rn    = (insn >> 5U) & 0x1FU;
        const uint32_t rt    = insn & 0x1FU;
        const uint64_t addr  = a64_get_x_sp(cpu, rn);
        if (!a64_exec_load_store_single(st, size, is_ld ? 1U : 0U, rt, addr)) return;
        if (!is_ld && !o2) a64_set_w(cpu, rs, 0U); // exclusive store succeeded
        cpu.pc = next_pc;
        return;
    }

    // 17. Logical (shifted register): AND, BIC, ORR (MOV), ORN (MVN), EOR, EON, ANDS, BICS
    if ((insn & 0x1F000000U) == 0x0A000000U) {
        const bool     sf    = ((insn >> 31U) & 1U) != 0U;
        const uint32_t opc   = (insn >> 29U) & 3U;
        const uint32_t shift = (insn >> 22U) & 3U;
        const bool     inv   = ((insn >> 21U) & 1U) != 0U;
        const uint32_t rm    = (insn >> 16U) & 0x1FU;
        const uint32_t imm6  = (insn >> 10U) & 0x3FU;
        const uint32_t rn    = (insn >> 5U) & 0x1FU;
        const uint32_t rd    = insn & 0x1FU;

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
        if (shift == 3U) { st->stop = STOP_ILLEGAL_INS; st->fault_opcode = insn; return; }

        const uint64_t lhs = sf ? a64_get_x(cpu, rn) : (uint64_t)a64_get_w(cpu, rn);
        const uint64_t raw = sf ? a64_get_x(cpu, rm) : (uint64_t)a64_get_w(cpu, rm);
        const uint64_t rhs = a64_shift_val(raw, shift, imm6, sf);
        const uint64_t res = a64_add_sub_flags(cpu, lhs, rhs, is_sub, S, sf);
        if (sf) a64_set_x(cpu, rd, res);
        else    a64_set_w(cpu, rd, (uint32_t)res);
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

        const uint64_t lhs = sf ? a64_get_x_sp(cpu, rn) : (uint64_t)a64_get_w_sp(cpu, rn);
        const uint64_t rhs = a64_extend_reg(a64_get_x(cpu, rm), option, imm3);
        const uint64_t res = a64_add_sub_flags(cpu, lhs, rhs, is_sub, S, sf);
        if (S) {
            if (sf) a64_set_x(cpu, rd, res);
            else    a64_set_w(cpu, rd, (uint32_t)res);
        } else {
            if (sf) a64_set_x_sp(cpu, rd, res);
            else    a64_set_w_sp(cpu, rd, (uint32_t)res);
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

    // 21. Conditional Compare: CCMN / CCMP (reg or imm)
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

    // 22. Conditional Select: CSEL, CSINC (CSET/CINC), CSINV (CSETM/CINV), CSNEG (CNEG)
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
        if (opc == 0x02U) { // UDIV
            res = (b == 0ULL) ? 0ULL : (a / b);
        } else if (opc == 0x03U) { // SDIV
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
        } else if (opc >= 0x08U && opc <= 0x0BU) { // LSLV, LSRV, ASRV, RORV
            res = a64_shift_val(a, opc - 0x08U, (uint32_t)b, sf);
        } else {
            st->stop = STOP_ILLEGAL_INS;
            st->fault_opcode = insn;
            return;
        }
        if (sf) a64_set_x(cpu, rd, res);
        else    a64_set_w(cpu, rd, (uint32_t)res);
        cpu.pc = next_pc;
        return;
    }

    // 24. Data-Processing (1 source): RBIT, REV16, REV32, REV, CLZ
    if ((insn & 0x5FE00000U) == 0x5AC00000U) {
        const bool     sf  = ((insn >> 31U) & 1U) != 0U;
        const uint32_t opc = (insn >> 10U) & 0x3FU;
        const uint32_t rn  = (insn >> 5U) & 0x1FU;
        const uint32_t rd  = insn & 0x1FU;
        const uint64_t src = sf ? a64_get_x(cpu, rn) : (uint64_t)a64_get_w(cpu, rn);
        uint64_t res = 0;
        if (opc == 4U) { // CLZ
            const int width = sf ? 64 : 32;
            int cnt = 0;
            for (int b = width - 1; b >= 0; --b) {
                if ((src >> b) & 1ULL) break;
                cnt++;
            }
            res = (uint64_t)cnt;
        } else if (opc == 2U && !sf) { // REV (32-bit)
            const uint32_t v = (uint32_t)src;
            res = ((v >> 24U) & 0xFFU) | ((v >> 8U) & 0xFF00U) |
                  ((v << 8U) & 0xFF0000U) | ((v << 24U) & 0xFF000000U);
        } else if (opc == 3U && sf) { // REV (64-bit)
            uint64_t v = src;
            for (int i = 0; i < 8; ++i) {
                res = (res << 8U) | (v & 0xFFULL);
                v >>= 8U;
            }
        } else if (opc == 1U) { // REV16
            uint64_t v = src;
            for (int i = 0; i < (sf ? 4 : 2); ++i) {
                const uint64_t h = (v >> (i * 16)) & 0xFFFFULL;
                res |= (((h >> 8U) | ((h & 0xFFULL) << 8U)) << (i * 16));
            }
        } else {
            st->stop = STOP_ILLEGAL_INS;
            st->fault_opcode = insn;
            return;
        }
        if (sf) a64_set_x(cpu, rd, res);
        else    a64_set_w(cpu, rd, (uint32_t)res);
        cpu.pc = next_pc;
        return;
    }

    // 25. Data-Processing (3 source): MADD (MUL), MSUB (MNEG), SMADDL, SMSUBL, SMULH, UMADDL, UMSUBL, UMULH
    if ((insn & 0x1F000000U) == 0x1B000000U) {
        const bool     sf  = ((insn >> 31U) & 1U) != 0U;
        const uint32_t op31= (insn >> 21U) & 7U;
        const uint32_t rm  = (insn >> 16U) & 0x1FU;
        const bool     o0  = ((insn >> 15U) & 1U) != 0U;
        const uint32_t ra  = (insn >> 10U) & 0x1FU;
        const uint32_t rn  = (insn >> 5U) & 0x1FU;
        const uint32_t rd  = insn & 0x1FU;

        if (op31 == 0U) { // MADD / MSUB
            if (sf) {
                const uint64_t prod = a64_get_x(cpu, rn) * a64_get_x(cpu, rm);
                const uint64_t acc  = a64_get_x(cpu, ra);
                a64_set_x(cpu, rd, o0 ? (acc - prod) : (acc + prod));
            } else {
                const uint32_t prod = a64_get_w(cpu, rn) * a64_get_w(cpu, rm);
                const uint32_t acc  = a64_get_w(cpu, ra);
                a64_set_w(cpu, rd, o0 ? (acc - prod) : (acc + prod));
            }
            cpu.pc = next_pc;
            return;
        } else if (op31 == 1U && sf) { // SMADDL / SMSUBL
            const int64_t prod = (int64_t)(int32_t)a64_get_w(cpu, rn) *
                                 (int64_t)(int32_t)a64_get_w(cpu, rm);
            const int64_t acc  = (int64_t)a64_get_x(cpu, ra);
            a64_set_x(cpu, rd, (uint64_t)(o0 ? (acc - prod) : (acc + prod)));
            cpu.pc = next_pc;
            return;
        } else if (op31 == 2U && sf && !o0) { // SMULH
            const __int128 prod = (__int128)(int64_t)a64_get_x(cpu, rn) *
                                  (__int128)(int64_t)a64_get_x(cpu, rm);
            a64_set_x(cpu, rd, (uint64_t)(prod >> 64));
            cpu.pc = next_pc;
            return;
        } else if (op31 == 5U && sf) { // UMADDL / UMSUBL
            const uint64_t prod = (uint64_t)a64_get_w(cpu, rn) * (uint64_t)a64_get_w(cpu, rm);
            const uint64_t acc  = a64_get_x(cpu, ra);
            a64_set_x(cpu, rd, o0 ? (acc - prod) : (acc + prod));
            cpu.pc = next_pc;
            return;
        } else if (op31 == 6U && sf && !o0) { // UMULH
            const unsigned __int128 prod = (unsigned __int128)a64_get_x(cpu, rn) *
                                           (unsigned __int128)a64_get_x(cpu, rm);
            a64_set_x(cpu, rd, (uint64_t)(prod >> 64U));
            cpu.pc = next_pc;
            return;
        }
    }

    st->stop = STOP_ILLEGAL_INS;
    st->fault_opcode = insn;
}

// ============================================================================
// RISC-V 64 (RV64IMAC: 16-bit RVC Compressed + 32-bit RV64IMA) Interpreter
// ============================================================================

void rv_set(Rv64Cpu &rv, uint32_t rd, uint64_t val) {
    if (rd != 0U && rd < 32U) {
        rv.x[rd] = val;
    }
    rv.x[0] = 0ULL;
}

uint32_t rv_creg(uint32_t r3) {
    return 8U + (r3 & 7U);
}

void step_rv64_rvc(EmuState *st, uint16_t h) {
    Rv64Cpu &rv = st->rv;
    if (h == 0U) {
        st->stop = STOP_ILLEGAL_INS;
        st->fault_opcode = h;
        return;
    }

    const uint64_t pc      = rv.pc;
    uint64_t       next_pc = pc + 2ULL;
    const uint32_t op      = h & 3U;
    const uint32_t funct3  = (h >> 13U) & 7U;

    if (op == 0U) { // Quadrant 0
        switch (funct3) {
            case 0U: { // C.ADDI4SPN
                const uint32_t rdp = rv_creg((h >> 2U) & 7U);
                const uint64_t uimm =
                    (((uint64_t)(h >> 11U) & 3ULL) << 4U) |
                    (((uint64_t)(h >> 7U)  & 0xFULL) << 6U) |
                    (((uint64_t)(h >> 6U)  & 1ULL) << 2U) |
                    (((uint64_t)(h >> 5U)  & 1ULL) << 3U);
                if (uimm == 0ULL) { st->stop = STOP_ILLEGAL_INS; st->fault_opcode = h; return; }
                rv_set(rv, rdp, rv.x[2] + uimm);
                rv.pc = next_pc;
                return;
            }
            case 2U: { // C.LW
                const uint32_t rs1p = rv_creg((h >> 7U) & 7U);
                const uint32_t rdp  = rv_creg((h >> 2U) & 7U);
                const uint64_t uimm =
                    (((uint64_t)(h >> 10U) & 7ULL) << 3U) |
                    (((uint64_t)(h >> 6U)  & 1ULL) << 2U) |
                    (((uint64_t)(h >> 5U)  & 1ULL) << 6U);
                const uint64_t addr = rv.x[rs1p] + uimm;
                uint32_t v = 0;
                if (!vmem_read32(st, addr, &v)) { st->stop = STOP_MEM_FAULT; st->fault_addr = addr; return; }
                rv_set(rv, rdp, (uint64_t)(int64_t)(int32_t)v);
                rv.pc = next_pc;
                return;
            }
            case 3U: { // C.LD (RV64C)
                const uint32_t rs1p = rv_creg((h >> 7U) & 7U);
                const uint32_t rdp  = rv_creg((h >> 2U) & 7U);
                const uint64_t uimm =
                    (((uint64_t)(h >> 10U) & 7ULL) << 3U) |
                    (((uint64_t)(h >> 5U)  & 3ULL) << 6U);
                const uint64_t addr = rv.x[rs1p] + uimm;
                uint64_t v = 0;
                if (!vmem_read64(st, addr, &v)) { st->stop = STOP_MEM_FAULT; st->fault_addr = addr; return; }
                rv_set(rv, rdp, v);
                rv.pc = next_pc;
                return;
            }
            case 6U: { // C.SW
                const uint32_t rs1p = rv_creg((h >> 7U) & 7U);
                const uint32_t rs2p = rv_creg((h >> 2U) & 7U);
                const uint64_t uimm =
                    (((uint64_t)(h >> 10U) & 7ULL) << 3U) |
                    (((uint64_t)(h >> 6U)  & 1ULL) << 2U) |
                    (((uint64_t)(h >> 5U)  & 1ULL) << 6U);
                const uint64_t addr = rv.x[rs1p] + uimm;
                if (!vmem_write32(st, addr, (uint32_t)rv.x[rs2p])) {
                    st->stop = STOP_MEM_FAULT; st->fault_addr = addr; return;
                }
                rv.pc = next_pc;
                return;
            }
            case 7U: { // C.SD (RV64C)
                const uint32_t rs1p = rv_creg((h >> 7U) & 7U);
                const uint32_t rs2p = rv_creg((h >> 2U) & 7U);
                const uint64_t uimm =
                    (((uint64_t)(h >> 10U) & 7ULL) << 3U) |
                    (((uint64_t)(h >> 5U)  & 3ULL) << 6U);
                const uint64_t addr = rv.x[rs1p] + uimm;
                if (!vmem_write64(st, addr, rv.x[rs2p])) {
                    st->stop = STOP_MEM_FAULT; st->fault_addr = addr; return;
                }
                rv.pc = next_pc;
                return;
            }
            default:
                break;
        }
    } else if (op == 1U) { // Quadrant 1
        switch (funct3) {
            case 0U: { // C.NOP / C.ADDI
                const uint32_t rd  = (h >> 7U) & 0x1FU;
                const int64_t  imm = sign_ext((((uint64_t)(h >> 12U) & 1ULL) << 5U) |
                                              ((uint64_t)(h >> 2U) & 0x1FULL), 6U);
                rv_set(rv, rd, (uint64_t)((int64_t)rv.x[rd] + imm));
                rv.pc = next_pc;
                return;
            }
            case 1U: { // C.ADDIW (RV64C)
                const uint32_t rd = (h >> 7U) & 0x1FU;
                if (rd == 0U) { st->stop = STOP_ILLEGAL_INS; st->fault_opcode = h; return; }
                const int64_t  imm = sign_ext((((uint64_t)(h >> 12U) & 1ULL) << 5U) |
                                              ((uint64_t)(h >> 2U) & 0x1FULL), 6U);
                const int32_t  w   = (int32_t)((uint32_t)rv.x[rd] + (uint32_t)imm);
                rv_set(rv, rd, (uint64_t)(int64_t)w);
                rv.pc = next_pc;
                return;
            }
            case 2U: { // C.LI
                const uint32_t rd  = (h >> 7U) & 0x1FU;
                const int64_t  imm = sign_ext((((uint64_t)(h >> 12U) & 1ULL) << 5U) |
                                              ((uint64_t)(h >> 2U) & 0x1FULL), 6U);
                rv_set(rv, rd, (uint64_t)imm);
                rv.pc = next_pc;
                return;
            }
            case 3U: { // C.ADDI16SP (rd==2) / C.LUI (rd!=2)
                const uint32_t rd = (h >> 7U) & 0x1FU;
                if (rd == 2U) {
                    const uint64_t raw =
                        (((uint64_t)(h >> 12U) & 1ULL) << 9U) |
                        (((uint64_t)(h >> 3U)  & 3ULL) << 7U) |
                        (((uint64_t)(h >> 5U)  & 1ULL) << 6U) |
                        (((uint64_t)(h >> 2U)  & 1ULL) << 5U) |
                        (((uint64_t)(h >> 6U)  & 1ULL) << 4U);
                    const int64_t nzimm = sign_ext(raw, 10U);
                    rv_set(rv, 2U, (uint64_t)((int64_t)rv.x[2] + nzimm));
                } else if (rd != 0U) {
                    const int64_t imm = sign_ext((((uint64_t)(h >> 12U) & 1ULL) << 5U) |
                                                 ((uint64_t)(h >> 2U) & 0x1FULL), 6U);
                    rv_set(rv, rd, (uint64_t)(imm << 12));
                }
                rv.pc = next_pc;
                return;
            }
            case 4U: { // C.SRLI, C.SRAI, C.ANDI, C.SUB, C.XOR, C.OR, C.AND, C.SUBW, C.ADDW
                const uint32_t op2 = (h >> 10U) & 3U;
                const uint32_t rdp = rv_creg((h >> 7U) & 7U);
                const uint32_t sh  = (((h >> 12U) & 1U) << 5U) | ((h >> 2U) & 0x1FU);
                if (op2 == 0U) {
                    rv_set(rv, rdp, rv.x[rdp] >> sh);
                    rv.pc = next_pc;
                    return;
                } else if (op2 == 1U) {
                    rv_set(rv, rdp, (uint64_t)((int64_t)rv.x[rdp] >> sh));
                    rv.pc = next_pc;
                    return;
                } else if (op2 == 2U) {
                    const int64_t imm = sign_ext((uint64_t)sh, 6U);
                    rv_set(rv, rdp, rv.x[rdp] & (uint64_t)imm);
                    rv.pc = next_pc;
                    return;
                } else {
                    const uint32_t rs2p  = rv_creg((h >> 2U) & 7U);
                    const uint32_t subop = (((h >> 12U) & 1U) << 2U) | ((h >> 5U) & 3U);
                    switch (subop) {
                        case 0U: rv_set(rv, rdp, rv.x[rdp] - rv.x[rs2p]); break;
                        case 1U: rv_set(rv, rdp, rv.x[rdp] ^ rv.x[rs2p]); break;
                        case 2U: rv_set(rv, rdp, rv.x[rdp] | rv.x[rs2p]); break;
                        case 3U: rv_set(rv, rdp, rv.x[rdp] & rv.x[rs2p]); break;
                        case 4U: rv_set(rv, rdp, (uint64_t)(int64_t)(int32_t)((uint32_t)rv.x[rdp] - (uint32_t)rv.x[rs2p])); break;
                        case 5U: rv_set(rv, rdp, (uint64_t)(int64_t)(int32_t)((uint32_t)rv.x[rdp] + (uint32_t)rv.x[rs2p])); break;
                        default: st->stop = STOP_ILLEGAL_INS; st->fault_opcode = h; return;
                    }
                    rv.pc = next_pc;
                    return;
                }
            }
            case 5U: { // C.J
                const uint64_t raw =
                    (((uint64_t)(h >> 12U) & 1ULL) << 11U) |
                    (((uint64_t)(h >> 8U)  & 1ULL) << 10U) |
                    (((uint64_t)(h >> 9U)  & 3ULL) << 8U)  |
                    (((uint64_t)(h >> 6U)  & 1ULL) << 7U)  |
                    (((uint64_t)(h >> 7U)  & 1ULL) << 6U)  |
                    (((uint64_t)(h >> 2U)  & 1ULL) << 5U)  |
                    (((uint64_t)(h >> 11U) & 1ULL) << 4U)  |
                    (((uint64_t)(h >> 3U)  & 7ULL) << 1U);
                const int64_t off = sign_ext(raw, 12U);
                rv.pc = (uint64_t)((int64_t)pc + off);
                return;
            }
            case 6U:   // C.BEQZ
            case 7U: { // C.BNEZ
                const uint32_t rs1p = rv_creg((h >> 7U) & 7U);
                const uint64_t raw =
                    (((uint64_t)(h >> 12U) & 1ULL) << 8U) |
                    (((uint64_t)(h >> 5U)  & 3ULL) << 6U) |
                    (((uint64_t)(h >> 2U)  & 1ULL) << 5U) |
                    (((uint64_t)(h >> 10U) & 3ULL) << 3U) |
                    (((uint64_t)(h >> 3U)  & 3ULL) << 1U);
                const int64_t off  = sign_ext(raw, 9U);
                const bool    take = (funct3 == 6U) ? (rv.x[rs1p] == 0ULL) : (rv.x[rs1p] != 0ULL);
                if (take) next_pc = (uint64_t)((int64_t)pc + off);
                rv.pc = next_pc;
                return;
            }
        }
    } else if (op == 2U) { // Quadrant 2
        switch (funct3) {
            case 0U: { // C.SLLI
                const uint32_t rd = (h >> 7U) & 0x1FU;
                const uint32_t sh = (((h >> 12U) & 1U) << 5U) | ((h >> 2U) & 0x1FU);
                rv_set(rv, rd, rv.x[rd] << sh);
                rv.pc = next_pc;
                return;
            }
            case 2U: { // C.LWSP
                const uint32_t rd = (h >> 7U) & 0x1FU;
                if (rd == 0U) { st->stop = STOP_ILLEGAL_INS; st->fault_opcode = h; return; }
                const uint64_t uimm =
                    (((uint64_t)(h >> 2U)  & 3ULL) << 6U) |
                    (((uint64_t)(h >> 12U) & 1ULL) << 5U) |
                    (((uint64_t)(h >> 4U)  & 7ULL) << 2U);
                const uint64_t addr = rv.x[2] + uimm;
                uint32_t v = 0;
                if (!vmem_read32(st, addr, &v)) { st->stop = STOP_MEM_FAULT; st->fault_addr = addr; return; }
                rv_set(rv, rd, (uint64_t)(int64_t)(int32_t)v);
                rv.pc = next_pc;
                return;
            }
            case 3U: { // C.LDSP (RV64C)
                const uint32_t rd = (h >> 7U) & 0x1FU;
                if (rd == 0U) { st->stop = STOP_ILLEGAL_INS; st->fault_opcode = h; return; }
                const uint64_t uimm =
                    (((uint64_t)(h >> 2U)  & 7ULL) << 6U) |
                    (((uint64_t)(h >> 12U) & 1ULL) << 5U) |
                    (((uint64_t)(h >> 5U)  & 3ULL) << 3U);
                const uint64_t addr = rv.x[2] + uimm;
                uint64_t v = 0;
                if (!vmem_read64(st, addr, &v)) { st->stop = STOP_MEM_FAULT; st->fault_addr = addr; return; }
                rv_set(rv, rd, v);
                rv.pc = next_pc;
                return;
            }
            case 4U: { // C.JR, C.MV, C.EBREAK, C.JALR, C.ADD
                const uint32_t b12 = (h >> 12U) & 1U;
                const uint32_t rd  = (h >> 7U) & 0x1FU;
                const uint32_t rs2 = (h >> 2U) & 0x1FU;
                if (b12 == 0U) {
                    if (rs2 == 0U) { // C.JR
                        if (rd == 0U) { st->stop = STOP_ILLEGAL_INS; st->fault_opcode = h; return; }
                        const uint64_t t = rv.x[rd] & ~1ULL;
                        if (t == 0ULL) {
                            st->exit_code = (int)(int32_t)rv.x[10];
                            st->stop = STOP_EXITED;
                            return;
                        }
                        rv.pc = t;
                        return;
                    } else { // C.MV
                        rv_set(rv, rd, rv.x[rs2]);
                        rv.pc = next_pc;
                        return;
                    }
                } else {
                    if (rd == 0U && rs2 == 0U) { // C.EBREAK
                        st->stop = STOP_BREAKPOINT;
                        return;
                    } else if (rs2 == 0U) { // C.JALR
                        const uint64_t t = rv.x[rd] & ~1ULL;
                        rv_set(rv, 1U, pc + 2ULL);
                        rv.pc = t;
                        return;
                    } else { // C.ADD
                        rv_set(rv, rd, rv.x[rd] + rv.x[rs2]);
                        rv.pc = next_pc;
                        return;
                    }
                }
            }
            case 6U: { // C.SWSP
                const uint32_t rs2  = (h >> 2U) & 0x1FU;
                const uint64_t uimm =
                    (((uint64_t)(h >> 7U) & 3ULL) << 6U) |
                    (((uint64_t)(h >> 9U) & 0xFULL) << 2U);
                const uint64_t addr = rv.x[2] + uimm;
                if (!vmem_write32(st, addr, (uint32_t)rv.x[rs2])) {
                    st->stop = STOP_MEM_FAULT; st->fault_addr = addr; return;
                }
                rv.pc = next_pc;
                return;
            }
            case 7U: { // C.SDSP (RV64C)
                const uint32_t rs2  = (h >> 2U) & 0x1FU;
                const uint64_t uimm =
                    (((uint64_t)(h >> 7U)  & 7ULL) << 6U) |
                    (((uint64_t)(h >> 10U) & 7ULL) << 3U);
                const uint64_t addr = rv.x[2] + uimm;
                if (!vmem_write64(st, addr, rv.x[rs2])) {
                    st->stop = STOP_MEM_FAULT; st->fault_addr = addr; return;
                }
                rv.pc = next_pc;
                return;
            }
            default:
                break;
        }
    }

    st->stop = STOP_ILLEGAL_INS;
    st->fault_opcode = h;
}

void step_rv64_32(EmuState *st, uint32_t insn) {
    Rv64Cpu &rv = st->rv;
    const uint64_t pc     = rv.pc;
    uint64_t       next_pc= pc + 4ULL;

    const uint32_t opcode = insn & 0x7FU;
    const uint32_t rd     = (insn >> 7U) & 0x1FU;
    const uint32_t funct3 = (insn >> 12U) & 7U;
    const uint32_t rs1    = (insn >> 15U) & 0x1FU;
    const uint32_t rs2    = (insn >> 20U) & 0x1FU;
    const uint32_t funct7 = (insn >> 25U) & 0x7FU;

    switch (opcode) {
        case 0x37U: { // LUI
            rv_set(rv, rd, (uint64_t)(int64_t)(int32_t)(insn & 0xFFFFF000U));
            rv.pc = next_pc;
            return;
        }
        case 0x17U: { // AUIPC
            const int64_t imm = (int64_t)(int32_t)(insn & 0xFFFFF000U);
            rv_set(rv, rd, (uint64_t)((int64_t)pc + imm));
            rv.pc = next_pc;
            return;
        }
        case 0x6FU: { // JAL
            const uint64_t raw =
                (((uint64_t)(insn >> 31U) & 1ULL) << 20U) |
                (((uint64_t)(insn >> 12U) & 0xFFULL) << 12U) |
                (((uint64_t)(insn >> 20U) & 1ULL) << 11U) |
                (((uint64_t)(insn >> 21U) & 0x3FFULL) << 1U);
            const int64_t off = sign_ext(raw, 21U);
            rv_set(rv, rd, pc + 4ULL);
            rv.pc = (uint64_t)((int64_t)pc + off);
            return;
        }
        case 0x67U: { // JALR
            const int64_t  imm = sign_ext((uint64_t)(insn >> 20U), 12U);
            const uint64_t t   = ((uint64_t)((int64_t)rv.x[rs1] + imm)) & ~1ULL;
            rv_set(rv, rd, pc + 4ULL);
            if (t == 0ULL && rd == 0U) {
                st->exit_code = (int)(int32_t)rv.x[10];
                st->stop = STOP_EXITED;
                return;
            }
            rv.pc = t;
            return;
        }
        case 0x63U: { // BEQ, BNE, BLT, BGE, BLTU, BGEU
            const uint64_t raw =
                (((uint64_t)(insn >> 31U) & 1ULL) << 12U) |
                (((uint64_t)(insn >> 7U)  & 1ULL) << 11U) |
                (((uint64_t)(insn >> 25U) & 0x3FULL) << 5U) |
                (((uint64_t)(insn >> 8U)  & 0xFULL) << 1U);
            const int64_t off = sign_ext(raw, 13U);
            bool take = false;
            switch (funct3) {
                case 0U: take = (rv.x[rs1] == rv.x[rs2]); break;
                case 1U: take = (rv.x[rs1] != rv.x[rs2]); break;
                case 4U: take = ((int64_t)rv.x[rs1] < (int64_t)rv.x[rs2]); break;
                case 5U: take = ((int64_t)rv.x[rs1] >= (int64_t)rv.x[rs2]); break;
                case 6U: take = (rv.x[rs1] < rv.x[rs2]); break;
                case 7U: take = (rv.x[rs1] >= rv.x[rs2]); break;
                default: st->stop = STOP_ILLEGAL_INS; st->fault_opcode = insn; return;
            }
            if (take) next_pc = (uint64_t)((int64_t)pc + off);
            rv.pc = next_pc;
            return;
        }
        case 0x03U: { // Loads: LB, LH, LW, LD, LBU, LHU, LWU
            const int64_t  imm  = sign_ext((uint64_t)(insn >> 20U), 12U);
            const uint64_t addr = (uint64_t)((int64_t)rv.x[rs1] + imm);
            switch (funct3) {
                case 0U: { uint8_t  v = 0; if (!vmem_read8(st, addr, &v))  { st->stop = STOP_MEM_FAULT; st->fault_addr = addr; return; } rv_set(rv, rd, (uint64_t)(int64_t)(int8_t)v); break; }
                case 1U: { uint16_t v = 0; if (!vmem_read16(st, addr, &v)) { st->stop = STOP_MEM_FAULT; st->fault_addr = addr; return; } rv_set(rv, rd, (uint64_t)(int64_t)(int16_t)v); break; }
                case 2U: { uint32_t v = 0; if (!vmem_read32(st, addr, &v)) { st->stop = STOP_MEM_FAULT; st->fault_addr = addr; return; } rv_set(rv, rd, (uint64_t)(int64_t)(int32_t)v); break; }
                case 3U: { uint64_t v = 0; if (!vmem_read64(st, addr, &v)) { st->stop = STOP_MEM_FAULT; st->fault_addr = addr; return; } rv_set(rv, rd, v); break; }
                case 4U: { uint8_t  v = 0; if (!vmem_read8(st, addr, &v))  { st->stop = STOP_MEM_FAULT; st->fault_addr = addr; return; } rv_set(rv, rd, (uint64_t)v); break; }
                case 5U: { uint16_t v = 0; if (!vmem_read16(st, addr, &v)) { st->stop = STOP_MEM_FAULT; st->fault_addr = addr; return; } rv_set(rv, rd, (uint64_t)v); break; }
                case 6U: { uint32_t v = 0; if (!vmem_read32(st, addr, &v)) { st->stop = STOP_MEM_FAULT; st->fault_addr = addr; return; } rv_set(rv, rd, (uint64_t)v); break; }
                default: st->stop = STOP_ILLEGAL_INS; st->fault_opcode = insn; return;
            }
            rv.pc = next_pc;
            return;
        }
        case 0x23U: { // Stores: SB, SH, SW, SD
            const uint64_t raw  = (((uint64_t)funct7) << 5U) | (uint64_t)rd;
            const int64_t  imm  = sign_ext(raw, 12U);
            const uint64_t addr = (uint64_t)((int64_t)rv.x[rs1] + imm);
            bool ok = false;
            switch (funct3) {
                case 0U: ok = vmem_write8(st, addr, (uint8_t)rv.x[rs2]); break;
                case 1U: ok = vmem_write16(st, addr, (uint16_t)rv.x[rs2]); break;
                case 2U: ok = vmem_write32(st, addr, (uint32_t)rv.x[rs2]); break;
                case 3U: ok = vmem_write64(st, addr, rv.x[rs2]); break;
                default: st->stop = STOP_ILLEGAL_INS; st->fault_opcode = insn; return;
            }
            if (!ok) { st->stop = STOP_MEM_FAULT; st->fault_addr = addr; return; }
            rv.pc = next_pc;
            return;
        }
        case 0x13U: { // OP-IMM: ADDI, SLTI, SLTIU, XORI, ORI, ANDI, SLLI, SRLI, SRAI
            const int64_t  imm   = sign_ext((uint64_t)(insn >> 20U), 12U);
            const uint32_t shamt = (insn >> 20U) & 0x3FU;
            uint64_t res = 0;
            switch (funct3) {
                case 0U: res = (uint64_t)((int64_t)rv.x[rs1] + imm); break;
                case 1U: res = rv.x[rs1] << shamt; break;
                case 2U: res = ((int64_t)rv.x[rs1] < imm) ? 1ULL : 0ULL; break;
                case 3U: res = (rv.x[rs1] < (uint64_t)imm) ? 1ULL : 0ULL; break;
                case 4U: res = rv.x[rs1] ^ (uint64_t)imm; break;
                case 5U: res = (((insn >> 30U) & 1U) != 0U)
                               ? (uint64_t)((int64_t)rv.x[rs1] >> shamt)
                               : (rv.x[rs1] >> shamt);
                         break;
                case 6U: res = rv.x[rs1] | (uint64_t)imm; break;
                case 7U: res = rv.x[rs1] & (uint64_t)imm; break;
            }
            rv_set(rv, rd, res);
            rv.pc = next_pc;
            return;
        }
        case 0x1BU: { // OP-IMM-32: ADDIW, SLLIW, SRLIW, SRAIW
            const int32_t  imm   = (int32_t)sign_ext((uint64_t)(insn >> 20U), 12U);
            const uint32_t shamt = (insn >> 20U) & 0x1FU;
            const uint32_t src32 = (uint32_t)rv.x[rs1];
            int32_t res32 = 0;
            switch (funct3) {
                case 0U: res32 = (int32_t)(src32 + (uint32_t)imm); break;
                case 1U: res32 = (int32_t)(src32 << shamt); break;
                case 5U: res32 = (((insn >> 30U) & 1U) != 0U)
                                 ? ((int32_t)src32 >> shamt)
                                 : (int32_t)(src32 >> shamt);
                         break;
                default: st->stop = STOP_ILLEGAL_INS; st->fault_opcode = insn; return;
            }
            rv_set(rv, rd, (uint64_t)(int64_t)res32);
            rv.pc = next_pc;
            return;
        }
        case 0x33U: { // OP & M-extension (64-bit)
            const uint64_t a = rv.x[rs1];
            const uint64_t b = rv.x[rs2];
            uint64_t res = 0;
            if (funct7 == 0x01U) { // RV64M
                switch (funct3) {
                    case 0U: res = a * b; break; // MUL
                    case 1U: { // MULH (signed * signed)
                        const __int128 p = (__int128)(int64_t)a * (__int128)(int64_t)b;
                        res = (uint64_t)(p >> 64);
                        break;
                    }
                    case 2U: { // MULHSU (signed * unsigned)
                        const __int128 p = (__int128)(int64_t)a * (__int128)(unsigned __int128)b;
                        res = (uint64_t)(p >> 64);
                        break;
                    }
                    case 3U: { // MULHU (unsigned * unsigned)
                        const unsigned __int128 p = (unsigned __int128)a * (unsigned __int128)b;
                        res = (uint64_t)(p >> 64U);
                        break;
                    }
                    case 4U: { // DIV
                        const int64_t sa = (int64_t)a, sb = (int64_t)b;
                        if (sb == 0LL) res = ~0ULL;
                        else if (sa == (int64_t)0x8000000000000000ULL && sb == -1LL) res = a;
                        else res = (uint64_t)(sa / sb);
                        break;
                    }
                    case 5U: { // DIVU
                        res = (b == 0ULL) ? ~0ULL : (a / b);
                        break;
                    }
                    case 6U: { // REM
                        const int64_t sa = (int64_t)a, sb = (int64_t)b;
                        if (sb == 0LL) res = a;
                        else if (sa == (int64_t)0x8000000000000000ULL && sb == -1LL) res = 0ULL;
                        else res = (uint64_t)(sa % sb);
                        break;
                    }
                    case 7U: { // REMU
                        res = (b == 0ULL) ? a : (a % b);
                        break;
                    }
                }
            } else {
                switch (funct3) {
                    case 0U: res = (funct7 == 0x20U) ? (a - b) : (a + b); break;
                    case 1U: res = a << (b & 63ULL); break;
                    case 2U: res = ((int64_t)a < (int64_t)b) ? 1ULL : 0ULL; break;
                    case 3U: res = (a < b) ? 1ULL : 0ULL; break;
                    case 4U: res = a ^ b; break;
                    case 5U: res = (funct7 == 0x20U)
                                   ? (uint64_t)((int64_t)a >> (b & 63ULL))
                                   : (a >> (b & 63ULL));
                             break;
                    case 6U: res = a | b; break;
                    case 7U: res = a & b; break;
                }
            }
            rv_set(rv, rd, res);
            rv.pc = next_pc;
            return;
        }
        case 0x3BU: { // OP-32 & M-extension (32-bit W ops)
            const uint32_t a = (uint32_t)rv.x[rs1];
            const uint32_t b = (uint32_t)rv.x[rs2];
            int32_t res32 = 0;
            if (funct7 == 0x01U) {
                switch (funct3) {
                    case 0U: res32 = (int32_t)(a * b); break; // MULW
                    case 4U: { // DIVW
                        const int32_t sa = (int32_t)a, sb = (int32_t)b;
                        if (sb == 0) res32 = -1;
                        else if (sa == (int32_t)0x80000000U && sb == -1) res32 = sa;
                        else res32 = sa / sb;
                        break;
                    }
                    case 5U: res32 = (b == 0U) ? -1 : (int32_t)(a / b); break; // DIVUW
                    case 6U: { // REMW
                        const int32_t sa = (int32_t)a, sb = (int32_t)b;
                        if (sb == 0) res32 = sa;
                        else if (sa == (int32_t)0x80000000U && sb == -1) res32 = 0;
                        else res32 = sa % sb;
                        break;
                    }
                    case 7U: res32 = (b == 0U) ? (int32_t)a : (int32_t)(a % b); break; // REMUW
                    default: st->stop = STOP_ILLEGAL_INS; st->fault_opcode = insn; return;
                }
            } else {
                switch (funct3) {
                    case 0U: res32 = (funct7 == 0x20U) ? (int32_t)(a - b) : (int32_t)(a + b); break;
                    case 1U: res32 = (int32_t)(a << (b & 31U)); break;
                    case 5U: res32 = (funct7 == 0x20U)
                                     ? ((int32_t)a >> (b & 31U))
                                     : (int32_t)(a >> (b & 31U));
                             break;
                    default: st->stop = STOP_ILLEGAL_INS; st->fault_opcode = insn; return;
                }
            }
            rv_set(rv, rd, (uint64_t)(int64_t)res32);
            rv.pc = next_pc;
            return;
        }
        case 0x2FU: { // RV64A Atomics: LR, SC, AMOSWAP, AMOADD, AMOXOR, AMOAND, AMOOR, AMOMIN/MAX
            const uint32_t funct5 = funct7 >> 2U;
            const uint64_t addr   = rv.x[rs1];
            const bool     is_d   = (funct3 == 3U);
            if (funct3 != 2U && funct3 != 3U) { st->stop = STOP_ILLEGAL_INS; st->fault_opcode = insn; return; }

            if (funct5 == 0x02U) { // LR.W / LR.D
                if (is_d) {
                    uint64_t v = 0;
                    if (!vmem_read64(st, addr, &v)) { st->stop = STOP_MEM_FAULT; st->fault_addr = addr; return; }
                    rv_set(rv, rd, v);
                } else {
                    uint32_t v = 0;
                    if (!vmem_read32(st, addr, &v)) { st->stop = STOP_MEM_FAULT; st->fault_addr = addr; return; }
                    rv_set(rv, rd, (uint64_t)(int64_t)(int32_t)v);
                }
                rv.pc = next_pc;
                return;
            }
            if (funct5 == 0x03U) { // SC.W / SC.D
                const bool ok = is_d ? vmem_write64(st, addr, rv.x[rs2])
                                     : vmem_write32(st, addr, (uint32_t)rv.x[rs2]);
                if (!ok) { st->stop = STOP_MEM_FAULT; st->fault_addr = addr; return; }
                rv_set(rv, rd, 0ULL);
                rv.pc = next_pc;
                return;
            }

            uint64_t old_v = 0;
            if (is_d) {
                if (!vmem_read64(st, addr, &old_v)) { st->stop = STOP_MEM_FAULT; st->fault_addr = addr; return; }
            } else {
                uint32_t v32 = 0;
                if (!vmem_read32(st, addr, &v32)) { st->stop = STOP_MEM_FAULT; st->fault_addr = addr; return; }
                old_v = (uint64_t)(int64_t)(int32_t)v32;
            }
            const uint64_t rhs = is_d ? rv.x[rs2] : (uint64_t)(int64_t)(int32_t)(uint32_t)rv.x[rs2];
            uint64_t nw = old_v;
            switch (funct5) {
                case 0x01U: nw = rhs; break;                                                // AMOSWAP
                case 0x00U: nw = old_v + rhs; break;                                        // AMOADD
                case 0x04U: nw = old_v ^ rhs; break;                                        // AMOXOR
                case 0x0CU: nw = old_v & rhs; break;                                        // AMOAND
                case 0x08U: nw = old_v | rhs; break;                                        // AMOOR
                case 0x10U: nw = ((int64_t)old_v < (int64_t)rhs) ? old_v : rhs; break;      // AMOMIN
                case 0x14U: nw = ((int64_t)old_v > (int64_t)rhs) ? old_v : rhs; break;      // AMOMAX
                case 0x18U: nw = (old_v < rhs) ? old_v : rhs; break;                        // AMOMINU
                case 0x1CU: nw = (old_v > rhs) ? old_v : rhs; break;                        // AMOMAXU
                default: st->stop = STOP_ILLEGAL_INS; st->fault_opcode = insn; return;
            }
            const bool ok = is_d ? vmem_write64(st, addr, nw)
                                 : vmem_write32(st, addr, (uint32_t)nw);
            if (!ok) { st->stop = STOP_MEM_FAULT; st->fault_addr = addr; return; }
            rv_set(rv, rd, old_v);
            rv.pc = next_pc;
            return;
        }
        case 0x0FU: { // FENCE / FENCE.I
            rv.pc = next_pc;
            return;
        }
        case 0x73U: { // SYSTEM: ECALL, EBREAK, CSR reads
            if (insn == 0x00000073U) { // ECALL
                const uint64_t ret = handle_linux_generic_syscall(
                    st, rv.x[17], rv.x[10], rv.x[11], rv.x[12]);
                if (st->stop == STOP_NONE) {
                    rv_set(rv, 10U, ret);
                    rv.pc = next_pc;
                }
                return;
            }
            if (insn == 0x00100073U) { // EBREAK
                st->stop = STOP_BREAKPOINT;
                return;
            }
            if (funct3 != 0U) { // CSRRS / CSRRW / CSRRC (e.g. rdcycle / rdinstret)
                rv_set(rv, rd, (uint64_t)st->steps);
                rv.pc = next_pc;
                return;
            }
            break;
        }
        default:
            break;
    }

    st->stop = STOP_ILLEGAL_INS;
    st->fault_opcode = insn;
}

void step_rv64(EmuState *st) {
    uint16_t h0 = 0;
    if (!vmem_read16(st, st->rv.pc, &h0)) {
        st->stop = STOP_MEM_FAULT;
        st->fault_addr = st->rv.pc;
        return;
    }
    if ((h0 & 3U) != 3U) {
        step_rv64_rvc(st, h0);
    } else {
        uint16_t h1 = 0;
        if (!vmem_read16(st, st->rv.pc + 2ULL, &h1)) {
            st->stop = STOP_MEM_FAULT;
            st->fault_addr = st->rv.pc + 2ULL;
            return;
        }
        const uint32_t insn = (uint32_t)h0 | ((uint32_t)h1 << 16U);
        step_rv64_32(st, insn);
    }
}

// ============================================================================
// Execution Trace Row Formatter & Final Register Dump
// ============================================================================

void print_trace_row(EmuState *st, uint32_t step_num) {
    const uint64_t pc = (st->e_machine == EM_AARCH64_ID) ? st->a64.pc : st->rv.pc;

    nexus_insn_t dinsn;
    mem_zero(&dinsn, sizeof(dinsn));
    char dis_buf[64];
    size_t dp = 0;
    dis_buf[0] = '\0';

    if (g_api->disasm_one(pc, &dinsn) > 0 && dinsn.mnemonic[0] != '\0') {
        append_cstr(dis_buf, sizeof(dis_buf), &dp, dinsn.mnemonic);
        if (dinsn.operands[0] != '\0') {
            append_cstr(dis_buf, sizeof(dis_buf), &dp, " ");
            append_cstr(dis_buf, sizeof(dis_buf), &dp, dinsn.operands);
        }
    } else {
        if (st->e_machine == EM_AARCH64_ID) {
            uint32_t op = 0;
            (void)vmem_read32(st, pc, &op);
            append_cstr(dis_buf, sizeof(dis_buf), &dp, ".word 0x");
            append_hex_fixed(dis_buf, sizeof(dis_buf), &dp, op, 8);
        } else {
            uint16_t h0 = 0;
            (void)vmem_read16(st, pc, &h0);
            if ((h0 & 3U) != 3U) {
                append_cstr(dis_buf, sizeof(dis_buf), &dp, ".half 0x");
                append_hex_fixed(dis_buf, sizeof(dis_buf), &dp, h0, 4);
            } else {
                uint32_t op = 0;
                (void)vmem_read32(st, pc, &op);
                append_cstr(dis_buf, sizeof(dis_buf), &dp, ".word 0x");
                append_hex_fixed(dis_buf, sizeof(dis_buf), &dp, op, 8);
            }
        }
    }

    char reg_buf[96];
    size_t rp = 0;
    reg_buf[0] = '\0';
    if (st->e_machine == EM_AARCH64_ID) {
        append_cstr(reg_buf, sizeof(reg_buf), &rp, "X0=");
        append_hex_u64_short(reg_buf, sizeof(reg_buf), &rp, st->a64.x[0]);
        append_cstr(reg_buf, sizeof(reg_buf), &rp, " X1=");
        append_hex_u64_short(reg_buf, sizeof(reg_buf), &rp, st->a64.x[1]);
        append_cstr(reg_buf, sizeof(reg_buf), &rp, " X8=");
        append_hex_u64_short(reg_buf, sizeof(reg_buf), &rp, st->a64.x[8]);
        append_cstr(reg_buf, sizeof(reg_buf), &rp, " SP=");
        append_hex_u64_short(reg_buf, sizeof(reg_buf), &rp, st->a64.sp);
    } else {
        append_cstr(reg_buf, sizeof(reg_buf), &rp, "a0=");
        append_hex_u64_short(reg_buf, sizeof(reg_buf), &rp, st->rv.x[10]);
        append_cstr(reg_buf, sizeof(reg_buf), &rp, " a1=");
        append_hex_u64_short(reg_buf, sizeof(reg_buf), &rp, st->rv.x[11]);
        append_cstr(reg_buf, sizeof(reg_buf), &rp, " a7=");
        append_hex_u64_short(reg_buf, sizeof(reg_buf), &rp, st->rv.x[17]);
        append_cstr(reg_buf, sizeof(reg_buf), &rp, " t0=");
        append_hex_u64_short(reg_buf, sizeof(reg_buf), &rp, st->rv.x[5]);
        append_cstr(reg_buf, sizeof(reg_buf), &rp, " sp=");
        append_hex_u64_short(reg_buf, sizeof(reg_buf), &rp, st->rv.x[2]);
    }

    char sym_name[32];
    sym_name[0] = '\0';
    uint64_t sym_delta = 1ULL;
    if (g_api->symbol_at(pc, sym_name, sizeof(sym_name), &sym_delta) &&
        sym_delta == 0ULL && sym_name[0] != '\0' && sym_name[0] != '$') {
        g_api->printf_color(COL_AMBER, "\x1b[93m", "       <%s>:\n", sym_name);
    }

    g_api->printf_color(COL_PRIMARY, "\x1b[97m",
        " %4u | 0x%010llx | %-32.32s | %s\n",
        (unsigned)step_num,
        (unsigned long long)pc,
        dis_buf,
        reg_buf);
}

void print_final_registers(const EmuState *st) {
    if (st->e_machine == EM_AARCH64_ID) {
        const AArch64Cpu &c = st->a64;
        g_api->printf_color(COL_CYAN, "\x1b[96m",
            "--- [ AARCH64 (ARM64) FINAL CPU REGISTER DUMP ] ---\n");
        g_api->printf("  X0 : 0x%016llx   X1 : 0x%016llx   X2 : 0x%016llx\n",
                      (unsigned long long)c.x[0],
                      (unsigned long long)c.x[1],
                      (unsigned long long)c.x[2]);
        g_api->printf("  X3 : 0x%016llx   X4 : 0x%016llx   X5 : 0x%016llx\n",
                      (unsigned long long)c.x[3],
                      (unsigned long long)c.x[4],
                      (unsigned long long)c.x[5]);
        g_api->printf("  X6 : 0x%016llx   X7 : 0x%016llx   X8 : 0x%016llx\n",
                      (unsigned long long)c.x[6],
                      (unsigned long long)c.x[7],
                      (unsigned long long)c.x[8]);
        g_api->printf("  FP : 0x%016llx   LR : 0x%016llx   SP : 0x%016llx\n",
                      (unsigned long long)c.x[29],
                      (unsigned long long)c.x[30],
                      (unsigned long long)c.sp);
        g_api->printf("  PC : 0x%016llx   NZCV: [N=%d Z=%d C=%d V=%d]\n",
                      (unsigned long long)c.pc,
                      c.n ? 1 : 0, c.z ? 1 : 0, c.c ? 1 : 0, c.v ? 1 : 0);
    } else {
        const Rv64Cpu &r = st->rv;
        g_api->printf_color(COL_CYAN, "\x1b[96m",
            "--- [ RISCV64 (RV64IMAC) FINAL CPU REGISTER DUMP ] ---\n");
        g_api->printf("  ra : 0x%016llx   sp : 0x%016llx   pc : 0x%016llx\n",
                      (unsigned long long)r.x[1],
                      (unsigned long long)r.x[2],
                      (unsigned long long)r.pc);
        g_api->printf("  a0 : 0x%016llx   a1 : 0x%016llx   a2 : 0x%016llx\n",
                      (unsigned long long)r.x[10],
                      (unsigned long long)r.x[11],
                      (unsigned long long)r.x[12]);
        g_api->printf("  a3 : 0x%016llx   a4 : 0x%016llx   a5 : 0x%016llx\n",
                      (unsigned long long)r.x[13],
                      (unsigned long long)r.x[14],
                      (unsigned long long)r.x[15]);
        g_api->printf("  a6 : 0x%016llx   a7 : 0x%016llx\n",
                      (unsigned long long)r.x[16],
                      (unsigned long long)r.x[17]);
        g_api->printf("  t0 : 0x%016llx   t1 : 0x%016llx   t2 : 0x%016llx\n",
                      (unsigned long long)r.x[5],
                      (unsigned long long)r.x[6],
                      (unsigned long long)r.x[7]);
    }
}

// ============================================================================
// Setup & Main Emulation Loop (Shared by `xemu` and `xtrace`)
// ============================================================================

void init_virtual_stack(EmuState *st, const char *prog_name, const char *input_arg) {
    const char *argv0 = (prog_name && prog_name[0] != '\0') ? prog_name : "firmware.elf";
    for (size_t i = 0; i < 127U && argv0[i] != '\0'; ++i) {
        (void)vmem_write8(st, VARG0_ADDR + i, (uint8_t)argv0[i]);
    }

    const bool has_arg1 = (input_arg != nullptr && input_arg[0] != '\0');
    if (has_arg1) {
        size_t slen = 0;
        for (size_t i = 0; i < 240U && input_arg[i] != '\0'; ++i) {
            (void)vmem_write8(st, VARG1_ADDR + i, (uint8_t)input_arg[i]);
            if (slen + 2U < sizeof(st->stdin_buf)) {
                st->stdin_buf[slen++] = input_arg[i];
            }
        }
        st->stdin_buf[slen++] = '\n';
        st->stdin_buf[slen]   = '\0';
        st->stdin_len         = slen;
    }

    const uint64_t argc      = has_arg1 ? 2ULL : 1ULL;
    const uint64_t argv1_ptr = has_arg1 ? VARG1_ADDR : 0ULL;

    // Standard Linux ELF64 initial stack ABI @ SP = 0x7FFFFD00 (16-byte aligned)
    (void)vmem_write64(st, VSTACK_INIT + 0ULL,  argc);       // [sp]      = argc
    (void)vmem_write64(st, VSTACK_INIT + 8ULL,  VARG0_ADDR); // [sp + 8]  = argv[0]
    (void)vmem_write64(st, VSTACK_INIT + 16ULL, argv1_ptr);  // [sp + 16] = argv[1] (or NULL)
    (void)vmem_write64(st, VSTACK_INIT + 24ULL, 0ULL);       // [sp + 24] = argv[2] (NULL)
    (void)vmem_write64(st, VSTACK_INIT + 32ULL, 0ULL);       // envp[0]   = NULL
    (void)vmem_write64(st, VSTACK_INIT + 40ULL, 6ULL);       // AT_PAGESZ = 6
    (void)vmem_write64(st, VSTACK_INIT + 48ULL, 4096ULL);    // 4096
    (void)vmem_write64(st, VSTACK_INIT + 56ULL, 0ULL);       // AT_NULL
    (void)vmem_write64(st, VSTACK_INIT + 64ULL, 0ULL);
}

int run_cross_emulator(const char *input_arg, bool trace_mode, uint32_t trace_limit) {
    if (!g_api || !g_api->has_target()) {
        if (g_api) {
            g_api->printf_color(COL_RED, "\x1b[91m",
                "[cross_emu] No target binary loaded. Load an ARM64 or RISC-V64 ELF64 target first.\n");
        }
        return 1;
    }

    size_t raw_sz = 0;
    const uint8_t *raw = g_api->raw_image(&raw_sz);
    if (!raw || raw_sz < sizeof(Elf64Ehdr)) {
        g_api->printf_color(COL_RED, "\x1b[91m",
            "[cross_emu] Raw ELF64 image unavailable.\n");
        return 1;
    }

    if (raw[0] != 0x7FU || raw[1] != 'E' || raw[2] != 'L' || raw[3] != 'F' ||
        raw[4] != 2U || raw[5] != 1U) {
        g_api->printf_color(COL_RED, "\x1b[91m",
            "[cross_emu] Target '%s' is not a 64-bit little-endian ELF64 binary.\n",
            g_api->target_name());
        return 1;
    }

    const uint16_t e_machine = *reinterpret_cast<const uint16_t *>(raw + 18);
    if (e_machine != EM_AARCH64_ID && e_machine != EM_RISCV_ID) {
        if (e_machine == EM_X86_64_ID) {
            g_api->printf_color(COL_AMBER, "\x1b[93m",
                "[cross_emu] Target '%s' is native x86_64 (e_machine=62); use 'run'/'trace' or load ARM64/RISC-V64 ELF.\n",
                g_api->target_name());
        } else {
            g_api->printf_color(COL_RED, "\x1b[91m",
                "[cross_emu] Unsupported ELF64 e_machine=%u (expected 183=ARM64 or 243=RISC-V64).\n",
                (unsigned)e_machine);
        }
        return 1;
    }

    // Allocate isolated 64-KiB virtual stack/RAM arena via api->malloc(65536)
    uint8_t *stack_ram = static_cast<uint8_t *>(g_api->malloc(VSTACK_SIZE));
    EmuState *st       = static_cast<EmuState *>(g_api->malloc(sizeof(EmuState)));
    if (!stack_ram || !st) {
        if (stack_ram) g_api->free(stack_ram);
        if (st)        g_api->free(st);
        g_api->printf_color(COL_RED, "\x1b[91m",
            "[cross_emu] Out of kernel heap allocating 64-KiB virtual CPU arena.\n");
        return 1;
    }

    mem_zero(stack_ram, VSTACK_SIZE);
    mem_zero(st, sizeof(EmuState));

    const Elf64Ehdr *eh = reinterpret_cast<const Elf64Ehdr *>(raw);
    uint64_t entry_pc   = g_api->target_entry();
    uint64_t load_bias  = 0ULL;
    if (eh->e_entry != 0ULL && entry_pc >= eh->e_entry) {
        load_bias = entry_pc - eh->e_entry;
    } else if (eh->e_type == ELF_ET_DYN) {
        load_bias = g_api->target_base();
    }
    if (entry_pc == 0ULL) {
        entry_pc = eh->e_entry + load_bias;
    }

    st->e_machine = e_machine;
    st->raw_elf   = raw;
    st->raw_sz    = raw_sz;
    st->load_bias = load_bias;
    st->stack_ram = stack_ram;
    st->brk_cur   = VHEAP_BASE;

    init_virtual_stack(st, g_api->target_name(), input_arg);

    if (e_machine == EM_AARCH64_ID) {
        st->a64.sp = VSTACK_INIT;
        st->a64.pc = entry_pc;
    } else {
        st->rv.x[2] = VSTACK_INIT;
        st->rv.pc   = entry_pc;
    }

    const char *arch_label = (e_machine == EM_AARCH64_ID)
                             ? "ARM64 (AArch64)"
                             : "RISC-V 64 (RV64IMAC)";

    g_api->printf_color(COL_CYAN, "\x1b[96m",
        "=== [ CROSS_EMU v4.0 // %s Virtual CPU | Entry: 0x%08llx | SP: 0x%08llx ] ===\n",
        arch_label,
        (unsigned long long)entry_pc,
        (unsigned long long)VSTACK_INIT);
    g_api->printf_color(COL_DIM, "\x1b[90m",
        "    Target: %s | argv[1]: \"%s\" | Stack Arena: 64 KiB [0x7FFF0000..0x80000000)\n",
        g_api->target_name(),
        (input_arg && input_arg[0]) ? input_arg : "");

    if (trace_mode) {
        if (e_machine == EM_AARCH64_ID) {
            g_api->printf_color(COL_MAGENTA, "\x1b[95m",
                "#STEP | PC           | DISASSEMBLY                      | KEY REGS (X0, X1, X8, SP)\n");
        } else {
            g_api->printf_color(COL_MAGENTA, "\x1b[95m",
                "#STEP | PC           | DISASSEMBLY                      | KEY REGS (a0, a1, a7, t0, sp)\n");
        }
        g_api->printf_color(COL_DIM, "\x1b[90m",
            "------+--------------+----------------------------------+------------------------------------------\n");
    }

    bool trace_cap_noted = false;
    while (st->stop == STOP_NONE && st->steps < MAX_EMU_STEPS) {
        if (trace_mode) {
            if (st->steps < trace_limit) {
                print_trace_row(st, st->steps + 1U);
            } else if (!trace_cap_noted) {
                g_api->printf_color(COL_DIM, "\x1b[90m",
                    "  ... [traced %u instructions; continuing execution to completion...]\n",
                    (unsigned)trace_limit);
                trace_cap_noted = true;
            }
        }

        st->steps++;
        if (e_machine == EM_AARCH64_ID) {
            step_arm64(st);
        } else {
            step_rv64(st);
        }
    }

    if (st->stop == STOP_NONE && st->steps >= MAX_EMU_STEPS) {
        st->stop = STOP_MAX_STEPS;
    }

    flush_stdout_line(st);
    print_final_registers(st);

    int rc = 0;
    switch (st->stop) {
        case STOP_EXITED: {
            const uint32_t col  = (st->exit_code == 0) ? COL_GREEN : COL_AMBER;
            const char    *ansi = (st->exit_code == 0) ? "\x1b[92m" : "\x1b[93m";
            g_api->printf_color(col, ansi,
                "[XEMU] Exited cleanly: exit_code=%d | Total Emulated Cycles/Steps: %u | Dirty COW Lines: %u\n",
                st->exit_code,
                (unsigned)st->steps,
                (unsigned)st->cow_used);
            g_api->ui_notify((st->exit_code == 0)
                             ? "cross_emu: Cross-arch firmware exited 0 (SUCCESS)"
                             : "cross_emu: Cross-arch firmware exited non-zero");
            break;
        }
        case STOP_BREAKPOINT:
            g_api->printf_color(COL_AMBER, "\x1b[93m",
                "[XEMU] Halted on software breakpoint trap | Total Emulated Cycles/Steps: %u\n",
                (unsigned)st->steps);
            break;
        case STOP_MAX_STEPS:
            g_api->printf_color(COL_AMBER, "\x1b[93m",
                "[XEMU] Instruction budget reached (%u steps) — possible infinite loop halted safely.\n",
                (unsigned)st->steps);
            break;
        case STOP_MEM_FAULT:
            g_api->printf_color(COL_RED, "\x1b[91m",
                "[XEMU] Virtual memory access fault @ 0x%016llx after %u steps!\n",
                (unsigned long long)st->fault_addr,
                (unsigned)st->steps);
            rc = 1;
            break;
        case STOP_ILLEGAL_INS:
            g_api->printf_color(COL_RED, "\x1b[91m",
                "[XEMU] Illegal/unhandled opcode 0x%08x @ PC=0x%010llx after %u steps!\n",
                (unsigned)st->fault_opcode,
                (unsigned long long)((e_machine == EM_AARCH64_ID) ? st->a64.pc : st->rv.pc),
                (unsigned)st->steps);
            rc = 1;
            break;
        default:
            break;
    }

    g_api->free(st);
    g_api->free(stack_ram);
    return rc;
}

// ============================================================================
// Shell Command Callbacks & Plugin Lifecycle
// ============================================================================

void join_args(int argc, char **argv, int start_idx, char *out, size_t cap) {
    if (!out || cap == 0) return;
    out[0] = '\0';
    if (start_idx >= argc) return;
    size_t pos = 0;
    for (int i = start_idx; i < argc; ++i) {
        if (!argv[i]) continue;
        if (pos > 0 && pos + 1 < cap) {
            out[pos++] = ' ';
            out[pos]   = '\0';
        }
        append_cstr(out, cap, &pos, argv[i]);
    }
}

extern "C" int cmd_xemu(int argc, char **argv) {
    char arg_buf[240];
    join_args(argc, argv, 1, arg_buf, sizeof(arg_buf));
    return run_cross_emulator(arg_buf, false, 0U);
}

extern "C" int cmd_xtrace(int argc, char **argv) {
    uint32_t steps = 24U;
    int arg_start  = 1;

    if (argc >= 2 && is_pure_uint(argv[1], &steps)) {
        if (steps == 0U) steps = 24U;
        if (steps > MAX_EMU_STEPS) steps = MAX_EMU_STEPS;
        arg_start = 2;
    }

    char arg_buf[240];
    join_args(argc, argv, arg_start, arg_buf, sizeof(arg_buf));
    return run_cross_emulator(arg_buf, true, steps);
}

extern "C" int plugin_on_load(int plugin_id, const nexus_api_t *api) {
    if (!api || api->abi_version != NEXUS_PLUGIN_ABI_VERSION) {
        return -1;
    }
    g_api = api;

    g_api->register_cmd(
        plugin_id,
        "xemu",
        "xemu [input_arg]",
        "Emulate loaded ARM64/RISC-V64 ELF64 target in isolated virtual CPU",
        &cmd_xemu);

    g_api->register_cmd(
        plugin_id,
        "xtrace",
        "xtrace [steps] [input_arg]",
        "Step-trace ARM64/RISC-V64 instructions with live disasm & registers",
        &cmd_xtrace);

    return 0;
}

extern "C" void plugin_on_unload(int plugin_id) {
    (void)plugin_id;
    g_api = nullptr;
}

} // namespace

NEXUS_DECLARE_PLUGIN(
    "cross_emu",
    "4.0.0",
    "NEXUS Multi-Arch Lab",
    "ARM64 (AArch64) & RISC-V64 (RV64IMAC) Cross-Architecture CPU Emulator",
    &plugin_on_load,
    &plugin_on_unload
);
