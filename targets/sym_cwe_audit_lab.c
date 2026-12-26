/*
 * NEXUS-RE OS v6.0 ZENITH // Target Benchmark: Symbolic SMT Verification & CWE Security Audit Lab
 * Freestanding x86_64 ELF64 binary @ 0x04001000 (Ring-3 User-Mode INT 0x80 ABI)
 *
 * Strictly educational & defensive verification target for:
 *   1. `symexec verify_algebraic_gate verify`: Coupled 8-byte bitvector constraint system
 *      with zero hardcoded plaintext/XOR tables (unique satisfying assignment: "NX6Z-SMT").
 *   2. `audit` & `sarif`: Static CWE sink detection benchmark containing classic
 *      CWE-121 (stack frame buffer over-read sink) & CWE-190 (integer multiplication overflow)
 *      patterns for static dataflow & SARIF v2.1.0 reporting.
 */

#include <stdint.h>
#include <stddef.h>

int main(int argc, char **argv);
void sys_exit(int code);

void __attribute__((section(".text._start"), naked)) _start(void) {
    __asm__ volatile (
        "xor %%ebp, %%ebp\n\t"
        "mov (%%rsp), %%rdi\n\t"
        "lea 8(%%rsp), %%rsi\n\t"
        "and $-16, %%rsp\n\t"
        "call main\n\t"
        "mov %%eax, %%edi\n\t"
        "call sys_exit\n\t"
        "1: jmp 1b\n\t"
        ::: "memory"
    );
}

__attribute__((noinline)) long sys_read(int fd, void *buf, unsigned long len) {
    long ret;
    __asm__ volatile (
        "int $0x80"
        : "=a"(ret)
        : "a"(0L), "D"((long)fd), "S"(buf), "d"(len)
        : "rcx", "r11", "memory"
    );
    return ret;
}

__attribute__((noinline)) long sys_write(int fd, const void *buf, unsigned long len) {
    long ret;
    __asm__ volatile (
        "int $0x80"
        : "=a"(ret)
        : "a"(1L), "D"((long)fd), "S"(buf), "d"(len)
        : "rcx", "r11", "memory"
    );
    return ret;
}

__attribute__((noinline, noreturn)) void sys_exit(int code) {
    __asm__ volatile (
        "int $0x80\n\t"
        "1: jmp 1b"
        :
        : "a"(60L), "D"((long)code)
        : "memory"
    );
    __builtin_unreachable();
}

static const char MSG_BANNER[] =
    "[NEXUS v6.0 SMT & CWE LAB] Evaluating coupled bitvector predicate...\n";
static const char MSG_SMT_OK[] =
    "[+] SMT GATE VERIFIED // FORMAL PREDICATE SATISFIED!\n";
static const char MSG_SMT_FAIL[] =
    "[-] SMT GATE REJECTED: Coupled bitvector constraints unsatisfied.\n";

/*
 * Coupled 8-byte bitvector predicate over candidate[0..8].
 * Unique printable ASCII solution: "NX6Z-SMT" (8 chars + NUL).
 * No plaintext or single-byte XOR table exists anywhere in .rodata/.data.
 */
__attribute__((noinline)) int verify_algebraic_gate(const char *t) {
    if (t == NULL) {
        return 0;
    }
    uint32_t b0 = (uint8_t)t[0];
    uint32_t b1 = (uint8_t)t[1];
    uint32_t b2 = (uint8_t)t[2];
    uint32_t b3 = (uint8_t)t[3];
    uint32_t b4 = (uint8_t)t[4];
    uint32_t b5 = (uint8_t)t[5];
    uint32_t b6 = (uint8_t)t[6];
    uint32_t b7 = (uint8_t)t[7];
    uint32_t b8 = (uint8_t)t[8];

    __asm__ volatile("" : "+r"(b0), "+r"(b1), "+r"(b2), "+r"(b3));
    __asm__ volatile("" : "+r"(b4), "+r"(b5), "+r"(b6), "+r"(b7), "+r"(b8));

    if (((b0 ^ 0x1BU) & 0xFFU) != 0x55U) { __asm__ volatile(""); return 0; }
    if (((b0 + b1)    & 0xFFU) != 0xA6U) { __asm__ volatile(""); return 0; }
    if (((b1 ^ b2)    & 0xFFU) != 0x6EU) { __asm__ volatile(""); return 0; }
    if (((b3 - b2)    & 0xFFU) != 0x24U) { __asm__ volatile(""); return 0; }
    if (((b3 + b4)    & 0xFFU) != 0x87U) { __asm__ volatile(""); return 0; }
    if (((b4 ^ b5)    & 0xFFU) != 0x7EU) { __asm__ volatile(""); return 0; }
    if (((b5 + b6)    & 0xFFU) != 0xA0U) { __asm__ volatile(""); return 0; }
    if (((b6 ^ b7)    & 0xFFU) != 0x19U) { __asm__ volatile(""); return 0; }
    if (b8 != 0x00U)                     { __asm__ volatile(""); return 0; }

    return 1;
}

/*
 * Static CWE-121 Benchmark Sink (Defensively analyzed by `audit` / `sarif`; not invoked on normal path):
 * 32-byte fixed stack buffer receiving an unbounded 96-byte (0x60) sys_read sink.
 */
__attribute__((noinline, used)) long audit_cwe121_stack_ingest(int fd) {
    volatile char small_stack_buf[32];
    small_stack_buf[0] = 0;
    return sys_read(fd, (void *)small_stack_buf, 96UL);
}

/*
 * Static CWE-190 Benchmark Sink (Integer multiplication wraparound before memory ingest):
 */
__attribute__((noinline, used)) unsigned long audit_cwe190_size_calc(uint32_t item_count, void *dst_buf) {
    uint32_t byte_total = item_count * 128U;
    return (unsigned long)sys_read(0, dst_buf, (unsigned long)byte_total);
}

__attribute__((noinline)) int main(int argc, char **argv) {
    sys_write(1, MSG_BANNER, sizeof(MSG_BANNER) - 1U);

    const char *candidate = "";
    char input_buf[32];
    if (argc >= 2 && argv != NULL && argv[1] != NULL && argv[1][0] != '\0') {
        candidate = argv[1];
    } else {
        input_buf[0] = '\0';
        long n = sys_read(0, input_buf, 30UL);
        if (n > 0) {
            if (n > 30) n = 30;
            input_buf[n] = '\0';
            while (n > 0 && (input_buf[n - 1] == '\n' || input_buf[n - 1] == '\r')) {
                --n;
                input_buf[n] = '\0';
            }
        }
        candidate = input_buf;
    }

    if (verify_algebraic_gate(candidate)) {
        sys_write(1, MSG_SMT_OK, sizeof(MSG_SMT_OK) - 1U);
        return 0;
    }
    sys_write(1, MSG_SMT_FAIL, sizeof(MSG_SMT_FAIL) - 1U);
    return 1;
}
