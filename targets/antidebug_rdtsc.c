/*
 * NEXUS-RE OS // Target Challenge 03: Hardware RDTSC Anti-Debug Timing Trap
 * Freestanding x86_64 ELF64 binary @ 0x04001000 (Ring-0 Sandbox ABI)
 *
 * Showcase workflows:
 *   - `trace 60` triggers `#DB` single-stepping across `check_timing_trap()`,
 *     causing `(t2 - t1) > 0x1500` -> debugger detected!
 *   - `bypass antidebug on` hooks `rdtsc` in Ring-0 `#DB` trap handler and
 *     spoofs a tiny cycle delta -> `reveal_protected_secret()` prints flag!
 *   - `pd check_timing_trap` / `cfg check_timing_trap` / `asm` patching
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

/* Rolling-key encoded "NEXUS{rdtsc_h4rdw4r3_h00k}" so static `str` / single-byte `deobf` won't spoil it */
static const unsigned char ENC_RDTSC_FLAG[26] = {
    0xE9, 0xF1, 0x99, 0x9B, 0x88, 0x93, 0x87, 0x66, 0x7B, 0x6F, 0x4A, 0x69,
    0x2B, 0x64, 0x2F, 0x0E, 0x00, 0xB0, 0xE3, 0xAD, 0xF4, 0xD0, 0xF5, 0xE2,
    0xB4, 0x91
};

static const char MSG_TRAP_TRIPPED[] =
    "[-] TIMING TRAP TRIPPED: Debugger single-step anomaly (RDTSC delta > 0x1500)!\n";
static const char MSG_BYPASS_PREFIX[] =
    "[+] TIMING GUARD BYPASSED! Flag: ";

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

/*
 * Executes RDTSC -> 8-iteration probe loop -> RDTSC.
 * Returns 1 (debugger detected) if (t2 - t1) > 0x1500, else 0.
 * Total instructions from `_start` through `check_timing_trap` < 50 insns,
 * so `trace 60` captures both RDTSC probes and the trap decision!
 */
__attribute__((noinline)) int check_timing_trap(void) {
    uint32_t lo1, hi1, lo2, hi2;
    uint32_t spins = 8U;

    __asm__ volatile ("rdtsc" : "=a"(lo1), "=d"(hi1) :: "memory");
    uint64_t t1 = ((uint64_t)hi1 << 32) | (uint64_t)lo1;

    __asm__ volatile (
        "1:\n\t"
        "subl $1, %0\n\t"
        "jnz 1b\n\t"
        : "+r"(spins)
        :
        : "cc", "memory"
    );

    __asm__ volatile ("rdtsc" : "=a"(lo2), "=d"(hi2) : "r"(spins) : "memory");
    uint64_t t2 = ((uint64_t)hi2 << 32) | (uint64_t)lo2;

    if ((t2 - t1) > 0x1500ULL) {
        return 1;
    }
    return 0;
}

__attribute__((noinline)) void report_debugger_detected(void) {
    sys_write(1, MSG_TRAP_TRIPPED, sizeof(MSG_TRAP_TRIPPED) - 1U);
}

__attribute__((noinline)) void reveal_protected_secret(void) {
    char out_buf[64];
    unsigned long pos = 0;

    for (unsigned long i = 0; i < sizeof(MSG_BYPASS_PREFIX) - 1U; ++i) {
        out_buf[pos++] = MSG_BYPASS_PREFIX[i];
    }
    for (unsigned long i = 0; i < sizeof(ENC_RDTSC_FLAG); ++i) {
        unsigned char key = (unsigned char)((0xA7U + (unsigned int)(i * 13U)) & 0xFFU);
        out_buf[pos++] = (char)(ENC_RDTSC_FLAG[i] ^ key);
    }
    out_buf[pos++] = '\n';
    sys_write(1, out_buf, pos);
}

__attribute__((noinline)) int main(int argc, char **argv) {
    (void)argc;
    (void)argv;

    if (check_timing_trap() != 0) {
        report_debugger_detected();
        return 1;
    }
    reveal_protected_secret();
    return 0;
}
