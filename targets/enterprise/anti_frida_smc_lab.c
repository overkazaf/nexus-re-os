/*
 * NEXUS-RE OS v9.0 HYPERION // Enterprise Target: Anti-Frida & 2-Wave SMC Benchmark
 * =================================================================================
 * Clean-room synthetic freestanding x86_64 ELF64 binary (@ 0x04001000, target.ld)
 * deterministically exercising all three Ring-0 anti-DBI / anti-Frida capabilities:
 *
 *   1) Guard 1 — Runtime .text IEEE CRC32 Self-Check (`verify_text_integrity`):
 *      Hashes the exact 32-byte inline-assembly body `[check_auth_pin, check_auth_pin_end)`
 *      against compile-time IEEE 802.3 CRC32 `0x52748084U`. Any user-mode `0xCC`
 *      software breakpoint or `0xE9` Frida inline trampoline immediately triggers
 *      `"[GUARD-1] TAMPER_DETECTED_CRC_FAIL\n"` (exit 91), whereas NEXUS-RE OS
 *      `DR0-DR3` hardware hooks modify `0` bytes in `.text` (`TEXT_CRC_OK`).
 *
 *   2) Guard 2 — Tight Dual-RDTSC Timing Trap (`verify_rdtsc_timing`):
 *      Executes a 256-iteration dependent volatile register/memory mix between two
 *      `rdtsc` instructions and enforces `delta <= 128ULL`. Under raw host TSC or
 *      user-mode DBI (Frida Stalker), `delta` is always `>> 400` cycles (exit 92).
 *      Under NEXUS-RE OS `vclock on` (`CR4.TSD` virtual deterministic clock,
 *      `step = 16`), the 256 native Ring-3 loop iterations do not advance the
 *      virtual TSC, yielding `delta == 16 <= 128` (`VCLOCK_STEALTH_OK delta=16`).
 *
 *   3) Guard 3 — 2-Wave Self-Modifying Code (`g_smc_arena`, 4096-byte aligned):
 *      - Wave 1 decrypts a 16-byte stub (`^ 0x5A`) into `g_smc_arena` and executes it
 *        (`WRITE -> EXEC` `#PF`), verifying `x ^ 0x5741564530303031ULL`.
 *      - Wave 2 overwrites `g_smc_arena` in-place (`EXEC -> WRITE` `#PF`) with a
 *        23-byte function (`^ 0xA5`) computing `(0x534d435741564532ULL ^ x) * 0x1337ULL`
 *        and executes it (`WRITE -> EXEC` `#PF`), allowing NEXUS-RE OS `W^X` SMC
 *        tracking to snapshot and lift (`F6`) both waves independently.
 */

#include <stdint.h>
#include <stddef.h>

#define HYPERION_AUTH_PIN_MAGIC      0x1337c0deULL
#define HYPERION_ASCII_KEY           0x4859504552494f4eULL /* "HYPERION" */
#define HYPERION_XORMATCH_CONST      0x48595045417e8f90ULL /* HYPERION_ASCII_KEY ^ 0x1337c0de */

#define CHECK_AUTH_PIN_EXACT_LEN     32U
#define CHECK_AUTH_PIN_EXPECTED_CRC  0x52748084U

#define VCLOCK_MAX_STEALTH_DELTA     128ULL

#define SMC_WAVE1_XOR_KEY            0x5AU
#define SMC_WAVE1_CONST              0x5741564530303031ULL /* "WAVE0001" */
#define SMC_WAVE1_TEST_ARG           0x1111ULL

#define SMC_WAVE2_XOR_KEY            0xA5U
#define SMC_WAVE2_CONST              0x534d435741564532ULL /* "SMCWAVE2" */
#define SMC_WAVE2_MULT               0x1337ULL

typedef uint64_t (*smc_fn_t)(uint64_t);

int main(int argc, char **argv);
void sys_exit(int code);
uint64_t check_auth_pin(uint64_t candidate_pin);
extern const uint8_t check_auth_pin_end[];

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

/*
 * Fixed 32-byte invariant machine-code definition of `check_auth_pin(uint64_t)`.
 * Compiler flags / GCC versions can NEVER alter a single byte of this function:
 *   00: 48 b9 4e 4f 49 52 45 50 59 48   movabs $0x4859504552494f4e, %rcx
 *   0a: 48 31 f9                        xor    %rdi, %rcx
 *   0d: 48 ba 90 8f 7e 41 45 50 59 48   movabs $0x48595045417e8f90, %rdx
 *   17: 31 c0                           xor    %eax, %eax
 *   19: 48 39 d1                        cmp    %rdx, %rcx
 *   1c: 0f 94 c0                        sete   %al
 *   1f: c3                              ret
 * IEEE 802.3 CRC32([check_auth_pin, check_auth_pin_end)) == 0x52748084U (32 bytes).
 */
__asm__ (
    ".text\n\t"
    ".p2align 4\n\t"
    ".globl check_auth_pin\n\t"
    ".type check_auth_pin, @function\n\t"
    ".globl check_auth_pin_end\n\t"
    "check_auth_pin:\n\t"
    ".byte 0x48, 0xb9, 0x4e, 0x4f, 0x49, 0x52, 0x45, 0x50, 0x59, 0x48\n\t"
    ".byte 0x48, 0x31, 0xf9\n\t"
    ".byte 0x48, 0xba, 0x90, 0x8f, 0x7e, 0x41, 0x45, 0x50, 0x59, 0x48\n\t"
    ".byte 0x31, 0xc0\n\t"
    ".byte 0x48, 0x39, 0xd1\n\t"
    ".byte 0x0f, 0x94, 0xc0\n\t"
    ".byte 0xc3\n\t"
    "check_auth_pin_end:\n\t"
    ".size check_auth_pin, check_auth_pin_end - check_auth_pin\n\t"
    ".byte 0x90\n\t"
    ".p2align 4\n\t"
);

/*
 * Dedicated 4-KiB aligned writable SMC page inside `.data` (`PT_LOAD` RW segment).
 * Spanning a full 4096 bytes ensures no unrelated global data shares this page
 * during Ring-0 `RW+NX <-> RO+EXEC` page-table ping-pong transitions.
 */
__attribute__((section(".data.smc_arena"), aligned(4096), visibility("default"), used))
uint8_t g_smc_arena[4096] = { 0x90U };

/*
 * Wave 1 encrypted payload (16 bytes, XOR 0x5A):
 *   movabs rax, 0x5741564530303031   ; 48 b8 31 30 30 30 45 56 41 57
 *   xor    rax, rdi                  ; 48 31 f8
 *   nop                              ; 66 90
 *   ret                              ; c3
 */
static const uint8_t ENC_SMC_WAVE1[16] = {
    0x12U, 0xe2U, 0x6bU, 0x6aU, 0x6aU, 0x6aU, 0x1fU, 0x0cU,
    0x1bU, 0x0dU, 0x12U, 0x6bU, 0xa2U, 0x3cU, 0xcaU, 0x99U
};

/*
 * Wave 2 encrypted payload (23 bytes, XOR 0xA5):
 *   movabs rax, 0x534d435741564532   ; 48 b8 32 45 56 41 57 43 4d 53
 *   xor    rax, rdi                  ; 48 31 f8
 *   mov    ecx, 0x1337               ; b9 37 13 00 00
 *   imul   rax, rcx                  ; 48 0f af c1
 *   ret                              ; c3
 */
static const uint8_t ENC_SMC_WAVE2[23] = {
    0xedU, 0x1dU, 0x97U, 0xe0U, 0xf3U, 0xe4U, 0xf2U, 0xe6U,
    0xe8U, 0xf6U, 0xedU, 0x94U, 0x5dU, 0x1cU, 0x92U, 0xb6U,
    0xa5U, 0xa5U, 0xedU, 0xaaU, 0x0aU, 0x64U, 0x66U
};

static const char MSG_G1_OK[]      = "[GUARD-1] TEXT_CRC_OK\n";
static const char MSG_G1_FAIL[]    = "[GUARD-1] TAMPER_DETECTED_CRC_FAIL\n";
static const char MSG_G2_PREFIX[]  = "[GUARD-2] VCLOCK_STEALTH_OK delta=";
static const char MSG_G2_FAIL[]    = "[GUARD-2] TIMING_TRAP_TRIGGERED\n";
static const char MSG_G3A_OK[]     = "[GUARD-3A] SMC_WAVE1_EXEC_OK\n";
static const char MSG_G3A_FAIL[]   = "[GUARD-3A] SMC_WAVE1_FAIL\n";
static const char MSG_G3B_OK[]     = "[GUARD-3B] SMC_WAVE2_EXEC_OK\n";
static const char MSG_G3B_FAIL[]   = "[GUARD-3B] SMC_WAVE2_FAIL\n";
static const char MSG_ALL_PASS[]   = "[HYPERION] ALL_ANTI_FRIDA_GUARDS_PASSED\n";
static const char MSG_AUTH_FAIL[]  = "[HYPERION] AUTH_PIN_REJECTED\n";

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

static void write_u64_dec_ln(const char *prefix, size_t prefix_len, uint64_t val) {
    char out[64];
    char rev[24];
    size_t pos = 0U;
    size_t rlen = 0U;

    while (pos < prefix_len && pos < sizeof(out) - 24U) {
        out[pos] = prefix[pos];
        ++pos;
    }

    if (val == 0ULL) {
        out[pos++] = '0';
    } else {
        while (val != 0ULL && rlen < sizeof(rev)) {
            rev[rlen++] = (char)('0' + (unsigned int)(val % 10ULL));
            val /= 10ULL;
        }
        while (rlen > 0U) {
            out[pos++] = rev[--rlen];
        }
    }
    out[pos++] = '\n';
    sys_write(1, out, (unsigned long)pos);
}

__attribute__((noinline)) uint32_t compute_ieee_crc32(const volatile uint8_t *buf, size_t len) {
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0U; i < len; ++i) {
        crc ^= (uint32_t)buf[i];
        for (unsigned int bit = 0U; bit < 8U; ++bit) {
            if ((crc & 1U) != 0U) {
                crc = (crc >> 1) ^ 0xEDB88320U;
            } else {
                crc >>= 1;
            }
        }
    }
    return ~crc;
}

__attribute__((noinline)) void verify_text_integrity(int emit_ok_banner) {
    const volatile uint8_t *p_start = (const volatile uint8_t *)(uintptr_t)&check_auth_pin;
    const volatile uint8_t *p_end   = (const volatile uint8_t *)(uintptr_t)check_auth_pin_end;
    size_t span_len = (p_end > p_start) ? (size_t)(p_end - p_start) : 0U;

    if (span_len != CHECK_AUTH_PIN_EXACT_LEN) {
        sys_write(1, MSG_G1_FAIL, sizeof(MSG_G1_FAIL) - 1U);
        sys_exit(91);
    }

    uint32_t actual_crc = compute_ieee_crc32(p_start, span_len);
    if (actual_crc != CHECK_AUTH_PIN_EXPECTED_CRC) {
        sys_write(1, MSG_G1_FAIL, sizeof(MSG_G1_FAIL) - 1U);
        sys_exit(91);
    }

    if (emit_ok_banner) {
        sys_write(1, MSG_G1_OK, sizeof(MSG_G1_OK) - 1U);
    }
}

__attribute__((noinline)) void verify_rdtsc_timing(void) {
    uint32_t lo0 = 0U, hi0 = 0U;
    uint32_t lo1 = 0U, hi1 = 0U;
    volatile uint64_t mix_acc = 0x9E3779B97F4A7C15ULL;

    __asm__ volatile ("rdtsc" : "=a"(lo0), "=d"(hi0) :: "memory");

    for (volatile int k = 0; k < 256; ++k) {
        uint64_t cur = mix_acc;
        cur = ((cur << 7) | (cur >> 57)) ^ (uint64_t)(unsigned int)k;
        cur = (cur * 0x100000001b3ULL) + 0x517cc1b727220a95ULL;
        mix_acc = cur;
    }

    __asm__ volatile ("rdtsc" : "=a"(lo1), "=d"(hi1) :: "memory");

    uint64_t t0 = ((uint64_t)hi0 << 32) | (uint64_t)lo0;
    uint64_t t1 = ((uint64_t)hi1 << 32) | (uint64_t)lo1;
    uint64_t delta = t1 - t0;

    if (delta > VCLOCK_MAX_STEALTH_DELTA) {
        sys_write(1, MSG_G2_FAIL, sizeof(MSG_G2_FAIL) - 1U);
        sys_exit(92);
    }

    write_u64_dec_ln(MSG_G2_PREFIX, sizeof(MSG_G2_PREFIX) - 1U, delta);
}

__attribute__((noinline)) uint64_t execute_two_wave_smc(uint64_t wave2_arg) {
    volatile uint8_t *arena = (volatile uint8_t *)g_smc_arena;
    smc_fn_t smc_entry = (smc_fn_t)(uintptr_t)g_smc_arena;

    /* Wave 1: Decrypt 16-byte XOR-0x5A stub into 4-KiB aligned g_smc_arena */
    for (size_t i = 0U; i < sizeof(ENC_SMC_WAVE1); ++i) {
        arena[i] = (uint8_t)(ENC_SMC_WAVE1[i] ^ SMC_WAVE1_XOR_KEY);
    }
    __asm__ volatile ("" ::: "memory");

    uint64_t w1_res = smc_entry(SMC_WAVE1_TEST_ARG);
    if (w1_res != (SMC_WAVE1_CONST ^ SMC_WAVE1_TEST_ARG)) {
        sys_write(1, MSG_G3A_FAIL, sizeof(MSG_G3A_FAIL) - 1U);
        sys_exit(93);
    }
    sys_write(1, MSG_G3A_OK, sizeof(MSG_G3A_OK) - 1U);

    /* Wave 2: Overwrite g_smc_arena in-place (triggers EXEC -> WRITE #PF) */
    for (size_t i = 0U; i < sizeof(ENC_SMC_WAVE2); ++i) {
        arena[i] = (uint8_t)(ENC_SMC_WAVE2[i] ^ SMC_WAVE2_XOR_KEY);
    }
    __asm__ volatile ("" ::: "memory");

    uint64_t w2_res = smc_entry(wave2_arg);
    uint64_t w2_expected = (SMC_WAVE2_CONST ^ wave2_arg) * SMC_WAVE2_MULT;
    if (w2_res != w2_expected) {
        sys_write(1, MSG_G3B_FAIL, sizeof(MSG_G3B_FAIL) - 1U);
        sys_exit(94);
    }
    sys_write(1, MSG_G3B_OK, sizeof(MSG_G3B_OK) - 1U);
    return w2_res;
}

static int str_eq_token(const char *s, const char *lit) {
    size_t i = 0U;
    while (lit[i] != '\0') {
        if (s[i] != lit[i]) {
            return 0;
        }
        ++i;
    }
    return (s[i] == '\0' || s[i] == '\n' || s[i] == '\r' || s[i] == ' ' || s[i] == '\t') ? 1 : 0;
}

__attribute__((noinline)) uint64_t parse_candidate_pin(int argc, char **argv) {
    char stdin_buf[64];
    const char *s = NULL;

    if (argc >= 2 && argv != NULL && argv[1] != NULL && argv[1][0] != '\0') {
        s = argv[1];
    } else {
        long n = sys_read(0, stdin_buf, sizeof(stdin_buf) - 1U);
        if (n > 0) {
            stdin_buf[n] = '\0';
            s = stdin_buf;
        }
    }

    if (s == NULL) {
        return 0x00000000deadbeefULL;
    }

    while (*s == ' ' || *s == '\t') {
        ++s;
    }
    if (*s == '\0' || *s == '\r' || *s == '\n') {
        return 0x00000000deadbeefULL;
    }

    if (str_eq_token(s, "HYPERION")) {
        return HYPERION_AUTH_PIN_MAGIC;
    }

    int is_hex = 0;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        is_hex = 1;
        s += 2;
    } else {
        for (size_t i = 0U; s[i] != '\0' && s[i] != '\r' && s[i] != '\n' && s[i] != ' '; ++i) {
            char c = s[i];
            if ((c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
                is_hex = 1;
            } else if (!(c >= '0' && c <= '9')) {
                return 0x00000000dead0001ULL;
            }
        }
    }

    if (*s == '\0' || *s == '\r' || *s == '\n') {
        return 0x00000000dead0001ULL;
    }

    uint64_t val = 0ULL;
    if (is_hex) {
        while (*s != '\0' && *s != '\r' && *s != '\n' && *s != ' ' && *s != '\t') {
            char c = *s++;
            uint64_t d;
            if (c >= '0' && c <= '9') {
                d = (uint64_t)(c - '0');
            } else if (c >= 'a' && c <= 'f') {
                d = (uint64_t)(c - 'a' + 10);
            } else if (c >= 'A' && c <= 'F') {
                d = (uint64_t)(c - 'A' + 10);
            } else {
                return 0x00000000dead0001ULL;
            }
            val = (val << 4) | d;
        }
    } else {
        while (*s != '\0' && *s != '\r' && *s != '\n' && *s != ' ' && *s != '\t') {
            char c = *s++;
            if (c < '0' || c > '9') {
                return 0x00000000dead0001ULL;
            }
            val = (val * 10ULL) + (uint64_t)(c - '0');
        }
    }
    return val;
}

__attribute__((noinline)) int main(int argc, char **argv) {
    uint64_t pin_val = parse_candidate_pin(argc, argv);

    /* Guard 1: Runtime .text IEEE CRC32 integrity verification */
    verify_text_integrity(1);

    /* Guard 2: Dual-RDTSC anti-DBI / anti-Stalker timing trap */
    verify_rdtsc_timing();

    /* Guard 3: Two-wave self-modifying code execution on 4-KiB aligned arena */
    (void)execute_two_wave_smc(pin_val);

    /* Target auth check (hookable with 0-byte Ring-0 DR0-DR3 onEnter/onLeave) */
    uint64_t auth_ok = check_auth_pin(pin_val);

    /* Silent post-call re-check ensures no late byte patch touched check_auth_pin */
    verify_text_integrity(0);

    if (auth_ok != 0ULL) {
        sys_write(1, MSG_ALL_PASS, sizeof(MSG_ALL_PASS) - 1U);
        return 0;
    }

    sys_write(1, MSG_AUTH_FAIL, sizeof(MSG_AUTH_FAIL) - 1U);
    return 1;
}
