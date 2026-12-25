/*
 * NEXUS-RE OS // Target Challenge 01: NEXUS Neural Vault v4.2 (XOR Crackme)
 * Freestanding x86_64 ELF64 binary @ 0x04001000 (Ring-0 Sandbox ABI)
 *
 * Showcase workflows:
 *   - `sym` / `pd main` / `cfg verify_license` / `xref ENC_VAULT_KEY`
 *   - `deobf` static XOR analyzer recovers ENC_VAULT_KEY (^ 0x5A)
 *   - `run wrongkey` vs `run NEXUS{r1ng0_dyn4m1c_pwn}`
 *   - `asm` or `bypass flip` on the branch in `main`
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

/* Guard bytes prevent 0x00 padding before/after ENC_VAULT_KEY from decoding to 'Z' under ^ 0x5A */
static const unsigned char __attribute__((section(".rodata.00_guard"), used, aligned(1)))
RODATA_GUARD_PRE[4] = { 0xFF, 0xFF, 0xFF, 0xFF };

/* "NEXUS{r1ng0_dyn4m1c_pwn}" ^ 0x5A (24 bytes + trailing 0x5A encrypted NUL terminator) */
const unsigned char __attribute__((section(".rodata.01_key"), used, aligned(1)))
ENC_VAULT_KEY[25] = {
    0x14, 0x1F, 0x02, 0x0F, 0x09, 0x21, 0x28, 0x6B, 0x34, 0x3D, 0x6A, 0x05,
    0x3E, 0x23, 0x34, 0x6E, 0x37, 0x6B, 0x39, 0x05, 0x2A, 0x2D, 0x34, 0x27,
    0x5A
};

static const unsigned char __attribute__((section(".rodata.02_guard"), used, aligned(1)))
RODATA_GUARD_POST[4] = { 0xFF, 0xFF, 0xFF, 0xFF };

static const char VAULT_BANNER[] =
    "[NEXUS NEURAL VAULT v4.2] Authenticating cortical keystream...\n";
static const char MSG_GRANTED[] =
    "[+] ACCESS GRANTED // VAULT UNLOCKED!\n";
static const char MSG_DENIED[] =
    "[-] ACCESS DENIED: Neural signature mismatch.\n";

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

__attribute__((noinline)) void print_vault_banner(void) {
    sys_write(1, VAULT_BANNER, sizeof(VAULT_BANNER) - 1U);
}

__attribute__((noinline)) void grant_access(void) {
    sys_write(1, MSG_GRANTED, sizeof(MSG_GRANTED) - 1U);
}

__attribute__((noinline)) void deny_access(void) {
    sys_write(1, MSG_DENIED, sizeof(MSG_DENIED) - 1U);
}

__attribute__((noinline)) const char *acquire_candidate_key(int argc, char **argv, char *buf) {
    if (argc >= 2 && argv != NULL && argv[1] != NULL && argv[1][0] != '\0') {
        unsigned long i = 0;
        while (i < 63U && argv[1][i] != '\0' && argv[1][i] != '\r' && argv[1][i] != '\n') {
            buf[i] = argv[1][i];
            ++i;
        }
        buf[i] = '\0';
        return buf;
    }

    buf[0] = '\0';
    long n = sys_read(0, buf, 63U);
    if (n <= 0) {
        buf[0] = '\0';
        return buf;
    }
    if (n > 63) {
        n = 63;
    }
    buf[n] = '\0';
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) {
        --n;
        buf[n] = '\0';
    }
    return buf;
}

__attribute__((noinline)) int verify_license(const char *candidate) {
    if (candidate == NULL) {
        return 0;
    }
    for (unsigned long i = 0; i < sizeof(ENC_VAULT_KEY); ++i) {
        unsigned char expected = (unsigned char)(ENC_VAULT_KEY[i] ^ 0x5AU);
        unsigned char actual   = (unsigned char)candidate[i];
        if (actual != expected) {
            return 0;
        }
        if (expected == '\0') {
            return 1;
        }
    }
    return 0;
}

__attribute__((noinline)) int main(int argc, char **argv) {
    char key_buf[64];
    print_vault_banner();
    const char *key = acquire_candidate_key(argc, argv, key_buf);
    if (verify_license(key)) {
        grant_access();
        return 0;
    } else {
        deny_access();
        return 1;
    }
}
