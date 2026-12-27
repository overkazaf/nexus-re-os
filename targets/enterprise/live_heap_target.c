/*
 * NEXUS-RE OS v9.0 HYPERION // Enterprise Target: Live-Dump Heap Session Vault
 * ============================================================================
 * Clean-room synthetic freestanding x86_64 ELF64 binary (@ 0x04001000, target.ld)
 * modeling an application whose critical MAC verification depends on an ephemeral
 * live heap context (`SessionVaultCtx` @ `0x04802000`) absent from the static
 * ELF binary on disk:
 *
 *   - Running the static binary on disk WITHOUT an imported `ELF64 ET_CORE` or
 *     `NXMD v1` live process snapshot observes `g_live_session_ptr == NULL`,
 *     prints `"[SESSION] NO_LIVE_HEAP_CTX\n"` / `"[SESSION] INVALID_NONCE_OR_NO_HEAP\n"`,
 *     and exits with code `2`.
 *   - Importing the live memory dump into NEXUS-RE OS hydrates `0x04802000` and
 *     `g_live_session_ptr`, enabling offline `Time-Travel rstep`, `trace func`,
 *     and `angr solve compute_heap_mac --ret <expected_tag>` to invert the 64-bit
 *     FNV-prime bijection directly against live heap memory without in-process
 *     Frida agent injection.
 */

#include <stdint.h>
#include <stddef.h>

#define SESSION_VAULT_MAGIC        0x4e58484541505639ULL /* "NXHEAPV9" */
#define SESSION_LIVE_HEAP_VADDR    0x04802000ULL
#define SESSION_FNV64_PRIME        0x100000001b3ULL
#define SESSION_DEFAULT_NONCE      0x5150cafeULL

typedef struct {
    uint64_t magic;        /* 0x4e58484541505639ULL ("NXHEAPV9") */
    uint64_t session_key;  /* populated ONLY in live process heap (0x04802000) */
    uint64_t expected_tag; /* populated ONLY in live process heap */
} SessionVaultCtx;

/* Placed explicitly in file-backed `.data` so `PT_LOAD` RW covers symbol bytes */
__attribute__((section(".data"), aligned(8), visibility("default"), used))
volatile SessionVaultCtx *g_live_session_ptr = (volatile SessionVaultCtx *)0;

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

static const char MSG_SESSION_OK[]   = "[SESSION] LIVE_DUMP_SESSION_OK\n";
static const char MSG_NO_HEAP_CTX[]  = "[SESSION] NO_LIVE_HEAP_CTX\n";
static const char MSG_SESSION_BAD[]  = "[SESSION] INVALID_NONCE_OR_NO_HEAP\n";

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

/*
 * Pure straight-line register + live-heap arithmetic for `trace func` and
 * `angr solve compute_heap_mac --ret <expected_tag>` against hydrated RAM
 * at `g_live_session_ptr` (or fallback `0x04802000`).
 */
__attribute__((noinline, visibility("default"), used))
uint64_t compute_heap_mac(uint64_t user_nonce) {
    const volatile SessionVaultCtx *ctx = g_live_session_ptr;
    if (ctx == (const volatile SessionVaultCtx *)0) {
        ctx = (const volatile SessionVaultCtx *)(uintptr_t)SESSION_LIVE_HEAP_VADDR;
    }
    uint64_t skey  = ctx->session_key;
    uint64_t magic = ctx->magic;
    return ((user_nonce ^ skey) * SESSION_FNV64_PRIME) ^ magic;
}

/*
 * Live-heap gated session verifier: returns `0` when `g_live_session_ptr` is
 * unpopulated on disk, or `1` iff `ctx->magic == "NXHEAPV9"` and `user_nonce`
 * produces `ctx->expected_tag`.
 */
__attribute__((noinline, visibility("default"), used))
uint64_t verify_session_mac(uint64_t user_nonce) {
    const volatile SessionVaultCtx *ctx = g_live_session_ptr;
    if (ctx == (const volatile SessionVaultCtx *)0) {
        return 0ULL;
    }
    uint64_t magic = ctx->magic;
    if (magic != SESSION_VAULT_MAGIC) {
        return 0ULL;
    }
    uint64_t tag = ((user_nonce ^ ctx->session_key) * SESSION_FNV64_PRIME) ^ magic;
    return (tag == ctx->expected_tag) ? 1ULL : 0ULL;
}

__attribute__((noinline)) uint64_t parse_nonce_arg(int argc, char **argv) {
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
        return SESSION_DEFAULT_NONCE;
    }

    while (*s == ' ' || *s == '\t') {
        ++s;
    }
    if (*s == '\0' || *s == '\r' || *s == '\n') {
        return SESSION_DEFAULT_NONCE;
    }

    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        s += 2;
    }
    if (*s == '\0' || *s == '\r' || *s == '\n') {
        return SESSION_DEFAULT_NONCE;
    }

    uint64_t val = 0ULL;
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
            return 0ULL;
        }
        val = (val << 4) | d;
    }
    return val;
}

__attribute__((noinline)) int main(int argc, char **argv) {
    uint64_t nonce = parse_nonce_arg(argc, argv);

    if (verify_session_mac(nonce) == 1ULL) {
        sys_write(1, MSG_SESSION_OK, sizeof(MSG_SESSION_OK) - 1U);
        return 0;
    }

    if (g_live_session_ptr == (const volatile SessionVaultCtx *)0) {
        sys_write(1, MSG_NO_HEAP_CTX, sizeof(MSG_NO_HEAP_CTX) - 1U);
        sys_write(1, MSG_SESSION_BAD, sizeof(MSG_SESSION_BAD) - 1U);
        return 2;
    }

    sys_write(1, MSG_SESSION_BAD, sizeof(MSG_SESSION_BAD) - 1U);
    return 1;
}
