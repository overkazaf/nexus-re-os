/*
 * NEXUS-RE OS v7.0 SINGULARITY // Target Lab: C++ Polymorphic RTTI/VTable, OLLVM Flattening, MBA & Fuzzer Lab
 * Freestanding x86_64 C++20 ELF64 binary @ 0x04001000 (Ring-3 User-Mode INT 0x80 ABI)
 *
 * Strictly benign educational benchmark exercising:
 *   1. Genuine GCC Itanium C++ ABI RTTI (`_ZTI...`, `_ZTS...`) & VTables (`_ZTV...`) with
 *      single inheritance (`ZenithVaultCipher : public CipherModule`) & virtual dispatch.
 *   2. OLLVM-style Control-Flow Flattening (`switch(state_var)` dispatcher loop in
 *      `ollvm_flattened_verify`) for `deflat` control-flow recovery.
 *   3. Mixed Boolean-Arithmetic (`mba_fold_add`: `(x ^ y) + 2*(x & y)`) for `mba` simplification.
 *   4. Progressive per-byte basic-block transitions (`"FUZ!"`) for `fuzz` coverage-guided
 *      greybox mutational fuzzing discovery.
 */

#include <stdint.h>
#include <stddef.h>

extern "C" {
int  main(int argc, char **argv);
void sys_exit(int code);

/* Minimal freestanding Itanium C++ ABI RTTI vtable anchors (zero libstdc++ needed!) */
const void *_ZTVN10__cxxabiv117__class_type_infoE[8]    = { nullptr };
const void *_ZTVN10__cxxabiv120__si_class_type_infoE[8] = { nullptr };
void __cxa_pure_virtual(void) { while (1) {} }
}

void operator delete(void *, unsigned long) noexcept {}
void operator delete(void *) noexcept {}

extern "C" void __attribute__((section(".text._start"), naked)) _start(void) {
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

extern "C" __attribute__((noinline)) long sys_write(int fd, const void *buf, unsigned long len) {
    long ret;
    __asm__ volatile (
        "int $0x80"
        : "=a"(ret)
        : "a"(1L), "D"((long)fd), "S"(buf), "d"(len)
        : "rcx", "r11", "memory"
    );
    return ret;
}

extern "C" __attribute__((noinline, noreturn)) void sys_exit(int code) {
    __asm__ volatile (
        "int $0x80\n\t"
        "1: jmp 1b"
        :
        : "a"(60L), "D"((long)code)
        : "memory"
    );
    __builtin_unreachable();
}

static unsigned long c_strlen(const char *s) {
    unsigned long n = 0;
    while (s && s[n]) ++n;
    return n;
}

/* 1. Mixed Boolean-Arithmetic (MBA) Obfuscated Addition: (x ^ y) + 2 * (x & y) === x + y */
extern "C" __attribute__((noinline)) uint32_t mba_fold_add(uint32_t x, uint32_t y) {
    uint32_t xr = x ^ y;
    uint32_t an = (x & y) << 1U;
    __asm__ volatile("" : "+r"(xr), "+r"(an));
    return xr + an;
}

/* 2. Polymorphic C++ Class Hierarchy with Real Itanium RTTI & VTables */
class CipherModule {
public:
    virtual ~CipherModule() {}
    virtual const char *module_name() const {
        return "CipherModule::Base";
    }
    virtual uint32_t transform(uint32_t a, uint32_t b) const {
        return a ^ b;
    }
};

class ZenithVaultCipher : public CipherModule {
public:
    ~ZenithVaultCipher() override {}
    const char *module_name() const override {
        return "ZenithVaultCipher::v7";
    }
    uint32_t transform(uint32_t a, uint32_t b) const override {
        return mba_fold_add(a, b);
    }
};

/* 3. OLLVM-Style Control-Flow Flattened State-Machine Verification + Greybox Fuzzing Target */
extern "C" __attribute__((noinline)) int ollvm_flattened_verify(const char *in) {
    if (!in) return 0;
    volatile uint32_t state = 0x1100U;
    int verdict = 0;

    while (state != 0x9999U) {
        uint32_t cur = state;
        if (cur == 0x1100U) {
            state = ((uint8_t)in[0] == (uint8_t)'F') ? 0x2200U : 0xDEADU;
        } else if (cur == 0x2200U) {
            state = ((uint8_t)in[1] == (uint8_t)'U') ? 0x3300U : 0xDEADU;
        } else if (cur == 0x3300U) {
            state = ((uint8_t)in[2] == (uint8_t)'Z') ? 0x4400U : 0xDEADU;
        } else if (cur == 0x4400U) {
            state = ((uint8_t)in[3] == (uint8_t)'!') ? 0x7777U : 0xDEADU;
        } else if (cur == 0x7777U) {
            verdict = 1;
            state = 0x9999U;
        } else {
            verdict = 0;
            state = 0x9999U;
        }
    }
    return verdict;
}

extern "C" __attribute__((noinline)) uint32_t dispatch_polymorphic(const CipherModule *mod, uint32_t x, uint32_t y) {
    const char *nm = mod->module_name();
    sys_write(1, nm, c_strlen(nm));
    sys_write(1, "\n", 1UL);
    return mod->transform(x, y);
}

extern "C" __attribute__((noinline)) int main(int argc, char **argv) {
    const char *cand = (argc >= 2 && argv && argv[1]) ? argv[1] : "";
    CipherModule base_cipher;
    ZenithVaultCipher vault_cipher;
    const CipherModule *base_ptr = &base_cipher;
    const CipherModule *poly_ptr = &vault_cipher;
    __asm__ volatile("" : "+r"(base_ptr), "+r"(poly_ptr));

    uint32_t base_chk = base_ptr->transform(0x5AU, 0x5AU);
    uint32_t sum = dispatch_polymorphic(poly_ptr, 0x10U, 0x27U);
    if (base_chk == 0U && sum == 0x37U && ollvm_flattened_verify(cand)) {
        static const char ok[] = "[+] SINGULARITY C++/OLLVM/FUZZ GATE UNLOCKED!\n";
        sys_write(1, ok, sizeof(ok) - 1U);
        return 0;
    }
    static const char fail[] = "[-] SINGULARITY GATE LOCKED.\n";
    sys_write(1, fail, sizeof(fail) - 1U);
    return 1;
}
