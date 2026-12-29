/*
 * NEXUS-RE OS v11.0 // Enterprise Wild-Binary Benchmark: SSE2 SIMD + TLS Canary Shared Object
 *
 * Authentic C11 position-independent shared library (-O2 -fPIC -fstack-protector-strong -msse2)
 * exercising Ring-3 hardware XMM0..XMM15 SIMD execution, RIP-relative .rodata nonlinear S-Box
 * tables, and Linux x86_64 IA32_FS_BASE (fs:[0x28]) stack-protector canaries.
 */

#include <stdint.h>
#include <stddef.h>
#include <emmintrin.h>

#define WILD_EXPORT __attribute__((visibility("default"), noinline, used))

#define WILD_SELFTEST_KEY   0x1337CAFEBABE0001ULL
#define WILD_SELFTEST_MSG   0x4E45585553524531ULL

#define WILD_REF_SBOX_TAG   0x753402C75DC3B09BULL
#define WILD_REF_SIMD_TAG   0x98CB7DB1C80C765CULL
#define WILD_REF_VERIFY_TAG 0x74D1BA0F98B57C5AULL

static const uint8_t kWildSbox[256] = {
    0x63U, 0x7CU, 0x77U, 0x7BU, 0xF2U, 0x6BU, 0x6FU, 0xC5U,
    0x30U, 0x01U, 0x67U, 0x2BU, 0xFEU, 0xD7U, 0xABU, 0x76U,
    0xCAU, 0x82U, 0xC9U, 0x7DU, 0xFAU, 0x59U, 0x47U, 0xF0U,
    0xADU, 0xD4U, 0xA2U, 0xAFU, 0x9CU, 0xA4U, 0x72U, 0xC0U,
    0xB7U, 0xFDU, 0x93U, 0x26U, 0x36U, 0x3FU, 0xF7U, 0xCCU,
    0x34U, 0xA5U, 0xE5U, 0xF1U, 0x71U, 0xD8U, 0x31U, 0x15U,
    0x04U, 0xC7U, 0x23U, 0xC3U, 0x18U, 0x96U, 0x05U, 0x9AU,
    0x07U, 0x12U, 0x80U, 0xE2U, 0xEBU, 0x27U, 0xB2U, 0x75U,
    0x09U, 0x83U, 0x2CU, 0x1AU, 0x1BU, 0x6EU, 0x5AU, 0xA0U,
    0x52U, 0x3BU, 0xD6U, 0xB3U, 0x29U, 0xE3U, 0x2FU, 0x84U,
    0x53U, 0xD1U, 0x00U, 0xEDU, 0x20U, 0xFCU, 0xB1U, 0x5BU,
    0x6AU, 0xCBU, 0xBEU, 0x39U, 0x4AU, 0x4CU, 0x58U, 0xCFU,
    0xD0U, 0xEFU, 0xAAU, 0xFBU, 0x43U, 0x4DU, 0x33U, 0x85U,
    0x45U, 0xF9U, 0x02U, 0x7FU, 0x50U, 0x3CU, 0x9FU, 0xA8U,
    0x51U, 0xA3U, 0x40U, 0x8FU, 0x92U, 0x9DU, 0x38U, 0xF5U,
    0xBCU, 0xB6U, 0xDAU, 0x21U, 0x10U, 0xFFU, 0xF3U, 0xD2U,
    0xCDU, 0x0CU, 0x13U, 0xECU, 0x5FU, 0x97U, 0x44U, 0x17U,
    0xC4U, 0xA7U, 0x7EU, 0x3DU, 0x64U, 0x5DU, 0x19U, 0x73U,
    0x60U, 0x81U, 0x4FU, 0xDCU, 0x22U, 0x2AU, 0x90U, 0x88U,
    0x46U, 0xEEU, 0xB8U, 0x14U, 0xDEU, 0x5EU, 0x0BU, 0xDBU,
    0xE0U, 0x32U, 0x3AU, 0x0AU, 0x49U, 0x06U, 0x24U, 0x5CU,
    0xC2U, 0xD3U, 0xACU, 0x62U, 0x91U, 0x95U, 0xE4U, 0x79U,
    0xE7U, 0xC8U, 0x37U, 0x6DU, 0x8DU, 0xD5U, 0x4EU, 0xA9U,
    0x6CU, 0x56U, 0xF4U, 0xEAU, 0x65U, 0x7AU, 0xAEU, 0x08U,
    0xBAU, 0x78U, 0x25U, 0x2EU, 0x1CU, 0xA6U, 0xB4U, 0xC6U,
    0xE8U, 0xDDU, 0x74U, 0x1FU, 0x4BU, 0xBDU, 0x8BU, 0x8AU,
    0x70U, 0x3EU, 0xB5U, 0x66U, 0x48U, 0x03U, 0xF6U, 0x0EU,
    0x61U, 0x35U, 0x57U, 0xB9U, 0x86U, 0xC1U, 0x1DU, 0x9EU,
    0xE1U, 0xF8U, 0x98U, 0x11U, 0x69U, 0xD9U, 0x8EU, 0x94U,
    0x9BU, 0x1EU, 0x87U, 0xE9U, 0xCEU, 0x55U, 0x28U, 0xDFU,
    0x8CU, 0xA1U, 0x89U, 0x0DU, 0xBFU, 0xE6U, 0x42U, 0x68U,
    0x41U, 0x99U, 0x2DU, 0x0FU, 0xB0U, 0x54U, 0xBBU, 0x16U
};

static const uint32_t kWildRoundK[8] = {
    0x9E3779B9U, 0x7F4A7C15U, 0xF39CC060U, 0x5CEDC834U,
    0x1082276BU, 0xF3A27251U, 0xF86C6A11U, 0xD0C18E95U
};

static inline uint64_t rotl64(uint64_t x, unsigned int s) {
    return (x << (s & 63U)) | (x >> ((64U - s) & 63U));
}

static inline uint32_t rotl32(uint32_t x, unsigned int s) {
    return (x << (s & 31U)) | (x >> ((32U - s) & 31U));
}

static inline void store_le64(uint8_t *dst, uint64_t v) {
    for (unsigned int i = 0; i < 8U; ++i) {
        dst[i] = (uint8_t)((v >> (i * 8U)) & 0xFFU);
    }
}

static inline uint64_t load_le64(const uint8_t *src) {
    uint64_t v = 0ULL;
    for (unsigned int i = 0; i < 8U; ++i) {
        v |= ((uint64_t)src[i]) << (i * 8U);
    }
    return v;
}

__attribute__((noinline))
static void raw_sys_write(int fd, const char *buf, size_t len) {
    long ret;
    __asm__ volatile(
        "int $0x80"
        : "=a"(ret)
        : "a"(1L), "D"((long)fd), "S"(buf), "d"(len)
        : "rcx", "r11", "memory"
    );
}

__attribute__((noinline, noreturn))
static void raw_sys_exit(int code) {
    __asm__ volatile(
        "int $0x80\n\t"
        "1: jmp 1b"
        :
        : "a"(60L), "D"((long)code)
        : "memory"
    );
    __builtin_unreachable();
}

/* Freestanding stack-protector abort handler for -fstack-protector-strong -nostdlib */
__attribute__((visibility("hidden"), noinline, noreturn, used))
void __stack_chk_fail(void) {
    raw_sys_exit(99);
}

/*
 * Nonlinear S-Box stream MAC with 32-byte stack state buffer (triggers fs:[0x28] canary).
 */
WILD_EXPORT uint64_t wild_sbox_stream(uint64_t key, uint64_t msg) {
    uint8_t block[32];
    store_le64(&block[0],  key);
    store_le64(&block[8],  msg);
    store_le64(&block[16], rotl64(key, 17U) ^ 0xA5A5F0F03C3C9696ULL);
    store_le64(&block[24], rotl64(msg, 29U) + (uint64_t)kWildRoundK[0]);
    __asm__ volatile("" : "+m"(block));

    for (int r = 0; r < 8; ++r) {
        const uint32_t rk = kWildRoundK[r & 7];
        for (int i = 0; i < 32; ++i) {
            const uint8_t prev = block[(i + 31) & 31];
            const uint8_t partner = block[(i + 13) & 31];
            const uint8_t rk_byte = (uint8_t)((rk >> ((i & 3) * 8)) & 0xFFU);
            const uint8_t idx = (uint8_t)(block[i] ^ prev ^ rk_byte);
            block[i] = (uint8_t)(kWildSbox[idx] + (uint8_t)rotl32((uint32_t)partner + (uint32_t)r, 3U));
        }
        __asm__ volatile("" : "+m"(block));
    }

    const uint64_t lo = load_le64(&block[0]) ^ rotl64(load_le64(&block[16]), 11U);
    const uint64_t hi = load_le64(&block[8]) + rotl64(load_le64(&block[24]), 23U);
    return rotl64(lo ^ hi, 7U) ^ (lo + 0x9E3779B97F4A7C15ULL);
}

/*
 * SSE2 128-bit XMM block sealer with 32-byte stack buffer (fs:[0x28] canary + XMM intrinsics).
 */
WILD_EXPORT uint64_t wild_seal_simd(uint64_t key, uint64_t msg) {
    uint8_t state_buf[32];
    store_le64(&state_buf[0],  key ^ 0x517CC1B727220A95ULL);
    store_le64(&state_buf[8],  msg ^ rotl64(key, 31U));
    store_le64(&state_buf[16], rotl64(msg, 19U) + (uint64_t)kWildRoundK[1]);
    store_le64(&state_buf[24], (key + msg) ^ ((uint64_t)kWildRoundK[2] << 32 | kWildRoundK[3]));
    __asm__ volatile("" : "+m"(state_buf));

    __m128i v0 = _mm_loadu_si128((const __m128i *)(const void *)&state_buf[0]);
    __m128i v1 = _mm_loadu_si128((const __m128i *)(const void *)&state_buf[16]);

    for (int r = 0; r < 6; ++r) {
        const __m128i rk_vec = _mm_loadu_si128((const __m128i *)(const void *)&kWildRoundK[(r & 1) * 4]);
        v0 = _mm_add_epi32(v0, rk_vec);
        v0 = _mm_xor_si128(v0, v1);

        const __m128i shuf = _mm_shuffle_epi32(v0, 0x4E);
        const __m128i rot  = _mm_xor_si128(_mm_slli_epi32(shuf, 7), _mm_srli_epi32(shuf, 25));
        v1 = _mm_add_epi32(v1, rot);
        v0 = _mm_xor_si128(v0, _mm_shuffle_epi32(v1, 0x93));

        _mm_storeu_si128((__m128i *)(void *)&state_buf[0],  v0);
        _mm_storeu_si128((__m128i *)(void *)&state_buf[16], v1);
        __asm__ volatile("" : "+m"(state_buf));

        for (int i = 0; i < 16; ++i) {
            state_buf[i]      = kWildSbox[state_buf[i] ^ (uint8_t)(r * 17 + i)];
            state_buf[i + 16] = (uint8_t)(state_buf[i + 16] ^ kWildSbox[state_buf[i]]);
        }
        __asm__ volatile("" : "+m"(state_buf));

        v0 = _mm_loadu_si128((const __m128i *)(const void *)&state_buf[0]);
        v1 = _mm_loadu_si128((const __m128i *)(const void *)&state_buf[16]);
    }

    const __m128i final_v = _mm_xor_si128(v0, _mm_add_epi32(v1, _mm_shuffle_epi32(v0, 0xB1)));
    _mm_storeu_si128((__m128i *)(void *)&state_buf[0], final_v);
    __asm__ volatile("" : "+m"(state_buf));

    return load_le64(&state_buf[0]) ^ rotl64(load_le64(&state_buf[8]), 13U);
}

/*
 * Six exported pipeline stage functions (enabling 9+ exported symbols for multi-hook testing).
 */
WILD_EXPORT uint64_t wild_stage_0(uint64_t acc, uint64_t tweak) {
    const uint8_t s0 = kWildSbox[(acc ^ tweak) & 0xFFULL];
    const uint8_t s1 = kWildSbox[((acc >> 8) + tweak) & 0xFFULL];
    return rotl64(acc ^ ((uint64_t)s0 | ((uint64_t)s1 << 8)), 5U) + kWildRoundK[0];
}

WILD_EXPORT uint64_t wild_stage_1(uint64_t acc, uint64_t tweak) {
    const uint8_t s = kWildSbox[((acc >> 16) ^ (tweak >> 8)) & 0xFFULL];
    return (rotl64(acc, 11U) ^ (tweak * 0x100000001B3ULL)) + ((uint64_t)s ^ kWildRoundK[1]);
}

WILD_EXPORT uint64_t wild_stage_2(uint64_t acc, uint64_t tweak) {
    const uint8_t s = kWildSbox[((acc >> 24) + (tweak >> 16)) & 0xFFULL];
    return rotl64(acc + tweak + kWildRoundK[2], 17U) ^ ((uint64_t)s << 24);
}

WILD_EXPORT uint64_t wild_stage_3(uint64_t acc, uint64_t tweak) {
    const uint8_t s = kWildSbox[((acc >> 32) ^ (tweak >> 24)) & 0xFFULL];
    return (acc ^ rotl64(tweak, 23U)) + ((uint64_t)kWildRoundK[3] << 16) + s;
}

WILD_EXPORT uint64_t wild_stage_4(uint64_t acc, uint64_t tweak) {
    const uint8_t s = kWildSbox[((acc >> 40) + (tweak >> 32)) & 0xFFULL];
    return rotl64(acc ^ ((uint64_t)s << 40) ^ kWildRoundK[4], 29U) + tweak;
}

WILD_EXPORT uint64_t wild_stage_5(uint64_t acc, uint64_t tweak) {
    const uint8_t s = kWildSbox[((acc >> 48) ^ (tweak >> 40)) & 0xFFULL];
    return rotl64(acc + ((uint64_t)kWildRoundK[5] ^ tweak), 37U) ^ ((uint64_t)s << 48);
}

/* Local hidden aliases allow direct PC-relative calls inside -fPIC -shared without PLT stubs */
static __typeof__(wild_sbox_stream) local_wild_sbox_stream __attribute__((alias("wild_sbox_stream")));
static __typeof__(wild_seal_simd)   local_wild_seal_simd   __attribute__((alias("wild_seal_simd")));
static __typeof__(wild_stage_0)     local_wild_stage_0     __attribute__((alias("wild_stage_0")));
static __typeof__(wild_stage_1)     local_wild_stage_1     __attribute__((alias("wild_stage_1")));
static __typeof__(wild_stage_2)     local_wild_stage_2     __attribute__((alias("wild_stage_2")));
static __typeof__(wild_stage_3)     local_wild_stage_3     __attribute__((alias("wild_stage_3")));
static __typeof__(wild_stage_4)     local_wild_stage_4     __attribute__((alias("wild_stage_4")));
static __typeof__(wild_stage_5)     local_wild_stage_5     __attribute__((alias("wild_stage_5")));

/*
 * Multi-block branch and loop token verifier invoking all 6 stage helpers and both cipher cores.
 */
WILD_EXPORT uint64_t wild_verify_token(uint64_t candidate_key) {
    if (candidate_key == 0ULL || (candidate_key & 1ULL) == 0ULL) {
        return 0ULL;
    }

    uint64_t acc = candidate_key ^ WILD_SELFTEST_MSG;
    for (unsigned int round = 0; round < 2U; ++round) {
        const uint64_t tweak = rotl64(candidate_key, round * 13U + 3U) ^ kWildRoundK[round + 6U];
        acc = local_wild_stage_0(acc, tweak);
        acc = local_wild_stage_1(acc, tweak ^ 0x11ULL);
        acc = local_wild_stage_2(acc, tweak ^ 0x22ULL);
        if ((acc & 0x80ULL) != 0ULL) {
            acc = local_wild_stage_3(acc, tweak ^ 0x33ULL);
        } else {
            acc = local_wild_stage_3(acc ^ kWildRoundK[7], tweak);
        }
        acc = local_wild_stage_4(acc, tweak ^ 0x44ULL);
        acc = local_wild_stage_5(acc, tweak ^ 0x55ULL);
    }

    const uint64_t mac_a = local_wild_sbox_stream(candidate_key, acc);
    const uint64_t mac_b = local_wild_seal_simd(candidate_key, mac_a ^ WILD_SELFTEST_MSG);
    const uint64_t digest = mac_a ^ rotl64(mac_b, 19U);
    return (digest == WILD_REF_VERIFY_TAG) ? 1ULL : 0ULL;
}

static __typeof__(wild_verify_token) local_wild_verify_token __attribute__((alias("wild_verify_token")));

static void format_hex64(char *dst, uint64_t val) {
    static const char kHex[16] = {
        '0', '1', '2', '3', '4', '5', '6', '7',
        '8', '9', 'a', 'b', 'c', 'd', 'e', 'f'
    };
    for (int i = 15; i >= 0; --i) {
        dst[15 - i] = kHex[(val >> (i * 4)) & 0xFULL];
    }
}

__attribute__((noinline, used))
static void wild_entry_selftest(void) {
    const uint64_t sbox_tag = local_wild_sbox_stream(WILD_SELFTEST_KEY, WILD_SELFTEST_MSG);
    const uint64_t simd_tag = local_wild_seal_simd(WILD_SELFTEST_KEY, WILD_SELFTEST_MSG);
    const uint64_t ver_ok   = local_wild_verify_token(WILD_SELFTEST_KEY);

    char out[72];
    const char *prefix = (sbox_tag == WILD_REF_SBOX_TAG &&
                          simd_tag == WILD_REF_SIMD_TAG &&
                          ver_ok == 1ULL)
                             ? "[WILD-SIMD-TLS] PASS sbox=0x"
                             : "[WILD-SIMD-TLS] FAIL sbox=0x";
    size_t pos = 0;
    while (prefix[pos] != '\0') {
        out[pos] = prefix[pos];
        ++pos;
    }
    format_hex64(&out[pos], sbox_tag);
    pos += 16U;

    const char *mid = " simd=0x";
    for (size_t i = 0; mid[i] != '\0'; ++i) {
        out[pos++] = mid[i];
    }
    format_hex64(&out[pos], simd_tag);
    pos += 16U;
    out[pos++] = '\n';

    raw_sys_write(1, out, pos);
    raw_sys_exit((ver_ok == 1ULL) ? 0 : 1);
}

void __attribute__((section(".text._start"), naked, visibility("default"), used)) _start(void) {
    __asm__ volatile(
        "xor %%ebp, %%ebp\n\t"
        "and $-16, %%rsp\n\t"
        "call wild_entry_selftest\n\t"
        "1: jmp 1b\n\t"
        ::: "memory"
    );
}
