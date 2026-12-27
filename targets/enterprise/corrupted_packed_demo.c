/*
 * NEXUS-RE OS v8.0 ENTERPRISE // Synthetic Corrupted & Self-Unpacking ELF64 .so
 * =============================================================================
 * Clean-room educational shared object demonstrating how real-world protected or
 * malformed ELF64 `.so` libraries:
 *   1) Wipe / corrupt `e_shoff`, `e_shnum`, `e_shstrndx`, and `.shstrtab` on disk
 *      (since Android/Linux `linker64` only parses `PT_LOAD` + `PT_DYNAMIC`), AND
 *   2) Encrypt exported `.text` functions on disk and decrypt them in-place inside
 *      a `DT_INIT_ARRAY` constructor before `JNI_OnLoad` / exported APIs execute.
 *
 * At build time, `pack_corrupt_so.py` XOR-encrypts `compute_vault_token` inside
 * the linked `.so` binary and corrupts the ELF64 Section Header Table.
 * In NEXUS-RE OS, `sofix dump disk/repaired_vault.so` runs `DT_INIT_ARRAY`
 * zero-hook unpacking, realigns `PT_LOAD` VMA->file offsets, and reconstructs a
 * complete, valid `Elf64_Shdr` table from `PT_DYNAMIC` so `F6` / `decomp` works!
 */

#include <stdint.h>
#include <stddef.h>

/* Force single RWX text/unpackable page or writable code section for clean self-unpack demo */
__attribute__((visibility("default"), used))
const char g_vault_banner[] = "NEXUS_SOFIXER_RECONSTRUCTED_OK_v8";

__attribute__((visibility("default"), used))
volatile uint32_t g_unpack_status = 0x00000000U;

/* Marker-bounded 64-byte payload function whose bytes get XOR-packed by pack_corrupt_so.py */
__attribute__((noinline, visibility("default"), section(".upxtext"), aligned(16), used))
uint64_t compute_vault_token(uint64_t seed) {
    uint64_t h = seed ^ 0x4E58534F46495838ULL;
    h = (h * 0x100000001B3ULL) ^ (h >> 17);
    h = (h + 0x7F4A7C159E3779B9ULL) ^ (h >> 23);
    return h;
}

/* End sentinel so constructor knows exact byte span of .upxtext to decrypt */
__attribute__((noinline, section(".upxtext"), aligned(16), used))
uint64_t compute_vault_token_end_marker(void) {
    return 0x55AA55AAULL;
}

/* DT_INIT_ARRAY constructor: decrypts compute_vault_token in memory using key 0x5A ^ (i * 7) */
__attribute__((used))
static void __so_init_unpack(void) {
    if (g_unpack_status == 0x554E504BU) { /* 'UNPK' */
        return;
    }
    volatile uint8_t *p_start = (volatile uint8_t *)(uintptr_t)&compute_vault_token;
    volatile uint8_t *p_end   = (volatile uint8_t *)(uintptr_t)&compute_vault_token_end_marker;
    if (p_end > p_start && (size_t)(p_end - p_start) <= 512U) {
        size_t n = (size_t)(p_end - p_start);
        for (size_t i = 0; i < n; ++i) {
            uint8_t key = (uint8_t)((0x5AU + (uint8_t)(i * 7U)) & 0xFFU);
            p_start[i] = (uint8_t)(p_start[i] ^ key);
        }
    }
    g_unpack_status = 0x554E504BU; /* 'UNPK' */
}

/* Explicit .init_array pointer so linker emits DT_INIT_ARRAY + DT_INIT_ARRAYSZ in PT_DYNAMIC */
typedef void (*init_fn_t)(void);
__attribute__((section(".init_array"), used))
static init_fn_t g_init_array_entry = &__so_init_unpack;

__attribute__((visibility("default"), used))
uint64_t verify_unpacked_vault(uint64_t challenge) {
    if (g_unpack_status != 0x554E504BU) {
        return 0ULL;
    }
    return compute_vault_token(challenge) ^ (uint64_t)(uint8_t)g_vault_banner[0];
}
