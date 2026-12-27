#pragma once

#include "types.h"
#include "arch_x86_64.h"

EXTERN_C_BEGIN

// ============================================================================
// NEXUS-RE OS v9.0 HYPERION // Live-Dump-to-NEXUS Zero-Injection Snapshot Bridge
// Supports both NXMD v1 ("NXMD" 0x444D584E) & standard Linux ELF64 ET_CORE dumps.
// ============================================================================

#define NXMD_MAGIC            0x444D584EU // "NXMD" little-endian
#define NXMD_VERSION          1U
#define NXMD_MAX_REGIONS      16
#define NXMD_MAX_SYMBOLS      64

#define NXMD_PROT_EXEC        0x1U
#define NXMD_PROT_WRITE       0x2U
#define NXMD_PROT_READ        0x4U

#define NXMD_REGION_CODE      1U
#define NXMD_REGION_RODATA    2U
#define NXMD_REGION_DATA      3U
#define NXMD_REGION_HEAP      4U
#define NXMD_REGION_STACK     5U
#define NXMD_REGION_TLS       6U

typedef struct PACKED {
    uint64_t rax, rbx, rcx, rdx;
    uint64_t rsi, rdi, rbp, rsp;
    uint64_t r8,  r9,  r10, r11;
    uint64_t r12, r13, r14, r15;
    uint64_t rip;
    uint64_t rflags;
    uint64_t fs_base;
    uint64_t gs_base;
} nxmd_regs_t;

typedef struct PACKED {
    uint64_t vaddr;
    uint64_t memsz;
    uint32_t data_offset;
    uint32_t filesz;
    uint16_t prot_flags;   // NXMD_PROT_READ | NXMD_PROT_WRITE | NXMD_PROT_EXEC
    uint16_t region_kind;  // NXMD_REGION_CODE .. NXMD_REGION_TLS
    uint32_t crc32;
    char     name[32];     // e.g. ".text", "[heap:SessionVault]", "[stack]"
} nxmd_region_t;

typedef struct PACKED {
    uint64_t vaddr;
    uint64_t size;
    uint8_t  type;         // STT_FUNC = 2, STT_OBJECT = 1
    uint8_t  bind;         // STB_GLOBAL = 1, STB_LOCAL = 0
    uint16_t reserved;
    char     name[44];
} nxmd_symbol_t;

typedef struct PACKED {
    uint32_t    magic;          // NXMD_MAGIC (0x444D584E)
    uint16_t    version;        // NXMD_VERSION (1)
    uint16_t    elf_machine;    // 62 = x86_64, 183 = ARM64, 243 = RV64, 0x8664 = Win64
    uint32_t    flags;          // bit 0: is_pe64, bit 1: has_heap_ctx, bit 2: from_et_core
    uint32_t    pid;            // Original live process PID
    uint16_t    region_count;
    uint16_t    symbol_count;
    uint32_t    regions_offset;
    uint32_t    symbols_offset;
    uint32_t    total_bytes;
    uint32_t    payload_crc32;  // CRC32 over everything after this 256-byte/packed header
    uint64_t    entry_vaddr;    // Primary target function or captured RIP
    uint64_t    heap_ctx_vaddr; // Highlighted live heap context pointer (0 if none)
    char        proc_name[48];  // e.g. "com.enterprise.vaultd (live-pid-4821)"
    nxmd_regs_t regs;
} nxmd_header_t;

typedef struct {
    bool        active;
    bool        from_et_core;
    char        source_path[96];
    char        proc_name[48];
    uint32_t    pid;
    uint16_t    elf_machine;
    uint16_t    region_count;
    uint16_t    symbol_count;
    uint64_t    captured_rip;
    uint64_t    captured_rsp;
    uint64_t    heap_ctx_vaddr;
    uint64_t    total_mapped_bytes;
    nxmd_regs_t captured_regs;
    nxmd_region_t regions[NXMD_MAX_REGIONS];
} minidump_status_t;

void                     minidump_init(void);
bool                     minidump_is_dump_buffer(const uint8_t *data, size_t size);
bool                     minidump_load_file(const char *tarfs_or_disk_path);
bool                     minidump_restore_regs(void);
bool                     minidump_capture_current(const char *out_path);
void                     minidump_print_status(void);
const minidump_status_t *minidump_get_status(void);
int                      minidump_cli_dispatch(int argc, char **argv);

EXTERN_C_END
