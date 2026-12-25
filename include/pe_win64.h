#pragma once

#include "types.h"
#include "arch_x86_64.h"

EXTERN_C_BEGIN

// Dedicated 4-KiB R-X User-Mode Thunk Page for synthesized Win64 IAT stubs:
// Each 16-byte stub executes: mov eax, (0x80000000 | idx); int 0x80; ret
#define NEXUS_WINAPI_THUNK_BASE   0x05F00000ULL
#define NEXUS_WINAPI_TEB_PEB_PAGE 0x05F01000ULL
#define NEXUS_WINAPI_SYSCALL_TAG  0x80000000ULL

bool pe64_detect_magic(const uint8_t *data, size_t size);
bool pe64_load_image(const char *filepath, const uint8_t *raw_bytes, size_t raw_size);
bool pe64_vaddr_to_file_offset(uint64_t vaddr, size_t *out_offset);

// Called from Ring-0 INT 0x80 handler when (ctx->rax & 0x80000000ULL) != 0.
// Emulates Microsoft x64 ABI (RCX, RDX, R8, R9 + shadow space) Win32 API calls!
// Returns true if execution should unwind/exit (e.g. ExitProcess), false to continue target!
bool pe64_emulate_winapi(cpu_context_t *ctx, uint32_t winapi_index);

EXTERN_C_END
