#pragma once

#include <stdint.h>
#include <stddef.h>
#include <stdarg.h>
#include <stdbool.h>

#define PACKED      __attribute__((packed))
#define ALIGNED(x)  __attribute__((aligned(x)))
#define NORETURN    __attribute__((noreturn))
#define UNUSED      __attribute__((unused))
#define USED        __attribute__((used))
#define SECTION(s)  __attribute__((section(s)))

#ifdef __cplusplus
#define EXTERN_C_BEGIN extern "C" {
#define EXTERN_C_END   }
#define EXTERN_C       extern "C"
#else
#define EXTERN_C_BEGIN
#define EXTERN_C_END
#define EXTERN_C
#endif

// Memory layout constants (all within low 2 GiB so R_X86_64_PC32 / PLT32 relocations work natively!)
#define NEXUS_KERNEL_BASE       0x00100000ULL   //  1 MiB
#define NEXUS_HEAP_BASE         0x01000000ULL   // 16 MiB
#define NEXUS_HEAP_SIZE         0x02000000ULL   // 32 MiB (16..48 MiB)
#define NEXUS_PLUGIN_BASE       0x03000000ULL   // 48 MiB
#define NEXUS_PLUGIN_SIZE       0x01000000ULL   // 16 MiB (48..64 MiB)
#define NEXUS_SANDBOX_BASE         0x04000000ULL   // 64 MiB
#define NEXUS_SANDBOX_SIZE         0x02000000ULL   // 32 MiB primary window (64..96 MiB)
#define NEXUS_SANDBOX_STACK_TOP    0x05FF0000ULL   // Top of target sandbox stack (16-byte aligned)
#define NEXUS_SANDBOX_EXT_BASE     0x06000000ULL   // 96 MiB large-image extension start
#define NEXUS_SANDBOX_EXT_LIMIT    0x0C000000ULL   // 192 MiB (128 MiB total Ring-3 target arena: 64..192 MiB)
#define NEXUS_ENTERPRISE_HEAP_BASE 0x0C000000ULL   // 192 MiB
#define NEXUS_ENTERPRISE_HEAP_SIZE 0x08000000ULL   // 128 MiB Enterprise Scale Index & Unpack Arena (192..320 MiB)

// RGB / ARGB 32-bit Cyberpunk Color Palette
#define COLOR_BG_DARK           0xFF070B12U
#define COLOR_BG_PANEL          0xFF0C121EU
#define COLOR_BG_HEADER         0xFF111B2EU
#define COLOR_BG_HIGHLIGHT      0xFF1A2942U
#define COLOR_BORDER_NEON       0xFF1E4976U
#define COLOR_BORDER_ACTIVE     0xFF00F0FFU
#define COLOR_FG_PRIMARY        0xFFD8E4F0U
#define COLOR_FG_DIM            0xFF637B96U
#define COLOR_NEON_CYAN         0xFF00F0FFU
#define COLOR_NEON_GREEN        0xFF00FF9CU
#define COLOR_NEON_AMBER        0xFFFFB000U
#define COLOR_NEON_MAGENTA      0xFFFF2A85U
#define COLOR_NEON_PURPLE       0xFFB86BFFU
#define COLOR_NEON_RED          0xFFFF3B3BU
#define COLOR_NEON_YELLOW       0xFFFFE64DU
