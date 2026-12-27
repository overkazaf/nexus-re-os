#pragma once

#include "types.h"

EXTERN_C_BEGIN

// Initialize 4-KiB fine-grained page tables for low 128 MiB + IA32_EFER.NXE (W^X)
// while keeping 2-MiB huge-page identity map for 128 MiB .. 4 GiB (including VBE LFB).
void paging_ring3_init(void);

// Re-apply 4-KiB page permissions (PTE_USER, PTE_WRITABLE, PTE_NX) across
// [NEXUS_SANDBOX_BASE, NEXUS_SANDBOX_BASE + NEXUS_SANDBOX_SIZE) according to
// g_target segments and current Ring-3 / NX enforcement settings.
void paging_sync_sandbox_perms(void);

// Ring-3 (CPL=3) & Hardware NX (EFER.NXE) sandbox controls
void sandbox_set_ring3_mode(bool enable);
bool sandbox_get_ring3_mode(void);
void sandbox_set_nx_enforce(bool enable);
bool sandbox_get_nx_enforce(void);

// Fine-grained 4-KiB page permission controls for Ring-0 W^X SMC wave tracking & page guards
bool paging_set_sandbox_page_perms(uint64_t vaddr, bool writable, bool executable);
bool paging_get_sandbox_page_perms(uint64_t vaddr, bool *out_writable, bool *out_executable);

EXTERN_C_END

