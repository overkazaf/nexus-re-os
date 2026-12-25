#pragma once

#include "types.h"
#include "../sdk/nexus_plugin.h"

EXTERN_C_BEGIN

// ELF e_machine architecture constants
#define NEXUS_EM_X86_64   62U
#define NEXUS_EM_AARCH64  183U
#define NEXUS_EM_RISCV    243U

const char *cross_arch_name(uint16_t e_machine, bool is_pe64);
bool        cross_arch_is_native_x86_64(void);

// ARM64 (AArch64 A64 32-bit fixed-width LE) Disassembler -> populates nexus_insn_t
int cross_disasm_arm64(const uint8_t *buf, size_t avail, uint64_t vaddr, nexus_insn_t *out_insn);

// RISC-V 64 (RV64IMAC: both 16-bit RVC compressed & 32-bit base/mul instructions) Disassembler
int cross_disasm_riscv64(const uint8_t *buf, size_t avail, uint64_t vaddr, nexus_insn_t *out_insn);

EXTERN_C_END
