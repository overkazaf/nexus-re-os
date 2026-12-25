#pragma once

#include "types.h"

EXTERN_C_BEGIN

// Full saved CPU context pushed by 64-bit ISR stubs
typedef struct PACKED {
    uint64_t r15, r14, r13, r12, r11, r10, r9, r8;
    uint64_t rbp, rdi, rsi, rdx, rcx, rbx, rax;
    uint64_t int_no;
    uint64_t err_code;
    uint64_t rip;
    uint64_t cs;
    uint64_t rflags;
    uint64_t rsp;
    uint64_t ss;
} cpu_context_t;

// RFLAGS bit masks
#define RFLAGS_CF   (1ULL << 0)
#define RFLAGS_PF   (1ULL << 2)
#define RFLAGS_AF   (1ULL << 4)
#define RFLAGS_ZF   (1ULL << 6)
#define RFLAGS_SF   (1ULL << 7)
#define RFLAGS_TF   (1ULL << 8)   // Hardware Trap Flag (Single-Step!)
#define RFLAGS_IF   (1ULL << 9)
#define RFLAGS_DF   (1ULL << 10)
#define RFLAGS_OF   (1ULL << 11)
#define RFLAGS_RF   (1ULL << 16)  // Resume Flag (prevents infinite #DB loop on HW exec BP!)

// 64-bit GDT Segment Selectors (Ring-0 & Ring-3 CPL=3)
#define GDT_KERNEL_CS   0x08U
#define GDT_KERNEL_DS   0x10U
#define GDT_TSS_SEL     0x18U     // 16-byte TSS descriptor occupies 0x18..0x27
#define GDT_USER_DS     0x2BU     // 0x28 | RPL 3
#define GDT_USER_CS     0x33U     // 0x30 | RPL 3

// Hardware Watchpoint / Breakpoint condition types (x86_64 DR7)
typedef enum {
    HW_BP_EXEC       = 0,  // 00b: Break on instruction execution
    HW_BP_WRITE      = 1,  // 01b: Break on data write only
    HW_BP_IO         = 2,  // 10b: I/O read/write
    HW_BP_READWRITE  = 3   // 11b: Break on data read or write
} hw_bp_type_t;

typedef enum {
    HW_BP_LEN_1 = 0,
    HW_BP_LEN_2 = 1,
    HW_BP_LEN_8 = 2,
    HW_BP_LEN_4 = 3
} hw_bp_len_t;

// Inline Port I/O helpers
static inline void outb(uint16_t port, uint8_t val) {
    __asm__ volatile("outb %0, %1" : : "a"(val), "Nd"(port));
}
static inline uint8_t inb(uint16_t port) {
    uint8_t ret;
    __asm__ volatile("inb %1, %0" : "=a"(ret) : "Nd"(port));
    return ret;
}
static inline void outw(uint16_t port, uint16_t val) {
    __asm__ volatile("outw %0, %1" : : "a"(val), "Nd"(port));
}
static inline uint16_t inw(uint16_t port) {
    uint16_t ret;
    __asm__ volatile("inw %1, %0" : "=a"(ret) : "Nd"(port));
    return ret;
}
static inline void outl(uint16_t port, uint32_t val) {
    __asm__ volatile("outl %0, %1" : : "a"(val), "Nd"(port));
}
static inline uint32_t inl(uint16_t port) {
    uint32_t ret;
    __asm__ volatile("inl %1, %0" : "=a"(ret) : "Nd"(port));
    return ret;
}
static inline void io_wait(void) {
    outb(0x80, 0);
}

static inline uint64_t read_cr2(void) {
    uint64_t val;
    __asm__ volatile("mov %%cr2, %0" : "=r"(val));
    return val;
}
static inline uint64_t read_rdtsc(void) {
    uint32_t lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
}

// Architecture initialization
void arch_gdt_idt_init(void);
void arch_enable_interrupts(void);
void arch_disable_interrupts(void);
void arch_qemu_shutdown(void);

// Hardware Debug Register API (DR0-DR7)
bool     hw_debug_set_slot(int slot, uint64_t addr, hw_bp_type_t type, hw_bp_len_t len);
void     hw_debug_clear_slot(int slot);
void     hw_debug_clear_all(void);
uint64_t hw_debug_get_addr(int slot);
bool     hw_debug_is_enabled(int slot);
uint64_t hw_debug_read_dr6(void);
void     hw_debug_write_dr6(uint64_t val);
uint64_t hw_debug_read_dr7(void);

EXTERN_C_END
