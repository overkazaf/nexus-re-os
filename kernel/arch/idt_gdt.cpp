#include "arch_x86_64.h"
#include "drivers.h"
#include "klibc.h"
#include "sandbox.h"

namespace {

struct PACKED tss64_t {
    uint32_t reserved0;
    uint64_t rsp0;
    uint64_t rsp1;
    uint64_t rsp2;
    uint64_t reserved1;
    uint64_t ist1;
    uint64_t ist2;
    uint64_t ist3;
    uint64_t ist4;
    uint64_t ist5;
    uint64_t ist6;
    uint64_t ist7;
    uint64_t reserved2;
    uint16_t reserved3;
    uint16_t iopb_offset;
};

struct PACKED gdtr_t {
    uint16_t limit;
    uint64_t base;
};

struct PACKED idt_entry_t {
    uint16_t offset_low;
    uint16_t selector;
    uint8_t  ist;
    uint8_t  type_attr;
    uint16_t offset_mid;
    uint32_t offset_high;
    uint32_t zero;
};

struct PACKED idtr_t {
    uint16_t limit;
    uint64_t base;
};

// Dedicated 32 KiB Ring-0 stacks:
// - g_rsp0_stack: CPL=3 -> CPL=0 transitions with ist=0 (e.g., #DB Vector 1 single-step/watchpoint)
// - g_ist1_stack: ist=1 hardware exceptions & DPL=3 INT3 / INT 0x80 traps
ALIGNED(16) uint8_t     g_rsp0_stack[32768];
ALIGNED(16) uint8_t     g_ist1_stack[32768];
ALIGNED(16) tss64_t     g_tss;
ALIGNED(16) uint64_t    g_gdt[7];   // 0x00 Null, 0x08 KCode, 0x10 KData, 0x18..0x27 TSS64, 0x28 UData, 0x30 UCode
ALIGNED(16) idt_entry_t g_idt[256];

gdtr_t g_gdtr;
idtr_t g_idtr;

const char *const kExceptionNames[32] = {
    "#DE Divide-by-Zero",
    "#DB Debug Trap",
    "NMI Non-Maskable Interrupt",
    "#BP Breakpoint (INT3)",
    "#OF Overflow",
    "#BR Bound Range Exceeded",
    "#UD Invalid Opcode",
    "#NM Device Not Available",
    "#DF Double Fault",
    "Coprocessor Segment Overrun",
    "#TS Invalid TSS",
    "#NP Segment Not Present",
    "#SS Stack-Segment Fault",
    "#GP General Protection Fault",
    "#PF Page Fault",
    "Reserved (15)",
    "#MF x87 Floating-Point",
    "#AC Alignment Check",
    "#MC Machine Check",
    "#XM SIMD Floating-Point",
    "#VE Virtualization Exception",
    "#CP Control Protection",
    "Reserved (22)",
    "Reserved (23)",
    "Reserved (24)",
    "Reserved (25)",
    "Reserved (26)",
    "Reserved (27)",
    "#HV Hypervisor Injection",
    "#VC VMM Communication",
    "#SX Security Exception",
    "Reserved (31)"
};

void idt_set_gate(int vec, uint64_t handler, uint8_t ist, uint8_t type_attr) {
    g_idt[vec].offset_low  = (uint16_t)(handler & 0xFFFFULL);
    g_idt[vec].selector    = 0x08;
    g_idt[vec].ist         = ist & 0x07U;
    g_idt[vec].type_attr   = type_attr;
    g_idt[vec].offset_mid  = (uint16_t)((handler >> 16) & 0xFFFFULL);
    g_idt[vec].offset_high = (uint32_t)((handler >> 32) & 0xFFFFFFFFULL);
    g_idt[vec].zero        = 0;
}

void pic_remap_and_mask_all() {
    // Remap 8259 Master PIC -> 0x20..0x27, Slave PIC -> 0x28..0x2F
    outb(0x20, 0x11);
    io_wait();
    outb(0xA0, 0x11);
    io_wait();

    outb(0x21, 0x20);
    io_wait();
    outb(0xA1, 0x28);
    io_wait();

    outb(0x21, 0x04);
    io_wait();
    outb(0xA1, 0x02);
    io_wait();

    outb(0x21, 0x01);
    io_wait();
    outb(0xA1, 0x01);
    io_wait();

    // Mask all IRQ lines (input subsystem uses lock-free PS/2 + UART polling)
    outb(0x21, 0xFF);
    outb(0xA1, 0xFF);
}

} // namespace

extern "C" {
extern const uint64_t isr_stub_table[48];
extern const uint64_t isr_stub_128_ptr;
void gdt_tss_load(const void *gdtr_ptr, uint16_t tss_selector);
}

extern "C" void arch_gdt_idt_init(void) {
    kmemset(&g_tss, 0, sizeof(g_tss));
    const uint64_t rsp0_top = (uint64_t)(g_rsp0_stack + sizeof(g_rsp0_stack));
    const uint64_t ist1_top = (uint64_t)(g_ist1_stack + sizeof(g_ist1_stack));
    g_tss.rsp0        = rsp0_top;
    g_tss.ist1        = ist1_top;
    g_tss.iopb_offset = (uint16_t)sizeof(tss64_t);

    // Build final 7-entry 64-bit GDT:
    // [0] 0x00: Null
    // [1] 0x08: Kernel Code64 (DPL=0)
    // [2] 0x10: Kernel Data64 (DPL=0)
    // [3..4] 0x18: 16-byte 64-bit TSS descriptor
    // [5] 0x28 (GDT_USER_DS = 0x2B): User Data64 (DPL=3)
    // [6] 0x30 (GDT_USER_CS = 0x33): User Code64 (DPL=3)
    g_gdt[0] = 0x0000000000000000ULL;
    g_gdt[1] = 0x00AF9A000000FFFFULL;
    g_gdt[2] = 0x00CF92000000FFFFULL;

    const uint64_t tss_base  = (uint64_t)&g_tss;
    const uint64_t tss_limit = sizeof(tss64_t) - 1;

    uint64_t tss_low = 0;
    tss_low |= (tss_limit & 0xFFFFULL);
    tss_low |= ((tss_base & 0xFFFFULL) << 16);
    tss_low |= (((tss_base >> 16) & 0xFFULL) << 32);
    tss_low |= (0x89ULL << 40); // Present, DPL=0, Available 64-bit TSS (0x9)
    tss_low |= (((tss_limit >> 16) & 0x0FULL) << 48);
    tss_low |= (((tss_base >> 24) & 0xFFULL) << 56);

    const uint64_t tss_high = (tss_base >> 32) & 0xFFFFFFFFULL;

    g_gdt[3] = tss_low;
    g_gdt[4] = tss_high;
    g_gdt[5] = 0x00CFF2000000FFFFULL; // 0x28 | RPL 3 = 0x2B (User Data64, DPL=3)
    g_gdt[6] = 0x00AFFA000000FFFFULL; // 0x30 | RPL 3 = 0x33 (User Code64, DPL=3)

    g_gdtr.limit = (uint16_t)(sizeof(g_gdt) - 1);
    g_gdtr.base  = (uint64_t)&g_gdt[0];
    gdt_tss_load(&g_gdtr, GDT_TSS_SEL);

    // Build 256-entry 64-bit IDT (DPL=3 on INT 3 Vector 3 and INT 0x80 Vector 128; ist=0 on #DB Vector 1)
    kmemset(g_idt, 0, sizeof(g_idt));
    for (int i = 0; i < 32; ++i) {
        const uint8_t attr = (i == 3) ? 0xEEU : 0x8EU;
        const uint8_t ist  = (i == 1) ? 0U : 1U;
        idt_set_gate(i, isr_stub_table[i], ist, attr);
    }
    for (int i = 32; i < 48; ++i) {
        idt_set_gate(i, isr_stub_table[i], 0, 0x8EU);
    }
    idt_set_gate(0x80, isr_stub_128_ptr, 1, 0xEEU);

    pic_remap_and_mask_all();

    g_idtr.limit = (uint16_t)(sizeof(g_idt) - 1);
    g_idtr.base  = (uint64_t)&g_idt[0];
    __asm__ volatile("lidt (%0)" : : "r"(&g_idtr) : "memory");
}

extern "C" void isr_common_handler(cpu_context_t *ctx) {
    // If QEMU TCG delivers a queued TF #DB on the first instruction of a Ring-0 ISR stub,
    // return cleanly without clobbering DR6 or the outer target exception frame.
    if (ctx->int_no == 1 && (ctx->cs & 3ULL) == 0 && ctx->rip < 0x01000000ULL) {
        ctx->rflags = (ctx->rflags & ~RFLAGS_TF) | RFLAGS_RF;
        return;
    }

    if (g_sandbox.in_target_context) {
        if (sandbox_handle_exception(ctx)) {
            return;
        }
    }

    if (ctx->int_no >= 32 && ctx->int_no < 48) {
        if (ctx->int_no >= 40) {
            outb(0xA0, 0x20);
        }
        outb(0x20, 0x20);
        return;
    }

    // Defensive recovery if a stray #DB ever fires outside sandbox context
    if (ctx->int_no == 1) {
        hw_debug_write_dr6(0);
        ctx->rflags = (ctx->rflags & ~RFLAGS_TF) | RFLAGS_RF;
        return;
    }

    // Fatal Ring-0 kernel exception dump directly to COM1
    char buf[512];
    const char *vec_name = (ctx->int_no < 32) ? kExceptionNames[ctx->int_no] : "Unhandled Vector";
    const uint64_t cr2 = read_cr2();

    ksnprintf(buf, sizeof(buf),
              "\r\n\x1b[91m====================================================================\r\n"
              "[NEXUS RING-0 KERNEL PANIC] Vector %llu (%s)\r\n"
              "ERR=0x%016llx  CR2=0x%016llx\r\n"
              "RIP=0x%016llx  CS =0x%04llx  RFLAGS=0x%016llx\r\n"
              "RSP=0x%016llx  SS =0x%04llx\r\n",
              (unsigned long long)ctx->int_no, vec_name,
              (unsigned long long)ctx->err_code, (unsigned long long)cr2,
              (unsigned long long)ctx->rip, (unsigned long long)ctx->cs,
              (unsigned long long)ctx->rflags,
              (unsigned long long)ctx->rsp, (unsigned long long)ctx->ss);
    serial_puts(SERIAL_COM1, buf);

    ksnprintf(buf, sizeof(buf),
              "RAX=0x%016llx  RBX=0x%016llx  RCX=0x%016llx\r\n"
              "RDX=0x%016llx  RSI=0x%016llx  RDI=0x%016llx\r\n"
              "RBP=0x%016llx  R8 =0x%016llx  R9 =0x%016llx\r\n"
              "R10=0x%016llx  R11=0x%016llx  R12=0x%016llx\r\n"
              "R13=0x%016llx  R14=0x%016llx  R15=0x%016llx\r\n"
              "====================================================================\x1b[0m\r\n",
              (unsigned long long)ctx->rax, (unsigned long long)ctx->rbx, (unsigned long long)ctx->rcx,
              (unsigned long long)ctx->rdx, (unsigned long long)ctx->rsi, (unsigned long long)ctx->rdi,
              (unsigned long long)ctx->rbp, (unsigned long long)ctx->r8,  (unsigned long long)ctx->r9,
              (unsigned long long)ctx->r10, (unsigned long long)ctx->r11, (unsigned long long)ctx->r12,
              (unsigned long long)ctx->r13, (unsigned long long)ctx->r14, (unsigned long long)ctx->r15);
    serial_puts(SERIAL_COM1, buf);

    for (;;) {
        __asm__ volatile("cli; hlt");
    }
}

extern "C" void arch_enable_interrupts(void) {
    __asm__ volatile("sti");
}

extern "C" void arch_disable_interrupts(void) {
    __asm__ volatile("cli");
}

extern "C" void arch_qemu_shutdown(void) {
    arch_disable_interrupts();
    outw(0x604, 0x2000);
    outw(0xB004, 0x2000);
    outb(0xF4, 0x00);
    for (;;) {
        __asm__ volatile("hlt");
    }
}
