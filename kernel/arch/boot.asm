; ==============================================================================
; NEXUS-RE OS // Ring-0 Multiboot2 Entry, 4-GiB Identity Paging, ISR & Sandbox
; ==============================================================================

MB2_MAGIC       equ 0xE85250D6
MB2_ARCH        equ 0
MB2_HEADER_LEN  equ (mb2_header_end - mb2_header_start)
MB2_CHECKSUM    equ (-(MB2_MAGIC + MB2_ARCH + MB2_HEADER_LEN)) & 0xFFFFFFFF

extern __bss_start
extern __bss_end
extern kmain
extern isr_common_handler
extern g_sandbox_host_rsp

; ------------------------------------------------------------------------------
; Multiboot2 Header (must reside within first 32 KiB, 8-byte aligned)
; ------------------------------------------------------------------------------
section .multiboot align=8
mb2_header_start:
    dd MB2_MAGIC
    dd MB2_ARCH
    dd MB2_HEADER_LEN
    dd MB2_CHECKSUM

    ; Tag 5: Framebuffer request (1280x800x32, flags=1 OPTIONAL for headless QEMU)
    align 8
    dw 5                ; type  = MULTIBOOT_HEADER_TAG_FRAMEBUFFER
    dw 1                ; flags = MULTIBOOT_HEADER_TAG_OPTIONAL
    dd 20               ; size  = 20 bytes
    dd 1280             ; width
    dd 800              ; height
    dd 32               ; depth (bpp)
    dd 0                ; pad to 8-byte boundary for next tag

    ; Tag 6: Module page alignment
    align 8
    dw 6                ; type  = MULTIBOOT_HEADER_TAG_MODULE_ALIGN
    dw 0                ; flags = 0
    dd 8                ; size  = 8

    ; Tag 0: Terminator
    align 8
    dw 0                ; type  = MULTIBOOT_HEADER_TAG_END
    dw 0                ; flags = 0
    dd 8                ; size  = 8
mb2_header_end:

; ------------------------------------------------------------------------------
; Temporary Bootstrap 64-bit GDT
; ------------------------------------------------------------------------------
section .rodata align=16
boot_gdt64:
    dq 0x0000000000000000       ; 0x00: Null
    dq 0x00AF9A000000FFFF       ; 0x08: 64-bit Ring-0 Code
    dq 0x00CF92000000FFFF       ; 0x10: 64-bit Ring-0 Data
boot_gdt64_end:

boot_gdt64_ptr:
    dw boot_gdt64_end - boot_gdt64 - 1
    dq boot_gdt64

; ------------------------------------------------------------------------------
; 32-bit Protected Mode Entry from GRUB2 / Multiboot2 Bootloader
; ------------------------------------------------------------------------------
section .text
bits 32
global _start
_start:
    cli
    cld

    ; Preserve Multiboot2 magic (EAX) and info physical address (EBX)
    ; in EDX and EBX while zeroing .bss before building page tables
    mov edx, eax

    mov edi, __bss_start
    mov ecx, __bss_end
    sub ecx, edi
    xor eax, eax
    mov esi, ecx
    shr ecx, 2
    rep stosd
    mov ecx, esi
    and ecx, 3
    rep stosb

    ; Set up 32-bit bootstrap stack and persist MB2 boot parameters
    mov esp, kernel_stack_top
    mov [saved_mb2_magic], edx
    mov [saved_mb2_addr], ebx

    ; Build 4-level identity page tables mapping 0x00000000..0xFFFFFFFF (4 GiB)
    ; using 4 PDPT entries -> 4 PD tables x 512 x 2 MiB huge pages (RWX, 0x83)
    mov eax, boot_pdpt
    or eax, 0x03                ; Present | Writable
    mov [boot_pml4], eax
    mov dword [boot_pml4 + 4], 0

    mov eax, boot_pd
    or eax, 0x03                ; Present | Writable
    mov edi, boot_pdpt
    mov ecx, 4
.fill_pdpt:
    mov [edi], eax
    mov dword [edi + 4], 0
    add eax, 4096
    add edi, 8
    dec ecx
    jnz .fill_pdpt

    mov edi, boot_pd
    mov eax, 0x00000083         ; Present | Writable | PS (2 MiB Huge Page)
    mov ecx, 2048               ; 2048 * 2 MiB = 4 GiB
.fill_pd:
    mov [edi], eax
    mov dword [edi + 4], 0
    add eax, 0x00200000
    add edi, 8
    dec ecx
    jnz .fill_pd

    ; Load PML4 into CR3
    mov eax, boot_pml4
    mov cr3, eax

    ; Enable PAE (CR4.PAE = bit 5)
    mov eax, cr4
    or eax, (1 << 5)
    mov cr4, eax

    ; Enable Long Mode in IA32_EFER MSR (0xC0000080, LME = bit 8)
    mov ecx, 0xC0000080
    rdmsr
    or eax, (1 << 8)
    wrmsr

    ; Enable Paging (CR0.PG = bit 31, CR0.PE = bit 0)
    mov eax, cr0
    or eax, (1 << 31) | (1 << 0)
    mov cr0, eax

    ; Load temporary 64-bit GDT and far-jump to 64-bit Long Mode
    lgdt [boot_gdt64_ptr]
    jmp 0x08:long_mode_entry

; ------------------------------------------------------------------------------
; 64-bit Long Mode Kernel Entry & Architecture Helpers
; ------------------------------------------------------------------------------
bits 64
long_mode_entry:
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov fs, ax
    mov gs, ax
    mov ss, ax

    mov rsp, kernel_stack_top
    and rsp, -16
    xor rbp, rbp

    call arch_enable_fpu_sse

    mov edi, dword [rel saved_mb2_magic]
    mov esi, dword [rel saved_mb2_addr]     ; zero-extends 32-bit phys addr to 64-bit RSI
    call kmain

.halt_loop:
    cli
    hlt
    jmp .halt_loop

; void arch_enable_fpu_sse(void)
; Configure CR0 (clear EM/TS, set MP), CR4 (set OSFXSR/OSXMMEXCPT), and initialize x87 FPU
global arch_enable_fpu_sse
arch_enable_fpu_sse:
    mov rax, cr0
    and rax, ~((1 << 2) | (1 << 3))
    or  rax, (1 << 1)
    mov cr0, rax
    mov rax, cr4
    or  rax, (1 << 9) | (1 << 10)
    mov cr4, rax
    fninit
    ret

; void arch_fxsave64(void *buf_512_aligned16)
global arch_fxsave64
arch_fxsave64:
    fxsave64 [rdi]
    ret

; void arch_fxrstor64(const void *buf_512_aligned16)
global arch_fxrstor64
arch_fxrstor64:
    fxrstor64 [rdi]
    ret

; void gdt_tss_load(const void *gdtr_ptr, uint16_t tss_selector)
global gdt_tss_load
gdt_tss_load:
    lgdt [rdi]
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov fs, ax
    mov gs, ax
    mov ss, ax
    push qword 0x08
    lea rax, [rel .reload_cs]
    push rax
    retfq
.reload_cs:
    ltr si
    ret

; ------------------------------------------------------------------------------
; 64-bit ISR Common Frame Builder & Stubs (matches cpu_context_t byte-for-byte)
; ------------------------------------------------------------------------------
isr_common_stub:
    push rax
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    push rbp
    push r8
    push r9
    push r10
    push r11
    push r12
    push r13
    push r14
    push r15

    cld
    mov rdi, rsp
    mov rbp, rsp
    and rsp, -16
    call isr_common_handler
    mov rsp, rbp

    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rbp
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    pop rax
    add rsp, 16                 ; pop int_no + err_code
    iretq

%macro ISR_NOERR 1
global isr_stub_%1
isr_stub_%1:
    push qword 0
    push qword %1
    jmp isr_common_stub
%endmacro

%macro ISR_ERR 1
global isr_stub_%1
isr_stub_%1:
    push qword %1
    jmp isr_common_stub
%endmacro

; CPU Exception Vectors 0..31 (error codes pushed ONLY for 8,10,11,12,13,14,17,21,29,30)
ISR_NOERR 0
ISR_NOERR 1
ISR_NOERR 2
ISR_NOERR 3
ISR_NOERR 4
ISR_NOERR 5
ISR_NOERR 6
ISR_NOERR 7
ISR_ERR   8
ISR_NOERR 9
ISR_ERR   10
ISR_ERR   11
ISR_ERR   12
ISR_ERR   13
ISR_ERR   14
ISR_NOERR 15
ISR_NOERR 16
ISR_ERR   17
ISR_NOERR 18
ISR_NOERR 19
ISR_NOERR 20
ISR_ERR   21
ISR_NOERR 22
ISR_NOERR 23
ISR_NOERR 24
ISR_NOERR 25
ISR_NOERR 26
ISR_NOERR 27
ISR_NOERR 28
ISR_ERR   29
ISR_ERR   30
ISR_NOERR 31

; PIC IRQ Vectors 32..47
ISR_NOERR 32
ISR_NOERR 33
ISR_NOERR 34
ISR_NOERR 35
ISR_NOERR 36
ISR_NOERR 37
ISR_NOERR 38
ISR_NOERR 39
ISR_NOERR 40
ISR_NOERR 41
ISR_NOERR 42
ISR_NOERR 43
ISR_NOERR 44
ISR_NOERR 45
ISR_NOERR 46
ISR_NOERR 47

; Target Linux Syscall Trap Vector 0x80 (128)
ISR_NOERR 128

; ------------------------------------------------------------------------------
; Hardware Sandbox Context Switch Trampolines
; ------------------------------------------------------------------------------
; void sandbox_enter_context(const cpu_context_t *ctx)
global sandbox_enter_context
sandbox_enter_context:
    cli
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov [rel g_sandbox_host_rsp], rsp

    ; Synchronize DS/ES with target ring selector (0x2B for CPL=3, 0x10 for CPL=0)
    mov ax, [rdi + 168]
    mov ds, ax
    mov es, ax

    ; Build 64-bit iretq frame from *rdi (cpu_context_t offsets 136..168)
    push qword [rdi + 168]      ; ss
    push qword [rdi + 160]      ; rsp
    push qword [rdi + 152]      ; rflags
    push qword [rdi + 144]      ; cs
    push qword [rdi + 136]      ; rip

    ; Load full target GPR state (cpu_context_t offsets 0..112)
    mov r15, [rdi + 0]
    mov r14, [rdi + 8]
    mov r13, [rdi + 16]
    mov r12, [rdi + 24]
    mov r11, [rdi + 32]
    mov r10, [rdi + 40]
    mov r9,  [rdi + 48]
    mov r8,  [rdi + 56]
    mov rbp, [rdi + 64]
    mov rsi, [rdi + 80]
    mov rdx, [rdi + 88]
    mov rcx, [rdi + 96]
    mov rbx, [rdi + 104]
    mov rax, [rdi + 112]
    mov rdi, [rdi + 72]         ; load target RDI last

    iretq

; Unwind landing pad redirected via iretq from sandbox_handle_exception
global sandbox_exit_trampoline
sandbox_exit_trampoline:
    cli
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov rsp, [rel g_sandbox_host_rsp]
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

; ------------------------------------------------------------------------------
; Exported ISR Stub Pointer Table
; ------------------------------------------------------------------------------
section .rodata align=8
global isr_stub_table
isr_stub_table:
%assign i 0
%rep 48
    dq isr_stub_%+i
%assign i i+1
%endrep

global isr_stub_128_ptr
isr_stub_128_ptr:
    dq isr_stub_128

; ------------------------------------------------------------------------------
; Bootstrap Page Tables, Saved MB2 Params & 64 KiB Kernel Stack (.bss)
; ------------------------------------------------------------------------------
section .bss align=4096
boot_pml4:
    resb 4096
boot_pdpt:
    resb 4096
boot_pd:
    resb 4096 * 4

alignb 16
kernel_stack_bottom:
    resb 65536
kernel_stack_top:

alignb 8
saved_mb2_magic:
    resd 1
saved_mb2_addr:
    resd 1
