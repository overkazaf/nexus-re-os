/*
 * NEXUS-RE OS v4.0 OMEGA // Cross-Arch Firmware Target 01
 * Target: AArch64 (ARM64) IoT Secure Vault Authentication Gateway
 * Entry : _start @ 0x04001000 (Freestanding Linux ARM64 EABI: svc #0)
 *
 * Showcase workflows:
 *   - `load samples/arm64_iot_vault.elf`
 *   - `sym` / `pd _start` / `pd verify_iot_key` / `cfg verify_iot_key`
 *   - `deobf` recovers ENC_ARM64_KEY ("ARM64{a64_r1ng0_xemu_ok}" ^ 0x37)
 *   - `xemu wrongkey` (exit 1) vs `xemu ARM64{a64_r1ng0_xemu_ok}` (exit 0)
 *   - `xtrace 32 ARM64{a64_r1ng0_xemu_ok}`
 */

    .arch armv8-a
    .section .text, "ax", %progbits
    .p2align 2

    .global _start
    .global verify_iot_key
    .global print_str
    .global arm64_exit
    .global ENC_ARM64_KEY

    .type _start, %function
_start:
    mov     x29, #0
    ldr     x19, [sp]               /* argc = [sp] */
    adr     x20, STR_EMPTY
    cmp     x19, #2
    b.lt    .Larm64_banner
    ldr     x21, [sp, #16]          /* argv[1] = [sp, #16] */
    cbz     x21, .Larm64_banner
    mov     x20, x21

.Larm64_banner:
    adr     x0, STR_BANNER
    bl      print_str

    mov     x0, x20
    bl      verify_iot_key
    cbz     w0, .Larm64_denied

    adr     x0, STR_UNLOCKED
    bl      print_str
    mov     x0, #0
    bl      arm64_exit

.Larm64_denied:
    adr     x0, STR_DENIED
    bl      print_str
    mov     x0, #1
    bl      arm64_exit
    .size _start, . - _start

    .p2align 2
    .type verify_iot_key, %function
verify_iot_key:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    cbz     x0, .Lverify_fail

    adr     x1, ENC_ARM64_KEY
    mov     x2, #0
    mov     w5, #0x37

.Lverify_loop:
    ldrb    w3, [x1, x2]
    eor     w3, w3, w5
    ldrb    w4, [x0, x2]
    cmp     w4, w3
    b.ne    .Lverify_fail
    cbz     w3, .Lverify_ok
    add     x2, x2, #1
    cmp     x2, #32
    b.lo    .Lverify_loop

.Lverify_fail:
    mov     w0, #0
    ldp     x29, x30, [sp], #16
    ret

.Lverify_ok:
    mov     w0, #1
    ldp     x29, x30, [sp], #16
    ret
    .size verify_iot_key, . - verify_iot_key

    .p2align 2
    .type print_str, %function
print_str:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    cbz     x0, .Lprint_done

    mov     x1, x0
    mov     x2, #0

.Lprint_len:
    ldrb    w3, [x1, x2]
    cbz     w3, .Lprint_write
    add     x2, x2, #1
    b       .Lprint_len

.Lprint_write:
    mov     x0, #1                  /* STDOUT_FILENO */
    mov     x8, #64                 /* __NR_write (AArch64 Linux ABI) */
    svc     #0

.Lprint_done:
    ldp     x29, x30, [sp], #16
    ret
    .size print_str, . - print_str

    .p2align 2
    .type arm64_exit, %function
arm64_exit:
    mov     x8, #93                 /* __NR_exit (AArch64 Linux ABI) */
    svc     #0
1:
    b       1b
    .size arm64_exit, . - arm64_exit

    .section .rodata, "a", %progbits
    .p2align 2

RODATA_GUARD_PRE:
    .byte 0xFF, 0xFF, 0xFF, 0xFF

    /* "ARM64{a64_r1ng0_xemu_ok}" ^ 0x37 + encrypted NUL (0x37) */
    .type ENC_ARM64_KEY, %object
ENC_ARM64_KEY:
    .byte 0x76, 0x65, 0x7A, 0x01, 0x03, 0x4C, 0x56, 0x01
    .byte 0x03, 0x68, 0x45, 0x06, 0x59, 0x50, 0x07, 0x68
    .byte 0x4F, 0x52, 0x5A, 0x42, 0x68, 0x58, 0x5C, 0x4A
    .byte 0x37
    .size ENC_ARM64_KEY, . - ENC_ARM64_KEY

RODATA_GUARD_POST:
    .byte 0xFF, 0xFF, 0xFF, 0xFF

STR_BANNER:
    .asciz "[ARM64-IOT] NEXUS AArch64 Firmware Auth Gateway v4.0\n"
    .byte 0x00

STR_UNLOCKED:
    .asciz "[+] ARM64 VAULT UNLOCKED! Firmware shell active.\n"
    .byte 0x00

STR_DENIED:
    .asciz "[-] ARM64 AUTH DENIED: Key mismatch.\n"
    .byte 0x00

STR_EMPTY:
    .asciz ""
    .byte 0x00
