/*
 * NEXUS-RE OS v4.0 OMEGA // Cross-Arch Firmware Target 02
 * Target: RISC-V 64 (RV64IMAC) OpenSBI / Secure Bootrom Signature Verifier
 * Entry : _start @ 0x04001000 (Freestanding Linux RV64IMAC ABI: ecall)
 *
 * Showcase workflows:
 *   - `load samples/riscv64_boot_auth.elf`
 *   - `sym` / `pd _start` / `pd verify_rv64_pin` / `cfg verify_rv64_pin`
 *   - `deobf` recovers ENC_RV64_PIN ("RISCV{rv64_c0mpr3ss3d_ok}" ^ 0x29)
 *   - `xemu badpin` (exit 1) vs `xemu RISCV{rv64_c0mpr3ss3d_ok}` (exit 0)
 *   - `xtrace 32 RISCV{rv64_c0mpr3ss3d_ok}`
 */

    .option rvc
    .section .text, "ax", @progbits
    .p2align 1

    .global _start
    .global verify_rv64_pin
    .global rv64_puts
    .global ENC_RV64_PIN

    .type _start, @function
_start:
    ld      s0, 0(sp)               /* argc = 0(sp) */
    lla     s1, STR_RV_EMPTY
    li      t0, 2
    blt     s0, t0, .Lrv_banner
    ld      t1, 16(sp)              /* argv[1] = 16(sp) */
    beqz    t1, .Lrv_banner
    mv      s1, t1

.Lrv_banner:
    lla     a0, STR_RV_BANNER
    jal     ra, rv64_puts

    mv      a0, s1
    jal     ra, verify_rv64_pin
    beqz    a0, .Lrv_denied

    lla     a0, STR_RV_VERIFIED
    jal     ra, rv64_puts
    li      a0, 0
    li      a7, 93                  /* __NR_exit (RISC-V Linux ABI) */
    ecall
1:
    j       1b

.Lrv_denied:
    lla     a0, STR_RV_HALTED
    jal     ra, rv64_puts
    li      a0, 1
    li      a7, 93                  /* __NR_exit (RISC-V Linux ABI) */
    ecall
2:
    j       2b
    .size _start, . - _start

    .p2align 1
    .type verify_rv64_pin, @function
verify_rv64_pin:
    addi    sp, sp, -16
    sd      ra, 8(sp)
    sd      s0, 0(sp)
    beqz    a0, .Lpin_mismatch

    lla     t0, ENC_RV64_PIN

.Lpin_loop:
    lbu     t1, 0(t0)
    xori    t1, t1, 0x29
    lbu     t2, 0(a0)
    bne     t2, t1, .Lpin_mismatch
    beqz    t1, .Lpin_match
    addi    t0, t0, 1
    addi    a0, a0, 1
    j       .Lpin_loop

.Lpin_match:
    li      a0, 1
    ld      s0, 0(sp)
    ld      ra, 8(sp)
    addi    sp, sp, 16
    ret

.Lpin_mismatch:
    li      a0, 0
    ld      s0, 0(sp)
    ld      ra, 8(sp)
    addi    sp, sp, 16
    ret
    .size verify_rv64_pin, . - verify_rv64_pin

    .p2align 1
    .type rv64_puts, @function
rv64_puts:
    addi    sp, sp, -16
    sd      ra, 8(sp)
    beqz    a0, .Lputs_done

    mv      a1, a0
    li      a2, 0

.Lputs_len:
    add     t0, a1, a2
    lbu     t1, 0(t0)
    beqz    t1, .Lputs_write
    addi    a2, a2, 1
    j       .Lputs_len

.Lputs_write:
    li      a0, 1                   /* STDOUT_FILENO */
    li      a7, 64                  /* __NR_write (RISC-V Linux ABI) */
    ecall

.Lputs_done:
    ld      ra, 8(sp)
    addi    sp, sp, 16
    ret
    .size rv64_puts, . - rv64_puts

    .section .rodata, "a", @progbits
    .p2align 2

RV_GUARD_PRE:
    .byte 0xFF, 0xFF, 0xFF, 0xFF

    /* "RISCV{rv64_c0mpr3ss3d_ok}" ^ 0x29 + encrypted NUL (0x29) */
    .type ENC_RV64_PIN, @object
ENC_RV64_PIN:
    .byte 0x7B, 0x60, 0x7A, 0x6A, 0x7F, 0x52, 0x5B, 0x5F
    .byte 0x1F, 0x1D, 0x76, 0x4A, 0x19, 0x44, 0x59, 0x5B
    .byte 0x1A, 0x5A, 0x5A, 0x1A, 0x4D, 0x76, 0x46, 0x42
    .byte 0x54, 0x29
    .size ENC_RV64_PIN, . - ENC_RV64_PIN

RV_GUARD_POST:
    .byte 0xFF, 0xFF, 0xFF, 0xFF

STR_RV_BANNER:
    .asciz "[RISCV64] OpenSBI/RV64IMAC Secure Bootrom Verifier\n"
    .byte 0x00

STR_RV_VERIFIED:
    .asciz "[+] RISCV64 BOOTROM VERIFIED! Jumping to payload.\n"
    .byte 0x00

STR_RV_HALTED:
    .asciz "[-] RISCV64 BOOT HALTED: Invalid signature.\n"
    .byte 0x00

STR_RV_EMPTY:
    .asciz ""
    .byte 0x00
