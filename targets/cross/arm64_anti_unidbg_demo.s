/*
 * NEXUS-RE OS v10.0 APEX // Clean-Room ARM64 Anti-Unidbg Android JNI Shared Object
 * =================================================================================
 * Target: `samples/arm64_anti_unidbg_demo.so` (SONAME: `libnexus_anti_unidbg.so`)
 * Built via:
 *   aarch64-linux-gnu-as arm64_anti_unidbg_demo.s -o arm64_anti_unidbg_demo.o
 *   aarch64-linux-gnu-ld -shared -nostdlib -z max-page-size=0x1000 \
 *       -soname libnexus_anti_unidbg.so --unresolved-symbols=ignore-all \
 *       arm64_anti_unidbg_demo.o -o arm64_anti_unidbg_demo.so
 *
 * Implements the 4 Real-World Anti-Unidbg Defenses inside unexported native target
 * `fn_apex_anti_unidbg_signer(JNIEnv *env, jobject thiz, jstring payload, jint auth_factor)`
 * registered dynamically via `JNI_OnLoad` -> `RegisterNatives` on:
 *   `com/nexus/security/ApexShield::signWithGuard(Ljava/lang/String;I)Ljava/lang/String;`
 *
 *   1) Defense 1 (Bionic TPIDR_EL0 Canary/TID + CNTVCT_EL0 Anti-Timing Loop):
 *      - Reads `mrs x9, tpidr_el0`, verifies non-zero stack canary @ `[x9, #0x28]`
 *        and Bionic TLS TID @ `[x9, #0x08]`.
 *      - Measures `mrs cntvct_el0` across a 64-iteration spin loop and enforces
 *        `1 <= (t1 - t0) <= 64` (defeats frozen 0-delta & slow host-clock emulators).
 *   2) Defense 2 (Raw Inline `SVC #0` Anti-Root + 3-Way ProcFS Cross-Check, ZERO libc):
 *      - Probes `"/sbin/su"` via raw `SVC #0` `openat` (`#56`) -> must return `-ENOENT`.
 *      - Verifies raw `SVC #0` `getpid` (`#172`) matches Bionic `TPIDR_EL0[+0x08]`.
 *      - Reads `"/proc/self/status"` via raw `SVC #0` (`#56/#63/#57`), requires `"TracerPid:\t0"`.
 *      - Reads `"/proc/self/maps"` via raw `SVC #0`, requires live base `"04000000-"` & no `"frida"`.
 *      - Queries `ActivityThread.currentPackageName()` via JNIEnv* (`"com.nexus.apex"`),
 *        then reads `"/proc/self/cmdline"` via raw `SVC #0` and requires `streq(jni_pkg, cmdline)`.
 *   3) Defense 3 (ARM64 Runtime Self-Modifying Code `SMC` + `SVC #0 mprotect` + `IC IVAU`):
 *      - Calls raw `SVC #0` `mprotect` (`#226`, `PROT_READ|PROT_WRITE|PROT_EXEC`) on `.data`,
 *        XOR-decrypts 4 ARM64 instructions (`eor x0, x0, x1; ror x0, x0, #13; add x0, x0, x1; ret`)
 *        into `g_smc_code_buf`, executes `dc cvau` + `ic ivau, x9` (`0xD50B7529`) + `isb`.
 *   4) Defense 4 (Silent Honeypot Decoy Branch vs. Coupled 32-bit Algebraic Guard on `w3`):
 *      - Evaluates `((w3 ^ 0x13572468) * 0x045d9f3b) == 0x8b803610` (true iff `w3 == 0x41504558` `"APEX"`).
 *      - On mismatch (e.g. naive Unidbg `w3 = 0`): silently returns `"HONEYPOT-FAKE-0000DEAD"`.
 *      - On match (unlocked by `jnisolve`): mixes payload + `auth_factor` through the
 *        SMC-decrypted `.data` routine via `blr` and returns `"NXAPEX-REAL-<16-HEX>"`!
 */

    .arch armv8-a
    .section .text, "ax", %progbits
    .p2align 2

    .global JNI_OnLoad

/* --------------------------------------------------------------------------
 * Helper: local_streq(const char *a [x0], const char *b [x1]) -> w0 (1=eq, 0=neq)
 * Preserves byte-by-byte `ldrb` + `cmp` structure for single-pass UC-SMT solving.
 * -------------------------------------------------------------------------- */
    .type local_streq, %function
local_streq:
    cbz     x0, .Lstreq_no
    cbz     x1, .Lstreq_no
    mov     x2, #0
.Lstreq_loop:
    ldrb    w3, [x0, x2]
    ldrb    w4, [x1, x2]
    cmp     w3, w4
    b.ne    .Lstreq_no
    cbz     w3, .Lstreq_yes
    add     x2, x2, #1
    cmp     x2, #96
    b.lo    .Lstreq_loop
.Lstreq_yes:
    mov     w0, #1
    ret
.Lstreq_no:
    mov     w0, #0
    ret
    .size local_streq, . - local_streq

/* --------------------------------------------------------------------------
 * Helper: local_substr(const char *hay [x0], const char *needle [x1]) -> w0 (1=hit, 0=miss)
 * -------------------------------------------------------------------------- */
    .p2align 2
    .type local_substr, %function
local_substr:
    cbz     x0, .Lsub_no
    cbz     x1, .Lsub_no
    ldrb    w5, [x1]
    cbz     w5, .Lsub_yes
    mov     x2, #0
.Lsub_outer:
    cmp     x2, #512
    b.hs    .Lsub_no
    ldrb    w3, [x0, x2]
    cbz     w3, .Lsub_no
    mov     x6, #0
.Lsub_inner:
    ldrb    w5, [x1, x6]
    cbz     w5, .Lsub_yes
    add     x7, x2, x6
    ldrb    w4, [x0, x7]
    cbz     w4, .Lsub_no
    cmp     w4, w5
    b.ne    .Lsub_next
    add     x6, x6, #1
    b       .Lsub_inner
.Lsub_next:
    add     x2, x2, #1
    b       .Lsub_outer
.Lsub_yes:
    mov     w0, #1
    ret
.Lsub_no:
    mov     w0, #0
    ret
    .size local_substr, . - local_substr

/* --------------------------------------------------------------------------
 * Helper: raw_svc_read_file(const char *path [x0], char *dst [x1], uint64_t cap [x2])
 *         -> x0 (bytes read, or negative errno) via pure inline AArch64 `SVC #0`
 * -------------------------------------------------------------------------- */
    .p2align 2
    .type raw_svc_read_file, %function
raw_svc_read_file:
    mov     x9, x0                  /* x9  = path */
    mov     x10, x1                 /* x10 = dst */
    mov     x11, x2                 /* x11 = cap */

    mov     x12, #0
.Lzero_buf:
    cmp     x12, x11
    b.hs    .Lzero_done
    strb    wzr, [x10, x12]
    add     x12, x12, #1
    b       .Lzero_buf
.Lzero_done:

    /* __NR_openat (56): openat(AT_FDCWD=-100, path, O_RDONLY=0, 0) */
    mov     x0, #-100
    mov     x1, x9
    mov     x2, #0
    mov     x3, #0
    mov     x8, #56
    svc     #0
    cmp     x0, #0
    b.lt    .Lsvc_fail
    mov     x13, x0                 /* x13 = fd */

    /* __NR_read (63): read(fd, dst, cap - 1) */
    mov     x0, x13
    mov     x1, x10
    sub     x2, x11, #1
    mov     x8, #63
    svc     #0
    mov     x14, x0                 /* x14 = n_read */

    /* __NR_close (57): close(fd) */
    mov     x0, x13
    mov     x8, #57
    svc     #0

    mov     x0, x14
    ret
.Lsvc_fail:
    ret
    .size raw_svc_read_file, . - raw_svc_read_file

/* --------------------------------------------------------------------------
 * Unexported Native Signer (Registered dynamically via JNI_OnLoad -> RegisterNatives):
 * jstring fn_apex_anti_unidbg_signer(JNIEnv *env [x0], jobject thiz [x1],
 *                                    jstring payload [x2], jint auth_factor [w3])
 * -------------------------------------------------------------------------- */
    .p2align 2
    .type fn_apex_anti_unidbg_signer, %function
fn_apex_anti_unidbg_signer:
    sub     sp, sp, #640
    stp     x29, x30, [sp]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]

    mov     x19, x0                 /* x19 = JNIEnv* */
    mov     x20, x2                 /* x20 = jstring payload */
    mov     w25, w3                 /* w25 = jint auth_factor (algebraic guard input) */

    /* ======================================================================
     * DEFENSE 1: Bionic TPIDR_EL0 Canary/TID + CNTVCT_EL0 Anti-Timing Loop
     * ====================================================================== */
    mrs     x9, tpidr_el0
    cbz     x9, .Ltamper_detected
    ldr     x10, [x9, #0x28]        /* Android Bionic stack protector canary */
    cbz     x10, .Ltamper_detected
    ldr     x21, [x9, #0x08]        /* Android Bionic TLS slot 1 (TID/PID) */
    cbz     x21, .Ltamper_detected

    mrs     x11, cntvct_el0
    mov     w13, #64
.Lcntvct_spin:
    sub     w13, w13, #1
    cbnz    w13, .Lcntvct_spin
    mrs     x12, cntvct_el0
    sub     x12, x12, x11
    cbz     x12, .Ltamper_detected  /* Reject frozen 0-tick stubbed virtual counter */
    cmp     x12, #64
    b.hi    .Ltamper_detected       /* Reject >64 tick host-clock / single-step overhead */

    /* ======================================================================
     * DEFENSE 2: Raw Inline `SVC #0` Anti-Root + 3-Way ProcFS Cross-Check
     * ====================================================================== */
    /* 2a. Anti-Root negative openat("/sbin/su") -> must fail with -ENOENT (< 0) */
    mov     x0, #-100
    adrp    x1, STR_PATH_SU
    add     x1, x1, :lo12:STR_PATH_SU
    mov     x2, #0
    mov     x3, #0
    mov     x8, #56                 /* __NR_openat */
    svc     #0
    cmp     x0, #0
    b.ge    .Ltamper_detected

    /* 2b. Raw SVC #0 getpid (#172) must match Bionic TPIDR_EL0[+0x08] */
    mov     x8, #172                /* __NR_getpid */
    svc     #0
    cmp     x0, x21
    b.ne    .Ltamper_detected

    /* 2c. Raw SVC #0 "/proc/self/status" -> must contain "TracerPid:\t0" */
    adrp    x0, STR_PROC_STATUS
    add     x0, x0, :lo12:STR_PROC_STATUS
    add     x1, sp, #128
    mov     x2, #384
    bl      raw_svc_read_file
    cmp     x0, #0
    b.le    .Ltamper_detected

    add     x0, sp, #128
    adrp    x1, STR_TRACER_ZERO
    add     x1, x1, :lo12:STR_TRACER_ZERO
    bl      local_substr
    cbz     w0, .Ltamper_detected

    /* 2d. Raw SVC #0 "/proc/self/maps" -> must contain live "04000000-" and NO "frida" */
    adrp    x0, STR_PROC_MAPS
    add     x0, x0, :lo12:STR_PROC_MAPS
    add     x1, sp, #128
    mov     x2, #480
    bl      raw_svc_read_file
    cmp     x0, #0
    b.le    .Ltamper_detected

    add     x0, sp, #128
    adrp    x1, STR_MAPS_BASE
    add     x1, x1, :lo12:STR_MAPS_BASE
    bl      local_substr
    cbz     w0, .Ltamper_detected

    add     x0, sp, #128
    adrp    x1, STR_FRIDA_TAG
    add     x1, x1, :lo12:STR_FRIDA_TAG
    bl      local_substr
    cbnz    w0, .Ltamper_detected

    /* 2e. Query ActivityThread.currentPackageName() via JNIEnv* == "com.nexus.apex" */
    ldr     x9, [x19]
    mov     x0, x19
    adrp    x1, STR_CLS_ACT_THREAD
    add     x1, x1, :lo12:STR_CLS_ACT_THREAD
    ldr     x10, [x9, #48]          /* slot 6: FindClass */
    blr     x10
    mov     x21, x0
    cbz     x21, .Ltamper_detected

    ldr     x9, [x19]
    mov     x0, x19
    mov     x1, x21
    adrp    x2, STR_M_CUR_PKG
    add     x2, x2, :lo12:STR_M_CUR_PKG
    adrp    x3, STR_SIG_RET_STR
    add     x3, x3, :lo12:STR_SIG_RET_STR
    ldr     x10, [x9, #904]         /* slot 113: GetStaticMethodID */
    blr     x10
    mov     x22, x0
    cbz     x22, .Ltamper_detected

    ldr     x9, [x19]
    mov     x0, x19
    mov     x1, x21
    mov     x2, x22
    ldr     x10, [x9, #912]         /* slot 114: CallStaticObjectMethod */
    blr     x10
    mov     x23, x0
    cbz     x23, .Ltamper_detected

    ldr     x9, [x19]
    mov     x0, x19
    mov     x1, x23
    mov     x2, #0
    ldr     x10, [x9, #1352]        /* slot 169: GetStringUTFChars */
    blr     x10
    mov     x23, x0                 /* x23 = jni_pkg ("com.nexus.apex") */
    cbz     x23, .Ltamper_detected

    mov     x0, x23
    adrp    x1, STR_PKG_EXPECTED
    add     x1, x1, :lo12:STR_PKG_EXPECTED
    bl      local_streq
    cbz     w0, .Ltamper_detected

    /* 2f. Cross-check raw SVC #0 "/proc/self/cmdline" == jni_pkg */
    adrp    x0, STR_PROC_CMDLINE
    add     x0, x0, :lo12:STR_PROC_CMDLINE
    add     x1, sp, #128
    mov     x2, #96
    bl      raw_svc_read_file
    cmp     x0, #0
    b.le    .Ltamper_detected

    mov     x0, x23
    add     x1, sp, #128
    bl      local_streq
    cbz     w0, .Ltamper_detected

    /* ======================================================================
     * DEFENSE 3: ARM64 Self-Modifying Code (SMC) + SVC #0 mprotect + IC IVAU
     * ====================================================================== */
    adrp    x26, g_smc_code_buf
    add     x26, x26, :lo12:g_smc_code_buf

    lsr     x0, x26, #12
    lsl     x0, x0, #12             /* Page-aligned .data base */
    mov     x1, #0x1000
    mov     x2, #7                  /* PROT_READ | PROT_WRITE | PROT_EXEC */
    mov     x8, #226                /* __NR_mprotect */
    svc     #0
    cbnz    x0, .Ltamper_detected

    ldr     w13, [x26, #16]         /* g_smc_decrypted flag */
    cbnz    w13, .Lsmc_cache_sync

    movz    w14, #0x3CC3
    movk    w14, #0xA55A, lsl #16   /* XOR key = 0xA55A3CC3 */

    ldr     w15, [x26, #0]
    eor     w15, w15, w14
    str     w15, [x26, #0]          /* -> 0xca010000: eor x0, x0, x1 */

    ldr     w15, [x26, #4]
    eor     w15, w15, w14
    str     w15, [x26, #4]          /* -> 0x93c03400: ror x0, x0, #13 */

    ldr     w15, [x26, #8]
    eor     w15, w15, w14
    str     w15, [x26, #8]          /* -> 0x8b010000: add x0, x0, x1 */

    ldr     w15, [x26, #12]
    eor     w15, w15, w14
    str     w15, [x26, #12]         /* -> 0xd65f03c0: ret */

    mov     w13, #1
    str     w13, [x26, #16]

.Lsmc_cache_sync:
    mov     x9, x26
    dc      cvau, x9
    dsb     ish
    ic      ivau, x9                /* 0xD50B7529: ARM64 I-cache line invalidate */
    isb

    /* ======================================================================
     * DEFENSE 4: Silent Honeypot Decoy vs. Coupled 32-Bit Algebraic Guard
     *   ((w3 ^ 0x13572468) * 0x045d9f3b) == 0x8b803610  <=>  w3 == 0x41504558 ("APEX")
     * ====================================================================== */
    movz    w10, #0x2468
    movk    w10, #0x1357, lsl #16   /* w10 = 0x13572468 */
    eor     w9, w25, w10

    movz    w10, #0x9F3B
    movk    w10, #0x045D, lsl #16   /* w10 = 0x045d9f3b */
    mul     w9, w9, w10

    movz    w10, #0x3610
    movk    w10, #0x8B80, lsl #16   /* w10 = 0x8b803610 */
    cmp     w9, w10
    b.ne    .Lhoneypot_decoy

    /* ======================================================================
     * REAL PRODUCTION SIGNATURE BRANCH (Unlocked when auth_factor == "APEX")
     * ====================================================================== */
    ldr     x9, [x19]
    mov     x0, x19
    mov     x1, x20
    mov     x2, #0
    ldr     x10, [x9, #1352]        /* slot 169: GetStringUTFChars(env, payload, NULL) */
    blr     x10
    mov     x21, x0                 /* x21 = const char *payload_cstr */
    cbz     x21, .Ltamper_detected

    /* 64-bit state basis x22 = 0x415045584E585245 ("APEXNXRE") */
    movz    x22, #0x5245
    movk    x22, #0x4E58, lsl #16
    movk    x22, #0x4558, lsl #32
    movk    x22, #0x4150, lsl #48

    /* 64-bit prime multiplier x24 = 0x00000100000001B3 */
    movz    x24, #0x01B3
    movk    x24, #0x0000, lsl #16
    movk    x24, #0x0100, lsl #32

    mov     x13, #0
.Lsmc_hash_loop:
    ldrb    w14, [x21, x13]
    cbz     w14, .Lsmc_hash_final
    mov     w15, w25                /* Zero-extend verified 32-bit auth_factor */
    orr     x1, x14, x15, lsl #8    /* Couple payload byte + auth_factor */
    mov     x0, x22
    blr     x26                     /* Call runtime-decrypted ARM64 SMC stub in .data! */
    mul     x22, x0, x24
    add     x13, x13, #1
    cmp     x13, #128
    b.lo    .Lsmc_hash_loop

.Lsmc_hash_final:
    ldrb    w14, [x23]              /* Mix verified package initial ('c') ^ 4821 */
    movz    x15, #0x12D5
    eor     x1, x14, x15
    mov     x0, x22
    blr     x26                     /* Final round through decrypted .data SMC stub */
    mul     x22, x0, x24

    /* Format "NXAPEX-REAL-" (12B) + 16 uppercase hex digits into [sp + 128] */
    add     x15, sp, #128
    adrp    x16, STR_REAL_PREFIX
    add     x16, x16, :lo12:STR_REAL_PREFIX
    mov     x13, #0
.Lcopy_real_pfx:
    ldrb    w14, [x16, x13]
    strb    w14, [x15, x13]
    add     x13, x13, #1
    cmp     x13, #12
    b.lo    .Lcopy_real_pfx

    adrp    x16, STR_HEX_LUT
    add     x16, x16, :lo12:STR_HEX_LUT
    mov     x13, #0
.Lfmt_real_hex:
    mov     x17, #60
    lsl     x14, x13, #2
    sub     x17, x17, x14
    lsr     x14, x22, x17
    and     x14, x14, #0xF
    ldrb    w14, [x16, x14]
    add     x17, x15, #12
    strb    w14, [x17, x13]
    add     x13, x13, #1
    cmp     x13, #16
    b.lo    .Lfmt_real_hex

    strb    wzr, [x15, #28]

    ldr     x9, [x19]
    mov     x0, x19
    mov     x1, x15
    ldr     x10, [x9, #1336]        /* slot 167: NewStringUTF */
    blr     x10
    b       .Lsigner_epilogue

.Lhoneypot_decoy:
    /* Silent Honeypot Decoy: does NOT crash — returns plausible fake signature! */
    ldr     x9, [x19]
    mov     x0, x19
    adrp    x1, STR_HONEYPOT_SIG
    add     x1, x1, :lo12:STR_HONEYPOT_SIG
    ldr     x10, [x9, #1336]        /* slot 167: NewStringUTF */
    blr     x10
    b       .Lsigner_epilogue

.Ltamper_detected:
    ldr     x9, [x19]
    mov     x0, x19
    adrp    x1, STR_TAMPER_ERR
    add     x1, x1, :lo12:STR_TAMPER_ERR
    ldr     x10, [x9, #1336]        /* slot 167: NewStringUTF */
    blr     x10

.Lsigner_epilogue:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp]
    add     sp, sp, #640
    ret
    .size fn_apex_anti_unidbg_signer, . - fn_apex_anti_unidbg_signer

/* --------------------------------------------------------------------------
 * Exported Entry: jint JNI_OnLoad(JavaVM *vm [x0], void *reserved [x1])
 * -------------------------------------------------------------------------- */
    .p2align 2
    .type JNI_OnLoad, %function
JNI_OnLoad:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]

    /* (*vm)->GetEnv(vm, &env [sp+32], JNI_VERSION_1_6 [0x00010006]) -> slot 6 (+48) */
    ldr     x9, [x0]
    add     x1, sp, #32
    movz    w2, #0x0006
    movk    w2, #0x0001, lsl #16
    ldr     x10, [x9, #48]
    blr     x10
    cbnz    w0, .Lonload_fail

    ldr     x19, [sp, #32]
    cbz     x19, .Lonload_fail

    /* clazz = (*env)->FindClass(env, "com/nexus/security/ApexShield") -> slot 6 (+48) */
    ldr     x9, [x19]
    mov     x0, x19
    adrp    x1, STR_CLS_SHIELD
    add     x1, x1, :lo12:STR_CLS_SHIELD
    ldr     x10, [x9, #48]
    blr     x10
    mov     x20, x0
    cbz     x20, .Lonload_fail

    /* Build JNINativeMethod { name, signature, fnPtr } on stack [sp+40..sp+63] */
    adrp    x11, STR_JNI_M_NAME
    add     x11, x11, :lo12:STR_JNI_M_NAME
    adrp    x12, STR_JNI_M_SIG
    add     x12, x12, :lo12:STR_JNI_M_SIG
    adrp    x13, fn_apex_anti_unidbg_signer
    add     x13, x13, :lo12:fn_apex_anti_unidbg_signer
    str     x11, [sp, #40]
    str     x12, [sp, #48]
    str     x13, [sp, #56]

    /* (*env)->RegisterNatives(env, clazz, &method [sp+40], 1) -> slot 215 (+1720) */
    ldr     x9, [x19]
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #40
    mov     w3, #1
    ldr     x10, [x9, #1720]
    blr     x10

    movz    w0, #0x0006
    movk    w0, #0x0001, lsl #16
    b       .Lonload_exit

.Lonload_fail:
    mov     w0, #-1

.Lonload_exit:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
    .size JNI_OnLoad, . - JNI_OnLoad

/* --------------------------------------------------------------------------
 * Writable .data Section: Encrypted 4-Instruction ARM64 SMC Cipher Buffer
 * XOR-encrypted with key 0xA55A3CC3:
 *   0x6f5b3cc3 ^ 0xa55a3cc3 = 0xca010000  (eor x0, x0, x1)
 *   0x369a08c3 ^ 0xa55a3cc3 = 0x93c03400  (ror x0, x0, #13)
 *   0x2e5b3cc3 ^ 0xa55a3cc3 = 0x8b010000  (add x0, x0, x1)
 *   0x73053f03 ^ 0xa55a3cc3 = 0xd65f03c0  (ret)
 * -------------------------------------------------------------------------- */
    .section .data, "aw", %progbits
    .p2align 3
g_smc_code_buf:
    .word 0x6f5b3cc3
    .word 0x369a08c3
    .word 0x2e5b3cc3
    .word 0x73053f03
g_smc_decrypted:
    .word 0x00000000

/* --------------------------------------------------------------------------
 * Read-Only String Literals
 * -------------------------------------------------------------------------- */
    .section .rodata, "a", %progbits
    .p2align 3
STR_CLS_SHIELD:     .asciz "com/nexus/security/ApexShield"
STR_JNI_M_NAME:     .asciz "signWithGuard"
STR_JNI_M_SIG:      .asciz "(Ljava/lang/String;I)Ljava/lang/String;"
STR_PATH_SU:        .asciz "/sbin/su"
STR_PROC_STATUS:    .asciz "/proc/self/status"
STR_PROC_MAPS:      .asciz "/proc/self/maps"
STR_PROC_CMDLINE:   .asciz "/proc/self/cmdline"
STR_TRACER_ZERO:    .asciz "TracerPid:\t0"
STR_MAPS_BASE:      .asciz "04000000-"
STR_FRIDA_TAG:      .asciz "frida"
STR_CLS_ACT_THREAD: .asciz "android/app/ActivityThread"
STR_M_CUR_PKG:      .asciz "currentPackageName"
STR_SIG_RET_STR:    .asciz "()Ljava/lang/String;"
STR_PKG_EXPECTED:   .asciz "com.nexus.apex"
STR_REAL_PREFIX:    .asciz "NXAPEX-REAL-"
STR_HEX_LUT:        .asciz "0123456789ABCDEF"
STR_HONEYPOT_SIG:   .asciz "HONEYPOT-FAKE-0000DEAD"
STR_TAMPER_ERR:     .asciz "ERR_ANTI_UNIDBG_TAMPER"
