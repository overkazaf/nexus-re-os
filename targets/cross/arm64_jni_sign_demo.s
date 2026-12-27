/*
 * NEXUS-RE OS v8.0 ENTERPRISE // Clean-Room ARM64 Android JNI Shared Library Target
 * =================================================================================
 * Target: `samples/arm64_jni_sign_demo.so` (AArch64 ELF64 `ET_DYN` Shared Object)
 * Built via `aarch64-linux-gnu-as` + `aarch64-linux-gnu-ld -shared`
 *
 * Realistic Unidbg-style Android JNI Showcase (100% Zero-Mock in NEXUS-RE OS!):
 *   1) Exports `JNI_OnLoad(JavaVM *vm, void *reserved)`:
 *      - Calls `(*vm)->GetEnv(vm, &env, 0x00010006)` (JavaVM slot 6, offset +48)
 *      - Calls `(*env)->FindClass(env, "com/nexus/security/SignBridge")` (JNIEnv slot 6, +48)
 *      - Calls `(*env)->RegisterNatives(env, clazz, g_jni_methods, 1)` (JNIEnv slot 215, +1720)
 *        registering unexported native function `fn_hidden_arm64_signer` for:
 *        `signRequest(Ljava/lang/String;)Ljava/lang/String;`
 *   2) Inside `fn_hidden_arm64_signer(JNIEnv *env, jobject thiz, jstring payload)`:
 *      - Guard 1 (Bionic System Property): calls imported `__system_property_get("ro.build.tags", buf)`
 *        and checks string equality against `"release-keys"`!
 *      - Guard 2 (Android JNI Reflection Chain):
 *        `FindClass("android/app/ActivityThread")` ->
 *        `GetStaticMethodID(..., "currentPackageName", "()Ljava/lang/String;")` ->
 *        `CallStaticObjectMethod(...)` (slot 114, +912) ->
 *        `GetStringUTFChars(...)` (slot 169, +1352) ->
 *        verifies app package name == `"com.nexus.enterprise"`!
 *      - Guard 3 (Android Build.VERSION.SDK_INT Check):
 *        `FindClass("android/os/Build$VERSION")` ->
 *        `GetStaticFieldID(..., "SDK_INT", "I")` (slot 144, +1152) ->
 *        `GetStaticIntField(...)` (slot 154, +1232) ->
 *        verifies `SDK_INT >= 31`!
 *      - Reads `payload` via `GetStringUTFChars(env, payload, 0)`, computes a 64-bit
 *        keyed FNV-1a / Sip-mix MAC over payload + package + SDK_INT, formats
 *        `"NXSIGN-A64-<16-HEX>"`, and returns `(*env)->NewStringUTF(env, out_buf)` (slot 167, +1336)!
 */

    .arch armv8-a
    .section .text, "ax", %progbits
    .p2align 2

    .global JNI_OnLoad
    .extern __system_property_get

/* --------------------------------------------------------------------------
 * Helper: local_streq(const char *a [x0], const char *b [x1]) -> w0 (1=eq, 0=neq)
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
    cmp     x2, #64
    b.lo    .Lstreq_loop
.Lstreq_yes:
    mov     w0, #1
    ret
.Lstreq_no:
    mov     w0, #0
    ret
    .size local_streq, . - local_streq

/* --------------------------------------------------------------------------
 * Unexported Hidden Native Function (Registered dynamically via RegisterNatives):
 * jstring fn_hidden_arm64_signer(JNIEnv *env [x0], jobject thiz [x1], jstring payload [x2])
 * -------------------------------------------------------------------------- */
    .p2align 2
    .type fn_hidden_arm64_signer, %function
fn_hidden_arm64_signer:
    stp     x29, x30, [sp, #-176]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]

    mov     x19, x0                 /* x19 = JNIEnv* */
    mov     x20, x2                 /* x20 = jstring payload */

    /* --- Guard 1: __system_property_get("ro.build.tags", sp+64) == "release-keys" --- */
    adrp    x0, STR_PROP_KEY
    add     x0, x0, :lo12:STR_PROP_KEY
    add     x1, sp, #64
    str     xzr, [x1]
    str     xzr, [x1, #8]
    bl      __system_property_get

    add     x0, sp, #64
    adrp    x1, STR_PROP_EXPECTED
    add     x1, x1, :lo12:STR_PROP_EXPECTED
    bl      local_streq
    cbz     w0, .Lenv_guard_fail

    /* --- Guard 2: ActivityThread.currentPackageName() == "com.nexus.enterprise" --- */
    ldr     x9, [x19]               /* x9 = JNINativeInterface* vtable */
    mov     x0, x19
    adrp    x1, STR_CLS_ACT_THREAD
    add     x1, x1, :lo12:STR_CLS_ACT_THREAD
    ldr     x10, [x9, #48]          /* slot 6: FindClass */
    blr     x10
    mov     x21, x0                 /* x21 = jclass ActivityThread */
    cbz     x21, .Lenv_guard_fail

    ldr     x9, [x19]
    mov     x0, x19
    mov     x1, x21
    adrp    x2, STR_M_CUR_PKG
    add     x2, x2, :lo12:STR_M_CUR_PKG
    adrp    x3, STR_SIG_RET_STR
    add     x3, x3, :lo12:STR_SIG_RET_STR
    ldr     x10, [x9, #904]         /* slot 113: GetStaticMethodID (113 * 8 = 904) */
    blr     x10
    mov     x22, x0                 /* x22 = jmethodID currentPackageName */
    cbz     x22, .Lenv_guard_fail

    ldr     x9, [x19]
    mov     x0, x19
    mov     x1, x21
    mov     x2, x22
    ldr     x10, [x9, #912]         /* slot 114: CallStaticObjectMethod (114 * 8 = 912) */
    blr     x10
    mov     x23, x0                 /* x23 = jstring pkgObj */
    cbz     x23, .Lenv_guard_fail

    ldr     x9, [x19]
    mov     x0, x19
    mov     x1, x23
    mov     x2, #0
    ldr     x10, [x9, #1352]        /* slot 169: GetStringUTFChars (169 * 8 = 1352) */
    blr     x10
    mov     x23, x0                 /* x23 = const char *pkg_cstr */

    mov     x0, x23
    adrp    x1, STR_PKG_EXPECTED
    add     x1, x1, :lo12:STR_PKG_EXPECTED
    bl      local_streq
    cbz     w0, .Lenv_guard_fail

    /* --- Guard 3: Build$VERSION.SDK_INT >= 31 --- */
    ldr     x9, [x19]
    mov     x0, x19
    adrp    x1, STR_CLS_BUILD_VER
    add     x1, x1, :lo12:STR_CLS_BUILD_VER
    ldr     x10, [x9, #48]          /* slot 6: FindClass */
    blr     x10
    mov     x21, x0
    cbz     x21, .Lenv_guard_fail

    ldr     x9, [x19]
    mov     x0, x19
    mov     x1, x21
    adrp    x2, STR_F_SDK_INT
    add     x2, x2, :lo12:STR_F_SDK_INT
    adrp    x3, STR_SIG_INT
    add     x3, x3, :lo12:STR_SIG_INT
    ldr     x10, [x9, #1152]        /* slot 144: GetStaticFieldID (144 * 8 = 1152) */
    blr     x10
    mov     x22, x0

    ldr     x9, [x19]
    mov     x0, x19
    mov     x1, x21
    mov     x2, x22
    ldr     x10, [x9, #1232]        /* slot 154: GetStaticIntField (154 * 8 = 1232) */
    blr     x10
    mov     w24, w0                 /* w24 = SDK_INT */
    cmp     w24, #31
    b.lt    .Lenv_guard_fail

    /* --- Fetch input payload C-string via GetStringUTFChars(env, payload, NULL) --- */
    ldr     x9, [x19]
    mov     x0, x19
    mov     x1, x20
    mov     x2, #0
    ldr     x10, [x9, #1352]        /* slot 169: GetStringUTFChars */
    blr     x10
    mov     x21, x0                 /* x21 = const char *payload_cstr */
    cbz     x21, .Lenv_guard_fail

    /* --- Compute 64-bit Keyed FNV-1a / Sip-mix Signature --- */
    movz    x11, #0x9C25
    movk    x11, #0x8422, lsl #16
    movk    x11, #0xAF23, lsl #32
    movk    x11, #0xCBF2, lsl #48   /* x11 = 0xCBF29CE484222325-like 64-bit basis */

    movz    x12, #0x01B3
    movk    x12, #0x0000, lsl #16
    movk    x12, #0x0100, lsl #32   /* x12 = 0x00000100000001B3 prime */

    mov     x13, #0
.Lhash_payload:
    ldrb    w14, [x21, x13]
    cbz     w14, .Lhash_env_mix
    eor     x11, x11, x14
    mul     x11, x11, x12
    ror     x11, x11, #7
    add     x13, x13, #1
    cmp     x13, #128
    b.lo    .Lhash_payload

.Lhash_env_mix:
    /* Mix verified package name first byte + SDK_INT threshold marker (normalized >=31 -> 0x1F) */
    ldrb    w14, [x23]
    eor     x11, x11, x14
    eor     x11, x11, #0x1F
    mul     x11, x11, x12

    /* Format "NXSIGN-A64-" + 16 uppercase hex digits into [sp + 112] */
    add     x15, sp, #112
    adrp    x16, STR_OUT_PREFIX
    add     x16, x16, :lo12:STR_OUT_PREFIX
    mov     x13, #0
.Lcopy_pfx:
    ldrb    w14, [x16, x13]
    strb    w14, [x15, x13]
    add     x13, x13, #1
    cmp     x13, #11
    b.lo    .Lcopy_pfx

    adrp    x16, STR_HEX_LUT
    add     x16, x16, :lo12:STR_HEX_LUT
    mov     x13, #0
.Lfmt_hex:
    mov     x17, #60
    lsl     x14, x13, #2
    sub     x17, x17, x14
    lsr     x14, x11, x17
    and     x14, x14, #0xF
    ldrb    w14, [x16, x14]
    add     x17, x15, #11
    strb    w14, [x17, x13]
    add     x13, x13, #1
    cmp     x13, #16
    b.lo    .Lfmt_hex

    strb    wzr, [x15, #27]

    /* Return (*env)->NewStringUTF(env, sp + 112) (slot 167, offset 1336) */
    ldr     x9, [x19]
    mov     x0, x19
    mov     x1, x15
    ldr     x10, [x9, #1336]        /* slot 167: NewStringUTF */
    blr     x10
    b       .Lsigner_ret

.Lenv_guard_fail:
    ldr     x9, [x19]
    mov     x0, x19
    adrp    x1, STR_ENV_REJECTED
    add     x1, x1, :lo12:STR_ENV_REJECTED
    ldr     x10, [x9, #1336]        /* slot 167: NewStringUTF */
    blr     x10

.Lsigner_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #176
    ret
    .size fn_hidden_arm64_signer, . - fn_hidden_arm64_signer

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
    ldr     x9, [x0]                /* JNIInvokeInterface* vtable */
    add     x1, sp, #32
    movz    w2, #0x0006
    movk    w2, #0x0001, lsl #16
    ldr     x10, [x9, #48]          /* slot 6: GetEnv */
    blr     x10
    cbnz    w0, .Lonload_err

    ldr     x19, [sp, #32]          /* x19 = JNIEnv* */
    cbz     x19, .Lonload_err

    /* clazz = (*env)->FindClass(env, "com/nexus/security/SignBridge") -> slot 6 (+48) */
    ldr     x9, [x19]
    mov     x0, x19
    adrp    x1, STR_CLS_BRIDGE
    add     x1, x1, :lo12:STR_CLS_BRIDGE
    ldr     x10, [x9, #48]
    blr     x10
    mov     x20, x0
    cbz     x20, .Lonload_err

    /* Build JNINativeMethod { name, signature, fnPtr } on stack [sp+40..sp+63] (PIC-safe!) */
    adrp    x11, STR_JNI_M_NAME
    add     x11, x11, :lo12:STR_JNI_M_NAME
    adrp    x12, STR_JNI_M_SIG
    add     x12, x12, :lo12:STR_JNI_M_SIG
    adrp    x13, fn_hidden_arm64_signer
    add     x13, x13, :lo12:fn_hidden_arm64_signer
    str     x11, [sp, #40]
    str     x12, [sp, #48]
    str     x13, [sp, #56]

    /* (*env)->RegisterNatives(env, clazz, &method [sp+40], 1) -> slot 215 (+1720) */
    ldr     x9, [x19]
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #40
    mov     w3, #1
    ldr     x10, [x9, #1720]        /* slot 215: RegisterNatives (215 * 8 = 1720) */
    blr     x10

    /* Return JNI_VERSION_1_6 (0x00010006) */
    movz    w0, #0x0006
    movk    w0, #0x0001, lsl #16
    b       .Lonload_done

.Lonload_err:
    mov     w0, #-1

.Lonload_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
    .size JNI_OnLoad, . - JNI_OnLoad

    .section .rodata, "a", %progbits
    .p2align 3
STR_CLS_BRIDGE:     .asciz "com/nexus/security/SignBridge"
STR_JNI_M_NAME:     .asciz "signRequest"
STR_JNI_M_SIG:      .asciz "(Ljava/lang/String;)Ljava/lang/String;"
STR_PROP_KEY:       .asciz "ro.build.tags"
STR_PROP_EXPECTED:  .asciz "release-keys"
STR_CLS_ACT_THREAD: .asciz "android/app/ActivityThread"
STR_M_CUR_PKG:      .asciz "currentPackageName"
STR_SIG_RET_STR:    .asciz "()Ljava/lang/String;"
STR_PKG_EXPECTED:   .asciz "com.nexus.enterprise"
STR_CLS_BUILD_VER:  .asciz "android/os/Build$VERSION"
STR_F_SDK_INT:      .asciz "SDK_INT"
STR_SIG_INT:        .asciz "I"
STR_OUT_PREFIX:     .asciz "NXSIGN-A64-"
STR_HEX_LUT:        .asciz "0123456789ABCDEF"
STR_ENV_REJECTED:   .asciz "ERR_ENV_CHECK_FAILED"
