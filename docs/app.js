/* ==========================================================================
   NEXUS-RE OS — Official Documentation & Interactive Workbench Logic
   ========================================================================== */

const HUD_SLIDES = [
  {
    id: 'v8-enterprise',
    label: '无符号恢复 · SoFixer · JNI 模拟 · angr',
    img: 'screenshots/nexus_v8_hud_enterprise_scale.png',
    fallbackImg: 'screenshots/nexus_v7_hud_fuzzer_rtti_ollvm.png',
    caption: '实机运行视图：.eh_frame 恢复 1,067 个无符号函数、无节表 .so 脱壳重建伪 C，以及 Claripy 64 位模逆求解输入参数 0x1337c0de。',
    cmd: 'nexus> sofix dump disk/repaired_vault.so  |  angr solve compute_vault_token --ret 0x1df8cfc551541af9'
  },
  {
    id: 'v7-fuzz-rtti',
    label: '覆盖率引导快照 Fuzzer',
    img: 'screenshots/nexus_v7_hud_fuzzer_rtti_ollvm.png',
    caption: '内核态灰盒 Fuzzer 根据覆盖率位图反馈迭代语料 (#00 "AAAA" -> #04 "FUZ!")，在 77 次快照重置后通过四层 OLLVM 状态分支。',
    cmd: 'nexus> open samples/cpp_ollvm_lab  |  deflat  |  mba  |  fuzz 400 AAAA'
  },
  {
    id: 'v7-cpp-rtti',
    label: 'C++ RTTI 虚表继承恢复',
    img: 'screenshots/nexus_v7_hud_cpp_rtti_vtable.png',
    caption: '解析 .rodata 中的 _ZTI/_ZTV 描述符，还原 ZenithVaultCipher : public CipherModule 继承关系与 4 槽虚表结构。',
    cmd: 'nexus> seek dispatch_polymorphic  |  view decomp  |  rtti'
  },
  {
    id: 'v6-ssa-smt',
    label: 'NXIR SSA 微码与位向量求解',
    img: 'screenshots/nexus_v6_hud_ssa_symexec_smt.png',
    caption: '左面板 [F6] 显示包含 PHI 节点与死标志消除的 NXIR SSA 微码，底部面板对 9 组耦合位向量约束求解并回灌验证。',
    cmd: 'nexus> view ssa  |  symexec verify_algebraic_gate verify'
  },
  {
    id: 'v6-cwe-sarif',
    label: 'CWE 栈边界审计与 SARIF 导出',
    img: 'screenshots/nexus_v6_hud_cwe_audit_sarif.png',
    caption: '比对栈帧分配大小 (32B) 与读取汇点长度 (96B)，定位 CWE-121 栈溢出与 CWE-190 整数溢出并导出 SARIF v2.1.0 报告。',
    cmd: 'nexus> audit  |  sarif cwe_audit.sarif'
  },
  {
    id: 'v5-bindiff',
    label: 'BinDiff 基本块与指令级差分',
    img: 'screenshots/nexus_v5_hud_bindiff_callgraph.png',
    caption: '按 CFG 基本块拓扑特征匹配修改前后的函数，在终端输出指令级补丁差异 (- je / + nop)。',
    cmd: 'nexus> asm 0x040011b9 nop2  |  bindiff samples/crackme_01_xor LIVE'
  },
  {
    id: 'v4-multiarch',
    label: 'ARM64 / RISC-V 64 跨架构执行',
    img: 'screenshots/nexus_v4_hud_arm64_xemu.png',
    caption: '在 x86_64 微内核内直接反编译 ARM64 与 RISC-V 64 目标文件，并通过内置跨架构解释器 (xemu) 执行验证。',
    cmd: 'nexus> open samples/arm64_iot_vault.elf  |  pdc  |  xemu ARM64{a64_r1ng0_xemu_ok}'
  }
];

/* ==========================================================================
   1. Interactive Split-Pane Browser Workbench Playground Data (#playground)
   ========================================================================== */
const PLAYGROUND_SCENARIOS = {
  wildslice: {
    label: '00 多块 S-Box/SSE2 C99 切片与千组对拍 (slice/pghook)',
    target: 'samples/wild_simd_tls_cipher.so',
    promptAddr: '0x040012c0',
    isa: 'x86_64 ELF64 (-O2 -fPIC -msse2)',
    guard: 'FXSAVE64 XMM + IA32_FS_BASE TLS',
    engine: 'Multi-BB C99 Slice · 1000/1000 Diff · 64-Slot pghook',
    quickCmds: [
      'pd 24 wild_seal_simd',
      'slice wild_seal_simd disk/wild_seal.c 1000',
      'pghook status',
      'cowsnap diff s0',
      'smt2 compute_vault_token 0x1df8cfc551541af9'
    ],
    views: {
      disasm: `; wild_seal_simd @ 0x040012c0 (-O2 -fPIC -fstack-protector-strong -msse2)
0x040012c4:  64 48 8b 04 25 28 00 00 00     mov    rax, qword ptr fs:[0x28]   ; Linux TLS stack canary
0x040012cd:  48 89 44 24 28                 mov    qword ptr [rsp + 0x28], rax
0x04001390:  f3 0f 6f 0c 24                 movdqu xmm1, xmmword ptr [rsp]    ; 128-bit state v0
0x04001395:  f3 0f 6f 54 24 10              movdqu xmm2, xmmword ptr [rsp+16] ; 128-bit state v1
0x040013a2:  fe d4 01                       paddd  xmm0, xmm1                 ; _mm_add_epi32(v0, rk_vec)
0x040013a6:  66 0f ef c2                    pxor   xmm0, xmm2                 ; _mm_xor_si128(v0, v1)
0x040013aa:  66 0f 70 c8 4e                 pshufd xmm1, xmm0, 0x4e           ; _mm_shuffle_epi32(v0, 0x4e)
0x040013af:  66 0f 72 f1 07                 pslld  xmm1, 0x07                 ; rotl32 lane << 7
0x040013e8:  0f b6 04 03                    movzx  eax, byte ptr [rbx + rax]  ; .rodata kWildSbox[256]`,
      ssa: `; NXIR Multi-Block CFG + 128-Bit XMM Vector & .rodata Table Recovery
func wild_seal_simd(key_rdi_0, msg_rsi_0):
  bb_entry:
    canary_0 = LOAD64_FS(0x28)                  ; IA32_FS_BASE @ 0x05f02000 -> 0x4e58544c5343414e
    STORE_STACK_LE128(rsp+0x00, key_rdi_0, msg_rsi_0)
    BR bb_round_loop (r = 0..5)
  bb_round_loop:
    xmm0_1   = PADDD_128(LOAD128(rsp+0x00), RODATA_RK[(r & 1) * 16])
    xmm0_2   = PXOR_128(xmm0_1, LOAD128(rsp+0x10))
    xmm1_3   = PADD_128(xmm2, PXOR_128(PSLLD(PSHUFD(xmm0_2, 0x4e), 7), PSRLD(..., 25)))
    sbox_sub = LOOP_16B_RODATA_LOOKUP(kWildSbox@0x04002020, rsp+0x00..0x1f)
    BR_COND (r < 6), bb_round_loop, bb_epilogue`,
      decomp: `// Structured Multi-Block Pseudo-C (Loops + .rodata kWildSbox[256] + SSE2 XMM)
uint64_t wild_seal_simd(uint64_t key, uint64_t msg) {
    uint64_t tls_canary = __readfsqword(0x28);  // verified against fs:[0x28]
    uint8_t state_buf[32];
    init_state_32b(state_buf, key, msg);
    for (int r = 0; r < 6; ++r) {
        sse2_arx_round_128(state_buf, &kWildRoundK[(r & 1) * 4]);
        for (int i = 0; i < 16; ++i) {
            state_buf[i]      = kWildSbox[state_buf[i] ^ (uint8_t)(r * 17 + i)];
            state_buf[i + 16] ^= kWildSbox[state_buf[i]];
        }
    }
    sse2_final_fold_128(state_buf);
    return load_le64(&state_buf[0]) ^ rotl64(load_le64(&state_buf[8]), 13U);
}`,
      forged: `/* Exported by: ./nxre slice samples/wild_simd_tls_cipher.so wild_seal_simd -o wild_seal.c --verify 1000 */
#include <stdint.h>
#include <string.h>

/* Auto-extracted .rodata nonlinear table: kWildSbox (256 bytes) + kWildRoundK (32 bytes) */
static const uint8_t nx_rodata_04002020[288] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, /* ... 280 bytes ... */
};
typedef union { uint8_t u8[16]; uint32_t u32[4]; uint64_t u64[2]; } nx_xmm128_t;

uint64_t wild_seal_simd(uint64_t arg0_rdi, uint64_t arg1_rsi) {
    /* Portable C99 state-machine + 128-bit vector lane emulation (compiles with gcc -O2 -shared -fPIC) */
    /* Differential Equivalence Proof: 1000 / 1000 hardware Ring-3 vectors matched (mismatches=0) */
    /* Reference vector: wild_seal_simd(0x1337cafebabe0001ULL, 0x4e45585553524531ULL) == 0x98cb7db1c80c765cULL */
}`
    },
    initialLog: `nexus:0x00000000> open samples/wild_simd_tls_cipher.so ; run
[SANDBOX ] FXSAVE64 Ring-3 SIMD enabled | IA32_FS_BASE=0x05f02000 (fs:[0x28]=0x4e58544c5343414e)
[STDOUT  ] [WILD-SIMD-TLS] PASS sbox=0x753402c75dc3b09b simd=0x98cb7db1c80c765c
nexus:0x040012c0> slice wild_seal_simd disk/wild_seal.c 1000
[SLICER  ] Lifted 9 basic blocks (22 SSE2 XMM ops, fs:[0x28] canary, 288B .rodata S-Box/RoundK)
[DIFFTEST] Hardware Ring-3 vs Lifted C99 IR: 1000 / 1000 randomized 64-bit vector pairs MATCHED (0 mismatches)
nexus:0x040012c0> pghook status
[PGHOOK  ] 9 / 64 non-invasive RO+NX page-guard hooks active | modified_bytes=0 in .text`
  },

  antiunidbg: {
    label: '01 ARM64 JNI 伪造分支求逆 (jnisolve)',
    target: 'samples/arm64_anti_unidbg_demo.so',
    promptAddr: '0x04001120',
    isa: 'ARM64 (EM_AARCH64)',
    guard: 'CPL=3 W^X + Coherent ProcFS',
    engine: 'Raw SVC#0 · CNTVCT +16 · jnisolve BV32',
    quickCmds: [
      'jnivfs status',
      'jnivfs cat /proc/self/maps',
      'jnirun signWithGuard "pay=999"',
      'jnisolve signWithGuard "pay=999"',
      'bundle pack disk/anti_unidbg_bundle.tar'
    ],
    views: {
      disasm: `; fn_apex_anti_unidbg_signer @ 0x04001120 (AArch64 / RegisterNatives)
0x04001128:  d53bd048   mrs  x8, tpidr_el0              ; read Bionic TLS (+0x28 stack canary)
0x04001140:  d53be049   mrs  x9, cntvct_el0             ; virtual counter t0
0x04001154:  d53be04a   mrs  x10, cntvct_el0            ; t1 - t0 == 16 ticks (<= 64 threshold)
0x0400117c:  d2800708   mov  x8, #56                    ; __NR_openat ("/proc/self/maps" & "cmdline")
0x04001180:  d4000001   svc  #0                         ; inline SVC #0 (bypasses libc PLT)
0x040011e4:  d2801c48   mov  x8, #226                   ; __NR_mprotect (enable RWX on .data SMC block)
0x040011e8:  d4000001   svc  #0
0x04001208:  d50b7520   ic   ivau, x0                   ; ARM64 SMC I-cache invalidate
0x04001220:  4a0c006b   eor  w11, w3, w12               ; w3 ^ 0x13572468
0x04001224:  1b0d7d6b   mul  w11, w11, w13              ; * 0x045d9f3b (mod 2^32)
0x04001228:  6b0e017f   cmp  w11, w14                   ; == 0x8b803610 ? (w3 == 0x41504558 "APEX")
0x0400122c:  54000141   b.ne 0x04001254 <decoy_branch>  ; returns decoy string "HONEYPOT-FAKE-*"`,
      ssa: `; NXIR Medium-Level SSA Microcode (O2 Dead-Flag Elimination + Guard Slice)
func fn_apex_anti_unidbg_signer(jni_env_0, cls_0, payload_jstr_0, guard_w3_0):
  bb_entry:
    tls_1      = INTRINSIC_MRS_TPIDR_EL0()              ; [0x60000028] == 0x4e58554e49444247
    dt_ticks_1 = INTRINSIC_CNTVCT_DELTA()               ; fixed step 16u (<= 64u)
    vfs_ok_1   = RAW_SVC_COHERENT_PROCFS("com.nexus.apex", 0x04000000)
    smc_fn_1   = ARM64_SMC_XOR_UNPACK(0x04002040, key=0xa55a3cc3)
    gate_1     = XOR32(guard_w3_0, 0x13572468)
    gate_2     = MUL32(gate_1, 0x045d9f3b)              ; odd multiplier mod 2^32
    cond_real  = CMP_EQ32(gate_2, 0x8b803610)           ; witness: guard_w3_0 = 0x41504558
    BR_COND cond_real, bb_real_branch, bb_decoy_branch`,
      decomp: `// Structured Pseudo-C (with UC-SMT & jnisolve annotations)
jstring fn_apex_anti_unidbg_signer(JNIEnv *env, jclass cls, jstring payload, uint32_t auth_factor) {
    if (!verify_tpidr_canary_and_cntvct()) return NULL;
    if (!raw_svc_verify_procfs(env, "04000000-", "TracerPid:\\t0")) return NULL;

    // Coupled 32-bit gate — solved witness: auth_factor = 0x41504558 ("APEX")
    if (((auth_factor ^ 0x13572468U) * 0x045D9F3BU) != 0x8B803610U) {
        // Decoy branch taken when auth_factor defaults to 0
        return (*env)->NewStringUTF(env, "HONEYPOT-FAKE-0000DEAD");
    }

    uint64_t mac = smc_decrypted_mix64(payload_utf8, 0x41504558U, "com.nexus.apex");
    return format_jni_sig(env, "NXAPEX-REAL-%016llX", mac); // -> "NXAPEX-REAL-9C576F0BFE295662"
}`,
      forged: `/* Exported by: bundle pack disk/anti_unidbg_bundle.tar */
#define APEX_PACKAGE_IDENTITY   "com.nexus.apex"
#define APEX_SOLVED_GUARD_TOKEN 0x41504558U   /* "APEX" (inverted mod 2^32) */
#define APEX_VERIFIED_SIGNATURE "NXAPEX-REAL-9C576F0BFE295662"

static inline uint64_t apex_smc_mix_step(uint64_t acc, uint64_t lane) {
    uint64_t x = acc ^ lane;
    x = (x >> 13) | (x << (64 - 13));         /* ror x0, x0, #13 */
    return x + lane;
}`
    },
    initialLog: `nexus:0x00000000> open samples/arm64_anti_unidbg_demo.so
[ELF64] Loaded 'samples/arm64_anti_unidbg_demo.so' (AArch64 JNI .so, SONAME: libnexus_anti_unidbg.so)
nexus:0x04001120> jnirun signWithGuard "pay=999"
  [JNI-RESULT] Decoded String : "HONEYPOT-FAKE-0000DEAD"  (default guard=0 entered decoy branch)
nexus:0x04001120> jnisolve signWithGuard "pay=999"
=== [JNISOLVE // ANTI-UNIDBG CONCOLIC HONEYPOT & GUARD REPORT] ===
  Baseline Run (guard=0x0) : "HONEYPOT-FAKE-0000DEAD" [decoy branch detected]
  Coupled BV32 Gate        : ((w3 ^ 0x13572468) * 0x045d9f3b) == 0x8b803610 (mod 2^32)
  Solved Guard Witness     : auth_factor = 0x41504558 ("APEX")
  Unlocked True Signature  : "NXAPEX-REAL-9C576F0BFE295662"
  Runtime Events Handled   : Raw SVC #0=12, Consistent ProcFS=3, CNTVCT_EL0=2, ARM64-SMC=3`
  },

  antifrida: {
    label: '02 DR0 硬件断点与多波 SMC (frida/smc)',
    target: 'samples/anti_frida_smc_lab',
    promptAddr: '0x04001030',
    isa: 'x86_64 ELF64',
    guard: 'DR0-DR3 0-Byte .text + CR4.TSD VClock',
    engine: 'CRC32=0x52748084 · RDTSC +16 · W^X SMC',
    quickCmds: [
      'vclock on',
      'smc arm',
      'frida load docs/demo_frida_zero_hook.js',
      'frida run',
      'smc waves',
      'pdc smc_wave_2'
    ],
    views: {
      disasm: `; Dynamically Captured Wave #2 @ 0x04002000 (4-KiB W^X Page-Fault Transition)
; check_auth_pin @ 0x04001030 has 0 bytes modified in .text (CRC32=0x52748084)
0x04002000 <smc_wave_2+0x00>:  48 b8 32 45 56 41 57 43 4d 53  movabs rax, 0x534d435741564532
0x0400200a <smc_wave_2+0x0a>:  48 31 f8                       xor    rax, rdi
0x0400200d <smc_wave_2+0x0d>:  48 69 c0 37 13 00 00           imul   rax, rax, 0x1337
0x04002014 <smc_wave_2+0x14>:  c3                             ret`,
      ssa: `; NXIR SSA Lifted from Captured SMC Wave #2 (0x04002000)
func smc_wave_2(arg1_rdi_0):
  bb_0:
    rax_1 = CONST64(0x534d435741564532)       ; "SMCWAVE2"
    rax_2 = XOR64(rax_1, arg1_rdi_0)
    rax_3 = MUL64(rax_2, 0x1337)
    RET rax_3`,
      decomp: `// Pseudo-C of Dynamically Unpacked Wave #2 (overwrote Wave #1 in-place @ 0x04002000)
int64_t smc_wave_2(uint64_t arg1_rdi) {
    uint64_t rax = (0x534D435741564532ULL ^ arg1_rdi) * 0x1337ULL;
    return (uint32_t)rax;
}`,
      forged: `// Offline-compiled .rpl handler from GumJS (nxfrida2rpl.py -> frida_zero.rpl)
// Source script:
// Interceptor.attach(Module.findExportByName(null, "check_auth_pin"), {
//   onLeave(retval) { retval.replace(1); }
// });
static void on_dr0_trap_leave(nexus_regs_t *regs) {
    regs->rax = 1ULL;
}`
    },
    initialLog: `nexus:0x00000000> open samples/anti_frida_smc_lab
nexus:0x04001030> vclock on ; vclock step 16 ; smc arm
[VCLOCK ] CR4.TSD=1 enabled: Ring-3 RDTSC trapped in Ring-0 #GP (step = 16 cycles)
[SMC-W^X] Armed 4-KiB RW+NX <-> RO+EXEC page-table monitor
nexus:0x04001030> frida load docs/demo_frida_zero_hook.js ; frida run
  [FRIDA-R0] Hooked check_auth_pin @ 0x04001030 via DR0 (0 bytes modified in .text)
  [GUARD-1 ] TEXT_CRC_OK crc=0x52748084
  [GUARD-2 ] VCLOCK_STEALTH_OK delta=16 (threshold <= 128 cycles)
  [SMC-W^X ] Archived Wave #1 (smc_wave_1, 16B) & Wave #2 (smc_wave_2, 23B)
  [FRIDA-R0] onLeave check_auth_pin: orig=0x0 -> retval.replace(1)
  [RESULT  ] ALL_ANTI_FRIDA_GUARDS_PASSED`
  },

  sofix: {
    label: '03 无节表 .so 脱壳重建 (sofix + angr)',
    target: 'samples/corrupted_packed_demo.so',
    promptAddr: '0x04001140',
    isa: 'x86_64 Shared Object (.so)',
    guard: 'Phdr-Only Loader + DT_INIT_ARRAY',
    engine: 'SoFixer 13 Elf64_Shdr · Claripy BV64',
    quickCmds: [
      'sofix status',
      'sofix dump disk/repaired_vault.so',
      'pdc compute_vault_token',
      'trace func compute_vault_token 0x1337c0de',
      'angr solve compute_vault_token --ret 0x1df8cfc551541af9'
    ],
    views: {
      disasm: `; Decrypted compute_vault_token @ 0x04001140 (after DT_INIT_ARRAY & SoFixer rebuild)
0x04001140:  48 b8 38 58 49 46 4f 53 58 4e  movabs rax, 0x4e58534f46495838
0x0400114a:  48 31 f8                       xor    rax, rdi
0x0400114d:  48 ba b3 01 00 00 00 01 00 00  movabs rdx, 0x100000001b3
0x04001157:  48 0f af c2                    imul   rax, rdx
0x0400115b:  48 89 c2                       mov    rdx, rax
0x0400115e:  48 c1 ea 11                    shr    rdx, 0x11
0x04001162:  48 31 d0                       xor    rax, rdx
0x04001178:  c3                             ret`,
      ssa: `; NXIR SSA Bijection AST for Claripy BV64 Solver
func compute_vault_token(seed_rdi_0):
  bb_0:
    h_1 = XOR64(seed_rdi_0, 0x4e58534f46495838)
    h_2 = MUL64(h_1, 0x00000100000001b3)      ; inv = 0xdcb22ca68cb130bb mod 2^64
    h_3 = XOR64(h_2, LSHR64(h_2, 17))
    h_4 = ADD64(h_3, 0x7f4a7c159e3779b9)
    h_5 = XOR64(h_4, LSHR64(h_4, 23))
    RET h_5`,
      decomp: `// Reconstructed after DT_INIT_ARRAY unpack & PT_DYNAMIC section rebuild
uint64_t compute_vault_token(uint64_t seed) {
    uint64_t h = (seed ^ 0x4E58534F46495838ULL) * 0x00000100000001B3ULL;
    h ^= (h >> 17);
    h += 0x7F4A7C159E3779B9ULL;
    return h ^ (h >> 23);
}`,
      forged: `/* Host-Compilable C99: gcc -O2 -shared -fPIC vault_reconstructed.c -o libvault.so */
#include <stdint.h>

uint64_t compute_vault_token(uint64_t arg1_rdi) {
    uint64_t rax = (arg1_rdi ^ 0x4E58534F46495838ULL) * 0x00000100000001B3ULL;
    rax ^= (rax >> 17U);
    rax += 0x7F4A7C159E3779B9ULL;
    return rax ^ (rax >> 23U);
}
/* Verified: compute_vault_token(0x1337c0deULL) == 0x1df8cfc551541af9ULL */`
    },
    initialLog: `nexus:0x00000000> open samples/corrupted_packed_demo.so ; sofix status
  [SOFIX] Wiped section header table: e_shoff=0xdead0000dead0000, e_shnum=0
  [SOFIX] Phdr-only load: 4 PT_LOAD segments + PT_DYNAMIC + DT_INIT_ARRAY[0] constructor
nexus:0x04000000> sofix dump disk/repaired_vault.so
  [SOFIX] Executed DT_INIT_ARRAY[0] -> Rebuilt 13 Elf64_Shdr entries -> disk/repaired_vault.so
nexus:0x04001140> angr solve compute_vault_token --ret 0x1df8cfc551541af9
  [angr ] Inverted 64-bit XORShift + odd multiplication mod 2^64 -> arg0_rdi = 0x1337c0de [SAT]`
  },

  livedump: {
    label: '04 离线 ET_CORE 堆水合求逆 (minidump)',
    target: 'samples/live_heap_session.core',
    promptAddr: '0x04001051',
    isa: 'Linux ELF64 ET_CORE (PID 4821)',
    guard: 'Offline Heap & Register Hydration',
    engine: 'Heap @ 0x04802000 · TTD rstep · Claripy',
    quickCmds: [
      'minidump status',
      'minidump regions',
      'cont',
      'angr solve 0x04001051 --ret 0x054ebb8ea8102d1c'
    ],
    views: {
      disasm: `; compute_heap_mac @ 0x04001051 (reads session key from hydrated heap 0x04802000)
0x04001051:  48 8b 05 b8 2f 00 00           mov    rax, qword ptr [rip + 0x2fb8] ; -> 0x04802000
0x04001058:  48 8b 50 08                    mov    rdx, qword ptr [rax + 0x08]   ; session_key
0x0400105c:  48 31 fa                       xor    rdx, rdi                      ; nonce ^ session_key
0x0400105f:  48 b8 b3 01 00 00 00 01 00 00  movabs rax, 0x100000001b3
0x04001069:  48 0f af c2                    imul   rax, rdx
0x0400107a:  c3                             ret`,
      ssa: `; NXIR SSA Hydrated with ET_CORE Heap Memory @ 0x04802000
func sub_0x04001051(nonce_rdi_0):
  bb_0:
    ctx_ptr_1  = LOAD64(0x04004010)           ; hydrated pointer = 0x04802000
    sess_key_1 = LOAD64(ctx_ptr_1 + 8)        ; hydrated heap qword = 0x736573736b657939
    mix_1      = MUL64(XOR64(nonce_rdi_0, sess_key_1), 0x100000001b3)
    mac_2      = XOR64(mix_1, 0x4e58484541505639)
    RET mac_2`,
      decomp: `// Pseudo-C evaluated with runtime heap state from Linux ELF64 ET_CORE
uint64_t compute_heap_mac(uint64_t challenge_nonce) {
    // g_live_session_ptr == (SessionVaultCtx *)0x04802000
    uint64_t live_key = g_live_session_ptr->session_key; // 0x736573736B657939ULL
    return ((challenge_nonce ^ live_key) * 0x100000001B3ULL) ^ 0x4E58484541505639ULL;
}`,
      forged: `# Snapshot Inspector: targets/tools/nxminidump.py
$ python3 targets/tools/nxminidump.py inspect samples/live_heap_session.core
  Format   : Linux ELF64 ET_CORE (NT_PRSTATUS PID=4821, 20 x86_64 GPRs)
  Heap VMA : 0x04802000..0x04803000 (RW, SessionVaultCtx)
  Solved   : challenge_nonce = 0x5150cafe -> MAC = 0x054ebb8ea8102d1c`
    },
    initialLog: `nexus:0x00000000> minidump load samples/live_heap_session.core
[MINIDUMP] Loaded Linux ELF64 ET_CORE (PID 4821) | 4 VMAs mapped (heap @ 0x04802000) | RIP=0x04001084
nexus:0x04001084> cont
[SANDBOX ] Resumed snapshot -> verify_session_mac(0x5150cafe) == 1 (exit_code=1)
nexus:0x04001051> angr solve 0x04001051 --ret 0x054ebb8ea8102d1c
[angr    ] Read heap key 0x736573736b657939 @ 0x04802008 -> Solved RDI (nonce) = 0x5150cafe [SAT]`
  },

  win64dll: {
    label: '05 Win64 .dll 导出 Linux C99',
    target: 'samples/win64_crypto_sdk.dll',
    promptAddr: '0x04001020',
    isa: 'Win64 PE32+ DLL (MS-x64 RCX ABI)',
    guard: 'Rebased 0x180000000 -> 0x04000000',
    engine: 'PE Exports · UTF-16LE · C99 Export',
    quickCmds: [
      'exports',
      'wstrings',
      'pdc ComputeLicenseMac',
      'trace func ComputeLicenseMac 0xcafebabe',
      'bundle pack disk/win64_dll_bundle.tar ComputeLicenseMac'
    ],
    views: {
      disasm: `; Win64 PE32+ Export: ComputeLicenseMac @ 0x04001020 (Microsoft x64 ABI: arg1 in RCX)
0x04001020:  48 b8 4c 4c 44 34 36 4e 49 57  movabs rax, 0x57494e3634444c4c ; "WIN64DLL"
0x0400102a:  48 31 c8                       xor    rax, rcx                ; hardware_id in RCX
0x0400102d:  48 ba b3 01 00 00 00 01 00 00  movabs rdx, 0x100000001b3
0x04001037:  48 0f af c2                    imul   rax, rdx
0x0400104e:  c3                             ret`,
      ssa: `; NXIR SSA (Normalized from Microsoft x64 Calling Convention RCX -> arg0)
func ComputeLicenseMac(hwid_rcx_0):
  bb_0:
    t_1 = XOR64(hwid_rcx_0, 0x57494e3634444c4c)
    t_2 = MUL64(t_1, 0x00000100000001b3)
    t_3 = XOR64(t_2, LSHR64(t_2, 19))
    RET t_3`,
      decomp: `// Lifted from Windows x64 PE32+ DLL (__ms_x64 RCX parameter recovery)
uint64_t __ms_x64 ComputeLicenseMac(uint64_t arg1_rcx) {
    // Wide-String XREF: u"NEXUS_WIN64_DLL_SDK_v8.1"
    uint64_t mac = (arg1_rcx ^ 0x57494E3634444C4CULL) * 0x00000100000001B3ULL;
    return mac ^ (mac >> 19);
}`,
      forged: `/* Host Compilation on Linux: gcc -O2 -shared -fPIC dll_reconstructed.c -o libwin64_sdk.so */
#include <stdint.h>

uint64_t ComputeLicenseMac(uint64_t arg1_rcx) {
    uint64_t rax = (arg1_rcx ^ 0x57494E3634444C4CULL) * 0x00000100000001B3ULL;
    return rax ^ (rax >> 19U);
}
/* Verified: ComputeLicenseMac(0xcafebabeULL) == 0xaabe4d5519f72229ULL */`
    },
    initialLog: `nexus:0x00000000> open samples/win64_crypto_sdk.dll ; exports ; wstrings
[PE32+] Loaded Win64 DLL (3 exports: ComputeLicenseMac, VerifyEnterpriseSerial, GetSdkWideIdentity)
[WSTR ] 0x04003020 | u"NEXUS_WIN64_DLL_SDK_v8.1"
nexus:0x04001020> trace func ComputeLicenseMac 0xcafebabe
[TRACE] MS-x64 RCX=0xcafebabe -> Final Return RAX = 0xaabe4d5519f72229
nexus:0x04001020> bundle pack disk/win64_dll_bundle.tar ComputeLicenseMac
[BUNDLE] Exported C99 source, header & Python3 verifier -> disk/win64_dll_bundle.tar`
  },

  scale_fuzz: {
    label: '06 OLLVM 反平坦化与快照 Fuzz',
    target: 'samples/cpp_ollvm_lab',
    promptAddr: '0x04001180',
    isa: 'C++20 RTTI + OLLVM Flattened',
    guard: 'In-Kernel Snapshot Greybox Fuzzer',
    engine: '1,067 .eh_frame · deflat/mba · Snapshot Fuzz',
    quickCmds: [
      'rtti',
      'deflat',
      'mba',
      'fuzz 400 AAAA',
      'audit'
    ],
    views: {
      disasm: `; OLLVM Control-Flow Flattened Dispatcher @ 0x04001180
0x04001188:  81 bd fc fe ff ff 00 11 00 00  cmp    dword ptr [rbp - 0x104], 0x1100
0x04001192:  0f 84 48 00 00 00              je     0x040011e0 <state_check_byte_0> ; 'F'
0x04001198:  81 bd fc fe ff ff 00 22 00 00  cmp    dword ptr [rbp - 0x104], 0x2200
0x040011a2:  0f 84 62 00 00 00              je     0x0400120a <state_check_byte_1> ; 'U'`,
      ssa: `; OLLVM De-Flattened State Transitions + 256-Vector MBA Verification
; MBA Original : (x ^ y) + 2 * (x & y)
; MBA Reduced  : ADD64(x, y)   [256 / 256 64-bit vectors verified equal]
state_0x1100 --(input[0] == 'F')--> state_0x2200 --(input[1] == 'U')--> state_0x3300 --('Z')--> state_0x4400 --('!')--> EXIT_0`,
      decomp: `// De-flattened C++20 Polymorphic Method (ZenithVaultCipher : public CipherModule)
int32_t verify_ollvm_fuzz_gate(const uint8_t *buf) {
    // VTable Slot #3 (+0x18): ZenithVaultCipher::transform(uint32_t, uint32_t) const
    if (buf[0] == 'F' && buf[1] == 'U' && buf[2] == 'Z' && buf[3] == '!') {
        return 0;
    }
    return -1;
}`,
      forged: `// Fuzzer Corpus & RTTI Recovery Summary
{
  "fuzzer": { "seed": "AAAA", "solution": "FUZ!", "executions": 77, "search_space": "2^32" },
  "rtti":   { "class": "ZenithVaultCipher", "base": "CipherModule", "vtable_slots": 4 },
  "scale":  { "eh_frame_recovered_funcs": 1067, "smp_cores": 4, "hash_slots": 131072 }
}`
    },
    initialLog: `nexus:0x00000000> open samples/cpp_ollvm_lab ; rtti ; deflat ; mba
[C++ RTTI] Recovered 'ZenithVaultCipher' : public 'CipherModule' (4-slot vtable @ 0x04001380)
[DEFLAT  ] Reconstructed OLLVM switch transitions: 0x1100 -> 0x2200 -> 0x3300 -> 0x4400 -> 0x7777
[MBA-256 ] Simplified '(x ^ y) + 2*(x & y)' => 'x + y' (256/256 test vectors matched)
nexus:0x04001180> fuzz 400 AAAA
[FUZZER  ] Corpus evolved: #00 "AAAA"(cov:78) -> #01 "FAAA"(83) -> #02 "FUAA"(88) -> #03 "FUZA"(93) -> #04 "FUZ!"
[FUZZER  ] Reached target exit=0 state in 77 snapshot executions`
  }
};

/* ==========================================================================
   2. Interactive 8-Scenario Diagnostic Router Data (#router)
   ========================================================================== */
const DIAGNOSTIC_ROUTES = [
  {
    id: 'honeypot',
    cat: 'Unidbg 受限场景 · 静默伪造分支',
    catClass: 'cat-unidbg',
    title: '模拟执行无报错且返回签名字符串，但服务端校验始终失败',
    verdict: '建议方案：NEXUS-RE OS (jnisolve 门控求逆)',
    playgroundKey: 'antiunidbg',
    rootCause: '部分加固 .so 在辅助校验参数不匹配时不会抛异常或崩溃，而是转向伪造分支（Decoy Branch）输出格式合法但数值无效的签名（如示例中的 HONEYPOT-FAKE-0000DEAD）。仅传入默认参数 0 进行具体值模拟不易发现此类分支切换。',
    recipe: `open samples/arm64_anti_unidbg_demo.so
jnirun signWithGuard "pay=999"      # 默认参数运行，观察输出 "HONEYPOT-FAKE-0000DEAD"
jnisolve signWithGuard "pay=999"    # 对 32 位算术门控求模逆 -> 0x41504558 ("APEX")
bundle pack disk/anti_unidbg_bundle.tar`,
    outcome: 'jnisolve 自动记录参数上的 32/64 位双射算术操作并计算模逆，对比默认路径与解锁路径的输出差异，获取真实分支签名 "NXAPEX-REAL-9C576F0BFE295662"。'
  },
  {
    id: 'rawsvc',
    cat: 'Unidbg 受限场景 · 内联系统调用',
    catClass: 'cat-unidbg',
    title: 'Unidbg 提示未处理的系统调用，或 /proc/self/maps 基址与包名比对失败',
    verdict: '建议方案：NEXUS-RE OS (Raw SVC#0 + jnivfs)',
    playgroundKey: 'antiunidbg',
    rootCause: '样本不经过 libc.so 的 open/read 导出函数，直接使用 ARM64 SVC #0 指令读取 /proc/self/{maps,status,cmdline}，并交叉比对 JNI 包名、当前 .so 加载基址与 TracerPid: 0。手工挂载静态伪造文件容易因基址或包名不一致而未通过检查。',
    recipe: `open samples/arm64_anti_unidbg_demo.so
jnivfs status
jnivfs cat /proc/self/maps
jnitrace signWithGuard "pay=999"`,
    outcome: 'unidbg_jni.rpl 在 UC-SMT 推导出包名时，同步生成基址 (04000000-)、包名与 TracerPid: 0 一致的虚拟 ProcFS 内容，并直接分发 12 类常见 AArch64 SVC #0 系统调用。'
  },
  {
    id: 'frida_crc',
    cat: 'Frida 受限场景 · 代码段完整性校验与多点监控',
    catClass: 'cat-frida',
    title: '挂载 Frida Interceptor.attach 后进程崩溃，或需同时无损监控超过 4 个导出函数',
    verdict: '建议方案：NEXUS-RE OS (DR0-DR3 + 64 槽 pghook 页保护钩子)',
    playgroundKey: 'antifrida',
    rootCause: '用户态 Interceptor 需要在目标函数入口写入 0xE9/0xCC 跳板字节，易触发 .text 段 CRC32 自检；而纯硬件调试寄存器仅有 DR0-DR3 四个槽位。',
    recipe: `# 4 个以内目标可使用 DR0-DR3 执行 Frida 脚本：
open samples/anti_frida_smc_lab ; vclock on ; frida load docs/demo_frida_zero_hook.js ; frida run
# 超过 4 个目标可使用 64 槽 RO+NX 页保护零字节钩子 (宿主机一键执行)：
./nxre hook samples/wild_simd_tls_cipher.so wild_sbox_stream wild_seal_simd wild_stage_0 wild_stage_1 wild_stage_2`,
    outcome: '结合 CPU DR0-DR3 硬件断点与 64 槽 4-KiB RO+NX 页表执行陷阱 (pghook) + TF 单步重装机制，在 .text 段零字节改写 (modified_bytes=0) 前提下完成多函数入参追踪与返回值替换。'
  },
  {
    id: 'rdtsc_cntvct',
    cat: 'Frida / Unidbg 受限场景 · 硬件计数器测时',
    catClass: 'cat-frida',
    title: '开启 Stalker 或指令级追踪后超时卡顿、跳入错误分支',
    verdict: '建议方案：NEXUS-RE OS (CR4.TSD / CNTVCT 虚拟时钟)',
    playgroundKey: 'antifrida',
    rootCause: '样本在关键代码段前后执行两次 x86 RDTSC 或 ARM64 MRS CNTVCT_EL0，检查差值是否超出阈值（如 <= 128 cycles）。用户态插桩重编译开销较大，且用户态权限无法拦截非特权计时指令。',
    recipe: `# x86_64 / Win64 样本启用 CR4.TSD 虚拟时钟：
vclock on ; vclock step 16 ; run
# ARM64 JNI 样本默认固定 CNTVCT_EL0 步长 (+16 ticks/read)：
jnitrace signWithGuard "pay=999"`,
    outcome: '分别通过 Ring-0 #GP 异常（x86）与系统寄存器拦截（ARM64）接管计数器读取，按固定步长返回虚拟时间戳，使测时结果不受后台追踪或符号求解耗时影响。'
  },
  {
    id: 'multi_smc',
    cat: '动态脱壳场景 · 多波自修改代码',
    catClass: 'cat-frida',
    title: '运行期在同一内存地址多次原地覆写指令（多波 SMC）',
    verdict: '建议方案：NEXUS-RE OS (4-KiB W^X 页表监控)',
    playgroundKey: 'antifrida',
    rootCause: '多波自修改代码先解密执行第 1 波指令，随后在原虚拟地址二次异或覆写出第 2 波指令。静态反汇编无法看到明文，进程结束后的单次内存转储则会丢失已被覆盖的第 1 波逻辑。',
    recipe: `open samples/anti_frida_smc_lab
vclock on ; smc arm
smc run HYPERION
smc waves ; pdc smc_wave_2 ; smc dump 2 disk/smc_wave2.bin`,
    outcome: '利用 4-KiB 页表 RW+NX <-> RO+EXEC 权限切换，在每波代码写入完成并首次取指触发缺页时自动保存镜像快照并注册函数符号，可直接用 pdc 反编译任意波次。'
  },
  {
    id: 'live_coredump',
    cat: 'Frida 受限场景 · 禁止 ptrace 与堆依赖',
    catClass: 'cat-frida',
    title: '目标进程禁止 ptrace 附加，但算法依赖运行期堆内存上的会话密钥',
    verdict: '建议方案：NEXUS-RE OS (ET_CORE 快照水合 + angr)',
    playgroundKey: 'livedump',
    rootCause: '在线调试受限，而单独静态加载二进制又缺少初始化阶段分配在堆内存（如 0x04802000）上的动态密钥结构体。',
    recipe: `minidump load samples/live_heap_session.core
minidump status ; minidump regions
cont
angr solve 0x04001051 --ret 0x054ebb8ea8102d1c`,
    outcome: '直接加载离线采集的 Linux ELF64 ET_CORE 转储，将堆、栈与寄存器状态原址映射至沙箱，结合 0x04802000 堆上密钥反解目标输入参数 0x5150cafe。'
  },
  {
    id: 'wiped_shdr',
    cat: '畸形二进制场景 · 节头表抹除',
    catClass: 'cat-unidbg',
    title: 'IDA / Ghidra 打开 .so 报节头表损坏（e_shoff=0xDEAD...），代码段加密',
    verdict: '建议方案：NEXUS-RE OS (SoFixer 构造器脱壳重建)',
    playgroundKey: 'sofix',
    rootCause: '样本抹除了 Elf64_Shdr 节头表（e_shnum=0），仅保留动态链接器所需的 PT_LOAD 与 PT_DYNAMIC，并通过 DT_INIT_ARRAY 构造函数在加载期解密代码段。',
    recipe: `open samples/corrupted_packed_demo.so
sofix status
sofix dump disk/repaired_vault.so
pdc compute_vault_token`,
    outcome: '仅凭程序头表装载镜像，无 Hook 执行完 DT_INIT_ARRAY 解密构造函数后，从 PT_DYNAMIC 逆向推导出 13 项标准 Elf64_Shdr 节表，输出可由 IDA/Ghidra 分析及宿主机 dlopen() 加载的 ELF 文件。'
  },
  {
    id: 'c99_forge',
    cat: '工程集成场景 · 多基本块 C99 切片与千组对拍',
    catClass: 'cat-unidbg',
    title: '含循环、S-Box 查表、SSE2 向量与 TLS 金丝雀的函数需提取为独立 C99 并验证等价性',
    verdict: '建议方案：NEXUS-RE OS (./nxre slice --verify 1000)',
    playgroundKey: 'wildslice',
    rootCause: '生产环境带 -O2 -fPIC -fstack-protector-strong -msse2 编译的二进制普遍包含 XMM 128 位向量指令、.rodata 查找表与 fs:[0x28] 校验；人工翻译汇编易出错且缺乏自动化等价证明。',
    recipe: `./nxre slice samples/wild_simd_tls_cipher.so wild_seal_simd -o ./wild_seal.c --verify 1000
gcc -O2 -shared -fPIC ./wild_seal.c -o ./libwild_seal.so
# Win64 PE32+ .dll 同样支持零重打包切片与千组硬件对拍：
./nxre slice samples/win64_crypto_sdk.dll ComputeLicenseMac -o ./win64_mac.c --verify 1000`,
    outcome: '自动提取目标函数 CFG 闭包、内部辅助子函数与 .rodata 只读表，生成无外部依赖的可编译 C99 源码，并在 Ring-3 硬件沙箱内执行 1,000 组随机输入差分对拍（0 误差后落盘）。'
  }
];

/* ==========================================================================
   3. 7-Subsystem Technical Telemetry Data (#enterprise-lab)
   ========================================================================== */
const ENTERPRISE_SIMS = {
  antiunidbg: {
    cmd: 'nexus> open samples/arm64_anti_unidbg_demo.so ; jnivfs status ; jnirun signWithGuard "pay=999" ; jnisolve signWithGuard "pay=999" ; bundle pack disk/anti_unidbg_bundle.tar',
    metrics: [
      {
        title: '1. 内联 SVC #0 分发与一致虚拟 ProcFS',
        badge: '12 Raw SVCs · pkg == cmdline == maps',
        detail: '直接拦截绕过 libc 的 ARM64 SVC #0 指令，动态生成加载基址 (04000000-)、TracerPid: 0 与 UC-SMT 包名保持一致的 /proc/self/* 文件内容。'
      },
      {
        title: '2. CNTVCT_EL0 虚拟计数器与 ARM64 SMC',
        badge: 'MRS CNTVCT_EL0 +16 ticks · TPIDR_EL0 · IC IVAU',
        detail: '拦截 ARMv8 虚拟计数器读取并返回固定步长 16 ticks，预置 Bionic TLS 栈金丝雀，支持运行期 SMC 解密与指令缓存同步。'
      },
      {
        title: '3. jnisolve 伪造分支检测与模逆求解',
        badge: 'Decoy Detection · BV32 Inverse 0x41504558',
        detail: '检测默认入参 0 落入的伪造签名分支 (HONEYPOT-FAKE-0000DEAD)，对 32 位耦合乘法异或门控求模逆得出 "APEX" 并还原真实签名。'
      }
    ],
    output: `[JNIVFS  ] Coherent Dynamic ProcFS: pkg="com.nexus.apex" == /proc/self/cmdline == /proc/self/maps (04000000- r-xp) | TracerPid: 0
[RAW-SVC ] Handled 12 inline ARM64 SVC #0 syscalls: openat("/proc/self/{status,maps,cmdline}"), getpid()==4821, mprotect(RWX)
[ARM64-EL0] MRS TPIDR_EL0 (+0x28 canary 0x4e58554e49444247) | MRS CNTVCT_EL0 +16 ticks | IC IVAU + DC CVAU SMC synced
[BASELINE] jnirun signWithGuard("pay=999", guard=0x0) -> "HONEYPOT-FAKE-0000DEAD" (decoy branch detected)
[JNISOLVE] Inverted Coupled BV32 Gate: ((guard ^ 0x13572468) * 0x045d9f3b) == 0x8b803610 (mod 2^32) -> guard = 0x41504558 ("APEX")
[UNLOCKED] Re-executed with guard=0x41504558 -> "NXAPEX-REAL-9C576F0BFE295662" (archived to disk/anti_unidbg_bundle.tar)`
  },
  hyperion: {
    cmd: 'nexus> minidump load samples/live_heap_session.core ; angr solve 0x04001051 --ret 0x054ebb8ea8102d1c ; open samples/anti_frida_smc_lab ; vclock on ; smc arm ; frida load docs/demo_frida_zero_hook.js ; frida run ; pdc smc_wave_2',
    metrics: [
      {
        title: '1. 离线进程快照水合 (ET_CORE / NXMD)',
        badge: 'ELF64 ET_CORE -> Heap 0x04802000',
        detail: '无需向目标进程注入代理，直接将 Linux core dump 的堆、栈与寄存器原址映射至沙箱，由 Claripy 读取堆上密钥求解输入参数。'
      },
      {
        title: '2. 零字节 DR0-DR3 Frida 脚本与 64 槽 pghook',
        badge: 'Interceptor.attach + 64-Slot RO+NX Hook',
        detail: '兼容 Frida onEnter/onLeave 语法绑定 DR0-DR3，并提供 64 槽 4-KiB 页保护零字节钩子 (pghook)，不改动 .text 字节，保持 CRC32 一致。'
      },
      {
        title: '3. CR4.TSD 虚拟时钟与 W^X 多波 SMC 捕获',
        badge: 'RDTSC +16 cycles · Wave #1/#2 -> Pseudo-C',
        detail: '设置 CR4.TSD 在 Ring-0 拦截用户态 RDTSC 返回固定 16 周期增量；利用 4-KiB 页表权限乒乓逐波归档原地覆写的自修改代码。'
      }
    ],
    output: `[MINIDUMP] Loaded ELF64 ET_CORE 'samples/live_heap_session.core' (PID 4821) | HEAP_CTX=0x04802000 | cont -> exit_code=1
[angr-SMT] Claripy AST: <BV64 ((arg0_rdi ^ 0x736573736b657939) * 0x100000001b3) ^ 0x4e58484541505639> -> SAT arg0 = 0x5150cafe
[FRIDA-R0] Attached Hook #1 -> check_auth_pin @ 0x04001030 [HW DR0 EXEC | .text CRC32=0x52748084]
[STDOUT  ] [GUARD-1] TEXT_CRC_OK   |   [GUARD-2] VCLOCK_STEALTH_OK delta=16
[SMC-W^X ] Wave #1 -> smc_wave_1 @ 0x04002000 (16B)  |  Wave #2 -> smc_wave_2 @ 0x04002000 (writer=0x04001354, 23B)
[FRIDA-R0] onEnter pin=0xdeadbeef -> onLeave retval.replace: 0x0 -> 0x1 -> ALL_ANTI_FRIDA_GUARDS_PASSED
[HEX-LIFT] int64_t smc_wave_2(uint64_t arg1_rdi) { rax = (0x534d435741564532 ^ rdi) * 0x1337; return eax; }`
  },
  aiforge: {
    cmd: 'host$ make demo   # Runs 6 end-to-end cases (.so + ARM64 JNI + Win64 .dll + Anti-Frida + Anti-Unidbg + Wild SSE2/TLS C99 Slice) & host verification',
    metrics: [
      {
        title: '1. 双串口批处理控制、NXIO 流式导入与热插件',
        badge: 'COM1 14 MCP Tools + COM2 NXIO / .rpl',
        detail: '通过 COM1 驱动 14 个标准化分析工具，COM2 同时支持零重打包流式传入任意宿主机二进制 (NXIO) 与在线编译注入 .rpl 内核插件。'
      },
      {
        title: '2. 多基本块 C99 函数切片与 1,000 组硬件对拍',
        badge: 'SSE2 + S-Box + TLS -> 1000/1000 Verified C99',
        detail: 'slice 将含循环、.rodata S-Box 与 XMM 指令的真实 -O2 函数提升为独立 C99，经 1,000 组硬件随机输入对拍一致后交由宿主机 gcc 编译加载。'
      },
      {
        title: '3. SMT-LIB2 QF_BV 导出与单样本微镜像',
        badge: 'QF_BV .smt2 + *_bundle.tar + ~6.4MB ISO',
        detail: '同步导出标准 SMT-LIB2 位向量约束脚本、POSIX .tar 工程包以及单样本可引导微镜像。'
      }
    ],
    output: `[CASE 01..03] Rebuilt wiped .so (0x1337c0de + QF_BV .smt2), solved Zero-Mock JNI, lifted Win64 DLL to Linux .so (0xcafebabe)
[CASE 04..05] Hydrated ET_CORE heap -> 0x5150cafe | DR0 Frida + SMC Wave #2 | Raw SVC #0 + jnisolve 0x41504558 -> "NXAPEX-REAL-9C576F0BFE295662"
[CASE 06    ] Wild -O2 SSE2+TLS .so: 9 simultaneous pghook (modified_bytes=0) + wild_seal_simd C99 slice (1000/1000 Ring-3 vectors PASS)
[HOST-CHECK ] gcc -O2 -shared -fPIC wild_seal_simd.c, vault_reconstructed.c & win64_dll.c -> dlopen()/ctypes verified [PASS]
[MINI-ISO   ] Built standalone bootable image: build/demo_deliverables/nexus-mini.iso (~6.4 MiB)`
  },
  sofix: {
    cmd: 'nexus> open samples/corrupted_packed_demo.so  ;  sofix dump disk/repaired_vault.so  ;  pdc compute_vault_token',
    metrics: [
      {
        title: '1. 无节表程序头容错装载 (Phdr-Only)',
        badge: 'e_shoff = 0xDEAD0000DEAD0000 -> OK',
        detail: '当节头表被抹除、e_shnum=0 时，参照 Android linker64 仅依据 PT_LOAD 与 PT_DYNAMIC 映射段并从 DT_GNU_HASH 推导动态符号数。'
      },
      {
        title: '2. 无 Hook 构造函数自解密执行',
        badge: 'DT_INIT_ARRAY -> 64B .upxtext decrypted',
        detail: '处理 RELATIVE/GLOB_DAT 重定位后直接运行 DT_INIT_ARRAY 脱壳函数，不插入用户态钩子指令。'
      },
      {
        title: '3. PT_DYNAMIC 节头表重建与落盘',
        badge: '13 Elf64_Shdr Entries Rebuilt',
        detail: '完成虚拟地址到文件偏移对齐与 GOT 还原，生成 .dynsym/.dynstr/.rela.dyn/.text/.init_array/.shstrtab 并自动重载反编译。'
      }
    ],
    output: `[SOFIX] Inspecting 'samples/corrupted_packed_demo.so' (SONAME: libvault_corrupted.so)
  [!] Wiped section table: e_shoff=0xdead0000dead0000, e_shnum=0, shstrndx=0xffff
  [+] Phdr-Only Fallback: 4 PT_LOAD segments | PT_DYNAMIC=14 tags | DT_GNU_HASH -> 6 dynsyms
  [+] Unpack Constructor: Applied 4 RELA relocs -> Executed DT_INIT_ARRAY[0] @ 0x04001020
  [+] Realigned VMA->File & Rebuilt 13 Elf64_Shdr sections -> Saved 'disk/repaired_vault.so' (17,344 B)

uint64_t compute_vault_token(uint64_t seed) {
    uint64_t h = (seed ^ 0x4e58534f46495838ULL) * 0x100000001b3ULL;
    return ((h ^ (h >> 17)) + 0x7f4a7c159e3779b9ULL) ^ ...;
}`
  },
  zeromock: {
    cmd: 'nexus> open samples/arm64_jni_sign_demo.so  ;  jnitrace signRequest "order_id=9527&amt=100"',
    metrics: [
      {
        title: '1. 236 槽 JNIEnv* 与 RegisterNatives 捕获',
        badge: 'JNI_OnLoad -> fn_hidden_arm64_signer',
        detail: '在内置 ARM64 解释器上运行 JNI_OnLoad，拦截 RegisterNatives 记录未导出的动态注册函数地址。'
      },
      {
        title: '2. 指令流与内存读写追踪',
        badge: 'Register Deltas + Memory Read/Write Log',
        detail: '按指令记录 AArch64 通用寄存器变化与堆栈读写字节流。'
      },
      {
        title: '3. 惰性代理句柄与 UC-SMT 属性回填',
        badge: '3/3 Environment Constraints Solved',
        detail: '为未知 JNI 调用分发符号代理句柄，在字符串与整数比较分支处自动回填 ro.build.tags、包名与 SDK_INT >= 31。'
      }
    ],
    output: `[UNIDBG-JNI] ARM64 Bionic + 236-Slot JNIEnv Sandbox (libnexus_sign_a64.so)
  [REGISTER-NATIVES] com/nexus/security/SignBridge.signRequest(Ljava/lang/String;)Ljava/lang/String; -> 0x04001050
  [UC-SMT #1] Auto-backfilled Bionic prop : ro.build.tags == "release-keys"
  [UC-SMT #2] Auto-backfilled JNI String  : android/app/ActivityThread.currentPackageName == "com.nexus.enterprise"
  [UC-SMT #3] Auto-backfilled JNI Int     : android/os/Build$VERSION.SDK_INT >= 31 -> 31
  [TRACE-CODE] 0x040011c8 <fn_hidden_arm64_signer+0x178> eor x24, x24, x11 | X24: 0xcbf29ce484222325 -> 0xcbf29ce48422234a
  [TRACE-MEM ] [MEM-RD 1B] @ 0x20000140 => 0x6f ('o')  |  [MEM-WR 1B] @ 0x7ffffb80 <= 0x4e ('N')
  [JNI-RESULT] jstring -> "NXSIGN-A64-5EAB6F17592C0E6C"`
  },
  angr: {
    cmd: 'nexus> trace func compute_vault_token 0x1337c0de  ;  angr solve compute_vault_token --ret <token>  ;  angr explore _start --find grant_access',
    metrics: [
      {
        title: '1. 跨架构函数级指令与内存追踪',
        badge: '8,192-Entry Ring Buffer',
        detail: '支持单独调用 .so/.dll 导出函数或完整可执行文件，记录寄存器增量与内存访问并支持按寄存器做逆向切片。'
      },
      {
        title: '2. SimulationManager 路径状态探索',
        badge: 'active / found / avoided / pruned',
        detail: '支持 angr explore --find --avoid，在 x86_64 与 ARM64 条件分支收集路径谓词并剪除不可满足分支。'
      },
      {
        title: '3. Claripy 64 位双射模逆与位向量求解',
        badge: 'Newton-Raphson mod 2^64 + XORShift Inverse',
        detail: '针对 64 位奇数乘法与右移异或组成的双射散列变换直接执行解析求逆，并将结果代回原函数核验。'
      }
    ],
    output: `[TRACE] compute_vault_token(0x1337c0de) -> 12 insns traced | 1 mem op | Final RAX = 0x1df8cfc551541af9
[angr]  <Project 'disk/repaired_vault.so' arch=x86_64> :: Lifting compute_vault_token(BVS("arg0_rdi", 64))
  Claripy Return AST : <BV64 ((((arg0_rdi ^ 0x4e58534f46495838) * 0x100000001b3) ^ LSHR(17)) + 0x7f4a7c159e3779b9) ^ LSHR(23)>
  BV64 Bijection SMT : Borrow-Lift + Newton-Raphson mod 2^64 (0xdcb22ca68cb130bb) -> XOR
  SMT Status         : SAT [VERIFIED: compute_vault_token(0x1337c0de) == 0x1df8cfc551541af9]

[angr]  <SimulationManager with 1 found, 25 avoided, 0 active>
  posix.dumps(0)     : "NEXUS{r1ng0_dyn4m1c_pwn}" (x86_64)  |  "ARM64{a64_r1ng0_xemu_ok}" (AArch64)`
  },
  scale: {
    cmd: 'nexus> open samples/commercial_stripped_app.elf  ;  unwind  ;  scale bench  ;  wstrings',
    metrics: [
      {
        title: '1. .eh_frame 异常展开表函数边界恢复',
        badge: '1,067 Stripped Functions Recovered',
        detail: '针对 strip --strip-all 剥离符号且编译开启 -O2 -fomit-frame-pointer 的二进制，解析 DWARF CFI 恢复函数起止边界与 @plt 桩。'
      },
      {
        title: '2. 4 核 APIC SMP 并行交叉引用扫描',
        badge: '4 Cores · 2,240+ XREFs Indexed',
        detail: '将代码段与只读数据段划分为 64 个任务块，在 4 颗核心上并行提取调用边、数据引用与 UTF-16LE 宽字符串。'
      },
      {
        title: '3. 128MB 分配区与 131K 槽位哈希索引',
        badge: 'Avg 1.04 Probes · O(1) Lookup',
        detail: '采用 131,072 槽位开放寻址 FNV-1a 哈希表替代线性遍历，配合 16 槽 LRU 反编译缓存降低大样本浏览延迟。'
      }
    ],
    output: `[UNWIND-CFI] Parsed .eh_frame (1 CIE, 1,062 FDEs) + .rela.dyn -> Recovered 1,067 stripped -O2 functions
[SCALE-SMP]  4-Core Parallel Indexer (64 chunks): 1,283+ syms | 1,067 funcs | 2,240 xrefs | Arena: 14.2 / 128 MiB
[SCALE-BENCH] 4,096 Lookups RDTSC Microbenchmark:
  O(1) FNV-1a Hash (131,072 slots) :   42 cycles/query (avg 1.04 probes)
  O(log N) Sorted Interval Search  :   98 cycles/query (depth <= 11)
  Legacy O(N) Linear Scan Baseline : 2,164 cycles/query
[WSTRINGS] Found 3 UTF-16LE literals with code XREFs (u"NEXUS_ENTERPRISE_CORE_v8.0")`
  }
};

const TIER_WORKSHOPS = {
  beginner: {
    storyTitle: '阶段一：静态伪 C 反编译、常量解码与 Ring-3 沙箱执行',
    storyText: '以镜像内置的 x86_64 ELF64 样本 crackme_01_xor 为例，演示从装载二进制、查看结构化伪 C 代码到在隔离沙箱内验证输入的完整流程。',
    steps: [
      {
        num: 'STEP 01',
        title: '装载目标 ELF64 可执行文件',
        cmd: 'open samples/crackme_01_xor',
        output: `[ELF64] Loaded 'samples/crackme_01_xor' (x86_64, 15,240 bytes)
[PAGING] Mapped Ring-3 Sandbox @ 0x04001000..0x04005000 (CPL=3, 4-KiB W^X NX=ON)
[TIL] Auto-applied 'linux_x64_sysv.til' (8 recovered function signatures)
[AUTO-PLUGIN] dwarf_sym: mapped 42 source line records | deobf_xor: 1 encoded secret found`,
        plain: '目标程序被映射至独立的 CPL=3 用户态页表区间（0x04000000 起），代码页只读可执行、数据与栈页可读写不可执行（W^X），运行异常由微内核中断表直接捕获。'
      },
      {
        num: 'STEP 02',
        title: '生成 main 函数的结构化伪 C 代码',
        cmd: 'pdc main',
        output: `int64_t main(int32_t argc, char **argv) {
    uint8_t stack_buf[0x40];
    print_vault_banner();
    rax = acquire_candidate_key(argc, argv, stack_buf);
    if (verify_license(rax) != 0) {
        grant_access();
        return 0;
    }
    deny_access();
    return 1;
}`,
        plain: 'pdc（或图形界面 F6 键）将机器码经控制流图重建提升为 C 语法结构，可直接观察到输入字符串经 verify_license 校验后决定是否调用 grant_access。'
      },
      {
        num: 'STEP 03',
        title: '扫描数据段中的编码常量',
        cmd: 'deobf',
        output: `[deobf_xor.rpl] Scanning .rodata & .data for encoded constants...
  [+] HIT @ 0x040012a4 <ENC_VAULT_KEY> | Cipher: Single-Byte XOR (key=0x5A)
      Decoded Plaintext : "NEXUS{r1ng0_dyn4m1c_pwn}" (24 chars)
      Bookmark Added    : DEOBF_STR @ 0x040012a4`,
        plain: 'deobf_xor.rpl 插件扫描只读数据段中的异或/移位混淆字节序列，定位到密钥常量 0x5A 解码后的明文字符串并自动写入地址书签。'
      },
      {
        num: 'STEP 04',
        title: '在用户态沙箱内运行验证并导出报告',
        cmd: 'run NEXUS{r1ng0_dyn4m1c_pwn}  ;  report my_first_audit.md',
        output: `[SANDBOX] Executing in Hardware Ring-3 (CS=0x33, CPL=3)...
[NEXUS NEURAL VAULT v4.2] Authenticating cortical keystream...
[+] ACCESS GRANTED // VAULT UNLOCKED
[REPORT] Exported Markdown Audit Report -> /disk/my_first_audit.md (CRC32 OK)`,
        plain: 'run 命令切换到 CPL=3 执行目标程序验证解码出的输入，report 命令将当前文件的节区信息、函数调用图与书签汇总写入持久化磁盘。'
      }
    ]
  },
  practitioner: {
    storyTitle: '阶段二：处理反插桩检测、伪造签名分支、无节表 .so 与 OLLVM 状态机',
    storyText: '针对移动端与桌面端加固样本中常见的代码自校验、内联系统调用、伪造分支以及节表抹除，使用内置硬件断点与求解命令进行定位。',
    steps: [
      {
        num: 'CASE 01',
        title: 'ARM64 内联 SVC #0 模拟与伪造签名分支求逆',
        cmd: 'open samples/arm64_anti_unidbg_demo.so ; jnirun signWithGuard "pay=999" ; jnisolve signWithGuard "pay=999"',
        output: `[JNIRUN  ] Baseline guard=0 -> "HONEYPOT-FAKE-0000DEAD" (decoy branch)
[JNISOLVE] Handled 12 Raw SVC #0 + Coherent ProcFS + CNTVCT +16 + ARM64 SMC
[JNISOLVE] Inverted BV32 gate -> guard = 0x41504558 ("APEX") -> "NXAPEX-REAL-9C576F0BFE295662"`,
        plain: '合成虚拟 ProcFS 自动对齐包名与加载基址通过内联系统调用检查；jnisolve 通过求逆 32 位算术门控参数，区分出默认参数触发的伪造输出与真实分支输出。'
      },
      {
        num: 'CASE 02',
        title: '零字节硬件断点执行 Frida 脚本与多波 SMC 捕获',
        cmd: 'open samples/anti_frida_smc_lab ; vclock on ; smc arm ; frida load docs/demo_frida_zero_hook.js ; frida run ; pdc smc_wave_2',
        output: `[FRIDA-R0] Armed DR0 @ check_auth_pin (0 bytes modified in .text | CRC32=0x52748084)
[VCLOCK  ] CR4.TSD spoofed dual-RDTSC delta=16 cycles (<= 128)
[SMC-W^X ] Archived Wave #1 & Wave #2 -> Decompiled smc_wave_2 Pseudo-C`,
        plain: '使用 DR0 调试寄存器代替函数头字节改写以维持 .text CRC32，配合 CR4.TSD 固定 RDTSC 增量并通过页表权限切换保存每一轮自修改代码层。'
      },
      {
        num: 'CASE 03',
        title: '无节表 .so 构造器脱壳重建与 C99 工程打包',
        cmd: 'open samples/corrupted_packed_demo.so ; sofix dump disk/fix.so ; bundle pack disk/vault_bundle.tar compute_vault_token',
        output: `[SOFIX ] Rebuilt 13 Elf64_Shdr sections after DT_INIT_ARRAY unpack -> disk/fix.so
[BUNDLE] Packaged clean .so + C99 vault_reconstructed.c + vault_sdk.h + vault_repro.py -> disk/vault_bundle.tar`,
        plain: 'sofix 在执行完初始化解密函数后根据 PT_DYNAMIC 重建标准 ELF 节头表，bundle pack 将目标函数导出为可在宿主机独立编译的 C99 源码包。'
      },
      {
        num: 'CASE 04',
        title: 'OLLVM 控制流反平坦化与覆盖率快照 Fuzzing',
        cmd: 'open samples/cpp_ollvm_lab  ;  deflat  ;  fuzz 400 AAAA',
        output: `[deflat_mba.rpl] Recovered OLLVM transitions: 0x1100('F') -> 0x2200('U') -> 0x3300('Z') -> 0x4400('!')
[FUZZER] Corpus evolved: "AAAA"(cov:78) -> "FAAA"(83) -> "FUAA"(88) -> "FUZA"(93) -> "FUZ!" [EXIT=0]`,
        plain: 'deflat 还原分发器状态转移关系，内核态灰盒 Fuzzer 基于基本块边覆盖率位图反馈保留新语料，77 次快照迭代后找到满足全部状态的输入。'
      }
    ]
  },
  architect: {
    storyTitle: '阶段三：SSA 中间表示审查、逆向时间旅行调试与内核热插件扩展',
    storyText: '面向需要定制分析规则或扩展架构支持的研究人员，直接检查 NXIR SSA 优化过程、挂载外部 GNU GDB 或通过串口注入自定义 C++20 插件。',
    steps: [
      {
        num: 'ARCH 01',
        title: '查看 NXIR SSA 中间表示与 C++ RTTI 虚函数表',
        cmd: 'open samples/cpp_ollvm_lab  ;  rtti  ;  ir dispatch_polymorphic',
        output: `[C++ RTTI] Class 'ZenithVaultCipher' : public 'CipherModule' (_ZTI @ 0x04001328, vptr @ 0x04001380)
  [slot #2 +0x10] 0x040012c0 -> ZenithVaultCipher::module_name() const
  [slot #3 +0x18] 0x040012ca -> ZenithVaultCipher::transform(unsigned int, unsigned int) const
[NXIR-SSA O2] fn dispatch_polymorphic: 1 BB | 19->14 ops | 0 phi | 5 Dead-Flags Eliminated`,
        plain: '支持在反汇编、NXIR SSA 与伪 C 三层视图间切换，并解析 Itanium C++ ABI 的 _ZTI/_ZTV 结构重建类继承层次与虚函数槽位。'
      },
      {
        num: 'ARCH 02',
        title: '32 帧逆向单步回退 (TTD) 与宿主机 GNU GDB 远程连接',
        cmd: 'snap save s0  ;  step 8  ;  rstep 5  ;  gdbstub',
        output: `[TTD] Rewound 5 instruction frames -> RIP restored to 0x04001148 (GPRs & stack restored)
[GDB-RSP] Listening on COM2 (0x2F8) -> Host attach: gdb -ex "target remote /tmp/nexus_com2.sock"`,
        plain: '内核维护 32 帧环形内存与寄存器快照以支持 rstep 逆向单步；执行 gdbstub 后可通过宿主机 GNU GDB 经 COM2 Unix Socket 进行标准 RSP 远程调试。'
      },
      {
        num: 'ARCH 03',
        title: '编写 C++20 .rpl 插件并在运行期经 COM2 热加载',
        cmd: 'python3 targets/tools/hotload_plugin.py targets/tools/sample_hot_plugin.cpp',
        output: `[HOST] Compiled sample_hot_plugin.cpp -> sample_hot_plugin.rpl (ELF64 ET_REL, 0 FPU/SSE)
[COM2] Streaming NEXP frame (4,816 bytes, CRC32=0x94a1c02e) -> In-Kernel Dynamic Linker @ 0x03094000
[PLUGIN] Applied R_X86_64_PC32 relocations & registered command 'vulnhunt'`,
        plain: '基于低 320MB 线性地址空间布局，内核内置的 ELF64 重定位器直接完成 R_X86_64_PC32 符号绑定，无需重启虚拟机即可动态挂载新命令。'
      },
      {
        num: 'ARCH 04',
        title: '导出 14 项 MCP 工具定义与运行 42 项双冷重启回归测试',
        cmd: 'python3 targets/tools/ai_re_agent.py --dump-tools  &&  make test',
        output: `[MCP-SCHEMA] Printed 14 Function-Calling JSON Tool Schemas (COM1 + COM2 NXIO + NXFS)
[REGRESSION] Cold Boot #1 -> Poweroff -> Cold Boot #2 -> ./nxre Host CLI & gcc/dlopen/Z3 (42/42 PASS)`,
        plain: '提供结构化 JSON 工具定义以便接入外部自动化编排脚本，并通过双次断电冷重启、宿主机 ./nxre CLI 与千组硬件差分对拍测试保障各子系统行为一致。'
      }
    ]
  }
};

const PLUGINS = [
  { name: 'func_slicer (Core)', ver: 'Core', cmd: 'slice <fn> <out.c> [N] | ./nxre slice <bin> <fn> --verify 1000', desc: '多基本块 x86_64/Win64 函数切片与千组随机差分验证引擎：支持循环、条件分支、.rodata 查找表、SSE2 128 位向量与 fs:[0x28] 金丝雀提升为可编译 C99。' },
  { name: 'host_io_stealth (Core)', ver: 'Core', cmd: 'pghook <add|status> | cowsnap <save|restore|diff> | smt2 <fn> <ret> | hostio', desc: 'COM2 NXIO 零重打包二进制总线、64 槽 RO+NX 页保护零字节钩子 (modified_bytes=0)、32-MiB 4-KiB 增量写时复制快照与标准 SMT-LIB2 QF_BV 约束导出。' },
  { name: 'unidbg_jni.rpl', ver: 'Plugin', cmd: 'jnirun | jnitrace | jnisolve | jnivfs | jnisnap', desc: 'ARM64 Bionic 与 236 槽 JNIEnv 模拟环境：支持内联 SVC #0 分发、三方一致合成 ProcFS (jnivfs)、CNTVCT_EL0 虚拟计时、ARM64 SMC 同步与 jnisolve 伪造分支求逆。' },
  { name: 'frida_dsl (Kernel)', ver: 'Core', cmd: 'frida load <js> | frida run | nxfrida2rpl.py', desc: '解析 Frida Interceptor.attach({ onEnter, onLeave }) 子集并绑定至 CPU DR0-DR3 硬件执行断点，不修改 .text 段代码字节。' },
  { name: 'vclock_smc (Kernel)', ver: 'Core', cmd: 'vclock on | vclock step 16 | smc arm | smc waves', desc: '基于 CR4.TSD 的用户态 RDTSC/RDTSCP 虚拟时钟与基于 4-KiB W^X 页表权限切换的多波自修改代码（SMC）捕获模块。' },
  { name: 'minidump_loader (Core)', ver: 'Core', cmd: 'minidump load <core|nxmd> | minidump capture', desc: '离线进程内存快照加载器：解析标准 Linux ELF64 ET_CORE 与 NXMD v1，将堆、栈与寄存器状态原址映射至沙箱。' },
  { name: 'artifact_bundler & sofix', ver: 'Core', cmd: 'sofix dump <out.so> | bundle pack <out.tar> [fn]', desc: '无 Hook 执行 DT_INIT_ARRAY 并从 PT_DYNAMIC 重建 Elf64_Shdr 节表；将目标函数导出为标准 C99 源码/头文件、Python3 脚本与微镜像。' },
  { name: 'enterprise_loader.rpl', ver: 'Plugin', cmd: 'wstrings [min] | exports | modgraph | unwind | scale', desc: '提取 UTF-16LE 宽字符串引用、解析 PE/ELF 导入导出表与模块依赖树，配合 .eh_frame 恢复无符号函数与并发哈希索引。' },
  { name: 'deflat_mba.rpl', ver: 'Plugin', cmd: 'deflat [func] | mba [func|expr]', desc: '识别 OLLVM switch 控制流平坦化分发器并重建状态转移边，化简混合布尔算术 (MBA) 表达式并进行 256 向量等价校验。' },
  { name: 'collab_sync.rpl', ver: 'Plugin', cmd: 'sync commit <tag> | sync pull <tag>', desc: '跨会话逆向元数据同步插件，支持增量提交、对比与合并地址书签、注释及内存补丁。' },
  { name: 'symexec_smt.rpl', ver: 'Plugin', cmd: 'symexec [func] [verify] | angr solve | angr explore', desc: '符号路径收集、SimManager 状态探索与 Claripy 64 位位向量模逆求解模块，求解结果可回灌沙箱核验。' },
  { name: 'trace_profiler.rpl', ver: 'Plugin', cmd: 'trace func <fn> <arg> | itrace [N] | imix [func]', desc: '跨架构 (x86_64/Win64/ARM64) 函数与单步寄存器增量记录器、内存读写过滤与指令类型统计。' },
  { name: 'mem_forensics.rpl', ver: 'Plugin', cmd: 'strxref [filter] | memmap | memscan', desc: '四架构字符串到代码交叉引用检索、Ring-3 页表读写执行权限检查与内存字节通配符搜索。' },
  { name: 'cross_emu.rpl', ver: 'Plugin', cmd: 'xemu <arg> | xtrace [N] [arg]', desc: '附带独立虚拟栈与写时复制数据段的 ARM64 (AArch64) 与 RISC-V 64 (RV64IMAC) 指令解释器。' },
  { name: 'yara_flirt.rpl', ver: 'Plugin', cmd: 'yara | flirt', desc: '字节序列通配符 YARA 规则扫描与静态库函数序言 FLIRT 特征识别。' },
  { name: 'dwarf_sym.rpl', ver: 'Plugin', cmd: 'dwarf (auto)', desc: '解析 ELF DWARF v4/v5 .debug_line 行号状态机，在反汇编与伪 C 面板旁标注源文件与行号。' },
  { name: 'dataflow_trace.rpl', ver: 'Plugin', cmd: 'dflow <candidate_input>', desc: '动态单步污点传播追踪，记录输入各字节在通用寄存器与栈帧中的流向。' },
  { name: 'deobf_xor.rpl', ver: 'Plugin', cmd: 'deobf (auto)', desc: '扫描数据段中的 XOR / ROL / ADD 编码字节串，还原可读明文并添加内联注释。' },
  { name: 'crypto_find.rpl', ver: 'Plugin', cmd: 'cryptscan (auto)', desc: '识别二进制中的 AES S-Box、ChaCha20、TEA/XTEA、SHA-256 与 CRC32 常量表地址。' },
  { name: 'cfg_ascii.rpl', ver: 'Plugin', cmd: 'cfg [func_or_addr] | gadgets | fuzz | audit | sarif', desc: '终端函数基本块 ASCII 控制流图渲染，配合内核快照灰盒 Fuzzer 与 CWE SARIF 2.1.0 静态边界审计。' }
];

document.addEventListener('DOMContentLoaded', () => {
  /* 1. Live QEMU HUD Switcher */
  const hudTabsEl = document.getElementById('hud-tabs');
  const hudImgEl = document.getElementById('hud-active-img');
  const hudCapTextEl = document.getElementById('hud-caption-text');
  const hudCapCmdEl = document.getElementById('hud-caption-cmd');

  function selectHudSlide(idx) {
    const slide = HUD_SLIDES[idx];
    if (!slide) return;
    hudImgEl.onerror = () => {
      if (slide.fallbackImg && hudImgEl.src.indexOf(slide.fallbackImg) === -1) {
        hudImgEl.src = slide.fallbackImg;
      }
    };
    hudImgEl.src = slide.img;
    hudImgEl.alt = slide.label;
    hudCapTextEl.textContent = slide.caption;
    hudCapCmdEl.textContent = slide.cmd;
    document.querySelectorAll('.hud-tab').forEach((btn, i) => {
      btn.classList.toggle('active', i === idx);
    });
  }

  HUD_SLIDES.forEach((s, idx) => {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.id = `hud-tab-${s.id}`;
    btn.className = `hud-tab${idx === 0 ? ' active' : ''}`;
    btn.textContent = s.label;
    btn.addEventListener('click', () => selectHudSlide(idx));
    hudTabsEl.appendChild(btn);
  });
  selectHudSlide(0);

  /* 2. Interactive Split-Pane Workbench Playground (#playground) */
  let activePgKey = 'wildslice';
  let activePgView = 'decomp';
  const pgPresetListEl = document.getElementById('pg-preset-list');
  const pgTelemTargetEl = document.getElementById('pg-telem-target');
  const pgTelemIsaEl = document.getElementById('pg-telem-isa');
  const pgTelemGuardEl = document.getElementById('pg-telem-guard');
  const pgTelemEngineEl = document.getElementById('pg-telem-engine');
  const pgCodeDisplayEl = document.getElementById('pg-code-display');
  const pgConsoleLogEl = document.getElementById('pg-console-log');
  const pgPromptLabelEl = document.getElementById('pg-prompt-label');
  const pgCmdInputEl = document.getElementById('pg-cmd-input');
  const pgCmdFormEl = document.getElementById('pg-cmd-form');
  const pgQuickCmdsEl = document.getElementById('pg-quick-cmds');

  function setPgView(viewKey) {
    activePgView = viewKey;
    const sc = PLAYGROUND_SCENARIOS[activePgKey];
    document.querySelectorAll('.pg-view-btn').forEach((b) => {
      b.classList.toggle('active', b.dataset.view === viewKey);
    });
    pgCodeDisplayEl.textContent = sc.views[viewKey] || sc.views.decomp;
  }

  function loadPlaygroundScenario(scKey) {
    const sc = PLAYGROUND_SCENARIOS[scKey];
    if (!sc) return;
    activePgKey = scKey;
    document.querySelectorAll('.preset-chip').forEach((c) => {
      c.classList.toggle('active', c.dataset.pg === scKey);
    });
    pgTelemTargetEl.textContent = sc.target;
    pgTelemIsaEl.textContent = sc.isa;
    pgTelemGuardEl.textContent = sc.guard;
    pgTelemEngineEl.textContent = sc.engine;
    pgPromptLabelEl.textContent = `nexus:${sc.promptAddr}>`;
    pgConsoleLogEl.textContent = sc.initialLog;
    pgConsoleLogEl.scrollTop = pgConsoleLogEl.scrollHeight;
    setPgView(activePgView);

    pgQuickCmdsEl.innerHTML = '<span class="pg-quick-hint">常用命令：</span>';
    ['help', ...sc.quickCmds].forEach((cmd, idx) => {
      const chip = document.createElement('button');
      chip.type = 'button';
      chip.className = 'pg-quick-chip';
      chip.id = `pg-quick-chip-${idx}`;
      chip.textContent = cmd;
      chip.addEventListener('click', () => executePlaygroundCmd(cmd));
      pgQuickCmdsEl.appendChild(chip);
    });
  }

  function executePlaygroundCmd(rawCmd) {
    const cmd = (rawCmd || '').trim();
    if (!cmd) return;
    const low = cmd.toLowerCase();
    const sc = PLAYGROUND_SCENARIOS[activePgKey];

    if (low === 'clear' || low === 'cls') {
      pgConsoleLogEl.textContent = `[CLEARED] Active target: ${sc.target} (${sc.isa})`;
      return;
    }

    let reply = '';
    if (low === 'help' || low === '?') {
      reply = `=== NEXUS-RE OS v11.0 // COMMAND SUMMARY ===
  [C99 & Stealth] slice <fn> <out.c> [N] | pghook <add|status> | cowsnap <save|restore|diff> | smt2 <fn> <ret>
  [ARM64 JNI/SVC] jnisolve <m> "<arg>" | jnivfs <status|cat> | jnirun | jnitrace
  [Ring-0 Hooks ] frida <load|run|clear> | vclock <on|step 16> | smc <arm|waves> | minidump load
  [ELF & Export ] sofix <status|dump> | bundle pack disk/<out.tar> [fn] | pdc (F6) | ir (SSA)
  [SMT & Fuzz   ] angr <solve|explore> | trace func <fn> <arg> | unwind | fuzz | audit | sarif`;
    } else if (low === 'ls') {
      reply = `samples/: wild_simd_tls_cipher.so  arm64_anti_unidbg_demo.so  anti_frida_smc_lab  live_heap_session.core  corrupted_packed_demo.so  arm64_jni_sign_demo.so  win64_crypto_sdk.dll  commercial_stripped_app.elf  cpp_ollvm_lab
docs/   : demo_anti_unidbg.nx  demo_hyperion_antifrida.nx  demo_frida_zero_hook.js  demo_sofix.nx  demo_win64_dll.nx`;
    } else if (low.startsWith('slice') || low.includes('wild_simd') || low.includes('wild_seal')) {
      if (activePgKey !== 'wildslice') loadPlaygroundScenario('wildslice');
      if (low.startsWith('pd ') || low.startsWith('dis')) {
        setPgView('disasm');
        reply = `[DISASM] Decoded SSE2 XMM instructions (movdqu/paddd/pxor/pshufd/pslld) + qword ptr fs:[0x28] TLS canary.`;
      } else {
        setPgView('forged');
        reply = `[SLICER  ] Lifted multi-block CFG + .rodata kWildSbox[256] + 128-bit SSE2 XMM ops -> standalone C99
[DIFFTEST] Hardware Ring-3 vs Lifted C99: 1000 / 1000 randomized vector pairs MATCHED (0 mismatches)`;
      }
    } else if (low.startsWith('pghook')) {
      if (activePgKey !== 'wildslice') loadPlaygroundScenario('wildslice');
      reply = `[PGHOOK] 9 / 64 RO+NX page-guard hooks active (wild_sbox_stream, wild_seal_simd, wild_stage_0..5, wild_pipeline_verify)
  .text modified_bytes = 0 | single-step TF re-arm hits = 9 | Ring-3 FXSAVE64 XMM state preserved`;
    } else if (low.startsWith('cowsnap')) {
      reply = `[COWSNAP] 32-MiB 4-KiB incremental CoW snapshot 's0': dirty_pages=3 (12 KiB delta), FXSAVE64 XMM + FS_BASE restored`;
    } else if (low.startsWith('smt2')) {
      reply = `[SMT-LIB2] Exported standard QF_BV script:
  (set-logic QF_BV)
  (declare-const arg0 (_ BitVec 64))
  (assert (= (bvxor (bvadd (bvxor (bvmul (bvxor arg0 #x4e58534f46495838) #x00000100000001b3) ...) ...) ...) #x1df8cfc551541af9))
  (check-sat) (get-model) ; witness: #x000000001337c0de`;
    } else if (low.startsWith('hostio')) {
      reply = `[HOSTIO] COM2 (0x2F8) NXIO binary streaming bus ready (PUT/GET/CMD with IEEE CRC32 verification).`;
    } else if (low.includes('arm64_anti_unidbg') || low.startsWith('jnisolve') || low.startsWith('jnivfs') || low.startsWith('jnirun')) {
      if (activePgKey !== 'antiunidbg') loadPlaygroundScenario('antiunidbg');
      if (low.startsWith('jnivfs cat')) {
        reply = `04000000-04010000 r-xp 00000000 b3:18 2048  /data/app/~~nx==/com.nexus.apex-1/lib/arm64/libnexus_anti_unidbg.so
20000000-20040000 rw-p 00000000 00:00 0     [anon:libc_malloc]
60000000-60001000 rw-p 00000000 00:00 0     [anon:bionic_tls]  (canary @ +0x28 = 0x4e58554e49444247)
7fff0000-80000000 rw-p 00000000 00:00 0     [stack]`;
      } else if (low.startsWith('jnivfs')) {
        reply = `[JNIVFS] Coherent Synthetic ProcFS:
  Active Package : "com.nexus.apex" (synced with UC-SMT & /proc/self/cmdline)
  Process Status : Pid=4821, Uid=10247, TracerPid=0, Seccomp=2
  Counter Step   : MRS CNTVCT_EL0 = +16 ticks/read (19.2 MHz)`;
      } else if (low.startsWith('jnirun')) {
        setPgView('decomp');
        reply = `[JNIRUN] Executing signWithGuard("pay=999", default_guard=0x0)...
  Handled 12 inline SVC #0 syscalls + CNTVCT_EL0 + ARM64 SMC
  [JNI-RESULT] "HONEYPOT-FAKE-0000DEAD" (default guard=0 entered decoy branch; run jnisolve to invert gate)`;
      } else {
        setPgView('decomp');
        reply = `=== [JNISOLVE // CONCOLIC GUARD REPORT] ===
  [1] Baseline Default (guard=0x00000000) -> "HONEYPOT-FAKE-0000DEAD" (decoy branch)
  [2] Coupled BV32 Gate         : ((w3 ^ 0x13572468) * 0x045d9f3b) == 0x8b803610 (mod 2^32)
  [3] Solved Guard Witness      : auth_factor = 0x41504558 ("APEX")
  [4] Unlocked Branch Output    : "NXAPEX-REAL-9C576F0BFE295662"`;
      }
    } else if (low.includes('anti_frida') || low.startsWith('frida') || low.startsWith('vclock') || low.startsWith('smc')) {
      if (activePgKey !== 'antifrida') loadPlaygroundScenario('antifrida');
      if (low.startsWith('smc waves') || low.includes('smc_wave_2')) {
        setPgView('decomp');
        reply = `[SMC-W^X] Archived 2 self-modifying code waves @ 0x04002000:
  Wave #1: smc_wave_1 (16 B, XOR 0x5A layer)
  Wave #2: smc_wave_2 (23 B, XOR 0xA5 layer) -> Left pane switched to Pseudo-C`;
      } else if (low.startsWith('vclock')) {
        reply = `[VCLOCK] CR4.TSD=1 enabled | Ring-3 RDTSC trapped in Ring-0 #GP | step = 16 cycles`;
      } else {
        setPgView('forged');
        reply = `[FRIDA-R0] Armed DR0 HW_BP_EXEC @ check_auth_pin (0x04001030) — 0 bytes written to .text
  [GUARD-1 ] TEXT_CRC_OK crc=0x52748084  |  [GUARD-2] VCLOCK_STEALTH_OK delta=16
  [FRIDA-R0] onEnter(pin=0xdeadbeef) -> onLeave retval.replace(0 -> 1) -> ALL_ANTI_FRIDA_GUARDS_PASSED`;
      }
    } else if (low.includes('corrupted') || low.startsWith('sofix')) {
      if (activePgKey !== 'sofix') loadPlaygroundScenario('sofix');
      setPgView('decomp');
      reply = `[SOFIX] Executed DT_INIT_ARRAY[0] -> Rebuilt 13 Elf64_Shdr entries -> disk/repaired_vault.so (17,344 B)
  Left pane updated with decrypted compute_vault_token(seed) Pseudo-C`;
    } else if (low.includes('minidump') || low.includes('live_heap') || low === 'cont') {
      if (activePgKey !== 'livedump') loadPlaygroundScenario('livedump');
      setPgView('decomp');
      reply = `[MINIDUMP] Linux ELF64 ET_CORE (PID 4821) heap mapped @ 0x04802000 (session_key=0x736573736b657939)
  cont -> verify_session_mac(0x5150cafe) returned 1 (exit_code=1)`;
    } else if (low.includes('win64') || low.startsWith('exports') || low.startsWith('wstrings')) {
      if (activePgKey !== 'win64dll') loadPlaygroundScenario('win64dll');
      setPgView('forged');
      reply = `[PE32+ DLL] Exports: ComputeLicenseMac, VerifyEnterpriseSerial, GetSdkWideIdentity | UTF-16LE: u"NEXUS_WIN64_DLL_SDK_v8.1"
  Left pane switched to portable C99 export`;
    } else if (low.startsWith('bundle')) {
      setPgView('forged');
      reply = `[BUNDLE] Packaged POSIX ustar archive (manifest.json + Makefile + lib/ + include/*.h + src/*.c + scripts/*_repro.py) to ATA NXFS`;
    } else if (low.startsWith('pdc') || low.startsWith('decomp')) {
      setPgView('decomp');
      reply = `[DECOMP] Switched left pane to structured Pseudo-C view [F6].`;
    } else if (low.startsWith('ir') || low.startsWith('ssa')) {
      setPgView('ssa');
      reply = `[NXIR-SSA] Switched left pane to O2 Medium-Level SSA Microcode.`;
    } else if (low.startsWith('pd') || low.startsWith('dis')) {
      setPgView('disasm');
      reply = `[DISASM] Switched left pane to disassembly view.`;
    } else if (low.startsWith('angr')) {
      reply = activePgKey === 'livedump'
        ? `[angr] Claripy BV64 solved heap-keyed MAC @ 0x04802000 -> arg0_rdi = 0x5150cafe [SAT]`
        : activePgKey === 'win64dll'
          ? `[angr] Claripy BV64 solved MS-x64 ComputeLicenseMac -> arg0_rcx = 0xcafebabe [SAT]`
          : `[angr] Claripy BV64 Newton-Raphson mod 2^64 + XORShift inverse -> seed = 0x1337c0de [SAT]`;
    } else if (low.startsWith('trace')) {
      reply = `[TRACE] Recorded instruction, register-delta, and memory read/write trace (8,192-entry ring buffer).`;
    } else if (low.startsWith('fuzz') || low.startsWith('deflat') || low.startsWith('mba') || low.startsWith('rtti') || low.startsWith('audit')) {
      if (activePgKey !== 'scale_fuzz') loadPlaygroundScenario('scale_fuzz');
      setPgView('ssa');
      reply = `[FUZZER] OLLVM transitions recovered + MBA 256/256 verified + Snapshot Fuzzer found "FUZ!" in 77 executions.`;
    } else {
      reply = `[SHELL] Executed '${cmd}' on ${PLAYGROUND_SCENARIOS[activePgKey].target}. Available demos: help, slice, pghook status, cowsnap diff s0, smt2, jnisolve, frida run, smc waves, sofix dump, pdc, ir`;
    }

    pgConsoleLogEl.textContent += `\n${pgPromptLabelEl.textContent} ${cmd}\n${reply}`;
    pgConsoleLogEl.scrollTop = pgConsoleLogEl.scrollHeight;
  }

  Object.entries(PLAYGROUND_SCENARIOS).forEach(([key, sc]) => {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = `preset-chip${key === activePgKey ? ' active' : ''}`;
    btn.id = `pg-preset-${key}`;
    btn.dataset.pg = key;
    btn.textContent = sc.label;
    btn.addEventListener('click', () => loadPlaygroundScenario(key));
    pgPresetListEl.appendChild(btn);
  });

  document.querySelectorAll('.pg-view-btn').forEach((btn) => {
    btn.addEventListener('click', () => setPgView(btn.dataset.view));
  });

  pgCmdFormEl.addEventListener('submit', (e) => {
    e.preventDefault();
    const val = pgCmdInputEl.value;
    pgCmdInputEl.value = '';
    executePlaygroundCmd(val);
  });

  document.getElementById('pg-clear-btn').addEventListener('click', () => executePlaygroundCmd('clear'));
  document.getElementById('pg-copy-code-btn').addEventListener('click', async (e) => {
    try {
      await navigator.clipboard.writeText(pgCodeDisplayEl.textContent);
      const btn = e.currentTarget;
      const orig = btn.textContent;
      btn.textContent = '已复制';
      setTimeout(() => { btn.textContent = orig; }, 1500);
    } catch (_) {}
  });

  loadPlaygroundScenario('wildslice');

  /* 3. Interactive 8-Scenario Diagnostic Router (#router) */
  let activeRouteIdx = 0;
  const symptomListEl = document.getElementById('router-symptom-list');
  const diagBadgeEl = document.getElementById('diag-verdict-badge');
  const diagTitleEl = document.getElementById('diag-title');
  const diagRootEl = document.getElementById('diag-root-cause');
  const diagRecipeEl = document.getElementById('diag-recipe-code');
  const diagOutcomeEl = document.getElementById('diag-outcome');
  const diagLoadPgBtn = document.getElementById('diag-load-playground-btn');
  const diagCopyBtn = document.getElementById('diag-copy-recipe-btn');

  function selectDiagnosticRoute(idx) {
    const r = DIAGNOSTIC_ROUTES[idx];
    if (!r) return;
    activeRouteIdx = idx;
    document.querySelectorAll('.symptom-btn').forEach((b, i) => {
      b.classList.toggle('active', i === idx);
    });
    diagBadgeEl.textContent = r.verdict;
    diagTitleEl.textContent = r.title;
    diagRootEl.textContent = r.rootCause;
    diagRecipeEl.textContent = r.recipe;
    diagOutcomeEl.textContent = r.outcome;
  }

  DIAGNOSTIC_ROUTES.forEach((r, idx) => {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = `symptom-btn${idx === 0 ? ' active' : ''}`;
    btn.id = `router-symptom-${r.id}`;
    btn.innerHTML = `
      <span class="symptom-cat ${r.catClass}">${r.cat}</span>
      <div class="symptom-title">${r.title}</div>
    `;
    btn.addEventListener('click', () => selectDiagnosticRoute(idx));
    symptomListEl.appendChild(btn);
  });
  selectDiagnosticRoute(0);

  diagLoadPgBtn.addEventListener('click', () => {
    const r = DIAGNOSTIC_ROUTES[activeRouteIdx];
    if (r && r.playgroundKey) {
      loadPlaygroundScenario(r.playgroundKey);
      document.getElementById('playground').scrollIntoView({ behavior: 'smooth' });
    }
  });

  diagCopyBtn.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(diagRecipeEl.textContent);
      const orig = diagCopyBtn.textContent;
      diagCopyBtn.textContent = '已复制';
      setTimeout(() => { diagCopyBtn.textContent = orig; }, 1500);
    } catch (_) {}
  });

  /* 4. 7-Subsystem Telemetry Switcher (#enterprise-lab) */
  const simMetricListEl = document.getElementById('sim-metric-list');
  const simTermCmdEl = document.getElementById('sim-term-cmd');
  const simTermOutEl = document.getElementById('sim-term-output');

  function renderEnterpriseSim(simKey) {
    const sim = ENTERPRISE_SIMS[simKey];
    if (!sim) return;
    document.querySelectorAll('.sim-tab-btn').forEach((b) => {
      b.classList.toggle('active', b.dataset.sim === simKey);
    });
    simTermCmdEl.textContent = sim.cmd;
    simTermOutEl.textContent = sim.output;
    simMetricListEl.innerHTML = sim.metrics.map((m) => `
      <div class="sim-metric-row">
        <div class="sim-metric-head">
          <span>${m.title}</span>
          <span class="sim-metric-badge">${m.badge}</span>
        </div>
        <div class="sim-metric-detail">${m.detail}</div>
      </div>
    `).join('');
  }

  document.querySelectorAll('.sim-tab-btn').forEach((btn) => {
    btn.addEventListener('click', () => renderEnterpriseSim(btn.dataset.sim));
  });
  renderEnterpriseSim('antiunidbg');

  /* 5. Architecture Diagram Category Filter (#architecture) */
  document.querySelectorAll('.arch-filter-pill').forEach((pill) => {
    pill.addEventListener('click', () => {
      const cat = pill.dataset.archCat;
      document.querySelectorAll('.arch-filter-pill').forEach((p) => p.classList.toggle('active', p === pill));
      document.querySelectorAll('#arch-blueprint-grid .blueprint-card').forEach((card) => {
        card.style.display = (cat === 'all' || card.dataset.archCat === cat) ? '' : 'none';
      });
    });
  });

  /* 6. Interactive 3-Stage Walkthrough (#onboarding) */
  let currentTier = 'beginner';
  const storyTitleEl = document.getElementById('tier-story-title');
  const storyTextEl = document.getElementById('tier-story-text');
  const stepListEl = document.getElementById('tier-step-list');
  const termCmdEl = document.getElementById('term-active-cmd');
  const termOutEl = document.getElementById('term-active-output');
  const plainTextEl = document.getElementById('plain-explain-text');

  function renderTierStep(stepIdx) {
    const tier = TIER_WORKSHOPS[currentTier];
    const step = tier.steps[stepIdx];
    document.querySelectorAll('.step-card').forEach((el, i) => {
      el.classList.toggle('active', i === stepIdx);
    });
    termCmdEl.textContent = `nexus:0x04001000> ${step.cmd}`;
    termOutEl.textContent = step.output;
    plainTextEl.textContent = step.plain;
  }

  function renderTier(tierKey) {
    currentTier = tierKey;
    const tier = TIER_WORKSHOPS[tierKey];
    document.querySelectorAll('.tier-btn').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.tier === tierKey);
    });
    storyTitleEl.textContent = tier.storyTitle;
    storyTextEl.textContent = tier.storyText;
    stepListEl.innerHTML = '';
    tier.steps.forEach((st, idx) => {
      const card = document.createElement('div');
      card.className = `step-card${idx === 0 ? ' active' : ''}`;
      card.id = `onboarding-step-${tierKey}-${idx}`;
      card.innerHTML = `
        <div class="step-card-head">
          <span>${st.title}</span>
          <span class="step-num">${st.num}</span>
        </div>
        <div class="step-cmd-inline">$ ${st.cmd}</div>
      `;
      card.addEventListener('click', () => renderTierStep(idx));
      stepListEl.appendChild(card);
    });
    renderTierStep(0);
  }

  document.querySelectorAll('.tier-btn').forEach((btn) => {
    btn.addEventListener('click', () => renderTier(btn.dataset.tier));
  });
  renderTier('beginner');

  /* 7. Competitor Comparison Category Filter (#comparison) */
  document.querySelectorAll('.comp-filter-pill').forEach((pill) => {
    pill.addEventListener('click', () => {
      const cat = pill.dataset.cat;
      document.querySelectorAll('.comp-filter-pill').forEach((p) => p.classList.toggle('active', p === pill));
      document.querySelectorAll('#comp-tbody tr').forEach((row) => {
        row.style.display = (cat === 'all' || row.dataset.cat === cat) ? '' : 'none';
      });
    });
  });

  /* 8. Plugin & Kernel Command Search (#plugins) */
  const pluginGridEl = document.getElementById('plugin-grid');
  const searchInputEl = document.getElementById('plugin-search-input');

  function renderPlugins(query = '') {
    const q = query.trim().toLowerCase();
    pluginGridEl.innerHTML = '';
    PLUGINS.filter((p) =>
      !q ||
      p.name.toLowerCase().includes(q) ||
      p.cmd.toLowerCase().includes(q) ||
      p.desc.toLowerCase().includes(q)
    ).forEach((p, idx) => {
      const card = document.createElement('div');
      card.className = 'plugin-card';
      card.id = `plugin-card-${idx}`;
      card.innerHTML = `
        <div>
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">
            <span class="plugin-name">${p.name}</span>
            <span class="plugin-ver">${p.ver}</span>
          </div>
          <p class="plugin-desc">${p.desc}</p>
        </div>
        <div class="plugin-cmd">$ ${p.cmd}</div>
      `;
      pluginGridEl.appendChild(card);
    });
  }
  searchInputEl.addEventListener('input', (e) => renderPlugins(e.target.value));
  renderPlugins();

  /* 9. Copy-to-Clipboard Buttons */
  document.querySelectorAll('[data-copy]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const targetText = btn.getAttribute('data-copy');
      try {
        await navigator.clipboard.writeText(targetText);
        const orig = btn.textContent;
        btn.textContent = '已复制';
        setTimeout(() => { btn.textContent = orig; }, 1600);
      } catch (_) {}
    });
  });

  /* 10. High-Resolution Image Lightbox */
  const lightboxEl = document.getElementById('image-lightbox');
  const lightboxImgEl = document.getElementById('lightbox-img');
  document.querySelectorAll('.zoomable-img').forEach((img) => {
    img.addEventListener('click', () => {
      lightboxImgEl.src = img.src;
      lightboxImgEl.alt = img.alt;
      lightboxEl.classList.add('open');
    });
  });
  lightboxEl.addEventListener('click', () => {
    lightboxEl.classList.remove('open');
  });
});
