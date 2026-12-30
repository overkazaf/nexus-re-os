/* ==========================================================================
   NEXUS-RE OS — Official Documentation & Interactive Workbench Logic
   ========================================================================== */

const HUD_SLIDES = [
  {
    id: 'v8-enterprise',
    label: '损坏 .so 修复 · 伪 C 反编译 · 参数反推',
    img: 'screenshots/nexus_v8_hud_enterprise_scale.png',
    fallbackImg: 'screenshots/nexus_v7_hud_fuzzer_rtti_ollvm.png',
    caption: '实机画面：自动修复被抹掉节表的加壳 .so，生成可读 C 伪代码，并根据返回值反推出输入参数 0x1337c0de。',
    cmd: 'nexus> sofix dump disk/repaired_vault.so  |  angr solve compute_vault_token --ret 0x1df8cfc551541af9'
  },
  {
    id: 'v7-fuzz-rtti',
    label: '内置 Fuzzer 自动跑通混淆分支',
    img: 'screenshots/nexus_v7_hud_fuzzer_rtti_ollvm.png',
    caption: '实机画面：无需外接工具，一条 fuzz 命令自动变异输入（"AAAA" -> "FUZ!"），77 次尝试跑通四层平坦化混淆。',
    cmd: 'nexus> open samples/cpp_ollvm_lab  |  deflat  |  mba  |  fuzz 400 AAAA'
  },
  {
    id: 'v7-cpp-rtti',
    label: 'C++ 类继承与虚表还原',
    img: 'screenshots/nexus_v7_hud_cpp_rtti_vtable.png',
    caption: '实机画面：自动识别 C++ 二进制里的类继承关系（ZenithVaultCipher : CipherModule）和虚函数表地址。',
    cmd: 'nexus> seek dispatch_polymorphic  |  view decomp  |  rtti'
  },
  {
    id: 'v6-ssa-smt',
    label: 'SSA 中间层与方程求解',
    img: 'screenshots/nexus_v6_hud_ssa_symexec_smt.png',
    caption: '实机画面：左侧按 F6 切换反汇编 / SSA / 伪 C 视图，底部自动解出多变量算术校验条件并代回程序验证。',
    cmd: 'nexus> view ssa  |  symexec verify_algebraic_gate verify'
  },
  {
    id: 'v6-cwe-sarif',
    label: '栈溢出扫描与 SARIF 报告',
    img: 'screenshots/nexus_v6_hud_cwe_audit_sarif.png',
    caption: '实机画面：自动比对栈空间大小（32B）与读取长度（96B），定位缓冲区溢出风险并导出标准 SARIF 报告。',
    cmd: 'nexus> audit  |  sarif cwe_audit.sarif'
  },
  {
    id: 'v5-bindiff',
    label: '补丁前后函数对比 (BinDiff)',
    img: 'screenshots/nexus_v5_hud_bindiff_callgraph.png',
    caption: '实机画面：修改指令打补丁后，一键对比原文件与当前内存里的函数差异（- je / + nop）。',
    cmd: 'nexus> asm 0x040011b9 nop2  |  bindiff samples/crackme_01_xor LIVE'
  },
  {
    id: 'v4-multiarch',
    label: '直接运行 ARM64 / RISC-V 程序',
    img: 'screenshots/nexus_v4_hud_arm64_xemu.png',
    caption: '实机画面：在 x86 虚拟机里直接反编译并运行 ARM64 与 RISC-V 64 程序，无需额外配置交叉环境。',
    cmd: 'nexus> open samples/arm64_iot_vault.elf  |  pdc  |  xemu ARM64{a64_r1ng0_xemu_ok}'
  }
];

/* ==========================================================================
   1. Interactive Split-Pane Browser Workbench Playground Data (#playground)
   ========================================================================== */
const PLAYGROUND_SCENARIOS = {
  wildslice: {
    label: '00 提取可编译 C 代码 + 千次验算 (slice)',
    target: 'samples/wild_simd_tls_cipher.so',
    promptAddr: '0x040012c0',
    isa: 'x86_64 .so (-O2 / SSE2 / 栈保护)',
    guard: '原生支持 XMM 向量与 TLS 栈保护',
    engine: '导出独立 C99 · 1000/1000 对拍通过',
    quickCmds: [
      'pd 24 wild_seal_simd',
      'slice c wild_seal_simd disk/wild_seal.c',
      'slice verify wild_seal_simd 1000',
      'pghook status',
      'cowsnap diff s0'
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
      forged: `/* Exported by: ./nxre slice samples/wild_simd_tls_cipher.so wild_seal_simd -o build/sliced_out --verify 1000 */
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
[SANDBOX ] Ring-3 SSE2 XMM enabled | TLS fs:[0x28]=0x4e58544c5343414e
[STDOUT  ] [WILD-SIMD-TLS] PASS sbox=0x753402c75dc3b09b simd=0x98cb7db1c80c765c
nexus:0x040012c0> slice c wild_seal_simd disk/wild_seal.c ; slice verify wild_seal_simd 1000
[SLICER  ] Lifted 9 basic blocks (22 SSE2 XMM ops, fs:[0x28] canary, 288B .rodata S-Box/RoundK)
[DIFFTEST] Hardware Ring-3 vs Lifted C99: 1000 / 1000 randomized vector pairs MATCHED (0 mismatches)
nexus:0x040012c0> pghook status
[PGHOOK  ] 9 / 64 zero-byte page-guard hooks active | modified_bytes=0 in .text`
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
    id: 'frida_crc',
    cat: 'Frida 常见问题 · 一挂就无日志闪退 / 多函数监控',
    catClass: 'cat-frida',
    title: '刚执行 frida 附加或 Interceptor.attach，进程瞬间闪退 (SIGSEGV / 直接退出)，或需同时无痕监控 >4 个函数',
    verdict: '处理方法：进程零注入 + 零字节 DR0-DR3 / 64 槽 pghook',
    playgroundKey: 'antifrida',
    rootCause: `具体现象：不挂钩时运行正常，一挂 Frida 终端立刻提示 Process terminated，连有意义的崩溃栈都没有（有时故意崩在 0x0 空指针误导排查）。
底层原因：
1) 内存与线程特征暴露：Frida 注入会在目标进程加载 frida-agent.so、创建 gmain / gum-js-loop 线程并开 27042 端口；加固巡检线程扫 /proc/self/maps 和 task/*/comm 一旦发现特征，直接调内联 syscall(exit_group) 自杀或写空指针制造崩溃。
2) Inline Hook 改坏代码段 CRC32：Interceptor.attach 必须把函数头 5~16 字节覆写成跳转指令（如 x86 的 E9 或 ARM64 的 LDR+BR；软件断点也会写 0xCC）；程序算一遍 .text 段 CRC32 发现哪怕 1 个字节变了就清栈闪退。
3) 硬件断点槽位不足：普通 CPU 硬件断点 (DR0-DR3) 最多只能挂 4 个函数，没法大面积跟踪调用链。`,
    recipe: `# 4 个以内函数：零字节修改直接运行 Frida JS 脚本
open samples/anti_frida_smc_lab ; vclock on ; frida load docs/demo_frida_zero_hook.js ; frida run
# 5~64 个函数：宿主机一条命令挂载最多 64 个页表无痕钩子 (:ret=1 可强改返回值)
./nxre hook samples/wild_simd_tls_cipher.so wild_sbox_stream,wild_seal_simd,wild_stage_0,wild_stage_1,wild_stage_2`,
    outcome: '沙箱内不注入任何 agent.so 或额外线程；4 点以内走 CPU DR0-DR3，5~64 点走 Ring-0 内核页表执行权限拦截 (#PF)，目标 .text 代码段全程改动字节数为 0 (modified_bytes=0)，CRC32 自检原样通过。'
  },
  {
    id: 'rdtsc_cntvct',
    cat: 'Frida / GDB 常见问题 · 单步或追踪一开就超时卡死',
    catClass: 'cat-frida',
    title: '全速跑结果正常，但一按 GDB 单步或开启 Frida Stalker 指令追踪就卡死、超时或跳进失败分支',
    verdict: '处理方法：开启 vclock 固定步长虚拟时钟',
    playgroundKey: 'antifrida',
    rootCause: `具体现象：不单步时能过校验，一旦下断点停顿几毫秒或开指令级 Trace，程序立刻判定校验失败或进入死循环。
底层原因：样本在敏感代码块前后紧挨着放了两条直接读 CPU 硬件时钟计数器的汇编指令（x86 为 RDTSC / RDTSCP，ARM64 为 MRS CNTVCT_EL0）。这两条指令不经过任何 libc 函数，用户态没法 Hook；正常跑过去只需几十周期（如阈值 <= 128 周期），单步停顿或动态重编译插桩会让差值暴涨到几百万周期以上。`,
    recipe: `# x86_64 / Win64 程序开启固定步长虚拟时钟（每次读时钟固定只加 16 周期）：
vclock on ; vclock step 16 ; run
# ARM64 JNI 程序已默认接管 CNTVCT_EL0 (+16 ticks)：
jnitrace signWithGuard "pay=999"`,
    outcome: '内核置位 CR4.TSD 锁死用户态直接读硬件时钟的权限，每次执行 RDTSC 均陷入内核返回按固定步长 (+16 周期) 递增的虚拟计数值；哪怕你在断点上停十分钟，程序测出的耗时依然是 16 周期。'
  },
  {
    id: 'multi_smc',
    cat: '动态脱壳 · 代码边跑边原地改写 (SMC)',
    catClass: 'cat-frida',
    title: 'IDA 静态打开是乱码，下软件断点报 SIGILL 非法指令崩溃，等跑完再 Dump 内存又丢了前几层代码',
    verdict: '处理方法：smc arm 利用 W^X 页表逐层抓拍每一波明文代码',
    playgroundKey: 'antifrida',
    rootCause: `具体现象：核心地址（如 0x04002000）静态看全是加密数据；往里下 0xCC 断点直接触发 SIGILL 崩溃；等跑完再转储内存只剩最后一段收尾逻辑。
底层原因：样本使用“单缓冲区多波自修改 (Multi-Wave SMC)”——先在 0x04002000 解密跑完第 1 层函数，紧接着在同一个地址原地异或覆盖成第 2 层函数再跑。事后 Dump 自然拿不到已被覆盖的前序层；而提前写入的 0xCC 断点字节会被样本参杂进下一轮异或解密运算里，把解密后的机器码直接算坏。`,
    recipe: `open samples/anti_frida_smc_lab
vclock on ; smc arm
smc run HYPERION
smc waves ; pdc smc_wave_2 ; smc dump 2 disk/smc_wave2.bin`,
    outcome: '内核通过 W^X 页表权限跟踪目标区：写入时关闭执行位 (RW+NX)；每层代码刚写完、CPU 跳过去执行第 1 条指令的瞬间触发 #PF 页异常，内核自动拍下干净快照 (smc_wave_1、smc_wave_2...)，随时可用 pdc 反编译任意一层伪 C。'
  },
  {
    id: 'honeypot',
    cat: 'Unidbg 常见问题 · 零报错却返回“假签名”',
    catClass: 'cat-unidbg',
    title: 'Android .so 模拟运行全程零报错、也拿到了签名字符串，但发给服务端永远提示 401 / 签名无效',
    verdict: '处理方法：用 jnisolve 对比分支并反推隐藏校验参数',
    playgroundKey: 'antiunidbg',
    rootCause: `具体现象：模拟器控制台没有任何报错，JNI 接口也正常吐出了一串格式逼真的签名字符串，但线上服务器 100% 拒收。
底层原因：风控 .so 检测到某个隐藏校验入参（如前置初始化生成的 32 位校验因子 auth_factor）缺失或环境属性不对时，故意不崩溃、不返回 NULL，而是静默跳进“假签名欺骗分支 (Decoy Branch)”，用假常数算出一串外观几乎一样的假签名（如示例里的 HONEYPOT-FAKE-0000DEAD），单靠普通模拟根本察觉不到。`,
    recipe: `open samples/arm64_anti_unidbg_demo.so
jnirun signWithGuard "pay=999"      # 默认隐藏参数填 0，观察到假签名 "HONEYPOT-FAKE-0000DEAD"
jnisolve signWithGuard "pay=999"    # 自动求逆隐藏参数 -> 0x41504558 ("APEX")，拿到真签名`,
    outcome: 'jnisolve 自动捕获分支指令上的 32 位算术门控约束（如 ((w3 ^ 0x13572468) * 0x045d9f3b) == 0x8b803610），通过模逆算出隐藏参数 0x41504558 ("APEX") 并重跑核验，直接输出真签名 "NXAPEX-REAL-9C576F0BFE295662"。'
  },
  {
    id: 'rawsvc',
    cat: 'Unidbg 常见问题 · 补环境繁琐与 SVC #0 / maps 校验失败',
    catClass: 'cat-unidbg',
    title: '补完一个 Java 方法又崩下一个，或报 Unimplemented syscall、挂载静态 /proc/self/maps 依然过不了校验',
    verdict: '处理方法：236 槽自动属性回填 + 内核 SVC #0 与自洽虚拟 /proc',
    playgroundKey: 'antiunidbg',
    rootCause: `具体现象：跑 JNI_OnLoad 不停抛缺少 Java 类异常；Hook 了 libc 的 open/fopen 却完全拦不到样本读文件，挂上真机抠出来的 maps 文件依然报错退出。
底层原因：
1) 样本不走 libc，直接用内联汇编 MOV X8, #56 ; SVC #0 向内核发系统调用读取 /proc/self/{maps,cmdline,status}。
2) 跨文件交叉核对：样本先从 cmdline 读包名，再拿当前 PC 指令地址去 maps 里核对自身加载基址所在行是否包含该包名，同时查 status 里的 TracerPid 是否为 0。手工挂真机静态 maps（基址如 7f9b000000-）与模拟器实际加载基址对不上，当场穿帮。`,
    recipe: `open samples/arm64_anti_unidbg_demo.so
jnivfs status
jnivfs cat /proc/self/maps
jnitrace signWithGuard "pay=999"`,
    outcome: '内置 236 槽 JNIEnv 自动跑通 RegisterNatives 并推导回填缺失系统属性；内核直接分发 ARM64 SVC #0，并根据当前沙箱真实加载基址 (04000000-) 与包名动态合成完全自洽的虚拟 /proc 文件。'
  },
  {
    id: 'wiped_shdr',
    cat: '加壳修复 · 节头表被抹零导致 IDA 打不开',
    catClass: 'cat-unidbg',
    title: '拿到的 .so 拖进 IDA / Ghidra 弹窗报节表损坏 (SHT invalid)，或打开后无函数列表、代码段全是加密乱码',
    verdict: '处理方法：sofix dump 无痕跑完初始化解密并重建 13 项标准节表',
    playgroundKey: 'sofix',
    rootCause: `具体现象：readelf -S 显示节数量为 0 或偏移越界，IDA 报错打不开，强行按二进制加载也看不到任何有效指令。
底层原因：
1) Android linker64 加载运行时只看程序头表 (PT_LOAD / PT_DYNAMIC)，不看节头表；加固壳故意把 ELF 头里的 e_shoff / e_shnum 全部抹成 0，专卡依赖节头表解析的 IDA 与 Ghidra。
2) 磁盘上的代码段本身是加密密文，必须等加载期跑完 DT_INIT_ARRAY 初始化构造函数后才会在内存里解密成真指令，光修文件头不跑解密看到的还是乱码。`,
    recipe: `open samples/corrupted_packed_demo.so
sofix status
sofix dump disk/repaired_vault.so
pdc compute_vault_token`,
    outcome: '内核仅凭 PT_LOAD 将残损 .so 装入干净沙箱，无痕跑完 DT_INIT_ARRAY 把代码段原地解密，再从内存 PT_DYNAMIC 标签反推符号边界、重建 13 个标准 Elf64_Shdr 节区，输出 IDA 能开、宿主机也能 dlopen 的干净 .so。'
  },
  {
    id: 'live_coredump',
    cat: '反附加对抗 · ptrace 被占且依赖运行期堆密钥',
    catClass: 'cat-frida',
    title: 'gdb / frida -p 报 Operation not permitted 挂不上，单拿静态文件跑又因全局堆指针为空而崩溃',
    verdict: '处理方法：加载离线进程快照 (minidump load) + 堆状态求逆',
    playgroundKey: 'livedump',
    rootCause: `具体现象：在线附加调试器被拒绝或触发 TracerPid 自毁；单拿磁盘上的静态二进制调校验函数立刻触发空指针崩溃，符号执行也算不出解。
底层原因：进程启动时调用了 prctl(PR_SET_DUMPABLE, 0) 或双进程互挂 ptrace 堵死调试接口；同时校验函数内部需要读取登录后才 malloc 分配在堆内存（如 0x04802000）里的动态会话密钥，静态文件里该指针还是 NULL。`,
    recipe: `minidump load samples/live_heap_session.core
minidump status ; cont
angr solve 0x04001051 --ret 0x054ebb8ea8102d1c`,
    outcome: '无需硬刚在线 ptrace 检测，直接将离线采集的 Linux ET_CORE 转储快照按原虚拟地址恢复进沙箱（堆上 0x04802000 密钥直接就位），立即结合现成堆状态反推出输入参数 0x5150cafe。'
  },
  {
    id: 'c99_forge',
    cat: '算法复用 · 伪代码编不过 / 手抄 C 代码总算不对',
    catClass: 'cat-unidbg',
    title: 'IDA 伪代码直接用 gcc 编不过，照着 -O2 汇编手写改写成 C 代码能编译，但算出的结果跟原程序对不上',
    verdict: '处理方法：./nxre slice 导出独立 C99 + 1,000 组随机输入硬件对拍',
    playgroundKey: 'wildslice',
    rootCause: `具体现象：复制伪代码编译报满屏 HIBYTE / __ROL4__ / _OWORD 宏错误；花一天手抄成 C 代码，喂同样输入算出的值却跟原 .so 完全不同。
底层原因：
1) 32/64 位隐式截断与符号扩展陷阱：x86 写 eax 会自动清零高 32 位，movsx 与 movzx 符号位不同，手写漏一处掩码经多轮循环就会完全失真。
2) 128 位 SSE2 向量通道易抄反：-O2 常生成 paddd（4 通道并行不进位加）、pshufd 0x4e（通道重排）与向量移位，掩码顺序错一位全错。
3) 漏抠 .rodata 里的 256 字节 S-Box 查表，或自建沙箱未初始化 Linux fs:[0x28] TLS 栈保护导致原函数刚进门就段错误。`,
    recipe: `# 自动提取多块循环 + .rodata 常量表 + SSE2 向量为纯 C99，调用 gcc 编译并做 1000 组随机对拍：
./nxre slice samples/wild_simd_tls_cipher.so wild_seal_simd -o build/sliced_out --verify 1000
# Windows x64 .dll 同样一条命令转成 Linux 原生可编译 C 代码：
./nxre slice samples/win64_crypto_sdk.dll ComputeLicenseMac -o build/win64_out --verify 1000`,
    outcome: '沙箱原生支持硬件 SSE2 与 fs:[0x28] 栈金丝雀；func_slicer 自动内联 .rodata 查表与 128 位向量通道逻辑生成零依赖 C99，并在宿主机生成 1,000 组随机输入与原二进制逐一比对，100% 零误差才输出。'
  },
  {
    id: 'strip_ollvm',
    cat: '大型去符号与混淆 · 满屏 sub_xxx 与平坦化死循环',
    catClass: 'cat-unidbg',
    title: '发布版程序被 strip 删光符号且含 C++ 虚表跳转，点进核心函数全是几百行 while-switch 平坦化混淆',
    verdict: '处理方法：unwind/rtti 恢复函数与虚表 + deflat/mba + 页级快照 Fuzz',
    playgroundKey: 'scale_fuzz',
    rootCause: `具体现象：readelf -s 显示无符号，满屏都是匿名的 sub_401xxx 和看不出目标的 call [rax+0x18]；核心函数被拍平成几十个并列 case 的巨型 switch 状态机，连加法都被膨胀成 (x^y)+2*(x&y)。
底层原因：发布编译执行了 strip --strip-all 移除 .symtab，并开启了 OLLVM 控制流平坦化与混合布尔算术 (MBA) 混淆；传统进程级 Fuzz 每轮重启开销大，很难快速撞开多层状态机。`,
    recipe: `# 1. 从 .eh_frame 异常帧找回 1,067 个无符号函数并并行建索引：
open samples/commercial_stripped_app.elf ; unwind ; scale bench
# 2. 还原 C++ 类虚表、去平坦化、化简 MBA 算式并用 4KB 快照 Fuzzer 撞开状态机：
open samples/cpp_ollvm_lab ; rtti ; deflat ; mba ; fuzz 400 AAAA`,
    outcome: '利用编译器保留的 .eh_frame/.pdata 精确恢复千级函数边界与 C++ RTTI 虚表；deflat 重连真实控制流、mba 用 256 组真值表化简算式，内置 4KB 脏页快照 Fuzzer 仅需 77 次微秒级回滚即可撞开 4 层状态机拿到 "FUZ!"。'
  }
];

/* ==========================================================================
   3. 7-Subsystem Technical Telemetry Data (#enterprise-lab)
   ========================================================================== */
const ENTERPRISE_SIMS = {
  antiunidbg: {
    cmd: 'nexus> open samples/arm64_anti_unidbg_demo.so ; jnirun signWithGuard "pay=999" ; jnisolve signWithGuard "pay=999"',
    metrics: [
      {
        title: '1. 底层系统调用与虚拟 /proc 自动对齐',
        badge: '12 类 SVC #0 · 包名与基址一致',
        detail: '就算样本绕过 libc 直接发汇编系统调用读 /proc/self/maps，系统也会自动返回包名、基址一致的文件内容。'
      },
      {
        title: '2. ARM64 计时检测与自修改代码支持',
        badge: '固定步长计时 · 栈保护支持',
        detail: '自动处理 ARM64 硬件计时器检查、Bionic 栈保护金丝雀以及运行期代码自解密。'
      },
      {
        title: '3. 自动识破“假签名”并反推真参数',
        badge: '反推参数 0x41504558 ("APEX")',
        detail: '发现默认运行落入假签名分支 (HONEYPOT-FAKE) 后，自动反解 32 位算术条件并跑出真签名。'
      }
    ],
    output: `[JNIVFS  ] Coherent Dynamic ProcFS: pkg="com.nexus.apex" == /proc/self/cmdline == /proc/self/maps (04000000- r-xp) | TracerPid: 0
[RAW-SVC ] Handled 12 inline ARM64 SVC #0 syscalls: openat("/proc/self/{status,maps,cmdline}"), getpid()==4821, mprotect(RWX)
[BASELINE] jnirun signWithGuard("pay=999", guard=0x0) -> "HONEYPOT-FAKE-0000DEAD" (decoy branch detected)
[JNISOLVE] Solved 32-bit gate -> guard = 0x41504558 ("APEX")
[UNLOCKED] Re-executed with guard=0x41504558 -> "NXAPEX-REAL-9C576F0BFE295662"`
  },
  hyperion: {
    cmd: 'nexus> open samples/anti_frida_smc_lab ; vclock on ; smc arm ; frida load docs/demo_frida_zero_hook.js ; frida run ; pdc smc_wave_2',
    metrics: [
      {
        title: '1. 离线进程内存快照直接运行',
        badge: 'Linux core dump -> 原址恢复',
        detail: '不用挂调试器，直接把离线转储的堆、栈与寄存器加载进沙箱继续运行或反推密钥。'
      },
      {
        title: '2. 零字节修改运行 Frida 脚本 + 64 点 pghook',
        badge: '代码段 0 字节改动 · CRC32 不变',
        detail: '既能直接跑 Frida onEnter/onLeave 脚本，也能用页表拦截同时无痕监控最多 64 个函数。'
      },
      {
        title: '3. 虚拟时钟与多层自修改代码捕获',
        badge: '固定 +16 周期 · 逐层保存伪 C',
        detail: '让程序测不出单步追踪的耗时变化，并把每一轮原地覆盖的自修改代码自动存档反编译。'
      }
    ],
    output: `[MINIDUMP] Loaded ELF64 ET_CORE 'samples/live_heap_session.core' (PID 4821) | HEAP_CTX=0x04802000 -> Solved arg0 = 0x5150cafe
[FRIDA-R0] Attached Hook #1 -> check_auth_pin @ 0x04001030 [0 bytes modified | .text CRC32=0x52748084]
[STDOUT  ] [GUARD-1] TEXT_CRC_OK   |   [GUARD-2] VCLOCK_STEALTH_OK delta=16
[SMC-W^X ] Wave #1 -> smc_wave_1 @ 0x04002000 (16B)  |  Wave #2 -> smc_wave_2 @ 0x04002000 (23B)
[HEX-LIFT] int64_t smc_wave_2(uint64_t arg1_rdi) { rax = (0x534d435741564532 ^ rdi) * 0x1337; return eax; }`
  },
  aiforge: {
    cmd: 'host$ make demo   # 一键跑通 6 个典型案例，在宿主机自动用 gcc 编译导出的 C 代码并核对结果',
    metrics: [
      {
        title: '1. 宿主机 ./nxre 直传文件与 14 项自动化接口',
        badge: '免重打 ISO · 支持脚本/AI 调用',
        detail: '本地任意文件通过串口直接送入内核分析，同时提供 14 个标准 JSON 工具接口供外部脚本编排。'
      },
      {
        title: '2. 复杂函数提取为 C99 + 1,000 次随机验算',
        badge: '循环 + S-Box + SSE2 -> 纯 C99',
        detail: '支持常规 -O2 编译的真实库，把目标函数连同只读查表提取为 C 代码，经 1,000 次硬件随机输入核对无误后输出。'
      },
      {
        title: '3. 标准 Z3 约束导出与单样本微镜像',
        badge: '.smt2 脚本 + .tar 工程包 + 微镜像',
        detail: '可导出 Z3/Bitwuzla 标准求解文件、完整 C 源码包，或生成约 6.4MB 的单样本独立复现镜像。'
      }
    ],
    output: `[CASE 01..03] 修复损坏 .so (反推 0x1337c0de) | 免补环境跑通 ARM64 JNI | Win64 .dll 转 Linux 原生 .so (0xcafebabe)
[CASE 04..05] core dump 堆密钥求逆 (0x5150cafe) | 零字节 Frida + 双层 SMC 反编译 | 识破假签名反推出 "APEX"
[CASE 06    ] 真实 -O2 SSE2+TLS 库：9 函数同时零修改 Hook + wild_seal_simd 导出 C99 (1000/1000 随机输入对拍一致)
[HOST-CHECK ] 宿主机 gcc -O2 -shared 编译导出的全部 C 代码并通过 dlopen() 调用校验 [PASS]`
  },
  sofix: {
    cmd: 'nexus> open samples/corrupted_packed_demo.so  ;  sofix dump disk/repaired_vault.so  ;  pdc compute_vault_token',
    metrics: [
      {
        title: '1. 节表被删光也能正常加载',
        badge: '无节头表直接装载',
        detail: '就像手机系统加载器一样，只看程序运行段信息就能把被破坏头部的 .so 载入内存。'
      },
      {
        title: '2. 自动跑完壳的初始化解密逻辑',
        badge: '无痕执行 DT_INIT_ARRAY',
        detail: '不插任何断点钩子，让样本自带的初始化构造函数把加密代码段彻底解密干净。'
      },
      {
        title: '3. 自动补齐标准节头表并保存',
        badge: '重建 13 个标准 ELF 节区',
        detail: '把内存里解密后的代码重新对齐，补上完整的符号表与节头表，导出一个 IDA 和 gcc 都能直接用的好文件。'
      }
    ],
    output: `[SOFIX] Inspecting 'samples/corrupted_packed_demo.so'
  [!] Wiped section table detected (e_shnum=0) -> Loaded via PT_LOAD + PT_DYNAMIC
  [+] Executed DT_INIT_ARRAY[0] constructor -> .upxtext decrypted in place
  [+] Rebuilt 13 Elf64_Shdr sections -> Saved 'disk/repaired_vault.so' (17,344 B)`
  },
  zeromock: {
    cmd: 'nexus> open samples/arm64_jni_sign_demo.so  ;  jnitrace signRequest "order_id=9527&amt=100"',
    metrics: [
      {
        title: '1. 自动捕获 JNI_OnLoad 动态注册函数',
        badge: '无需找静态导出名',
        detail: '直接运行 JNI_OnLoad，自动拦下 RegisterNatives 找到真正干活的隐藏函数地址。'
      },
      {
        title: '2. 逐条记录寄存器与内存读写',
        badge: '指令 + 内存轨迹清晰可见',
        detail: '方便定位密钥是在哪一步拼出来的、写入了哪块栈或堆内存。'
      },
      {
        title: '3. 缺什么环境属性自动填什么',
        badge: '免写 Java 补环境桩代码',
        detail: '遇到读取系统版本、包名或编译标签的判断分支时，自动推导出能通过检查的属性值并回填。'
      }
    ],
    output: `[UNIDBG-JNI] ARM64 Bionic + 236-Slot JNIEnv Sandbox (libnexus_sign_a64.so)
  [REGISTER-NATIVES] SignBridge.signRequest -> 0x04001050
  [AUTO-ENV ] ro.build.tags = "release-keys" | package = "com.nexus.enterprise" | SDK_INT = 31
  [JNI-RESULT] jstring -> "NXSIGN-A64-5EAB6F17592C0E6C"`
  },
  angr: {
    cmd: 'nexus> trace func compute_vault_token 0x1337c0de  ;  angr solve compute_vault_token --ret 0x1df8cfc551541af9',
    metrics: [
      {
        title: '1. 单独调用任意导出函数跑测试',
        badge: '支持 .so / .dll / 可执行文件',
        detail: '不用跑整个大程序，直接指定某一个函数喂入参数，观察它的返回值和执行路径。'
      },
      {
        title: '2. 自动找通往目标分支的输入',
        badge: 'angr explore --find --avoid',
        detail: '指定“想去哪个地址、避开哪个失败地址”，自动搜索能走通分支的输入字符串。'
      },
      {
        title: '3. 已知输出反推输入 + 导出 Z3 脚本',
        badge: '内置求逆 + 标准 SMT-LIB2',
        detail: '对常见的乘法、异或、移位哈希算法可瞬间反推出输入参数，也能导出 .smt2 交给外部 Z3 求解。'
      }
    ],
    output: `[TRACE] compute_vault_token(0x1337c0de) -> Final RAX = 0x1df8cfc551541af9
[angr ] Inverted 64-bit hash constraint -> Solved arg0_rdi = 0x1337c0de [SAT, hardware verified]
[angr ] Path explore _start -> grant_access : solved stdin = "NEXUS{r1ng0_dyn4m1c_pwn}"`
  },
  scale: {
    cmd: 'nexus> open samples/commercial_stripped_app.elf  ;  unwind  ;  scale bench  ;  wstrings',
    metrics: [
      {
        title: '1. 符号全删光也能找回函数列表',
        badge: '找回 1,067 个无符号函数',
        detail: '解析编译器留下的异常展开表 (.eh_frame / .pdata)，把 strip 掉名字的函数起止边界全部恢复出来。'
      },
      {
        title: '2. 4 核 CPU 并行扫描引用关系',
        badge: '4 核并发 · 2,240+ 引用关系',
        detail: '在 4 颗虚拟核心上同时扫描谁调用了谁、哪段代码引用了哪个宽字符串 (UTF-16LE)。'
      },
      {
        title: '3. 大文件秒查不卡顿',
        badge: '哈希表查找提速约 50 倍',
        detail: '用 13 万槽位的哈希表代替列表遍历，函数上千个时翻看伪代码依然流畅。'
      }
    ],
    output: `[UNWIND-CFI] Recovered 1,067 stripped -O2 functions from .eh_frame
[SCALE-SMP ] 4-Core Parallel Indexer: 1,283+ syms | 1,067 funcs | 2,240 xrefs
[SCALE-BENCH] Hash lookup: 42 cycles/query (vs 2,164 cycles linear scan)`
  }
};

const TIER_WORKSHOPS = {
  beginner: {
    storyTitle: '第一阶段（入门）：打开一个程序 -> 看懂伪 C 代码 -> 找出正确密码',
    storyText: '用内置练习程序 crackme_01_xor 体验最基本的 4 步操作，全程只需敲 4 条短命令。',
    steps: [
      {
        num: 'STEP 01',
        title: '打开目标程序',
        cmd: 'open samples/crackme_01_xor',
        output: `[ELF64] Loaded 'samples/crackme_01_xor' (x86_64, 15,240 bytes)
[PAGING] Mapped isolated user sandbox @ 0x04001000..0x04005000
[AUTO-PLUGIN] dwarf_sym: 42 source lines | deobf_xor: 1 encoded secret found`,
        plain: '把程序装入隔离沙箱，同时内置插件会自动帮你扫一遍有没有隐藏的加密字符串。'
      },
      {
        num: 'STEP 02',
        title: '把汇编转成好读的伪 C 代码',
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
        plain: '输入 pdc 函数名（或在图形界面按 F6），不用啃汇编，直接看 C 语言逻辑：输入经 verify_license 检查通过就解锁。'
      },
      {
        num: 'STEP 03',
        title: '一键解开程序里隐藏的异或字符串',
        cmd: 'deobf',
        output: `[deobf_xor.rpl] Scanning .rodata & .data for encoded constants...
  [+] HIT @ 0x040012a4 <ENC_VAULT_KEY> | Single-Byte XOR (key=0x5A)
      Decoded Plaintext : "NEXUS{r1ng0_dyn4m1c_pwn}"`,
        plain: 'deobf 自动找出数据段里被简单加密藏起来的字符串，直接解出明文密钥。'
      },
      {
        num: 'STEP 04',
        title: '带入密码运行验证，并生成分析报告',
        cmd: 'run NEXUS{r1ng0_dyn4m1c_pwn}  ;  report my_first_audit.md',
        output: `[SANDBOX] Running target in isolated user mode...
[+] ACCESS GRANTED // VAULT UNLOCKED
[REPORT] Saved Markdown report -> /disk/my_first_audit.md`,
        plain: '在沙箱里实际跑一下确认解锁成功，最后用 report 命令把分析结果存成 Markdown 报告。'
      }
    ]
  },
  practitioner: {
    storyTitle: '第二阶段（实战）：搞定假签名、反调试自检、损坏 .so 与导出 C 代码',
    storyText: '模拟真实工作中最容易卡壳的 4 类加固样本，看看怎样用现成命令快速解决。',
    steps: [
      {
        num: 'CASE 01',
        title: '提取复杂函数为可编译 C 代码并验算 1,000 次',
        cmd: 'open samples/wild_simd_tls_cipher.so ; slice c wild_seal_simd disk/wild_seal.c ; slice verify wild_seal_simd 1000',
        output: `[SLICER  ] Exported standalone C99 (loops + 256B S-Box + 22 SSE2 ops) -> disk/wild_seal.c
[DIFFTEST] 1000 / 1000 random input vectors matched hardware Ring-3 execution (0 mismatches)`,
        plain: '把真实 -O2 编译、带查表和向量指令的函数直接转成独立 C 代码，并自动喂 1,000 组随机数据跟原程序核对结果。'
      },
      {
        num: 'CASE 02',
        title: 'Android .so 免补环境运行，并识破“假签名”',
        cmd: 'open samples/arm64_anti_unidbg_demo.so ; jnirun signWithGuard "pay=999" ; jnisolve signWithGuard "pay=999"',
        output: `[JNIRUN  ] Default guard=0 -> "HONEYPOT-FAKE-0000DEAD" (假签名分支)
[JNISOLVE] Solved hidden guard = 0x41504558 ("APEX") -> "NXAPEX-REAL-9C576F0BFE295662"`,
        plain: '不用写 Java 桩代码就能跑通含底层系统调用的 .so，并用 jnisolve 揪出隐藏校验参数，拿到真正的签名。'
      },
      {
        num: 'CASE 03',
        title: '不改代码一字节跑 Frida 脚本 + 抓出自修改代码',
        cmd: 'open samples/anti_frida_smc_lab ; vclock on ; smc arm ; frida load docs/demo_frida_zero_hook.js ; frida run ; pdc smc_wave_2',
        output: `[FRIDA-R0] Hooked check_auth_pin (0 bytes modified | CRC32 intact)
[VCLOCK  ] Timing check passed (delta=16 cycles)
[SMC-W^X ] Captured Wave #1 & Wave #2 -> Decompiled smc_wave_2 Pseudo-C`,
        plain: '同时绕过代码 CRC 自检和执行耗时检测，并把程序运行中动态改写出来的第 2 层代码自动抓出来反编译。'
      },
      {
        num: 'CASE 04',
        title: '修复 IDA 打不开的损坏 .so，并用 Fuzzer 跑通混淆',
        cmd: 'open samples/corrupted_packed_demo.so ; sofix dump disk/fix.so ; open samples/cpp_ollvm_lab ; fuzz 400 AAAA',
        output: `[SOFIX ] Rebuilt 13 ELF sections after unpack -> disk/fix.so
[FUZZER] Evolved seed "AAAA" -> "FUZ!" in 77 runs [EXIT=0]`,
        plain: 'sofix 自动把抹掉头部的加壳 .so 修成正常文件；fuzz 命令自动变异输入，几十毫秒内跑通四层平坦化混淆分支。'
      }
    ]
  },
  architect: {
    storyTitle: '第三阶段（进阶扩展）：时间倒流调试、增量快照、热加载插件与自动化接入',
    storyText: '适合需要深度调试、接入外部 GDB / Z3 或把分析能力集成进团队自动化脚本的场景。',
    steps: [
      {
        num: 'ARCH 01',
        title: '时间倒流单步回退 (rstep) 与增量脏页快照 (cowsnap)',
        cmd: 'cowsnap save s0  ;  step 8  ;  rstep 5  ;  cowsnap diff s0',
        output: `[TTD    ] Rewound 5 instructions -> RIP & registers restored
[COWSNAP] Snapshot 's0' delta: 3 dirty pages (12 KiB modified out of 32 MiB)`,
        plain: '调试跑过了头不用重来，rstep 可直接往回退；cowsnap 只记录被改过的 4KB 内存页，瞬间保存和恢复现场。'
      },
      {
        num: 'ARCH 02',
        title: '挂载宿主机 GDB 调试器与导出 Z3 求解脚本',
        cmd: 'smt2 compute_vault_token 0x1df8cfc551541af9  ;  gdbstub',
        output: `[SMT-LIB2] Exported standard QF_BV script (compatible with z3 / bitwuzla)
[GDB-RSP ] Listening on COM2 -> gdb -ex "target remote /tmp/nexus_com2.sock"`,
        plain: '既可以把算术条件导出给外部专业求解器 Z3，也可以随时用你熟悉的宿主机 GDB 连上来远程单步调试。'
      },
      {
        num: 'ARCH 03',
        title: '不重启系统，直接写 C++ 插件热加载新命令',
        cmd: 'python3 targets/tools/hotload_plugin.py targets/tools/sample_hot_plugin.cpp',
        output: `[HOST  ] Compiled sample_hot_plugin.cpp -> sample_hot_plugin.rpl
[PLUGIN] Loaded over COM2 & registered new shell command 'vulnhunt'`,
        plain: '引入单头文件 sdk/nexus_plugin.h 写几十行 C++，一条命令就能推进正在运行的内核里变成新功能。'
      },
      {
        num: 'ARCH 04',
        title: '宿主机 ./nxre 批处理、14 项 MCP 接口与 42 项回归测试',
        cmd: './nxre inspect samples/wild_simd_tls_cipher.so  &&  make test',
        output: `[NXRE-CLI  ] Streamed target over COM2 without ISO rebuild -> listed exports & sections
[REGRESSION] 42 / 42 automated checks passed across dual cold-reboots & host gcc verification`,
        plain: '支持通过 ./nxre 命令行或 14 个标准 JSON 接口接入自动化流水线，全仓库自带 42 项端到端回归测试。'
      }
    ]
  }
};

const PLUGINS = [
  { name: 'func_slicer (Core)', ver: 'Core', cmd: 'slice <info|c|verify> <fn> | ./nxre slice <bin> <fn> --verify 1000', desc: '把带循环、S-Box 查表和 SSE2 指令的函数直接提取为可编译的独立 C99 代码，并自动跑 1,000 次随机输入对比原程序验算。' },
  { name: 'host_io_stealth (Core)', ver: 'Core', cmd: 'pghook <add|status> | cowsnap <save|restore|diff> | smt2 <fn> <ret> | hostio', desc: '提供宿主机免重打镜像传文件通道、最多 64 点零字节修改无痕 Hook、按修改页增量的快速内存快照，以及导出标准 Z3 (SMT-LIB2) 求解脚本。' },
  { name: 'unidbg_jni.rpl', ver: 'Plugin', cmd: 'jnirun | jnitrace | jnisolve | jnivfs | jnisnap', desc: 'Android ARM64 JNI 免补环境运行沙箱：内置 236 个 JNI 接口、自动补齐系统属性与 /proc 文件，并用 jnisolve 自动识破假签名分支。' },
  { name: 'frida_dsl (Kernel)', ver: 'Core', cmd: 'frida load <js> | frida run | nxfrida2rpl.py', desc: '直接运行 Frida Interceptor.attach({ onEnter, onLeave }) 脚本，底层用硬件断点实现，不改目标代码一字节。' },
  { name: 'vclock_smc (Kernel)', ver: 'Core', cmd: 'vclock on | vclock step 16 | smc arm | smc waves', desc: '固定 CPU 计时步长绕过耗时反调试 (vclock)，并自动逐层保存运行期动态自修改的代码 (smc)。' },
  { name: 'minidump_loader (Core)', ver: 'Core', cmd: 'minidump load <core|nxmd> | minidump capture', desc: '加载离线采集的 Linux core dump 进程内存快照，原样恢复堆、栈与寄存器状态，方便结合动态堆密钥做分析。' },
  { name: 'artifact_bundler & sofix', ver: 'Core', cmd: 'sofix dump <out.so> | bundle pack <out.tar> [fn]', desc: '自动修复被抹掉节头表的加壳 .so；一键打包修复后的库、C99 源码、头文件与 Python 验证脚本。' },
  { name: 'enterprise_loader.rpl', ver: 'Plugin', cmd: 'wstrings [min] | exports | modgraph | unwind | scale', desc: '从删光符号表 (stripped) 的大型程序中找回上千个函数边界，扫描宽字符串引用与导入导出表。' },
  { name: 'deflat_mba.rpl', ver: 'Plugin', cmd: 'deflat [func] | mba [func|expr]', desc: '还原 OLLVM 控制流平坦化状态机跳转关系，并把复杂的算术混淆公式化简成直观表达式。' },
  { name: 'collab_sync.rpl', ver: 'Plugin', cmd: 'sync commit <tag> | sync pull <tag>', desc: '保存并同步你在分析过程中打上的书签、函数注释和内存补丁记录。' },
  { name: 'symexec_smt.rpl', ver: 'Plugin', cmd: 'symexec [func] [verify] | angr solve | angr explore', desc: '已知函数返回值反推输入参数，或自动搜索能到达指定目标分支的输入数据。' },
  { name: 'trace_profiler.rpl', ver: 'Plugin', cmd: 'trace func <fn> <arg> | itrace [N] | imix [func]', desc: '单独调用某个函数并逐条记录指令执行、寄存器变化与内存读写轨迹。' },
  { name: 'mem_forensics.rpl', ver: 'Plugin', cmd: 'strxref [filter] | memmap | memscan', desc: '查找某个字符串被哪段代码引用、查看沙箱内存读写执行权限、按通配符搜索字节特征。' },
  { name: 'cross_emu.rpl', ver: 'Plugin', cmd: 'xemu <arg> | xtrace [N] [arg]', desc: '在 x86 虚拟机里直接解释运行 ARM64 与 RISC-V 64 架构的程序并输出追踪日志。' },
  { name: 'yara_flirt.rpl', ver: 'Plugin', cmd: 'yara | flirt', desc: '用特征规则快速识别二进制里静态链接的常见库函数与特征字节串。' },
  { name: 'dwarf_sym.rpl', ver: 'Plugin', cmd: 'dwarf (auto)', desc: '若文件带有调试信息，自动在反汇编和伪 C 代码旁边标出对应的源文件名与行号。' },
  { name: 'dataflow_trace.rpl', ver: 'Plugin', cmd: 'dflow <candidate_input>', desc: '污点追踪：看你输入的每一个字节分别流向了哪些寄存器和栈内存位置。' },
  { name: 'deobf_xor.rpl', ver: 'Plugin', cmd: 'deobf (auto)', desc: '自动扫描数据段里被异或、移位或加减隐藏起来的加密字符串，直接还原出明文。' },
  { name: 'crypto_find.rpl', ver: 'Plugin', cmd: 'cryptscan (auto)', desc: '自动识别程序里是否包含 AES、ChaCha20、TEA/XTEA、SHA-256、CRC32 等标准加密算法常量表。' },
  { name: 'cfg_ascii.rpl', ver: 'Plugin', cmd: 'cfg [func_or_addr] | gadgets | fuzz | audit | sarif', desc: '在终端画出函数流程图，内置一键灰盒 Fuzzer (fuzz) 以及栈溢出/整数溢出风险扫描 (audit)。' }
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
      reply = `=== NEXUS-RE OS v11.0 // 常用命令与参数说明 ===
  slice c <函数> <输出.c>         : 提取目标函数为独立可编译 C99 源码 (disk/ 前缀写入持久化盘)
  slice verify <函数> <次数>      : 自动生成 N 组随机输入 (如 1000)，核对 C 代码与原程序结果
  pghook <add|status> [函数]      : 挂载最多 64 个零字节修改无痕钩子 (.text 0 字节改动)
  jnisolve <JNI方法> "<业务参数>" : 免补环境跑 ARM64 .so，排查假签名并反推出隐藏校验参数
  vclock on ; vclock step <步长>  : 每次程序读 CPU 时钟固定只增加指定周期 (如 16)，过耗时检测
  smc <arm|waves|dump 层号 路径>  : 自动逐层保存运行期动态自修改的代码，可用 pdc 看任一层伪 C
  sofix dump disk/<输出.so>       : 跑完初始化解密函数后，把抹掉节表的加壳 .so 修复为正常文件
  angr solve <函数|地址> --ret <期望返回值> : 已知返回值反推出输入参数 (smt2 可导出 Z3 脚本)
  fuzz <轮数> <初始种子>          : 内置快照灰盒 Fuzzer (如 fuzz 400 AAAA 自动跑通混淆分支)`;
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
