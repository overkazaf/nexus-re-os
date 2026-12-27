/* ==========================================================================
   NEXUS-RE OS v10.1 APEX — Official Product & Interactive Workbench Portal
   ========================================================================== */

const HUD_SLIDES = [
  {
    id: 'v8-enterprise',
    label: '千函数恢复 · SoFixer · 免补环境 JNI · angr',
    img: 'screenshots/nexus_v8_hud_enterprise_scale.png',
    fallbackImg: 'screenshots/nexus_v7_hud_fuzzer_rtti_ollvm.png',
    caption: '实机同屏验证：1,067 个无符号函数 .eh_frame 秒级恢复 + 4 核 O(1) 索引、损坏 .so 零 Hook 脱壳重建伪 C，以及 Claripy 64 位模逆求解 0x1337c0de。',
    cmd: 'nexus> sofix dump disk/repaired_vault.so  |  angr solve compute_vault_token --ret 0x1df8cfc551541af9'
  },
  {
    id: 'v7-fuzz-rtti',
    label: '灰盒快照 Fuzz (77 次秒破 42 亿组合)',
    img: 'screenshots/nexus_v7_hud_fuzzer_rtti_ollvm.png',
    caption: '内核原生覆盖率制导 Fuzzer 自动进化语料 (#00 "AAAA" -> #04 "FUZ!")，仅 77 次执行即突围四层 OLLVM 状态机并自动标记 FUZZ_WIN。',
    cmd: 'nexus> open samples/cpp_ollvm_lab  |  deflat  |  mba  |  fuzz 400 AAAA'
  },
  {
    id: 'v7-cpp-rtti',
    label: 'C++ RTTI 虚表继承恢复 & 虚调用反编译',
    img: 'screenshots/nexus_v7_hud_cpp_rtti_vtable.png',
    caption: '自动解析 _ZTI/_ZTV 恢复 ZenithVaultCipher : public CipherModule 继承树与 4 槽虚表结构体，并在伪 C 中标注虚函数调用槽位。',
    cmd: 'nexus> seek dispatch_polymorphic  |  view decomp  |  rtti'
  },
  {
    id: 'v6-ssa-smt',
    label: 'NXIR SSA 微码 & SMT 符号求解',
    img: 'screenshots/nexus_v6_hud_ssa_symexec_smt.png',
    caption: '左窗 [F6] 实时展示带 PHI 汇合节点的 NXIR SSA O2 微码与死代码消除，底窗符号执行求解 9 组耦合位向量方程并回灌 Ring-3 验证。',
    cmd: 'nexus> view ssa  |  symexec verify_algebraic_gate verify'
  },
  {
    id: 'v6-cwe-sarif',
    label: 'CWE 漏洞污点审计 & SARIF 2.1.0',
    img: 'screenshots/nexus_v6_hud_cwe_audit_sarif.png',
    caption: '自动对比栈帧分配大小 (32B) 与读取汇点长度 (96B)，精准定位 CWE-121 栈溢出与 CWE-190 整数溢出，一键导出标准 SARIF JSON。',
    cmd: 'nexus> audit  |  sarif cwe_audit.sarif'
  },
  {
    id: 'v5-bindiff',
    label: 'BinDiff 结构化与红绿指令级补丁差分',
    img: 'screenshots/nexus_v5_hud_bindiff_callgraph.png',
    caption: '基于 CFG 基本块拓扑哈希匹配修改前后的函数，在终端输出红绿双栏指令级 Diff (- je / + nop) 并自动打上 BINDIFF_MOD 书签。',
    cmd: 'nexus> asm 0x040011b9 nop2  |  bindiff samples/crackme_01_xor LIVE'
  },
  {
    id: 'v4-multiarch',
    label: 'ARM64 / RISC-V 64 跨架构虚拟 CPU',
    img: 'screenshots/nexus_v4_hud_arm64_xemu.png',
    caption: '无需任何外部模拟器，在 x86_64 裸机内核中直接反编译 ARM64 与 RISC-V 64 固件，并通过内置虚拟 CPU (xemu) 运行解锁。',
    cmd: 'nexus> open samples/arm64_iot_vault.elf  |  pdc  |  xemu ARM64{a64_r1ng0_xemu_ok}'
  }
];

/* ==========================================================================
   1. Interactive Split-Pane Browser Workbench Playground Data (#playground)
   ========================================================================== */
const PLAYGROUND_SCENARIOS = {
  antiunidbg: {
    label: '① 反 Unidbg 蜜罐求逆 (jnisolve)',
    target: 'samples/arm64_anti_unidbg_demo.so',
    promptAddr: '0x04001120',
    isa: 'ARM64 (EM_AARCH64)',
    guard: 'CPL=3 W⊕X + 3-Way Coherent ProcFS',
    engine: 'Raw SVC#0 · CNTVCT Δ=16 · jnisolve BV32',
    quickCmds: [
      'jnivfs status',
      'jnivfs cat /proc/self/maps',
      'jnirun signWithGuard "pay=999"',
      'jnisolve signWithGuard "pay=999"',
      'bundle pack disk/anti_unidbg_bundle.tar'
    ],
    views: {
      disasm: `; fn_apex_anti_unidbg_signer @ 0x04001120 (AArch64 / RegisterNatives)
0x04001128:  d53bd048   mrs  x8, tpidr_el0              ; [Defense 1] Read Bionic TLS (+0x28 canary)
0x04001140:  d53be049   mrs  x9, cntvct_el0             ; [Defense 1] Hardware virtual counter t0
0x04001154:  d53be04a   mrs  x10, cntvct_el0            ; t1 - t0 == 16 ticks (<= 64 anti-DBI pass!)
0x0400117c:  d2800708   mov  x8, #56                    ; __NR_openat ("/proc/self/maps" & "cmdline")
0x04001180:  d4000001   svc  #0                         ; [Defense 2] Raw inline SVC #0 (bypasses libc!)
0x040011e4:  d2801c48   mov  x8, #226                   ; __NR_mprotect (enable RWX on .data SMC block)
0x040011e8:  d4000001   svc  #0
0x04001208:  d50b7520   ic   ivau, x0                   ; [Defense 3] ARM64 SMC I-Cache invalidate
0x04001220:  4a0c006b   eor  w11, w3, w12               ; [Defense 4] w3 ^ 0x13572468
0x04001224:  1b0d7d6b   mul  w11, w11, w13              ; * 0x045d9f3b (mod 2^32)
0x04001228:  6b0e017f   cmp  w11, w14                   ; == 0x8b803610 ? (w3 == 0x41504558 "APEX")
0x0400122c:  54000141   b.ne 0x04001254 <decoy_honeypot>; [TRAP] Silent fake signature "HONEYPOT-FAKE-*"!`,
      ssa: `; NXIR Medium-Level SSA Microcode (O2 Dead-Flag Elimination + Guard Slice)
func fn_apex_anti_unidbg_signer(jni_env_0, cls_0, payload_jstr_0, guard_w3_0):
  bb_entry:
    tls_1      = INTRINSIC_MRS_TPIDR_EL0()              ; [0x60000028] == 0x4e58554e49444247
    dt_ticks_1 = INTRINSIC_CNTVCT_DELTA()               ; spoofed const 16u (<= 64u)
    vfs_ok_1   = RAW_SVC_COHERENT_PROCFS("com.nexus.apex", 0x04000000)
    smc_fn_1   = ARM64_SMC_XOR_UNPACK(0x04002040, key=0xa55a3cc3)
    gate_1     = XOR32(guard_w3_0, 0x13572468)
    gate_2     = MUL32(gate_1, 0x045d9f3b)              ; invertible odd multiplier mod 2^32
    cond_real  = CMP_EQ32(gate_2, 0x8b803610)           ; -> SAT witness: guard_w3_0 = 0x41504558
    BR_COND cond_real, bb_real_production, bb_honeypot_decoy`,
      decomp: `// Hex-Lift v10.1 Structured Pseudo-C (with UC-SMT & jnisolve annotations)
jstring fn_apex_anti_unidbg_signer(JNIEnv *env, jclass cls, jstring payload, uint32_t auth_factor) {
    // [1] Bionic TLS Canary + ARMv8 CNTVCT_EL0 Timing Guard (Δ = 16 ticks <= 64)
    if (!verify_tpidr_canary_and_cntvct()) return NULL;

    // [2] Raw Inline SVC #0 3-Way Cross-Check (JNI pkg == /proc/self/cmdline == /proc/self/maps)
    if (!raw_svc_verify_procfs(env, "04000000-", "TracerPid:\\t0")) return NULL;

    // [3] Coupled BV32 Algebraic Gate — [JNISOLVE WITNESS: auth_factor = 0x41504558 ("APEX")]
    if (((auth_factor ^ 0x13572468U) * 0x045D9F3BU) != 0x8B803610U) {
        // [!] WARNING: Silent Honeypot Decoy Branch (Naive arg=0 lands here without crashing!)
        return (*env)->NewStringUTF(env, "HONEYPOT-FAKE-0000DEAD");
    }

    // [4] Execute Runtime-Decrypted ARM64 SMC Core & Emit Real Production Signature
    uint64_t mac = smc_decrypted_mix64(payload_utf8, 0x41504558U, "com.nexus.apex");
    return format_jni_sig(env, "NXAPEX-REAL-%016llX", mac); // -> "NXAPEX-REAL-9C576F0BFE295662"
}`,
      forged: `/* Auto-Forged by: bundle pack disk/anti_unidbg_bundle.tar (Zero JVM Dependency!) */
// File: include/anti_unidbg_sdk.h & scripts/anti_unidbg_repro.py
#define APEX_PACKAGE_IDENTITY   "com.nexus.apex"
#define APEX_SOLVED_GUARD_TOKEN 0x41504558U   /* "APEX" (inverted mod 2^32) */
#define APEX_VERIFIED_SIGNATURE "NXAPEX-REAL-9C576F0BFE295662"

static inline uint64_t apex_smc_mix_step(uint64_t acc, uint64_t lane) {
    uint64_t x = acc ^ lane;
    x = (x >> 13) | (x << (64 - 13));         /* lifted from SMC decrypted: ror x0, x0, #13 */
    return x + lane;
}`
    },
    initialLog: `nexus:0x00000000> open samples/arm64_anti_unidbg_demo.so
[ELF64] Loaded 'samples/arm64_anti_unidbg_demo.so' (AArch64 Android JNI .so, SONAME: libnexus_anti_unidbg.so)
nexus:0x04001120> jnirun signWithGuard "pay=999"
  [JNI-RESULT] Decoded String : "HONEYPOT-FAKE-0000DEAD"  <-- [注意] 默认 arg=0 不报错，但静默落入假签名蜜罐！
nexus:0x04001120> jnisolve signWithGuard "pay=999"
=== [JNISOLVE // ANTI-UNIDBG CONCOLIC HONEYPOT & GUARD REPORT] ===
  • Baseline Run (guard=0x0) : "HONEYPOT-FAKE-0000DEAD" [!] DECOY HONEYPOT TRAP DETECTED
  • Coupled BV32 Gate        : ((w3 ^ 0x13572468) * 0x045d9f3b) == 0x8b803610 (mod 2^32)
  • Solved Guard Witness     : auth_factor = 0x41504558 ("APEX") [INVERTED MOD 2^32]
  • Unlocked Real Signature  : "NXAPEX-REAL-9C576F0BFE295662"
  • Defenses Neutralized     : Raw SVC #0=12, Consistent ProcFS=3, CNTVCT_EL0=2, ARM64-SMC=3`
  },

  antifrida: {
    label: '② 反 Frida 零字节 Hook + SMC (frida/smc)',
    target: 'samples/anti_frida_smc_lab',
    promptAddr: '0x04001030',
    isa: 'x86_64 ELF64',
    guard: 'DR0-DR3 0-Byte .text + CR4.TSD VClock',
    engine: 'CRC32=0x52748084 INTACT · RDTSC Δ=16 · W⊕X SMC',
    quickCmds: [
      'vclock on',
      'smc arm',
      'frida load docs/demo_frida_zero_hook.js',
      'frida run',
      'smc waves',
      'pdc smc_wave_2'
    ],
    views: {
      disasm: `; Dynamically Unpacked Wave #2 @ 0x04002000 (captured by 4-KiB W^X #PF Ping-Pong)
; Note: check_auth_pin @ 0x04001030 has 0 bytes modified (DR0 hardware trap, CRC32=0x52748084 OK!)
0x04002000 <smc_wave_2+0x00>:  48 b8 32 45 56 41 57 43 4d 53  movabs rax, 0x534d435741564532
0x0400200a <smc_wave_2+0x0a>:  48 31 f8                       xor    rax, rdi
0x0400200d <smc_wave_2+0x0d>:  48 69 c0 37 13 00 00           imul   rax, rax, 0x1337
0x04002014 <smc_wave_2+0x14>:  c3                             ret`,
      ssa: `; NXIR SSA O2 Lifted from Dynamically Captured SMC Wave #2 (0x04002000)
func smc_wave_2(arg1_rdi_0):
  bb_0:
    rax_1 = CONST64(0x534d435741564532)       ; "SMCWAVE2"
    rax_2 = XOR64(rax_1, arg1_rdi_0)
    rax_3 = MUL64(rax_2, 0x1337)
    RET rax_3`,
      decomp: `// Hex-Lift Pseudo-C of Dynamically Unpacked Wave #2 (overwrote Wave #1 in-place @ 0x04002000!)
int64_t smc_wave_2(uint64_t arg1_rdi) {
    // Captured automatically on W->X page-fault transition before single instruction ran
    uint64_t rax = (0x534D435741564532ULL ^ arg1_rdi) * 0x1337ULL;
    return (uint32_t)rax;
}`,
      forged: `// Compiled Ring-0 Zero-Footprint Plugin from GumJS (nxfrida2rpl.py -> frida_zero.rpl)
// Original GumJS:
// Interceptor.attach(Module.findExportByName(null, "check_auth_pin"), {
//   onLeave(retval) { retval.replace(1); }
// });
static void on_dr0_trap_leave(nexus_regs_t *regs) {
    // 0 bytes patched in target .text! Runtime IEEE CRC32 (0x52748084) passes 100%!
    regs->rax = 1ULL;
}`
    },
    initialLog: `nexus:0x00000000> open samples/anti_frida_smc_lab
nexus:0x04001030> vclock on ; vclock step 16 ; smc arm
[VCLOCK] CR4.TSD=1 armed: Ring-3 RDTSC/RDTSCP trapped in Ring-0 #GP (deterministic step = 16 cycles)
[SMC-W^X] Armed 4-KiB RW+NX <-> RO+EXEC page-table ping-pong unpacker
nexus:0x04001030> frida load docs/demo_frida_zero_hook.js ; frida run
  [FRIDA-R0] Hooked check_auth_pin @ 0x04001030 via CPU DR0 [0 bytes modified in .text!]
  [GUARD-1 ] TEXT_CRC_OK crc=0x52748084 [INTACT]
  [GUARD-2 ] VCLOCK_STEALTH_OK delta=16 (threshold <= 128 cycles)
  [SMC-W^X ] Captured Wave #1 (smc_wave_1, 16B) & in-place Wave #2 (smc_wave_2, 23B) -> F6 Pseudo-C ready!
  [FRIDA-R0] onLeave check_auth_pin: orig=0x0 -> retval.replace(1)
  [HYPERION] ALL_ANTI_FRIDA_GUARDS_PASSED!`
  },

  sofix: {
    label: '③ 损坏 .so 脱壳修复 (sofix + angr)',
    target: 'samples/corrupted_packed_demo.so',
    promptAddr: '0x04001140',
    isa: 'x86_64 Shared Object (.so)',
    guard: 'Phdr-Only Loader + Zero-Hook Unpack',
    engine: 'SoFixer 13 Elf64_Shdr · Claripy BV64',
    quickCmds: [
      'sofix status',
      'sofix dump disk/repaired_vault.so',
      'pdc compute_vault_token',
      'trace func compute_vault_token 0x1337c0de',
      'angr solve compute_vault_token --ret 0x1df8cfc551541af9'
    ],
    views: {
      disasm: `; Decrypted compute_vault_token @ 0x04001140 (after DT_INIT_ARRAY unpack & SoFixer rebuild)
0x04001140:  48 b8 38 58 49 46 4f 53 58 4e  movabs rax, 0x4e58534f46495838
0x0400114a:  48 31 f8                       xor    rax, rdi
0x0400114d:  48 ba b3 01 00 00 00 01 00 00  movabs rdx, 0x100000001b3
0x04001157:  48 0f af c2                    imul   rax, rdx
0x0400115b:  48 89 c2                       mov    rdx, rax
0x0400115e:  48 c1 ea 11                    shr    rdx, 0x11
0x04001162:  48 31 d0                       xor    rax, rdx
0x04001178:  c3                             ret`,
      ssa: `; NXIR SSA O2 Bijection AST for Claripy BV64 Solver
func compute_vault_token(seed_rdi_0):
  bb_0:
    h_1 = XOR64(seed_rdi_0, 0x4e58534f46495838)
    h_2 = MUL64(h_1, 0x00000100000001b3)      ; FNV-1a prime (inv = 0xdcb22ca68cb130bb mod 2^64)
    h_3 = XOR64(h_2, LSHR64(h_2, 17))
    h_4 = ADD64(h_3, 0x7f4a7c159e3779b9)
    h_5 = XOR64(h_4, LSHR64(h_4, 23))
    RET h_5`,
      decomp: `// Reconstructed from wiped e_shoff=0xDEAD0000DEAD0000 after zero-hook DT_INIT_ARRAY unpack
uint64_t compute_vault_token(uint64_t seed) {
    uint64_t h = (seed ^ 0x4E58534F46495838ULL) * 0x00000100000001B3ULL;
    h ^= (h >> 17);
    h += 0x7F4A7C159E3779B9ULL;
    return h ^ (h >> 23);
}`,
      forged: `/* Host-Compilable C99 SDK: gcc -O2 -shared -fPIC vault_reconstructed.c -o libvault.so */
#include <stdint.h>

uint64_t compute_vault_token(uint64_t arg1_rdi) {
    uint64_t rax = (arg1_rdi ^ 0x4E58534F46495838ULL) * 0x00000100000001B3ULL;
    rax ^= (rax >> 17U);
    rax += 0x7F4A7C159E3779B9ULL;
    return rax ^ (rax >> 23U);
}
/* Verified Witness: compute_vault_token(0x1337c0deULL) == 0x1df8cfc551541af9ULL [dlopen PASS] */`
    },
    initialLog: `nexus:0x00000000> open samples/corrupted_packed_demo.so ; sofix status
  [!] CORRUPTED SECTION TABLE: e_shoff=0xdead0000dead0000, e_shnum=0, e_shstrndx=0xffff
  [+] Phdr-Only Fallback: 4 PT_LOAD segments + PT_DYNAMIC + DT_INIT_ARRAY[0] self-decryptor detected!
nexus:0x04000000> sofix dump disk/repaired_vault.so
  [+] Zero-Hook Unpack ran DT_INIT_ARRAY[0] -> Rebuilt 13 standard Elf64_Shdr sections -> disk/repaired_vault.so
nexus:0x04001140> angr solve compute_vault_token --ret 0x1df8cfc551541af9
  [angr-SMT] Inverted 64-bit XORShift + Newton-Raphson mod 2^64 -> SAT arg0_rdi = 0x1337c0de [VERIFIED]!`
  },

  livedump: {
    label: '④ 真机 ET_CORE 动态堆求逆 (minidump)',
    target: 'samples/live_heap_session.core',
    promptAddr: '0x04001051',
    isa: 'Linux ELF64 ET_CORE (PID 4821)',
    guard: 'Zero-Injection Live Heap Hydrated',
    engine: 'Heap @ 0x04802000 · TTD rstep · Claripy',
    quickCmds: [
      'minidump status',
      'minidump regions',
      'cont',
      'angr solve 0x04001051 --ret 0x054ebb8ea8102d1c'
    ],
    views: {
      disasm: `; compute_heap_mac @ 0x04001051 (reads live session key from hydrated heap 0x04802000!)
0x04001051:  48 8b 05 b8 2f 00 00           mov    rax, qword ptr [rip + 0x2fb8] ; -> 0x04802000 (HEAP)
0x04001058:  48 8b 50 08                    mov    rdx, qword ptr [rax + 0x08]   ; live session_key!
0x0400105c:  48 31 fa                       xor    rdx, rdi                      ; nonce ^ session_key
0x0400105f:  48 b8 b3 01 00 00 00 01 00 00  movabs rax, 0x100000001b3
0x04001069:  48 0f af c2                    imul   rax, rdx
0x0400107a:  c3                             ret`,
      ssa: `; NXIR SSA Hydrated with Live ET_CORE Heap Memory @ 0x04802000
func sub_0x04001051(nonce_rdi_0):
  bb_0:
    ctx_ptr_1  = LOAD64(0x04004010)           ; hydrated live pointer = 0x04802000
    sess_key_1 = LOAD64(ctx_ptr_1 + 8)        ; hydrated live heap qword = 0x736573736b657939
    mix_1      = MUL64(XOR64(nonce_rdi_0, sess_key_1), 0x100000001b3)
    mac_2      = XOR64(mix_1, 0x4e58484541505639)
    RET mac_2`,
      decomp: `// Offline Pseudo-C hydrated with real runtime heap state from Linux ELF64 ET_CORE (0 Agent Injection!)
uint64_t compute_heap_mac(uint64_t challenge_nonce) {
    // g_live_session_ptr == (SessionVaultCtx *)0x04802000 (hydrated from PT_LOAD heap VMA)
    uint64_t live_key = g_live_session_ptr->session_key; // 0x736573736B657939ULL
    return ((challenge_nonce ^ live_key) * 0x100000001B3ULL) ^ 0x4E58484541505639ULL;
}`,
      forged: `# Host Zero-Injection Snapshot Packager: targets/tools/nxminidump.py
$ python3 targets/tools/nxminidump.py inspect samples/live_heap_session.core
  Format   : Authentic Linux ELF64 ET_CORE (NT_PRSTATUS PID=4821, 20 x86_64 GPRs)
  Heap VMA : 0x04802000..0x04803000 (RW, SessionVaultCtx hydrated)
  Solved   : challenge_nonce = 0x5150cafe -> MAC = 0x054ebb8ea8102d1c [VERIFIED]`
    },
    initialLog: `nexus:0x00000000> minidump load samples/live_heap_session.core
[MINIDUMP] Hydrated Linux ELF64 ET_CORE (PID 4821) | 4 VMAs including live heap @ 0x04802000 | RIP=0x04001084
nexus:0x04001084> cont
[SANDBOX ] Resumed mid-process snapshot -> verify_session_mac(0x5150cafe) == 1 (exit_code=1)
nexus:0x04001051> angr solve 0x04001051 --ret 0x054ebb8ea8102d1c
[angr-SMT] Read live heap key 0x736573736b657939 @ 0x04802008 -> Solved RDI (nonce) = 0x5150cafe [SAT VERIFIED]!`
  },

  win64dll: {
    label: '⑤ Win64 .dll 跨系统重编译 Linux .so',
    target: 'samples/win64_crypto_sdk.dll',
    promptAddr: '0x04001020',
    isa: 'Win64 PE32+ DLL (MS-x64 RCX ABI)',
    guard: 'Rebased 0x180000000 -> 0x04000000',
    engine: 'PE Exports · UTF-16LE · Cross-OS C99 Forge',
    quickCmds: [
      'exports',
      'wstrings',
      'pdc ComputeLicenseMac',
      'trace func ComputeLicenseMac 0xcafebabe',
      'bundle pack disk/win64_dll_bundle.tar ComputeLicenseMac'
    ],
    views: {
      disasm: `; Win64 PE32+ Export: ComputeLicenseMac @ 0x04001020 (Microsoft x64 ABI: arg1 in RCX!)
0x04001020:  48 b8 4c 4c 44 34 36 4e 49 57  movabs rax, 0x57494e3634444c4c ; "WIN64DLL"
0x0400102a:  48 31 c8                       xor    rax, rcx                ; hardware_id in RCX
0x0400102d:  48 ba b3 01 00 00 00 01 00 00  movabs rdx, 0x100000001b3
0x04001037:  48 0f af c2                    imul   rax, rdx
0x0400104e:  c3                             ret`,
      ssa: `; NXIR SSA O2 (Normalized from Microsoft x64 Calling Convention RCX -> arg0)
func ComputeLicenseMac(hwid_rcx_0):
  bb_0:
    t_1 = XOR64(hwid_rcx_0, 0x57494e3634444c4c)
    t_2 = MUL64(t_1, 0x00000100000001b3)
    t_3 = XOR64(t_2, LSHR64(t_2, 19))
    RET t_3`,
      decomp: `// Lifted from Windows x64 PE32+ Commercial DLL (__ms_x64 RCX parameter recovery)
uint64_t __ms_x64 ComputeLicenseMac(uint64_t arg1_rcx) {
    // Wide-String XREF: u"NEXUS_WIN64_DLL_SDK_v8.1"
    uint64_t mac = (arg1_rcx ^ 0x57494E3634444C4CULL) * 0x00000100000001B3ULL;
    return mac ^ (mac >> 19);
}`,
      forged: `/* Cross-Compiled on Linux Host: gcc -O2 -shared -fPIC dll_reconstructed.c -o libwin64_sdk.so */
#include <stdint.h>

/* Portable C99 lifted from Win64 PE32+ DLL — runs natively on Linux x86_64/ARM64 without Wine! */
uint64_t ComputeLicenseMac(uint64_t arg1_rcx) {
    uint64_t rax = (arg1_rcx ^ 0x57494E3634444C4CULL) * 0x00000100000001B3ULL;
    return rax ^ (rax >> 19U);
}
/* Verified: ComputeLicenseMac(0xcafebabeULL) == 0xaabe4d5519f72229ULL [Linux dlopen PASS] */`
    },
    initialLog: `nexus:0x00000000> open samples/win64_crypto_sdk.dll ; exports ; wstrings
[PE32+] Loaded Win64 DLL (3 exports: ComputeLicenseMac, VerifyEnterpriseSerial, GetSdkWideIdentity)
[WSTR ] 0x04003020 | u"NEXUS_WIN64_DLL_SDK_v8.1"
nexus:0x04001020> trace func ComputeLicenseMac 0xcafebabe
[TRACE] MS-x64 RCX=0xcafebabe -> Final Return RAX = 0xaabe4d5519f72229
nexus:0x04001020> bundle pack disk/win64_dll_bundle.tar ComputeLicenseMac
[FORGE] Exported portable C99 SDK + Python3 verifier -> disk/win64_dll_bundle.tar (Linux gcc -shared ready!)`
  },

  scale_fuzz: {
    label: '⑥ 千函数恢复 + 77 次秒破灰盒 Fuzz',
    target: 'samples/cpp_ollvm_lab',
    promptAddr: '0x04001180',
    isa: 'C++20 RTTI + OLLVM Flattened',
    guard: 'In-Kernel Snapshot Greybox Fuzzer',
    engine: '1,067 .eh_frame · deflat/mba · 77-exec Fuzz',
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
      ssa: `; OLLVM De-Flattened Transition Graph + 256-Vector Verified MBA Reduction
; MBA Original : (x ^ y) + 2 * (x & y)
; MBA Reduced  : ADD64(x, y)   [256 / 256 64-bit algebraic vectors PROVEN EQUIVALENT]
state_0x1100 --(input[0] == 'F')--> state_0x2200 --(input[1] == 'U')--> state_0x3300 --('Z')--> state_0x4400 --('!')--> WIN`,
      decomp: `// De-flattened C++20 Polymorphic Method (ZenithVaultCipher : public CipherModule)
int32_t verify_ollvm_fuzz_gate(const uint8_t *buf) {
    // VTable Resolved: ZenithVaultCipher::transform(uint32_t, uint32_t) const [slot #3 +0x18]
    if (buf[0] == 'F' && buf[1] == 'U' && buf[2] == 'Z' && buf[3] == '!') {
        return 0; // [FUZZ_WIN] Unlocked in 77 greybox snapshot executions!
    }
    return -1;
}`,
      forged: `// OASIS SARIF v2.1.0 Compliance Output & Fuzzer Corpus Summary
{
  "fuzzer": { "seed": "AAAA", "winning_input": "FUZ!", "executions": 77, "search_space": "2^32" },
  "rtti":   { "class": "ZenithVaultCipher", "base": "CipherModule", "vtable_slots": 4 },
  "scale":  { "eh_frame_recovered_funcs": 1067, "smp_cores": 4, "hash_slots": 131072 }
}`
    },
    initialLog: `nexus:0x00000000> open samples/cpp_ollvm_lab ; rtti ; deflat ; mba
[C++ RTTI] Recovered 'ZenithVaultCipher' : public 'CipherModule' (4-slot vtable @ 0x04001380)
[DEFLAT  ] Reconstructed OLLVM switch spine: 0x1100 -> 0x2200 -> 0x3300 -> 0x4400 -> 0x7777
[MBA-256 ] Simplified '(x ^ y) + 2*(x & y)' => 'x + y' [256/256 vectors equivalent]
nexus:0x04001180> fuzz 400 AAAA
[FUZZER  ] Corpus evolved: #00 "AAAA"(cov:78) -> #01 "FAAA"(83) -> #02 "FUAA"(88) -> #03 "FUZA"(93) -> #04 "FUZ!"
[FUZZ-WIN] Cracked 32-bit 4-stage state machine in 77 executions! (Bookmark FUZZ_WIN added)`
  }
};

/* ==========================================================================
   2. Interactive 8-Symptom Diagnostic Router Data (#router)
   ========================================================================== */
const DIAGNOSTIC_ROUTES = [
  {
    id: 'honeypot',
    cat: 'Unidbg 死穴 · 最易踩坑',
    catClass: 'cat-unidbg',
    title: 'Unidbg 不崩溃也不报错，但算出的签名发给服务端永远 403 拒收',
    verdict: '推荐：NEXUS-RE OS (jnisolve 蜜罐求逆)',
    playgroundKey: 'antiunidbg',
    rootCause: '高阶风控 .so 在校验隐藏环境参数或调用方传入的辅助校验因子（Guard Token）失败时，故意不抛异常也不崩溃，而是静默跳入精心构造的“蜜罐欺骗分支”，返回格式逼真的假签名（如 HONEYPOT-FAKE-*）。纯模拟执行很难察觉自己拿到了毒签名。',
    recipe: `open samples/arm64_anti_unidbg_demo.so
jnirun signWithGuard "pay=999"      # 基线观察：返回 "HONEYPOT-FAKE-0000DEAD"
jnisolve signWithGuard "pay=999"    # 自动求逆 mod 2^32 门控 -> 0x41504558 ("APEX") 解锁真签名！
bundle pack disk/anti_unidbg_bundle.tar`,
    outcome: 'jnisolve 自动捕获 32/64 位耦合乘法与异或门控，利用牛顿迭代求模逆算出隐藏因子 "APEX"，告警假分支并直接跑出服务端认可的真实生产签名 "NXAPEX-REAL-9C576F0BFE295662"！'
  },
  {
    id: 'rawsvc',
    cat: 'Unidbg 死穴 · 环境穿帮',
    catClass: 'cat-unidbg',
    title: 'Unidbg 报 Unhandled syscall，或报 /proc/self/maps 基址与包名校验异常',
    verdict: '推荐：NEXUS-RE OS (Raw SVC#0 + jnivfs)',
    playgroundKey: 'antiunidbg',
    rootCause: '样本完全绕过 libc.so 的 open/read PLT 导出函数，直接内联 ARM64 SVC #0 (NR=56 openat / 63 read)，同时对 JNI 获取的包名、/proc/self/cmdline 以及 /proc/self/maps 中的真实加载基址与 TracerPid: 0 做三方交叉校验。手写静态假文件极易因基址或包名不一致而穿帮。',
    recipe: `open samples/arm64_anti_unidbg_demo.so
jnivfs status
jnivfs cat /proc/self/maps
jnitrace signWithGuard "pay=999"`,
    outcome: '0 行 Java IOResolver 补桩代码！内核在 UC-SMT 反解出包名的瞬间，实时动态合成基址 (04000000-)、包名与 TracerPid: 0 100% 三方对齐的虚拟 ProcFS 并透明拦截 12 类裸 SVC #0。'
  },
  {
    id: 'frida_crc',
    cat: 'Frida 死穴 · 代码自检',
    catClass: 'cat-frida',
    title: '一挂 Frida Interceptor.attach App 立刻闪退，或算出的结果突然变错',
    verdict: '推荐：NEXUS-RE OS (DR0-DR3 零字节 Frida DSL)',
    playgroundKey: 'antifrida',
    rootCause: '用户态 Frida Interceptor 必须在目标函数头部覆写 0xE9/0xCC 跳板指令字节。一旦保护壳在后台线程对 .text 代码段循环计算 IEEE CRC32 校验和，代码篡改立刻暴露导致闪退或暗改密钥。',
    recipe: `open samples/anti_frida_smc_lab
vclock on ; vclock step 16
frida load docs/demo_frida_zero_hook.js
frida run`,
    outcome: '原封不动复用你熟悉的 Frida Interceptor.attach({ onEnter, onLeave }) JS 脚本，底层自动绑定到 CPU DR0-DR3 硬件调试寄存器，目标 .text 0 字节修改，CRC32=0x52748084 100% 原样通过！'
  },
  {
    id: 'rdtsc_cntvct',
    cat: 'Frida & Unidbg 双死穴 · 硬件测时',
    catClass: 'cat-frida',
    title: '一开 Frida Stalker 或指令级 Trace 就超时卡死（RDTSC / CNTVCT_EL0 测时）',
    verdict: '推荐：NEXUS-RE OS (CR4.TSD & CNTVCT 虚拟时钟)',
    playgroundKey: 'antifrida',
    rootCause: '样本在关键算法前后紧邻执行两条 x86 RDTSC 或 ARM64 MRS CNTVCT_EL0，断言耗时差 Δ <= 128 cycles。用户态 DBI 动态重编译开销高达数万周期，且用户态特权级无法拦截非特权计时指令。',
    recipe: `# x86_64 / Win64 样本开启硬件 CR4.TSD 虚拟时钟：
vclock on ; vclock step 16 ; run
# ARM64 JNI 样本自动启用 CNTVCT_EL0 恒定步进 (+16 ticks/read)：
jnitrace signWithGuard "pay=999"`,
    outcome: '在 Ring-0 #GP (x86) 与系统寄存器层 (ARM64) 透明接管硬件计数器，无论后台开多重的全链路 Trace 或 SMT 符号求解，目标读到的耗时差永远是恒定 16 周期！'
  },
  {
    id: 'multi_smc',
    cat: 'Frida 死穴 · 多波自修改壳',
    catClass: 'cat-frida',
    title: '函数运行中原地二次覆写自身机器码（多波 SMC），静态看全是乱码',
    verdict: '推荐：NEXUS-RE OS (4-KiB W⊕X 乒乓脱壳器)',
    playgroundKey: 'antifrida',
    rootCause: '多波自修改代码（SMC）先在内存页解密执行第 1 波逻辑，随后在同一虚拟地址原地异或覆写出第 2 波代码并销毁第 1 波明文。纯静态反汇编全是乱码，运行结束后再内存 Dump 则彻底丢失前序波次。',
    recipe: `open samples/anti_frida_smc_lab
vclock on ; smc arm
smc run HYPERION
smc waves ; pdc smc_wave_2 ; smc dump 2 disk/smc_wave2.bin`,
    outcome: '利用 Ring-0 4-KiB 页表 RW+NX <-> RO+EXEC 硬件缺页乒乓，在每波代码“刚写完、第一条指令执行前”瞬间自动归档快照并注册符号，按 F6 / pdc 直接查看每一波伪 C！'
  },
  {
    id: 'live_coredump',
    cat: 'Frida 死穴 · 强封锁动态堆',
    catClass: 'cat-frida',
    title: '严苛环境封死 ptrace / frida-server，但算法强依赖登录后的实时动态堆密钥',
    verdict: '推荐：NEXUS-RE OS (ET_CORE 零注入快照 + angr)',
    playgroundKey: 'livedump',
    rootCause: '在线挂钩必触发环境检测退登，而脱离真机单独加载静态 .so 又缺少登录握手后才分配在动态堆（如 0x04802000）上的高熵会话密钥结构体，导致静态与模拟两难。',
    recipe: `minidump load samples/live_heap_session.core
minidump status ; minidump regions
cont
angr solve 0x04001051 --ret 0x054ebb8ea8102d1c`,
    outcome: '真机零 Agent 驻留！直接将离线采集的 Linux ELF64 ET_CORE 快照原址水合进沙箱，结合 0x04802000 实时堆密钥秒解合法挑战输入 0x5150cafe，且支持 F9 时光倒带！'
  },
  {
    id: 'wiped_shdr',
    cat: 'IDA / Unidbg 痛点 · 畸形 ELF',
    catClass: 'cat-unidbg',
    title: 'IDA / Ghidra 打开 .so 报错节表全毁（e_shoff=0xDEAD...），代码段全加密',
    verdict: '推荐：NEXUS-RE OS (SoFixer 零 Hook 重建)',
    playgroundKey: 'sofix',
    rootCause: '加固壳故意抹除全部 Elf64_Shdr 节头表（e_shnum=0），仅保留 Android linker64 必需的 PT_LOAD 与 PT_DYNAMIC，并在 DT_INIT_ARRAY 构造函数中运行时自解密代码段。',
    recipe: `open samples/corrupted_packed_demo.so
sofix status
sofix dump disk/repaired_vault.so
pdc compute_vault_token`,
    outcome: '模仿 Android linker64 仅凭程序头装载，零 Hook 跑完 DT_INIT_ARRAY 自解密后从 PT_DYNAMIC 逆向重建 13 项标准节表，既可直出 F6 伪 C，也可拖回 IDA Pro 9 / 宿主 dlopen()！'
  },
  {
    id: 'c99_forge',
    cat: '工程化交付痛点 · 去 JVM 化',
    catClass: 'cat-unidbg',
    title: '算法逆向跑通了，业务团队要求脱离百兆 JVM 交付高性能 C99 .so（含 Win64 .dll）',
    verdict: '推荐：NEXUS-RE OS (bundle pack C99 锻造)',
    playgroundKey: 'win64dll',
    rootCause: '把 Unidbg 连同整个 JVM 包装成微服务不仅内存占用高、并发受限，而且手工把汇编翻译成 C 代码极易引入 32/64 位符号扩展或旋转移位 Bug；跨平台 Win64 .dll 更难直接在 Linux 容器运行。',
    recipe: `open samples/win64_crypto_sdk.dll
trace func ComputeLicenseMac 0xcafebabe
bundle pack disk/win64_dll_bundle.tar ComputeLicenseMac
# 宿主机执行: make artifacts && gcc -O2 -shared -fPIC ...`,
    outcome: '自动将目标函数提升为标准无依赖 C99 (.c/.h) 与零依赖 Python3 对拍脚本，甚至能把 Windows x64 .dll 算法直接用 Linux gcc 重编译为原生微秒级 .so 并经 dlopen() 比特级验真！'
  }
];

/* ==========================================================================
   3. 7-Engine Deep-Dive Telemetry Data (#enterprise-lab)
   ========================================================================== */
const ENTERPRISE_SIMS = {
  antiunidbg: {
    cmd: 'nexus> open samples/arm64_anti_unidbg_demo.so ; jnivfs status ; jnirun signWithGuard "pay=999" ; jnisolve signWithGuard "pay=999" ; bundle pack disk/anti_unidbg_bundle.tar',
    metrics: [
      {
        title: '1. 裸内联 SVC #0 + 三方动态一致 ProcFS',
        badge: '12 Raw SVCs -> 包名 == cmdline == maps 基址',
        detail: '无需手写 Java IOResolver！自动拦截绕过 libc 的内联 ARM64 SVC #0，实时合成加载基址 (04000000-)、TracerPid: 0 与 UC-SMT 包名 100% 对齐的虚拟 /proc/self/*！'
      },
      {
        title: '2. CNTVCT_EL0 恒定虚拟计时 + ARM64 SMC',
        badge: 'MRS CNTVCT_EL0 Δ=16 ticks + TPIDR_EL0 + IC IVAU',
        detail: '透明拦截 ARMv8 硬件虚拟计数器直读返回恒定 16 ticks 步进（无视模拟与 Trace 开销），原生支持 Bionic TLS 栈金丝雀与运行时 SMC 自修改代码同步！'
      },
      {
        title: '3. jnisolve 蜜罐假签名识破与模逆求解',
        badge: 'HONEYPOT-FAKE -> BV32 Solve 0x41504558 ("APEX")',
        detail: '常规模拟默认喂 0 会静默落入欺骗分支算出服务端必拒的假签名；jnisolve 自动捕获 32/64 位耦合门控，求逆隐藏魔数 "APEX" 解锁真实生产签名 NXAPEX-REAL-9C576F0BFE295662！'
      }
    ],
    output: `[JNIVFS  ] Coherent Dynamic ProcFS ONLINE: pkg="com.nexus.apex" == /proc/self/cmdline == /proc/self/maps (04000000- r-xp) | TracerPid: 0
[RAW-SVC ] Intercepted 12 inline ARM64 SVC #0 syscalls: openat("/proc/self/{status,maps,cmdline}"), getpid()==4821, mprotect(RWX) [COHERENT]
[ARM64-EL0] MRS TPIDR_EL0 (+0x28 canary 0x4e58554e49444247 OK) | MRS CNTVCT_EL0 Δ=16 ticks [PASS] | IC IVAU + DC CVAU SMC decrypted!
[BASELINE] jnirun signWithGuard("pay=999", guard=0x0) -> "HONEYPOT-FAKE-0000DEAD"  <-- [!] DECOY HONEYPOT TRAP DETECTED!
[JNISOLVE] Inverted Coupled BV32 Guard: ((guard ^ 0x13572468) * 0x045d9f3b) == 0x8b803610 (mod 2^32) -> SAT guard = 0x41504558 ("APEX")!
[UNLOCKED] Re-executed real production branch with guard=0x41504558 -> "NXAPEX-REAL-9C576F0BFE295662" [PACKED anti_unidbg_bundle.tar]`
  },
  hyperion: {
    cmd: 'nexus> minidump load samples/live_heap_session.core ; angr solve 0x04001051 --ret 0x054ebb8ea8102d1c ; open samples/anti_frida_smc_lab ; vclock on ; smc arm ; frida load docs/demo_frida_zero_hook.js ; frida run ; pdc smc_wave_2',
    metrics: [
      {
        title: '1. Live-Dump 零注入真机快照桥接',
        badge: 'ELF64 ET_CORE + NXMD v1 -> Heap 0x04802000',
        detail: '无需向真机注入 Frida Agent，直接将系统级 coredump/NXMD 快照原址水合进离线 Ring-0，Claripy 直接读取实时堆密钥秒解 Nonce=0x5150cafe！'
      },
      {
        title: '2. 零字节 DR0-DR3 Frida Hook DSL',
        badge: 'Interceptor.attach -> .text CRC32 100% Intact',
        detail: '前端兼容 Frida onEnter/onLeave (retval.replace)，后端编译为 CPU DR0-DR3 硬件执行陷阱 + 返回栈监控，.text 0 字节修改秒过 CRC32 自检！'
      },
      {
        title: '3. CR4.TSD 虚拟时钟 & W⊕X SMC 多波脱壳',
        badge: 'RDTSC Δ=16 cycles + Wave #1/#2 -> F6 伪 C',
        detail: 'CR4.TSD 在 Ring-0 拦截所有用户态 RDTSC 返回恒定 16 周期步进，4-KiB W⊕X 页表乒乓自动抓齐两轮原址覆写的自修改代码并直出伪 C！'
      }
    ],
    output: `[MINIDUMP] Loaded ELF64 ET_CORE 'samples/live_heap_session.core' (PID 4821) | HEAP_CTX=0x04802000 | cont -> exit_code=1
[angr-SMT] Claripy AST: <BV64 ((arg0_rdi ^ 0x736573736b657939) * 0x100000001b3) ^ 0x4e58484541505639> -> SAT arg0 = 0x5150cafe!
[FRIDA-R0] Attached Hook #1 -> check_auth_pin @ 0x04001030 [HW DR0 EXEC | .text CRC32=0x52748084 ZERO-PATCH]
[STDOUT  ] [GUARD-1] TEXT_CRC_OK   |   [GUARD-2] VCLOCK_STEALTH_OK delta=16
[SMC-W^X ] Wave #1 -> smc_wave_1 @ 0x04002000 (16B)  |  Wave #2 -> smc_wave_2 @ 0x04002000 (writer=0x04001354, 23B, H=0.75)
[FRIDA-R0] onEnter pin=0xdeadbeef [CRC32 INTACT] -> onLeave retval.replace: 0x0 -> 0x1 -> [HYPERION] ALL_ANTI_FRIDA_GUARDS_PASSED!
[HEX-LIFT] int64_t smc_wave_2(uint64_t arg1_rdi) { rax = (0x534d435741564532 ^ rdi) * 0x1337; return eax; }`
  },
  aiforge: {
    cmd: 'host$ make demo   # AI Agent drives 5 Autonomous Cases (.so + ARM64 JNI + Win64 .dll + Anti-Frida + Anti-Unidbg APEX) -> Host Deliverables',
    metrics: [
      {
        title: '1. AI 双串口闭环 & 免重启热插件合成',
        badge: 'COM1 12 MCP Tools + COM2 Live .rpl',
        detail: 'AI 自动观察伪 C 常量特征，现场编写并编译 C++20 插件 ai_const_tagger.rpl，经 COM2 免重启热打入内核执行新命令 aitag！'
      },
      {
        title: '2. 还原脚本 + 无 JVM 可 dlopen 修复库与 C99 SDK',
        badge: 'scripts/*.py + src/*.c + lib/*.so/.dll',
        detail: 'bundle pack 自动将伪 C 提升为 gcc -O2 可编译标准 C99 与 Python3 验证脚本，修复后的 .so 可直接被宿主机 glibc dlopen() 调用！'
      },
      {
        title: '3. 标准 ustar 归档包 & 单样本最小微镜像',
        badge: '*_bundle.tar + nexus-mini.iso (~6.2MB)',
        detail: 'nxartifact.py 一键从持久盘拉回全部五大案例产物包并实机验真，同时生成剥离冗余样本的单靶机可引导微镜像 nexus-mini.iso。'
      }
    ],
    output: `[AI-OBSERVE ] Case 01..03: Unpacked wiped .so (0x1337c0de), Zero-Mock JNI ("NXSIGN-A64-..."), Win64 DLL cross-compiled to Linux .so (0xcafebabe)!
[AI-HYPERION] Case 04: ET_CORE live heap @ 0x04802000 -> Nonce 0x5150cafe | DR0-DR3 Frida (.text CRC32 INTACT) | CR4.TSD Δ=16 + SMC Wave #2 Pseudo-C!
[AI-APEX    ] Case 05: Raw SVC #0 + ProcFS + CNTVCT Δ=16 -> Caught decoy "HONEYPOT-FAKE-0000DEAD" -> jnisolve 0x41504558 ("APEX") -> "NXAPEX-REAL-9C576F0BFE295662"!
[HOST-VERIFY] python3 *_repro.py [ALL PASS] | gcc -O2 -shared vault_reconstructed.c & win64_dll.c -> dlopen() bit-exact [PASS]
[MINI-ISO   ] Built standalone bootable Micro-Appliance: build/demo_deliverables/nexus-mini.iso (1-sec boot ready!)`
  },
  sofix: {
    cmd: 'nexus> open samples/corrupted_packed_demo.so  ;  sofix dump disk/repaired_vault.so  ;  pdc compute_vault_token',
    metrics: [
      {
        title: '1. 畸形无节表容错装载 (Phdr-Only)',
        badge: 'e_shoff = 0xDEAD0000DEAD0000 -> OK',
        detail: '节表全毁、e_shnum=0 时自动模仿 Android linker64 仅凭 PT_LOAD 与 PT_DYNAMIC 装载镜像并解析 DT_GNU_HASH 符号数。'
      },
      {
        title: '2. 零 Hook 硬件级构造器脱壳',
        badge: 'DT_INIT_ARRAY -> 64B .upxtext 解密',
        detail: '自动绑定 RELATIVE/GLOB_DAT 重定位后原生执行 __so_init_unpack，不写任何 Inline Hook 字节，彻底免疫 CRC 自校验。'
      },
      {
        title: '3. PT_DYNAMIC 差分节表重建与落盘',
        badge: '13 标准 Elf64_Shdr 重建 + F6 伪 C',
        detail: '执行 VMA->文件偏移对齐、GOT 去偏置还原，自动合成 .dynsym/.dynstr/.rela.dyn/.text/.init_array/.shstrtab 并热重载反编译。'
      }
    ],
    output: `[SOFIX] Inspecting 'samples/corrupted_packed_demo.so' (SONAME: libvault_corrupted.so)
  [!] CORRUPTED SECTION TABLE DETECTED: e_shoff=0xdead0000dead0000, e_shnum=0, shstrndx=0xffff
  [+] Phdr-Only Fallback: 4 PT_LOAD segments | PT_DYNAMIC=14 tags | DT_GNU_HASH -> 6 dynsyms
  [+] Zero-Hook Unpack  : Applied 4 RELA relocs -> Executed DT_INIT_ARRAY[0] @ 0x04001020
  [+] Realigned VMA->File & Rebuilt 13 Elf64_Shdr sections -> Saved 'disk/repaired_vault.so' (17,344 B)

// Auto-reloaded 'disk/repaired_vault.so' -> Hex-Lift Pseudo-C of decrypted compute_vault_token:
uint64_t compute_vault_token(uint64_t seed) {
    uint64_t h = (seed ^ 0x4e58534f46495838ULL) * 0x100000001b3ULL;
    return ((h ^ (h >> 17)) + 0x7f4a7c159e3779b9ULL) ^ ...;
}`
  },
  zeromock: {
    cmd: 'nexus> open samples/arm64_jni_sign_demo.so  ;  jnitrace signRequest "order_id=9527&amt=100"',
    metrics: [
      {
        title: '1. 236 槽 JNIEnv* + RegisterNatives 自动捕获',
        badge: 'JNI_OnLoad -> fn_hidden_arm64_signer',
        detail: '在内置 ARM64 虚拟 CPU 上执行 JNI_OnLoad，自动拦截 RegisterNatives 锁定未导出的隐藏原生签名函数入口。'
      },
      {
        title: '2. Unidbg 级 traceCode + traceRead/traceWrite',
        badge: 'Cycle-Accurate ΔXn + 字节级内存读写监控',
        detail: '实时记录每条 AArch64 指令的寄存器差分变化 (ΔX0..X30) 与堆/栈明文读写流 ("order_id=..." -> "NXSIGN-A64-...")。'
      },
      {
        title: '3. 惰性代理句柄 + UC-SMT 自动过 3 重校验',
        badge: '3/3 环境风控分支自动反解回填',
        detail: '自动铸造符号化代理句柄并秒解 ro.build.tags、包名与 SDK_INT >= 31，一行补环境代码不写直接算出签名！'
      }
    ],
    output: `[UNIDBG-JNI] Booting ARM64 Zero-Mock Bionic + 236-Slot JNIEnv Sandbox (libnexus_sign_a64.so)...
  [REGISTER-NATIVES] com/nexus/security/SignBridge.signRequest(Ljava/lang/String;)Ljava/lang/String; -> 0x04001050
  [UC-SMT #1] Auto-backfilled Bionic prop : ro.build.tags == "release-keys"
  [UC-SMT #2] Auto-backfilled JNI String  : android/app/ActivityThread.currentPackageName == "com.nexus.enterprise"
  [UC-SMT #3] Auto-backfilled JNI Int     : android/os/Build$VERSION.SDK_INT >= 31 -> 31
  [TRACE-CODE] 0x040011c8 <fn_hidden_arm64_signer+0x178> eor x24, x24, x11 | Δ X24: 0xcbf29ce484222325 -> 0xcbf29ce48422234a
  [TRACE-MEM ] [MEM-RD 1B] @ 0x20000140 => 0x6f ('o')  |  [MEM-WR 1B] @ 0x7ffffb80 <= 0x4e ('N')
  [JNI-RESULT] jstring -> "NXSIGN-A64-5EAB6F17592C0E6C" (0 manual mocks written | full code+mem trace)`
  },
  angr: {
    cmd: 'nexus> trace func compute_vault_token 0x1337c0de  ;  angr solve compute_vault_token --ret <token>  ;  angr explore _start --find grant_access',
    metrics: [
      {
        title: '1. 跨架构 (x86_64 + ARM64) 全链路指令/内存 Trace',
        badge: '8,192 环缓冲 · 寄存器差分 + 内存切片',
        detail: '支持直接单调脱壳后的 .so 库函数或完整程序，捕获每步 ΔRAX/ΔX0 变化与读写地址，支持 trace filter 逆向数据流切片与落盘。'
      },
      {
        title: '2. angr SimulationManager 路径状态机探索',
        badge: 'active / found / avoided / pruned Stashes',
        detail: '原生支持 angr explore --find --avoid，在 x86_64 与 ARM64 分支处自动挂载路径谓词并实时剪枝 UNSAT 死路径。'
      },
      {
        title: '3. Claripy 64位双射求逆 + DPLL-BV 耦合求解器',
        badge: 'Newton-Raphson mod 2^64 + XORShift 解析逆',
        detail: '不仅能秒解多字节耦合方程，更能对脱壳后函数的 64 位 FNV 奇素数乘法与右移异或双射 AST 直接解析求逆并硬件验真！'
      }
    ],
    output: `[TRACE] compute_vault_token(0x1337c0de) -> 12 insns traced | 1 mem op | Final RAX = 0x1df8cfc551541af9
[angr]  <Project 'disk/repaired_vault.so' arch=x86_64> :: Lifting compute_vault_token(BVS("arg0_rdi", 64))
  • Claripy Return AST : <BV64 ((((arg0_rdi ^ 0x4e58534f46495838) * 0x100000001b3) ^ LSHR(17)) + 0x7f4a7c159e3779b9) ^ LSHR(23)>
  • BV64 Bijection SMT : Coupled MSB/LSB Borrow-Lift + Newton-Raphson mod 2^64 (0xdcb22ca68cb130bb) -> XOR
  • SMT Status         : SAT [VERIFIED: compute_vault_token(0x1337c0de) == 0x1df8cfc551541af9]

[angr]  <SimulationManager with 1 found, 25 avoided, 0 active (x86_64 & ARM64 verified)>
  • posix.dumps(0)     : "NEXUS{r1ng0_dyn4m1c_pwn}" (x86_64)  |  "ARM64{a64_r1ng0_xemu_ok}" (AArch64)`
  },
  scale: {
    cmd: 'nexus> open samples/commercial_stripped_app.elf  ;  unwind  ;  scale bench  ;  wstrings',
    metrics: [
      {
        title: '1. 100% Strip 无栈帧二进制 .eh_frame 函数恢复',
        badge: '1,067 Stripped Functions Recovered',
        detail: '即使 strip --strip-all 彻底删除 .symtab 且开启 -O2 -fomit-frame-pointer，仍从 DWARF CFI 精确还原上千个函数边界与动态 @plt。'
      },
      {
        title: '2. 4 核 SMP 64 块无锁并发全量索引',
        badge: '4 APIC Cores · 2,240+ XREFs Indexed',
        detail: 'BSP + 3 颗 AP 核心无锁并行扫描 .text 与 .rodata，毫秒级提取数千条跨函数 Call/Data 交叉引用与宽字符串。'
      },
      {
        title: '3. 128MB 企业堆 131K 槽位 O(1) FNV-1a 哈希表',
        badge: 'Avg 1.04 Probes · 51x Faster than O(N)',
        detail: '彻底告别小数组上限与 O(N²) 线性扫描卡顿，配合 16 槽 LRU 反编译缓存实现丝滑按需浏览。'
      }
    ],
    output: `[UNWIND-CFI] Parsed .eh_frame (1 CIE, 1,062 FDEs) + .rela.dyn -> Recovered 1,067 stripped -O2 functions!
[SCALE-SMP]  4-Core Parallel Indexer (64 chunks): 1,283+ syms | 1,067 funcs | 2,240 xrefs | Enterprise Arena: 14.2 / 128 MiB
[SCALE-BENCH] 4,096 Lookups RDTSC Microbenchmark:
  • O(1) FNV-1a Hash (131,072 slots) :   42 cycles/query (avg 1.04 probes)  [51x SPEEDUP]
  • O(log N) Sorted Interval Search  :   98 cycles/query (depth <= 11)      [22x SPEEDUP]
  • Legacy O(N) Linear Scan Baseline : 2,164 cycles/query
[WSTRINGS] Found 3 UTF-16LE literals with code XREFs (e.g. u"NEXUS_ENTERPRISE_CORE_v8.0")`
  }
};

const TIER_WORKSHOPS = {
  beginner: {
    storyTitle: '真实上手情境：你拿到一个上了密码锁的未知程序（不懂汇编也能玩！）',
    storyText: '假设你在参加校园信息安全入门赛，或者好奇一个没有源代码的程序里面藏了什么。传统工具要先配半天操作系统、Python 库和插件；在 NEXUS-RE OS 里，系统启动后自带 16 个合成练手靶机，跟着敲下面 4 行命令就能通关。',
    steps: [
      {
        num: 'STEP 01',
        title: '打开内置的密码锁练手程序',
        cmd: 'open samples/crackme_01_xor',
        output: `[ELF64] Loaded 'samples/crackme_01_xor' (x86_64, 15,240 bytes)
[PAGING] Mapped Ring-3 Sandbox @ 0x04001000..0x04005000 (CPL=3, 4-KiB W^X NX=ON)
[TIL] Auto-applied 'linux_x64_sysv.til' (8 recovered function signatures)
[AUTO-PLUGIN] dwarf_sym: mapped 42 source line records | deobf_xor: 1 encoded secret found!`,
        plain: '大白话解析：这就像把一张光盘放进一台完全与世隔绝的“防爆体检舱”。系统不仅帮你把程序摆好，还自动贴好了安全隔离玻璃（Ring-3 W^X 硬件隔离），就算程序有问题也绝对伤不到宿主机。'
      },
      {
        num: 'STEP 02',
        title: '按 F6 或输入 pdc，把机器码变回 C 语言',
        cmd: 'pdc main',
        output: `// Hex-Lift Structured Pseudo-C Decompiler
int64_t main(int32_t argc, char **argv) {
    uint8_t stack_buf[0x40];
    print_vault_banner();
    rax = acquire_candidate_key(argc, argv, stack_buf);
    if (verify_license(rax) != 0) {
        grant_access();   // <-- 验证通过就开锁！
        return 0;
    }
    deny_access();
    return 1;
}`,
        plain: '大白话解析：电脑只认识 0 和 1（汇编指令），但人看汇编就像看天书。Hex-Lift 反编译器会自动把冰冷的机器指令拼回你在 C 语言课上学过的 if / else 和函数调用，一眼就能看出“verify_license 负责检查密码”。'
      },
      {
        num: 'STEP 03',
        title: '让系统自动揪出藏在程序里的密码',
        cmd: 'deobf',
        output: `[deobf_xor.rpl] Scanning .rodata & .data for encoded constants...
  [+] HIT @ 0x040012a4 <ENC_VAULT_KEY> | Cipher: Single-Byte XOR (key=0x5A)
      Decoded Plaintext : "NEXUS{r1ng0_dyn4m1c_pwn}" (24 chars)
      Bookmark Added    : DEOBF_STR @ 0x040012a4`,
        plain: '大白话解析：很多程序为了不让你直接看到密码，会把每个字母都跟同一个数字做“异或（XOR）”运算藏起来。deobf 命令会自动尝试常见编码规则，1 秒钟把藏起来的密码还原出来。'
      },
      {
        num: 'STEP 04',
        title: '输入密码实机验证开锁，并生成体检报告',
        cmd: 'run NEXUS{r1ng0_dyn4m1c_pwn}  ;  report my_first_audit.md',
        output: `[SANDBOX] Executing in Hardware Ring-3 (CS=0x33, CPL=3)...
[NEXUS NEURAL VAULT v4.2] Authenticating cortical keystream...
[+] ACCESS GRANTED // VAULT UNLOCKED!
[REPORT] Exported 7-section Markdown Audit Report -> /disk/my_first_audit.md (CRC32 OK)`,
        plain: '大白话解析：把刚刚找到的密码喂给程序，直接在硬件隔离沙箱里跑起来，亲眼看到“ACCESS GRANTED（开锁成功）”！最后用 report 命令一键把整个分析过程保存成排版精美的 Markdown 报告。'
      }
    ]
  },
  practitioner: {
    storyTitle: '真实移动与二进制安全情境：反 Frida、反 Unidbg 蜜罐求逆、损坏 .so 脱壳与灰盒 Fuzz',
    storyText: '在企业级安全审计中，你会遇到 .text CRC32 自检、裸内联 SVC #0 三方比对、不报错却返回假签名的蜜罐分支，以及抹除节表的加密 .so。',
    steps: [
      {
        num: 'CASE 01',
        title: '反 Unidbg 四重防线突破与蜜罐假签名求逆',
        cmd: 'open samples/arm64_anti_unidbg_demo.so ; jnirun signWithGuard "pay=999" ; jnisolve signWithGuard "pay=999"',
        output: `[JNIRUN  ] Baseline guard=0 -> "HONEYPOT-FAKE-0000DEAD" (Decoy branch trap!)
[JNISOLVE] Passed 12 Raw SVC #0 + Coherent ProcFS + CNTVCT Δ=16 + ARM64 SMC
[JNISOLVE] Inverted BV32 gate -> guard = 0x41504558 ("APEX") -> "NXAPEX-REAL-9C576F0BFE295662"!`,
        plain: '实战价值：不仅免去了手写 SyscallHandler 与假 /proc/self/maps 的繁琐补桩，更能自动识破“不报错却给假签名”的阴险蜜罐陷阱，模逆算出隐藏因子解锁真签名！'
      },
      {
        num: 'CASE 02',
        title: '反 Frida：0 字节修改跑 GumJS 脚本 + 多波 SMC 脱壳伪 C',
        cmd: 'open samples/anti_frida_smc_lab ; vclock on ; smc arm ; frida load docs/demo_frida_zero_hook.js ; frida run ; pdc smc_wave_2',
        output: `[FRIDA-R0] Armed DR0 @ check_auth_pin (0 bytes modified in .text | CRC32=0x52748084 INTACT!)
[VCLOCK  ] CR4.TSD spoofed dual-RDTSC delta=16 cycles (<= 128)
[SMC-W^X ] Captured Wave #1 & in-place Wave #2 -> Decompiled smc_wave_2 Pseudo-C!`,
        plain: '实战价值：直接复用你熟悉的 Frida JS 脚本，底层由 Ring-0 硬件调试寄存器与页表乒乓执行，彻底告别 Inline Hook 改代码崩溃与 RDTSC 测时卡死。'
      },
      {
        num: 'CASE 03',
        title: '损坏无节表 .so 脱壳修复 + 脱离 JVM 锻造原生 C99 SDK',
        cmd: 'open samples/corrupted_packed_demo.so ; sofix dump disk/fix.so ; bundle pack disk/vault_bundle.tar compute_vault_token',
        output: `[SOFIX ] Rebuilt 13 Elf64_Shdr sections after zero-hook DT_INIT_ARRAY unpack -> disk/fix.so
[BUNDLE] Forged clean .so + C99 vault_reconstructed.c + vault_sdk.h + vault_repro.py -> disk/vault_bundle.tar`,
        plain: '实战价值：一条流水线完成脱壳、节表重建与标准 C99 算法提取，宿主机 make artifacts 后直接用 gcc -O2 -shared 编译成微秒级原生共享库上线。'
      },
      {
        num: 'CASE 04',
        title: '解除 OLLVM 平坦化 + 灰盒快照 Fuzzer 77 次秒破状态机',
        cmd: 'open samples/cpp_ollvm_lab  ;  deflat  ;  fuzz 400 AAAA',
        output: `[deflat_mba.rpl] Recovered OLLVM transitions: 0x1100('F') -> 0x2200('U') -> 0x3300('Z') -> 0x4400('!')
[FUZZER] Corpus evolved: "AAAA"(cov:78) -> "FAAA"(83) -> "FUAA"(88) -> "FUZA"(93) -> "FUZ!" [EXIT=0!]`,
        plain: '实战价值：deflat 静态还原被切碎的 switch 状态流转图，内核级灰盒 Fuzzer 利用 Lighthouse 覆盖率位图反馈自动留种进化，不到 0.5 秒直接撞开 42.9 亿组合的四层状态锁。'
      }
    ]
  },
  architect: {
    storyTitle: '真实研发情境：深入编译器 SSA 微码底层、恢复 C++ 多态类结构与热开发内核插件',
    storyText: '如果你是安全工具链开发者、操作系统内核研究者或团队技术负责人，NEXUS-RE OS 是一个零黑盒的 64 位多核实验场：从 ACPI SMP 四核启动、128MB W^X 页表到 SSA 优化器与 ELF64 动态链接器全部由干净的现代 C++20 编写。',
    steps: [
      {
        num: 'ARCH 01',
        title: '审查 NXIR SSA 中间表示微码、PHI 节点与 C++ 虚函数表',
        cmd: 'open samples/cpp_ollvm_lab  ;  rtti  ;  ir dispatch_polymorphic',
        output: `[C++ RTTI] Class 'ZenithVaultCipher' : public 'CipherModule' (_ZTI @ 0x04001328, vptr @ 0x04001380)
  [slot #2 +0x10] 0x040012c0 -> ZenithVaultCipher::module_name() const
  [slot #3 +0x18] 0x040012ca -> ZenithVaultCipher::transform(unsigned int, unsigned int) const
[NXIR-SSA O2] fn dispatch_polymorphic: 1 BB | 19->14 ops | 0 phi | 5 Dead-Flags Eliminated`,
        plain: '架构透视：同时支持按 F6 在图形界面实时切换【汇编 / NXIR SSA O2 微码 / Hex-Lift 伪 C】三层抽象，并自动扫描 .rodata 中的 Itanium _ZTI/_ZTV 结构重建 C++ 类继承树与虚表结构体。'
      },
      {
        num: 'ARCH 02',
        title: '32 帧时间旅行倒流 (TTD) 与宿主机真实 GNU GDB 跨机直连',
        cmd: 'snap save s0  ;  step 8  ;  rstep 5  ;  gdbstub',
        output: `[TTD] Rewound 5 instruction frames -> RIP restored to 0x04001148 (all GPRs & stack exact)
[GDB-RSP] Listening on COM2 (0x2F8) -> Host attach: gdb -ex "target remote /tmp/nexus_com2.sock"`,
        plain: '架构透视：内核维护 32 帧零碎片环形内存与寄存器快照，按 F9 即可实现确定性指令级时光倒流；执行 gdbstub 后更可直接用宿主机上的真实 GNU GDB 15 或 IDA Pro 挂载进裸机沙箱远程调试。'
      },
      {
        num: 'ARCH 03',
        title: '20 行 C++20 编写自定义 .rpl 插件，免重启热注入 Ring-0 内核',
        cmd: 'python3 targets/tools/hotload_plugin.py targets/tools/sample_hot_plugin.cpp',
        output: `[HOST] Compiled sample_hot_plugin.cpp -> sample_hot_plugin.rpl (ELF64 ET_REL, 0 FPU/SSE)
[COM2] Streaming NEXP frame (4,816 bytes, CRC32=0x94a1c02e) -> In-Kernel Dynamic Linker @ 0x03094000
[PLUGIN] Linked R_X86_64_PC32 relocations (zero trampoline) & registered command 'vulnhunt'!`,
        plain: '架构透视：得益于低 2GiB (<320MB) 线性地址空间设计，内核自研的 ELF64 动态重定位加载器无需 PLT 跳板即可将外部编译的 .rpl 插件直接链入 0x03000000 插件竞技场，不重启系统即刻生效。'
      },
      {
        num: 'ARCH 04',
        title: '12 项 MCP AI 工具协议导出与双冷重启 38/38 自动化 CI',
        cmd: 'python3 targets/tools/ai_re_agent.py --dump-tools  &&  make test',
        output: `[MCP-SCHEMA] Exported 12 formal Function-Calling JSON Tool Schemas (COM1 + COM2 + NXFS)
[REGRESSION] Cold Boot #1 (31/31) -> Poweroff -> Cold Boot #2 (6/6) -> Host gcc/dlopen/Mini-ISO (38/38 PASS!)`,
        plain: '架构透视：天然面向 LLM / Agent 自动驾驶设计，同时配备严苛的双断电冷重启 38 项自动化回归测试套件确保每一项内核与反编译能力稳定可靠。'
      }
    ]
  }
};

const PLUGINS = [
  { name: 'unidbg_jni.rpl', ver: 'v10.1 APEX', cmd: 'jnirun | jnitrace | jnisolve | jnivfs | jnisnap', desc: '突破 Unidbg 四大死穴的 ARM64 Bionic + 236 槽 JNIEnv 沙箱：原生支持裸内联 SVC #0、三方一致动态合成 ProcFS (jnivfs)、CNTVCT_EL0 恒定虚拟计时、运行时 ARM64 SMC 与 jnisolve 蜜罐假签名识破求逆。' },
  { name: 'frida_dsl (Kernel R0)', ver: 'v9.0 HYPERION', cmd: 'frida load <js> | frida run | nxfrida2rpl.py', desc: '兼容标准 Frida Interceptor.attach({ onEnter, onLeave }) 语法，底层编译为 DR0-DR3 硬件执行断点（.text 0 字节修改，100% 过 CRC32 自检）。' },
  { name: 'vclock_smc (Kernel R0)', ver: 'v9.0 HYPERION', cmd: 'vclock on | vclock step 16 | smc arm | smc waves', desc: 'Ring-0 CR4.TSD 虚拟确定性时钟（透明欺骗用户态 RDTSC/RDTSCP）与 4-KiB W⊕X 页表乒乓多波自修改代码（SMC）自动脱壳引擎。' },
  { name: 'minidump_bridge (R0)', ver: 'v9.0 HYPERION', cmd: 'minidump load <core|nxmd> | minidump capture', desc: '零注入真机进程内存快照水合桥：原生装载 Linux ELF64 ET_CORE 与 NXMD v1，恢复实时动态堆与寄存器供 rstep 倒带与 angr 求解。' },
  { name: 'artifact_forge & sofix', ver: 'v8.1 FORGE', cmd: 'sofix dump <out.so> | bundle pack <out.tar> [fn]', desc: '零 Hook DT_INIT_ARRAY 脱壳重建 13 项 Elf64_Shdr 节表，一键锻造无 JVM 依赖的可编译标准 C99 SDK (.c/.h)、Python3 脚本与 6.2MB 微镜像。' },
  { name: 'enterprise_loader.rpl', ver: 'v8.0', cmd: 'wstrings [min] | exports | modgraph | unwind | scale', desc: '商业级软件扩展：提取 UTF-16LE 宽字符串 XREF、审计 PE/ELF 导出表与依赖树，联动 .eh_frame 千函数无符号恢复与 65K O(1) 索引。' },
  { name: 'deflat_mba.rpl', ver: 'v7.0', cmd: 'deflat [func] | mba [func|expr]', desc: '自动识别并解除 OLLVM switch 控制流平坦化状态机，化简混合布尔算术 (MBA) 并执行 256 向量 64 位等价证明。' },
  { name: 'collab_sync.rpl', ver: 'v7.0', cmd: 'sync commit <tag> | sync pull <tag>', desc: 'Lumina / BinSync 风格团队逆向协同插件，支持跨会话增量提交、对比与合并书签、注释和热补丁。' },
  { name: 'symexec_smt.rpl', ver: 'v6.0', cmd: 'symexec [func] [verify] | angr solve | angr explore', desc: '符号执行、angr SimManager 路径探索与 Claripy 64 位双射模逆求解引擎，直接反解多变量代数约束并硬件验真。' },
  { name: 'trace_profiler.rpl', ver: 'v6.0', cmd: 'trace func <fn> <arg> | itrace [N] | imix [func]', desc: '跨架构 (x86_64/Win64/ARM64) 函数级与指令级寄存器差分轨迹录制器、内存读写切片与微架构指令分布直方图。' },
  { name: 'mem_forensics.rpl', ver: 'v5.0', cmd: 'strxref [filter] | memmap | memscan', desc: '四架构通用 IDA Shift+F12 字符串到代码交叉引用表、Ring-3 W^X 页权限审计与内存通配符搜寻。' },
  { name: 'cross_emu.rpl', ver: 'v4.0', cmd: 'xemu <arg> | xtrace [N] [arg]', desc: '内置 64KB 虚拟栈与写时复制数据层的 ARM64 (AArch64) 与 RISC-V 64 (RV64IMAC) 内核态虚拟 CPU。' },
  { name: 'yara_flirt.rpl', ver: 'v3.0', cmd: 'yara | flirt', desc: '字节码通配符 YARA 特征规则扫描器，以及静态链接库函数序言 FLIRT 指纹自动识别。' },
  { name: 'dwarf_sym.rpl', ver: 'v2.0', cmd: 'dwarf (自动挂载)', desc: '原生解析 ELF DWARF v4/v5 .debug_line 行号状态机，向反汇编与伪 C 视图自动注入源码文件名与行号。' },
  { name: 'dataflow_trace.rpl', ver: 'v2.0', cmd: 'dflow <candidate_input>', desc: '动态单步污点溯源分析器，追踪候选输入每个字节在寄存器与栈内存中的完整传播脉络。' },
  { name: 'deobf_xor.rpl', ver: 'v1.0', cmd: 'deobf (自动挂载)', desc: '高速扫描数据段中的 XOR / ROL / ADD 混淆常量串，自动还原可读明文并打上内联注释与书签。' },
  { name: 'crypto_find.rpl', ver: 'v1.0', cmd: 'cryptscan (自动挂载)', desc: '秒级识别二进制中的 AES S-Box、ChaCha20、TEA/XTEA、SHA-256 与 CRC32 密码学特征常量。' },
  { name: 'cfg_ascii.rpl', ver: 'v1.0', cmd: 'cfg [func_or_addr] | gadgets | fuzz | audit | sarif', desc: '四架构函数 ASCII 控制流图渲染器，协同内核灰盒快照 Fuzzer 与 CWE 污点源汇 SARIF 2.1.0 漏洞审计器。' }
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

  /* 2. Zero-Install Interactive Split-Pane Workbench Playground (#playground) */
  let activePgKey = 'antiunidbg';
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

    // Render quick command chips
    pgQuickCmdsEl.innerHTML = '<span class="pg-quick-hint">点击试跑命令：</span>';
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
      reply = `=== NEXUS-RE OS v10.1 APEX // INTERACTIVE COMMAND SUMMARY ===
  [Anti-Unidbg 4D] jnisolve <m> "<arg>" | jnivfs <status|cat> | jnirun | jnitrace
  [Anti-Frida R0 ] frida <load|run|clear> | vclock <on|step 16> | smc <arm|waves> | minidump load
  [Unpack & Forge] sofix <status|dump> | bundle pack disk/<out.tar> [fn] | pdc (F6) | ir (SSA)
  [SMT & Fuzzing ] angr <solve|explore> | trace func <fn> <arg> | unwind | fuzz | audit | sarif`;
    } else if (low === 'ls') {
      reply = `samples/: arm64_anti_unidbg_demo.so  anti_frida_smc_lab  live_heap_session.core  corrupted_packed_demo.so  arm64_jni_sign_demo.so  win64_crypto_sdk.dll  commercial_stripped_app.elf  cpp_ollvm_lab
docs/   : demo_anti_unidbg.nx  demo_hyperion_antifrida.nx  demo_frida_zero_hook.js  demo_sofix.nx  demo_win64_dll.nx`;
    } else if (low.includes('arm64_anti_unidbg') || low.startsWith('jnisolve') || low.startsWith('jnivfs') || low.startsWith('jnirun')) {
      if (activePgKey !== 'antiunidbg') loadPlaygroundScenario('antiunidbg');
      if (low.startsWith('jnivfs cat')) {
        reply = `04000000-04010000 r-xp 00000000 b3:18 2048  /data/app/~~nx==/com.nexus.apex-1/lib/arm64/libnexus_anti_unidbg.so
20000000-20040000 rw-p 00000000 00:00 0     [anon:libc_malloc]
60000000-60001000 rw-p 00000000 00:00 0     [anon:bionic_tls]  (canary @ +0x28 = 0x4e58554e49444247)
7fff0000-80000000 rw-p 00000000 00:00 0     [stack]            (0 frida/unicorn/unidbg artifacts!)`;
      } else if (low.startsWith('jnivfs')) {
        reply = `[JNIVFS] 3-Way Coherent Synthetic ProcFS ACTIVE:
  • Active Package : "com.nexus.apex" (auto-synced with UC-SMT & /proc/self/cmdline)
  • Process Status : Pid=4821, Uid=10247, TracerPid=0, Seccomp=2
  • Counter Spoof  : MRS CNTVCT_EL0 deterministic step = +16 ticks/read (19.2 MHz)`;
      } else if (low.startsWith('jnirun')) {
        setPgView('decomp');
        reply = `[JNIRUN] Executing signWithGuard("pay=999", default_guard=0x0)...
  [+] Passed 12 Raw inline SVC #0 checks + CNTVCT_EL0 timing + ARM64 SMC
  [JNI-RESULT] "HONEYPOT-FAKE-0000DEAD"  <-- [警告] 默认入参未崩溃，但静默落入欺骗假签名分支！请运行 jnisolve！`;
      } else {
        setPgView('decomp');
        reply = `=== [JNISOLVE // ANTI-UNIDBG CONCOLIC HONEYPOT & GUARD REPORT] ===
  [1] Baseline Default (guard=0x00000000) -> "HONEYPOT-FAKE-0000DEAD" [DECOY HONEYPOT DETECTED!]
  [2] Inverted Coupled BV32 Gate: ((w3 ^ 0x13572468) * 0x045d9f3b) == 0x8b803610 (mod 2^32)
  [3] Solved Guard Witness      : auth_factor = 0x41504558 ("APEX") [SAT VERIFIED]
  [4] Unlocked Production Sig   : "NXAPEX-REAL-9C576F0BFE295662"`;
      }
    } else if (low.includes('anti_frida') || low.startsWith('frida') || low.startsWith('vclock') || low.startsWith('smc')) {
      if (activePgKey !== 'antifrida') loadPlaygroundScenario('antifrida');
      if (low.startsWith('smc waves') || low.includes('smc_wave_2')) {
        setPgView('decomp');
        reply = `[SMC-W^X] Captured 2 dynamic self-modifying code waves @ 0x04002000:
  • Wave #1: smc_wave_1 (16 B, XOR 0x5A layer, archived before Wave #2 overwrite!)
  • Wave #2: smc_wave_2 (23 B, XOR 0xA5 layer) -> Left Pane switched to Hex-Lift Pseudo-C!`;
      } else if (low.startsWith('vclock')) {
        reply = `[VCLOCK] CR4.TSD=1 ENABLED | Ring-3 RDTSC/RDTSCP trapped in Ring-0 #GP | step = 16 cycles`;
      } else {
        setPgView('forged');
        reply = `[FRIDA-R0] Armed CPU DR0 HW_BP_EXEC @ check_auth_pin (0x04001030) — 0 bytes modified in .text!
  [GUARD-1 ] TEXT_CRC_OK crc=0x52748084 [INTACT]  |  [GUARD-2] VCLOCK_STEALTH_OK delta=16
  [FRIDA-R0] onEnter(pin=0xdeadbeef) -> onLeave retval.replace(0 -> 1) -> [HYPERION] ALL_ANTI_FRIDA_GUARDS_PASSED!`;
      }
    } else if (low.includes('corrupted') || low.startsWith('sofix')) {
      if (activePgKey !== 'sofix') loadPlaygroundScenario('sofix');
      setPgView('decomp');
      reply = `[SOFIX] Executed DT_INIT_ARRAY[0] with 0 hooks -> Rebuilt 13 Elf64_Shdr sections -> disk/repaired_vault.so (17,344 B)
  [+] Left Pane updated with decrypted compute_vault_token(seed) Hex-Lift Pseudo-C!`;
    } else if (low.includes('minidump') || low.includes('live_heap') || low === 'cont') {
      if (activePgKey !== 'livedump') loadPlaygroundScenario('livedump');
      setPgView('decomp');
      reply = `[MINIDUMP] Linux ELF64 ET_CORE (PID 4821) live heap hydrated @ 0x04802000 (session_key=0x736573736b657939)
  [+] cont -> verify_session_mac(0x5150cafe) returned 1 (exit_code=1)!`;
    } else if (low.includes('win64') || low.startsWith('exports') || low.startsWith('wstrings')) {
      if (activePgKey !== 'win64dll') loadPlaygroundScenario('win64dll');
      setPgView('forged');
      reply = `[PE32+ DLL] Exports: ComputeLicenseMac, VerifyEnterpriseSerial, GetSdkWideIdentity | UTF-16LE: u"NEXUS_WIN64_DLL_SDK_v8.1"
  [+] Left Pane switched to cross-platform Linux gcc-compilable C99 SDK!`;
    } else if (low.startsWith('bundle')) {
      setPgView('forged');
      reply = `[ARTIFACT-FORGE] Synthesized POSIX ustar archive (manifest.json + Makefile + lib/ + include/*.h + src/*.c + scripts/*_repro.py) -> persisted to ATA NXFS (CRC32 OK)!
  [+] Left Pane switched to Forged C99 SDK / Python Deliverable view!`;
    } else if (low.startsWith('pdc') || low.startsWith('decomp')) {
      setPgView('decomp');
      reply = `[HEX-LIFT] Decompiled active target function into structured Pseudo-C (see Left Pane [F6]).`;
    } else if (low.startsWith('ir') || low.startsWith('ssa')) {
      setPgView('ssa');
      reply = `[NXIR-SSA] Lifted function to O2 Medium-Level SSA Microcode (Dead-Flag Elimination applied — see Left Pane).`;
    } else if (low.startsWith('pd') || low.startsWith('dis')) {
      setPgView('disasm');
      reply = `[DISASM] Switched Left Pane to multi-arch annotated disassembly view.`;
    } else if (low.startsWith('angr')) {
      reply = activePgKey === 'livedump'
        ? `[angr-SMT] Claripy BV64 solved live-heap MAC @ 0x04802000 -> arg0_rdi = 0x5150cafe [SAT VERIFIED]!`
        : activePgKey === 'win64dll'
          ? `[angr-SMT] Claripy BV64 solved MS-x64 ComputeLicenseMac -> arg0_rcx = 0xcafebabe [SAT VERIFIED]!`
          : `[angr-SMT] Claripy BV64 Newton-Raphson mod 2^64 + XORShift inverse -> SAT seed = 0x1337c0de [VERIFIED]!`;
    } else if (low.startsWith('trace')) {
      reply = `[TRACE] Recorded cycle-level instruction + register-delta + memory R/W trace (8,192-entry ring buffer).`;
    } else if (low.startsWith('fuzz') || low.startsWith('deflat') || low.startsWith('mba') || low.startsWith('rtti') || low.startsWith('audit')) {
      if (activePgKey !== 'scale_fuzz') loadPlaygroundScenario('scale_fuzz');
      setPgView('ssa');
      reply = `[SINGULARITY] OLLVM de-flattened + MBA 256/256 proven + Snapshot Greybox Fuzzer unlocked "FUZ!" in 77 executions!`;
    } else {
      reply = `[SHELL] Executed '${cmd}' on ${PLAYGROUND_SCENARIOS[activePgKey].target}. (Try: help, jnisolve, jnivfs status, frida run, smc waves, sofix dump, pdc, ir, bundle pack, fuzz)`;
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
      btn.textContent = '已复制 ✓';
      setTimeout(() => { btn.textContent = orig; }, 1500);
    } catch (_) {}
  });

  loadPlaygroundScenario('antiunidbg');

  /* 3. Interactive 8-Symptom Diagnostic Router (#router) */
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
      diagCopyBtn.textContent = '已复制 ✓';
      setTimeout(() => { diagCopyBtn.textContent = orig; }, 1500);
    } catch (_) {}
  });

  /* 4. 7-Engine Deep-Dive Telemetry Switcher (#enterprise-lab) */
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

  /* 5. Architecture Blueprint Category Filter (#architecture) */
  document.querySelectorAll('.arch-filter-pill').forEach((pill) => {
    pill.addEventListener('click', () => {
      const cat = pill.dataset.archCat;
      document.querySelectorAll('.arch-filter-pill').forEach((p) => p.classList.toggle('active', p === pill));
      document.querySelectorAll('#arch-blueprint-grid .blueprint-card').forEach((card) => {
        card.style.display = (cat === 'all' || card.dataset.archCat === cat) ? '' : 'none';
      });
    });
  });

  /* 6. Interactive 3-Tier Onboarding Workshop (#onboarding) */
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
        btn.textContent = '已复制 ✓';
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
