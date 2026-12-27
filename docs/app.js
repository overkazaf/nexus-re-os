/* ==========================================================================
   NEXUS-RE OS v8.0 ENTERPRISE — Official Product Site Interactive Logic
   ========================================================================== */

const HUD_SLIDES = [
  {
    id: 'v8-enterprise',
    label: 'v8.0 千函数恢复 · SoFixer · 免补环境 JNI',
    img: 'screenshots/nexus_v8_hud_enterprise_scale.png',
    fallbackImg: 'screenshots/nexus_v7_hud_fuzzer_rtti_ollvm.png',
    caption: 'v8.0 实机同时验证：1,062 个无符号函数 .eh_frame 秒级恢复 + 4 核 O(1) 哈希索引、损坏 .so 内存脱壳重建，以及 ARM64 JNI 免补环境自动反解 3 重风控约束算出签名。',
    cmd: 'nexus> sofix dump disk/repaired_vault.so  |  jnirun signRequest "order_id=9527&amt=100"'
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

const ENTERPRISE_SIMS = {
  antiunidbg: {
    cmd: 'nexus> open samples/arm64_anti_unidbg_demo.so ; jnivfs status ; jnirun signWithGuard "pay=999" ; jnisolve signWithGuard "pay=999" ; bundle pack disk/anti_unidbg_bundle.tar',
    metrics: [
      {
        title: '1. 裸内联 SVC #0 + 三方动态一致 ProcFS',
        badge: 'SVC #56/#63 -> 包名 == cmdline == maps 基址',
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
        detail: '常规模拟默认喂 0 会静默落入欺骗分支算出服务端必拒的假签名；jnisolve 自动捕获 32/64 位耦合门控，求逆隐藏魔数 "APEX" 解锁真实生产签名 NXAPEX-REAL-*！'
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
        badge: '*_bundle.tar + nexus-mini.iso (~6.3MB)',
        detail: 'nxartifact.py 一键从持久盘拉回全部五大案例产物包并实机验真，同时生成剥离冗余样本的单靶机可引导微镜像 nexus-mini.iso。'
      }
    ],
    output: `[AI-OBSERVE ] Case 01..03: Unpacked wiped .so (0x1337c0de), Zero-Mock JNI ("NXSIGN-A64-..."), Win64 DLL cross-compiled to Linux .so (0xcafebabe)!
[AI-HYPERION] Case 04: ET_CORE live heap @ 0x04802000 -> Nonce 0x5150cafe | DR0-DR3 Frida (.text CRC32 INTACT) | CR4.TSD Δ=16 + SMC Wave #2 Pseudo-C!
[AI-APEX    ] Case 05: Raw SVC #0 + ProcFS + CNTVCT Δ=16 -> Caught decoy "HONEYPOT-FAKE-0000DEAD" -> jnisolve 0x41504558 ("APEX") -> "NXAPEX-REAL-*"!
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
        badge: '12 标准 Elf64_Shdr 重建 + F6 伪 C',
        detail: '执行 VMA->文件偏移对齐、GOT 去偏置还原，自动合成 .dynsym/.dynstr/.rela.dyn/.text/.init_array/.shstrtab 并热重载反编译。'
      }
    ],
    output: `[SOFIX] Inspecting 'samples/corrupted_packed_demo.so' (SONAME: libvault_corrupted.so)
  [!] CORRUPTED SECTION TABLE DETECTED: e_shoff=0xdead0000dead0000, e_shnum=0, shstrndx=0xffff
  [+] Phdr-Only Fallback: 4 PT_LOAD segments | PT_DYNAMIC=14 tags | DT_GNU_HASH -> 6 dynsyms
  [+] Zero-Hook Unpack  : Applied 4 RELA relocs -> Executed DT_INIT_ARRAY[0] @ 0x04001020
  [+] Realigned VMA->File & Rebuilt 12 Elf64_Shdr sections -> Saved 'disk/repaired_vault.so' (17,480 B)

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
        badge: '1,062 / 1,062 Functions Recovered',
        detail: '即使 strip --strip-all 彻底删除 .symtab 且开启 -O2 -fomit-frame-pointer，仍从 DWARF CFI 精确还原全部 1,062 个函数边界。'
      },
      {
        title: '2. 4 核 SMP 64 块无锁并发全量索引',
        badge: '4 APIC Cores · 2,200+ XREFs Indexed',
        detail: 'BSP + 3 颗 AP 核心无锁并行扫描 .text 与 .rodata，毫秒级提取数千条跨函数 Call/Data 交叉引用与宽字符串。'
      },
      {
        title: '3. 128MB 企业堆 131K 槽位 O(1) FNV-1a 哈希表',
        badge: 'Avg 1.04 Probes · >45x Faster than O(N)',
        detail: '彻底告别 128/256 小数组上限与 O(N²) 线性扫描卡顿，配合 16 槽 LRU 反编译缓存实现丝滑按需浏览。'
      }
    ],
    output: `[UNWIND-CFI] Parsed .eh_frame (1 CIE, 1,062 FDEs) + .rela.dyn -> Recovered 1,062 stripped -O2 functions!
[SCALE-SMP]  4-Core Parallel Indexer (64 chunks): 1,064 syms | 1,062 funcs | 2,240 xrefs | Enterprise Arena: 14.2 / 128 MiB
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
    storyText: '假设你在参加校园信息安全入门赛，或者好奇一个没有源代码的程序里面藏了什么。传统工具要先配半天操作系统、Python 库和插件；在 NEXUS-RE OS 里，系统启动后自带 14 个练手靶机，跟着敲下面 4 行命令就能通关。',
    steps: [
      {
        num: 'STEP 01',
        title: '打开内置的密码锁练手程序',
        cmd: 'open samples/crackme_01_xor',
        output: `[ELF64] Loaded 'samples/crackme_01_xor' (x86_64, 15,240 bytes)
[PAGING] Mapped Ring-3 Sandbox @ 0x04001000..0x04005000 (CPL=3, 4-KiB W^X NX=ON)
[TIL] Auto-applied 'linux_x64_sysv.til' (8 recovered function signatures)
[AUTO-PLUGIN] dwarf_sym: mapped 42 source line records | deobf_xor: 1 encoded secret found!`,
        plain: '大白话解析：这就像把一张光盘放进一台完全与世隔绝的“防爆体检舱”。系统不仅帮你把程序摆好，还自动贴好了安全隔离玻璃（Ring-3 W^X 硬件隔离），就算程序有问题也绝对伤不到外面。'
      },
      {
        num: 'STEP 02',
        title: '按 F6 或输入 pdc，把机器码变回 C 语言',
        cmd: 'pdc main',
        output: `// Hex-Lift v8.0 Structured Pseudo-C Decompiler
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
        plain: '大白话解析：很多程序为了不让你直接用记事本看到密码，会把每个字母都跟同一个数字做“异或（XOR）”运算藏起来。deobf 命令会自动尝试各种常见编码规则，1 秒钟把藏起来的真密码还原出来。'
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
    storyTitle: '真实商业与移动安全情境：损坏 .so 脱壳、ARM64 JNI 免补环境、千函数 Strip 与灰盒 Fuzz',
    storyText: '在真实企业评估中，你会遇到节表被抹除的加密 .so、重度依赖 Android JNI 环境的签名算法、剥离全部符号的千函数 -O2 商业程序，以及 OLLVM 状态机混淆。',
    steps: [
      {
        num: 'CASE 01',
        title: '损坏 .so 零 Hook 内存脱壳与免补环境 ARM64 JNI 直跑',
        cmd: 'open samples/corrupted_packed_demo.so ; sofix dump disk/fix.so ; open samples/arm64_jni_sign_demo.so ; jnirun signRequest "amt=100"',
        output: `[SOFIX] Realigned PT_LOAD & rebuilt 12 Elf64_Shdr sections after DT_INIT_ARRAY unpack -> disk/fix.so
[UNIDBG-JNI] Captured RegisterNatives: SignBridge.signRequest -> 0x0400026c
[UC-SMT] Auto-solved 3 env guards (ro.build.tags, currentPackageName, SDK_INT >= 31)
[JNI-RESULT] "NXSIGN-A64-..." (Zero manual Java/C environment mocks written!)`,
        plain: '实战价值：以往需要先在 Root 手机上用 Frida 躲过检测 dump 内存、找工具修节表，再切到电脑写几百行 Unidbg 补环境代码；现在两条命令在同一个裸机 OS 内全部自动闭环！'
      },
      {
        num: 'CASE 02',
        title: '1,062 个无符号函数商业程序 .eh_frame 恢复与 4 核 O(1) 索引',
        cmd: 'open samples/commercial_stripped_app.elf  ;  unwind  ;  scale status  ;  wstrings',
        output: `[UNWIND] Recovered 1,062 stripped frameless (-O2) functions from .eh_frame DWARF CFI!
[SCALE]  4-Core SMP Indexed 1,064 symbols (131K O(1) hash) & 2,240 XREFs in 128MB Enterprise Arena
[WSTRINGS] 0x04029040 | 26 chars | XREF @ 0x04001052 | u"NEXUS_ENTERPRISE_CORE_v8.0"`,
        plain: '实战价值：商业发行版二进制几乎全部 strip 掉符号表并省略栈帧指针。通过解析异常处理展开表 (.eh_frame / .pdata) 配合 4 核并行哈希索引，上千个无名函数与宽字符引用瞬间清晰呈现。'
      },
      {
        num: 'CASE 03',
        title: '解除 OLLVM 平坦化 + 灰盒快照 Fuzzer 77 次秒破状态机',
        cmd: 'open samples/cpp_ollvm_lab  ;  deflat  ;  fuzz 400 AAAA',
        output: `[deflat_mba.rpl] Recovered OLLVM transitions: 0x1100('F') -> 0x2200('U') -> 0x3300('Z') -> 0x4400('!')
[FUZZER] Corpus evolved: "AAAA"(cov:78) -> "FAAA"(83) -> "FUAA"(88) -> "FUZA"(93) -> "FUZ!" [EXIT=0!]`,
        plain: '实战价值：deflat 静态还原被切碎的 switch 状态流转图，内核级灰盒 Fuzzer 利用 Lighthouse 覆盖率位图反馈自动留种进化，不到 0.5 秒直接撞开 42.9 亿组合的四层状态锁。'
      },
      {
        num: 'CASE 04',
        title: '符号执行 SMT 方程求解、CWE 漏洞审计与 SARIF 合规导出',
        cmd: 'open samples/sym_cwe_audit_lab  ;  symexec verify_algebraic_gate verify  ;  audit  ;  sarif cwe.sarif',
        output: `[SMT] Solved 9 coupled BV8 equations -> SAT: "NX6Z-SMT" [RING-3 VERIFIED PASS]
  1 | CRIT (9.3) | CWE-121 | 0x0400112c | audit_cwe121_stack_ingest | 96B read > 32B stack frame
[SARIF] Persisted OASIS SARIF v2.1.0 JSON -> /disk/cwe.sarif`,
        plain: '实战价值：同时具备形式化位向量方程求解与静态源汇栈溢出审计，一键生成 GitHub Code Scanning 与 VS Code 原生支持的 SARIF 2.1.0 标准漏洞报告。'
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
        title: '4 核 SMP 并行工作窃取、多人协同同步与双冷重启自动化 CI',
        cmd: 'smp sweep  ;  sync commit lead_rev1  ;  proj save release_audit.nxproj',
        output: `[SMP] 4/4 APIC Cores ONLINE | Lock-free parallel sweep: C0:41j, C1:43j, C2:41j, C3:41j
[COLLAB] Committed revision 'lead_rev1' (bookmarks + comments + patches fingerprint verified)
[NXFS] Persisted 'release_audit.nxproj' to 28-bit LBA ATA PIO disk (/disk/release_audit.nxproj)`,
        plain: '架构透视：ACPI MADT 多核唤醒充分榨干多核算力；collab_sync 支持多人增量批注合并；ATA 硬盘驱动配合自研 NXFS 文件系统确保所有修复后的 .so、工程库与 SARIF 跨冷重启完整保留。'
      }
    ]
  }
};

const PLUGINS = [
  { name: 'unidbg_jni.rpl', ver: 'v10.0 APEX', cmd: 'jnirun | jnitrace | jnisolve | jnivfs | jnisnap', desc: '突破 Unidbg 四大死穴的 ARM64 Bionic + 236 槽 JNIEnv 沙箱：原生支持裸内联 SVC #0、三方一致动态合成 ProcFS (jnivfs)、CNTVCT_EL0 恒定虚拟计时、运行时 ARM64 SMC 与 jnisolve 蜜罐假签名识破求逆。' },
  { name: 'enterprise_loader.rpl', ver: 'v8.0 NEW', cmd: 'wstrings [min] | exports | modgraph', desc: '商业级软件扩展插件：提取 UTF-16LE 宽字符串并映射代码 XREF，审计 ELF PT_DYNAMIC / PE 导出表及多模块 (.so/.dll) 依赖树。' },
  { name: 'deflat_mba.rpl', ver: 'v7.0', cmd: 'deflat [func] | mba [func|expr]', desc: '自动识别并解除 OLLVM switch 控制流平坦化状态机，化简混合布尔算术 (MBA) 并执行 256 向量 64 位等价证明。' },
  { name: 'collab_sync.rpl', ver: 'v7.0', cmd: 'sync commit <tag> | sync pull <tag>', desc: 'Lumina / BinSync 风格团队逆向协同插件，支持跨会话增量提交、对比与合并书签、注释和热补丁。' },
  { name: 'symexec_smt.rpl', ver: 'v6.0', cmd: 'symexec [func] [verify] | smt demo', desc: '符号执行与耦合位向量 SMT 约束求解引擎，无需明文字典直接求解多变量代数路径并回灌 Ring-3 验证。' },
  { name: 'trace_profiler.rpl', ver: 'v6.0', cmd: 'itrace [N] [arg] | imix [func]', desc: '逐指令寄存器增量轨迹录制器（仅高亮发生变化的寄存器）与五维指令微架构分布直方图。' },
  { name: 'mem_forensics.rpl', ver: 'v5.0', cmd: 'strxref [filter] | memmap | memscan', desc: '四架构通用 IDA Shift+F12 字符串到代码交叉引用表、Ring-3 W^X 页权限审计与内存通配符搜寻。' },
  { name: 'cross_emu.rpl', ver: 'v4.0', cmd: 'xemu <arg> | xtrace [N] [arg]', desc: '内置 64KB 虚拟栈与写时复制数据层的 ARM64 (AArch64) 与 RISC-V 64 (RV64IMAC) 内核态虚拟 CPU。' },
  { name: 'yara_flirt.rpl', ver: 'v3.0', cmd: 'yara | flirt', desc: '字节码通配符 YARA 威胁/特征规则扫描器，以及静态链接库函数序言 FLIRT 指纹自动识别。' },
  { name: 'dwarf_sym.rpl', ver: 'v2.0', cmd: 'dwarf (自动挂载)', desc: '原生解析 ELF DWARF v4/v5 .debug_line 行号状态机，向反汇编与伪 C 视图自动注入源码文件名与行号。' },
  { name: 'dataflow_trace.rpl', ver: 'v2.0', cmd: 'dflow <candidate_input>', desc: '动态单步污点溯源分析器，追踪候选输入每个字节在寄存器与栈内存中的完整传播脉络。' },
  { name: 'deobf_xor.rpl', ver: 'v1.0', cmd: 'deobf (自动挂载)', desc: '高速扫描数据段中的 XOR / ROL / ADD 混淆常量串，自动还原可读明文并打上内联注释与书签。' },
  { name: 'crypto_find.rpl', ver: 'v1.0', cmd: 'cryptscan (自动挂载)', desc: '秒级识别二进制中的 AES S-Box、ChaCha20、TEA/XTEA、SHA-256 与 CRC32 密码学特征常量。' },
  { name: 'cfg_ascii.rpl', ver: 'v1.0', cmd: 'cfg [func_or_addr]', desc: '构建四架构函数基本块控制流有向图，在终端渲染带 True/False 分支流向的彩色 ASCII 流程图。' },
  { name: 'rop_gadget.rpl', ver: 'v1.0', cmd: 'gadgets [max_depth]', desc: '扫描可执行节区指令尾序列，辅助安全工程师评估目标二进制的控制流完整性与加固强度。' },
  { name: 'dynamic_bypass.rpl', ver: 'v1.0', cmd: 'bypass antidebug on|off', desc: '注册硬件 #DB 调试陷阱钩子，稳定仿真 RDTSC 时间戳步进以支持动态计时一致性测试。' }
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

  /* 2. Interactive v8.0 Enterprise & Zero-Mock Simulator */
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

  /* 3. Interactive 3-Tier Onboarding Workshop */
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

  /* 4. Competitor Comparison Category Filter */
  document.querySelectorAll('.filter-pill').forEach((pill) => {
    pill.addEventListener('click', () => {
      const cat = pill.dataset.cat;
      document.querySelectorAll('.filter-pill').forEach((p) => p.classList.toggle('active', p === pill));
      document.querySelectorAll('#comp-tbody tr').forEach((row) => {
        row.style.display = (cat === 'all' || row.dataset.cat === cat) ? '' : 'none';
      });
    });
  });

  /* 5. Plugin & Command Search */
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

  /* 6. Copy-to-Clipboard Buttons */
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

  /* 7. High-Resolution Image Lightbox */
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
