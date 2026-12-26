/* ==========================================================================
   NEXUS-RE OS v7.0 SINGULARITY — Official Product Site Interactive Logic
   ========================================================================== */

const HUD_SLIDES = [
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
    id: 'v5-lighthouse',
    label: 'Lighthouse 覆盖率热力槽 & 路径差分',
    img: 'screenshots/nexus_v5_hud_lighthouse_cov.png',
    caption: '1-Byte 精度记录 Ring-3 指令执行频次 (1x / 25x)，通过 cov diff 秒级剥离公共路径噪声，锁定特定输入新解锁的代码块。',
    cmd: 'nexus> cov profile fail wrong  |  cov profile pass <key>  |  cov diff fail pass'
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
    cmd: 'nexus> open samples/arm64_iot_vault.elf  |  pdc  |  xemu NEXUS{arm64_x15a_v4ult!}'
  },
  {
    id: 'v3-win64',
    label: 'Windows x64 PE32+ (.exe) 隔离仿真',
    img: 'screenshots/nexus_v3_hud_win64_pe32plus.png',
    caption: '原生解析 Windows .exe 文件，自动完成 .reloc 基址重定位、构建 GS:[0x60] TEB/PEB 并在 Ring-3 仿真 Win32 API 导入表。',
    cmd: 'nexus> open samples/win64_vault.exe  |  run NEXUS{w1n64_p3_r1ng3_pwn!}'
  }
];

const TIER_WORKSHOPS = {
  beginner: {
    storyTitle: '真实上手情境：你拿到一个上了密码锁的未知程序（不懂汇编也能玩！）',
    storyText: '假设你在参加校园信息安全入门赛，或者好奇一个没有源代码的程序里面藏了什么。传统工具要先配半天操作系统、Python 库和插件；在 NEXUS-RE OS 里，系统启动后自带 9 个练手靶机，跟着敲下面 4 行命令就能通关。',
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
        output: `// Hex-Lift v7.0 Structured Pseudo-C Decompiler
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
    storyTitle: '真实攻坚情境：没有明文密码的混淆固件、1-Day 补丁对比与自动化漏洞挖掘',
    storyText: '在实际企业安全评估或高难度 CTF 中，程序不会把密码存在数组里等你异或——你遇到的是 OLLVM 平坦化状态机、多变量耦合方程、路由器 ARM64/RISC-V 固件，或者需要快速找出新版本补丁到底修补了哪个栈溢出漏洞。',
    steps: [
      {
        num: 'CASE 01',
        title: '解除 OLLVM 控制流平坦化与 MBA 算术混淆',
        cmd: 'open samples/cpp_ollvm_lab  ;  deflat ollvm_flattened_verify  ;  mba mba_fold_add',
        output: `[deflat_mba.rpl] Detected OLLVM State Dispatcher @ 0x040010ca (state var: [rsp+0xc])
  [STATE 0x1100] if (in[0] == 'F') -> 0x2200  | else -> 0xDEAD
  [STATE 0x2200] if (in[1] == 'U') -> 0x3300  | else -> 0xDEAD
  [STATE 0x3300] if (in[2] == 'Z') -> 0x4400  | else -> 0xDEAD
  [STATE 0x4400] if (in[3] == '!') -> 0x7777 [RETURN 1]
[MBA] Simplified: (x ^ y) + ((x & y) << 1)  ==>  x + y  [256/256 BV64 vectors VERIFIED]`,
        plain: '实战价值：OLLVM 会把原本顺序执行的代码打碎塞进一个巨大的 while + switch 状态机里扰乱视线。deflat 自动追踪状态变量流向还原真实逻辑链；mba 则把故意绕弯子的位运算公式直接化简回 x + y 并做 256 组 64 位等价性数学证明。'
      },
      {
        num: 'CASE 02',
        title: '无需写一行 Python：覆盖率制导灰盒 Fuzzer 自动闯关',
        cmd: 'fuzz 400 AAAA',
        output: `[FUZZER] Starting Greybox Snapshot Campaign (seed="AAAA", max_iters=400)...
  [CORPUS #00] iter=0   cov=78 insns  input="AAAA"
  [CORPUS #01] iter=6   cov=83 insns  input="FAAA"  (+5 new insns!)
  [CORPUS #02] iter=27  cov=88 insns  input="FUAA"  (+5 new insns!)
  [CORPUS #03] iter=53  cov=93 insns  input="FUZA"  (+5 new insns!)
  [CORPUS #04] iter=80  cov=99 insns  input="FUZ!"  [EXIT=0 TARGET UNLOCKED!]`,
        plain: '实战价值：4 个字节如果盲目暴力穷举有 42.9 亿种可能。NEXUS 内核自带类似 AFL++ 的覆盖率反馈 Fuzzer：只要某次变异让程序多走了一步新分支，就立刻保留下来继续变异，仅用 80 次执行（不到 0.5 秒）就自动撞开四层状态锁！'
      },
      {
        num: 'CASE 03',
        title: '符号执行与 SMT 位向量求解无明文耦合方程',
        cmd: 'open samples/sym_cwe_audit_lab  ;  symexec verify_algebraic_gate verify',
        output: `[symexec_smt.rpl] Explored 10 paths (45 symbolic insns), collected 9 coupled BV8 constraints:
  (sym[0] ^ 0x1b) == 0x55  &&  (sym[0] + sym[1]) == 0xa6  &&  (sym[1] ^ sym[2]) == 0x6e ...
  SMT Verdict     : SATISFIABLE (SAT) -> Synthesized Input: "NX6Z-SMT"
  [FORMAL RING-3 VERIFICATION: PASS] Target printed: [+] SMT GATE VERIFIED!`,
        plain: '实战价值：当输入字节之间互相加减异或锁死时，连 Fuzzer 都很难撞出来。symexec 把输入当成数学未知数 X0..X8，沿着机器码自动列方程组并调用内置位向量求解器算出唯一解 "NX6Z-SMT"，再自动丢进沙箱跑一遍验证无误。'
      },
      {
        num: 'CASE 04',
        title: '自动化 CWE 漏洞审计、SARIF 导出与 1-Day 补丁差分',
        cmd: 'audit  ;  sarif cwe_audit.sarif  ;  bindiff samples/crackme_01_xor LIVE',
        output: `  1 | CRIT (9.3) | CWE-121 | 0x0400112c | audit_cwe121_stack_ingest | 96B read > 32B stack frame
  2 | HIGH (7.8) | CWE-190 | 0x04001144 | audit_cwe190_size_calc    | Unchecked shl -> sys_read size
[SARIF] Exported OASIS SARIF v2.1.0 -> /disk/cwe_audit.sarif (GitHub Security / VS Code ready)`,
        plain: '实战价值：audit 自动比对函数栈帧容量与读写 API 长度参数，直接揪出栈缓冲区溢出与整数乘法溢出，并导出业界通用的 SARIF 2.1.0 标准文件接入企业 CI/CD；配合 bindiff 还能秒级对比补丁前后改了哪几条汇编指令。'
      }
    ]
  },
  architect: {
    storyTitle: '真实研发情境：深入编译器 SSA 微码底层、恢复 C++ 多态类结构与热开发内核插件',
    storyText: '如果你是安全工具链开发者、操作系统内核研究者或团队技术负责人，NEXUS-RE OS 是一个零黑盒的 64 位多核实验场：从 ACPI SMP 四核启动、4K W^X 页表到 SSA 优化器与 ELF64 动态链接器全部由干净的现代 C++20 编写。',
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
[COM2] Streaming NEXP frame (4,816 bytes, CRC32=0x94a1c02e) -> In-Kernel Dynamic Linker @ 0x03084000
[PLUGIN] Linked R_X86_64_PC32 relocations (zero trampoline) & registered command 'vulnhunt'!`,
        plain: '架构透视：得益于低 2GiB (<96MB) 紧凑地址空间设计，内核自研的 ELF64 动态重定位加载器无需 PLT 跳板即可将外部编译的 .rpl 插件直接链入 0x03000000 插件竞技场，不重启系统即刻生效。'
      },
      {
        num: 'ARCH 04',
        title: '4 核 SMP 并行工作窃取、多人协同同步与双冷重启自动化 CI',
        cmd: 'smp sweep  ;  sync commit lead_rev1  ;  proj save release_audit.nxproj',
        output: `[SMP] 4/4 APIC Cores ONLINE | Lock-free parallel sweep: C0:41j, C1:43j, C2:41j, C3:41j
[COLLAB] Committed revision 'lead_rev1' (bookmarks + comments + patches fingerprint verified)
[NXFS] Persisted 'release_audit.nxproj' to 28-bit LBA ATA PIO disk (/disk/release_audit.nxproj)`,
        plain: '架构透视：ACPI MADT 多核唤醒充分榨干多核算力；collab_sync 支持多人增量批注合并；ATA 硬盘驱动配合自研 NXFS v3.0 文件系统确保所有工程库、SARIF 与报告在彻底断电冷重启后依旧完整如初。'
      }
    ]
  }
};

const PLUGINS = [
  { name: 'deflat_mba.rpl', ver: 'v7.0 NEW', cmd: 'deflat [func] | mba [func|expr]', desc: '自动识别并解除 OLLVM switch 控制流平坦化状态机，化简混合布尔算术 (MBA) 并执行 256 向量 64 位等价证明。' },
  { name: 'collab_sync.rpl', ver: 'v7.0 NEW', cmd: 'sync commit <tag> | sync pull <tag>', desc: 'Lumina / BinSync 风格团队逆向协同插件，支持跨会话增量提交、对比与合并书签、注释和热补丁。' },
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

  /* 2. Interactive 3-Tier Onboarding Workshop */
  let currentTier = 'beginner';
  let currentStepIdx = 0;

  const storyTitleEl = document.getElementById('tier-story-title');
  const storyTextEl = document.getElementById('tier-story-text');
  const stepListEl = document.getElementById('tier-step-list');
  const termCmdEl = document.getElementById('term-active-cmd');
  const termOutEl = document.getElementById('term-active-output');
  const plainTextEl = document.getElementById('plain-explain-text');

  function renderTierStep(stepIdx) {
    currentStepIdx = stepIdx;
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

  /* 3. Competitor Comparison Category Filter */
  document.querySelectorAll('.filter-pill').forEach((pill) => {
    pill.addEventListener('click', () => {
      const cat = pill.dataset.cat;
      document.querySelectorAll('.filter-pill').forEach((p) => p.classList.toggle('active', p === pill));
      document.querySelectorAll('#comp-tbody tr').forEach((row) => {
        row.style.display = (cat === 'all' || row.dataset.cat === cat) ? '' : 'none';
      });
    });
  });

  /* 4. Plugin & Command Search */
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

  /* 5. Copy-to-Clipboard Buttons */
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

  /* 6. High-Resolution Image Lightbox */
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
