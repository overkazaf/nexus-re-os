# NEXUS-RE OS v7.0 SINGULARITY // 商业级多核裸机逆向工程专用操作系统

![NEXUS-RE OS Hero Banner](docs/images/nexus_hero_banner.jpg)

> **官方网站（GitHub Pages 交互式教程与全景对比）**：**[https://overkazaf.github.io/nexus-re-os/](https://overkazaf.github.io/nexus-re-os/)**  
> **正式发行版（预编译可启动 `nexus-re.iso` 光盘镜像下载）**：**[GitHub Releases (`v7.0.0`)](https://github.com/overkazaf/nexus-re-os/releases)**

```text
  _   _ _______  ___   _ ____        ____  _____    ___  ____  
 | \ | | ____\ \/ / | | / ___|      |  _ \| ____|  / _ \/ ___| 
 |  \| |  _|  \  /| | | \___ \ _____| |_) |  _|   | | | \___ \ 
 | |\  | |___ /  \| |_| |___) |_____|  _ <| |___  | |_| |___) |
 |_| \_|_____/_/\_\\___/|____/      |_| \_\_____|  \___/|____/ 
 :: NEXUS-RE OS v7.0 SINGULARITY | 4-Core SMP | SSA · SMT · Greybox Fuzzer · C++ RTTI · OLLVM/MBA · SARIF ::
```

### 一句话读懂：什么是 NEXUS-RE OS？
传统做二进制逆向分析或安全审计，往往要先装一个几十 GB 的虚拟机系统，再装反编译器、调试器、符号执行框架（如 `angr`/`Z3`）和模糊测试器（如 `AFL++`），光解决环境依赖冲突就要折腾半天。

**NEXUS-RE OS v7.0 SINGULARITY** 把这一切直接做成了一张 **仅约 15MB、1 秒冷启动的独立 64 位 4 核裸机操作系统**（纯 C/C++20 与多架构汇编从零构建，零 Linux 内核与 `glibc` 依赖）：
- **开机自带“硬件级防爆隔离舱”**：被分析程序运行在真正的 CPU 用户态（`Ring-3 CPL=3` + `4-KiB W^X` 非可执行栈页表）中，任何越权读写或崩溃都会被硬件瞬间拦截，绝不波及内核与宿主机。
- **八大商业级逆向引擎合体**：原生支持 **四指令集（`x86_64` / `Win64 PE32+` / `ARM64` / `RISC-V 64`）反汇编与伪 C 反编译**、**NXIR SSA 编译器微码优化**、**符号执行与位向量 SMT 方程求解**、**内核覆盖率制导灰盒快照 Fuzzer**、**C++ RTTI 虚表与类继承恢复**、**OLLVM 控制流平坦化解除与 MBA 算术化简**、**32 帧时间旅行倒流调试**，以及 **CWE 漏洞审计与 OASIS SARIF v2.1.0 标准导出**。

---

## 一、零门槛分层次快速入门（从大一新生到内核架构师）

![零门槛三阶快速上手指南](docs/images/nexus_tiered_onboarding.png)

不管你以前有没有接触过逆向工程，都可以按下面三个阶梯直接复制命令上手体验（开机自带 9 个不同难度与架构的靶机样本）：

### 阶梯 1：零基础新手 · 3 分钟解开第一个“黑盒密码锁”（不懂汇编也能玩！）
- **生活化场景**：你拿到一个没有源代码的密码锁程序 `samples/crackme_01_xor`，不知道密码是什么。传统汇编全是 `mov` / `xor` / `jne` 像天书一样，怎么用像看 C 语言作业一样看懂并解开它？
- **跟着敲这 4 行命令**：
  ```text
  # 第 1 步：把内置的密码锁程序放进安全隔离舱
  nexus> open samples/crackme_01_xor

  # 第 2 步：一键把机器码翻译回熟悉的 C 语言（图形界面直接按键盘 F6 键！）
  nexus> pdc main
  # -> 你会直接看到清晰的 C 代码：if (verify_license(rax)) grant_access();

  # 第 3 步：不用手算二进制！让插件自动揪出程序里用异或隐藏起来的真密码
  nexus> deobf
  # -> 屏幕立刻提示找到隐藏明文："NEXUS{r1ng0_dyn4m1c_pwn}"

  # 第 4 步：输入密码测试开锁，并一键生成图文并茂的 Markdown 体检报告
  nexus> run NEXUS{r1ng0_dyn4m1c_pwn}
  nexus> report my_first_report.md
  ```

### 阶梯 2：进阶安全工程师与 CTF 选手 · 反混淆、自动解方程、灰盒 Fuzz 与漏洞扫描
- **真实业务痛点**：真实固件和竞赛题不会把明文密码摆在数组里——你会遇到 **OLLVM 平坦化状态机**、**多变量耦合数学方程**、**路由器 ARM64 / RISC-V 固件**，或者需要在几分钟内找出补丁到底修复了哪个 **栈溢出漏洞**。
- **四大高频攻坚剧本**：
  1. **不写一行 Python，用内置灰盒 Fuzzer 自动撞开 42 亿组合状态机**：
     ```text
     nexus> open samples/cpp_ollvm_lab
     nexus> fuzz 400 AAAA
     # -> 内核每发现某次字节变异点亮了新代码块（Lighthouse 覆盖率上升）就自动留种进化：
     #    #00 "AAAA" -> #01 "FAAA" -> #02 "FUAA" -> #03 "FUZA" -> #04 "FUZ!" (<80 次执行秒破!)
     ```
  2. **一键拉直 OLLVM 控制流平坦化 & 化简 MBA 混合布尔算术混淆**：
     ```text
     nexus> deflat ollvm_flattened_verify      # 自动还原 0x1100->0x2200->0x3300->0x4400->0x7777 真实逻辑链
     nexus> mba mba_fold_add                   # 将 (x ^ y) + 2*(x & y) 化简回 x + y 并完成 256 组 64 位等价证明
     ```
  3. **用符号执行 + 位向量 SMT 求解器直接解开无明文耦合方程**：
     ```text
     nexus> open samples/sym_cwe_audit_lab
     nexus> symexec verify_algebraic_gate verify
     # -> 自动沿机器码提取 9 组多变量耦合方程，求出唯一解 "NX6Z-SMT" 并自动送入 Ring-3 沙箱实机验证！
     ```
  4. **静态污点源汇漏洞扫描（导出标准 SARIF 2.1.0）+ 1-Day 补丁红绿指令对比 + 跨架构固件直跑**：
     ```text
     nexus> audit                              # 自动比对栈帧大小 (32B) 与读取长度 (96B)，精准告警 CWE-121 / CWE-190
     nexus> sarif cwe_audit.sarif              # 导出 OASIS SARIF v2.1.0 JSON，可直接拖入 VS Code SARIF Viewer
     nexus> open samples/arm64_iot_vault.elf   # 直接看 ARM64 / RISC-V 64 伪 C 代码，并用 xemu 内核虚拟 CPU 运行！
     ```

### 阶梯 3：高阶架构师与内核极客 · SSA 编译器微码、C++ 虚表重建、时光倒流与热插件开发
- **硬核深度玩法**：
  ```text
  # 1. 透视编译器底层 NXIR SSA 微码（含 PHI 汇合节点与死标志消除）及 C++ 类继承虚函数表
  nexus> open samples/cpp_ollvm_lab
  nexus> rtti                                  # 自动识别 ZenithVaultCipher : public CipherModule 及虚表槽位
  nexus> demangle _ZNK17ZenithVaultCipher9transformEjj
  nexus> ir dispatch_polymorphic               # (或按两次 F6) 检视 SSA O2 优化前后指令数与活跃区间

  # 2. 单步跟过头了？按 F9 时间倒流！或者用宿主机真实 GNU GDB 15 / IDA 跨虚拟机直连
  nexus> step 10  |  rstep 5                   # 32 帧零碎片快照确定性回退 RIP、全部寄存器与栈内存
  nexus> gdbstub                               # 宿主机执行: gdb -ex "target remote /tmp/nexus_com2.sock"

  # 3. 20 行 C++20 编写你自己的内核逆向插件，免重启经串口毫秒级热打入系统 + 团队协同同步
  host$  python3 targets/tools/hotload_plugin.py targets/tools/sample_hot_plugin.cpp
  nexus> sync commit alice_rev1 "found_vtable" # 像 Git / Lumina 一样提交并合并团队逆向注释与书签
  ```

---

## 二、与主流逆向工程软件及安全分析环境的全景对比

![主流逆向工程平台全景对比矩阵](docs/images/nexus_competitor_matrix.png)

| 对比维度 | **NEXUS-RE OS v7.0** | **IDA Pro 9 + Hex-Rays** | **Ghidra 11** | **Binary Ninja** | **Radare2 / Cutter** | **angr / REMnux** |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **运行形态与依赖** | **独立裸机 OS (~15MB ISO，零宿主依赖)** | 桌面软件 (需宿主 OS) | 桌面软件 (依赖重型 JVM) | 桌面软件 (需宿主 OS) | CLI / Qt 桌面软件 | Python 框架 / 40GB Linux VM |
| **启动速度与配环境** | **< 1.2 秒开机即用，永无环境冲突** | 秒级启动，数 GB 安装包 | JVM 预热与工程索引较慢 | 秒级启动 (~500MB) | 秒级启动，命令门槛高 | 易遇 Python / Z3 依赖冲突 |
| **硬件级隔离沙箱执行** | **原生 `CPL=3` + `4K W^X` 硬件页表隔离** | 无（本地运行需另配虚拟机） | 无内置执行沙箱 | 无内置硬件隔离沙箱 | 依赖宿主进程调试 | angr 纯模拟 / REMnux 靠整机 VM |
| **伪 C 反编译 & SSA** | **四架构伪 C + `NXIR SSA O2` 三视图** | 行业最高成熟度（按架构高价付费） | 数十种架构反编译（免费强项） | 优雅的 LLIL/MLIL/HLIL | 需外接 ghidra/r2dec 插件 | 侧重程序分析非交互伪 C |
| **符号执行 & SMT 求解** | **内置 `symexec` 一键求解+沙箱闭环验证** | 需第三方插件 + 外部 Z3 | 需自行写脚本桥接 Z3 | 需第三方社区插件 | 需配置 r2angr 插件 | **angr 核心强项**（全面但较重） |
| **覆盖率灰盒 Fuzzer** | **内核原生集成 (`fuzz` 命令，毫秒级快照)** | 无原生集成 | 无原生集成 | 无原生集成 | 无原生灰盒变异 Fuzzer | 需手工用 AFL++ 编译/QEMU 插桩 |
| **C++ 虚表 & OLLVM 反混淆** | **原生内置 `rtti` / `deflat` / `mba` 证明** | 支持 RTTI，反混淆需商业/社区插件 | 支持 RTTI，脱混淆需写脚本 | 支持 RTTI，脱混淆靠插件 | 基础反修饰，需外部脚本 | 适合编写 Python 脚本脱混淆 |
| **时间旅行调试 (TTD)** | **原生 32 帧指令级时光倒流 (`rstep`/`F9`)** | 需连接外部 WinDbg TTD | 实验性 Trace 回放 | 支持接入 WinDbg TTD | 基础内存快照 | 无硬件交互式时间旅行 |
| **CWE 审计 & SARIF 2.1** | **原生一键 `audit` + 标准 SARIF JSON** | 需商业安全插件 | 需自写导出脚本 | 需企业版/Sidekick 订阅 | 无原生 SARIF 导出 | 无统一开箱 SARIF 导出 |
| **授权费用与代码透明度** | **100% 开源免费（引导到反编译全透明）** | 商业闭源（数千~上万美元/年） | 开源免费 (Apache 2.0) | 商业闭源 (\$300~\$2000+) | 开源免费 (LGPL) | 开源免费 |

> **客观选型建议**：
> - **何时选 IDA Pro / Ghidra / Binary Ninja**：逆向数百 MB 的超大型商业软件、冷门芯片架构（PowerPC / Tricore 等）或重度依赖现有桌面 GUI 插件生态时，它们依然是主力桌面重武器。
> - **何时选 NEXUS-RE OS**：需要 **1 秒拉起硬件隔离安全分诊舱**、**教学/实训零配置统一环境**、**一站式打通【伪 C + SSA + SMT 解方程 + 灰盒 Fuzz + 时间旅行 + SARIF 漏洞报告】** 快速攻坚 CTF 与嵌入式固件，或 **深入研究/二次开发裸机内核与反编译器底层** 时，NEXUS-RE OS 拥有无可替代的极客生产力。

---

## 三、全栈系统架构图与商业级二进制智能分析流水线

![NEXUS-RE OS v7.0 全栈系统架构与硬件隔离拓扑图](docs/images/nexus_architecture_blueprint.png)

![商业级二进制智能分析流水线](docs/images/nexus_commercial_pipeline.png)

---

## 四、实机 `1280×800×32bpp` 裸机真彩四分屏工作台画廊

| v7.0 覆盖率灰盒快照 Fuzzer (`"FUZ!"`) & C++ RTTI 虚表 / OLLVM 反平坦化 | v6.0 `NXIR SSA O2` 微码 (`PHI` + 死存储消除) & 符号执行 SMT 求解验证 |
| :---: | :---: |
| ![Greybox Snapshot Fuzzer & C++ RTTI OLLVM](docs/screenshots/nexus_v7_hud_fuzzer_rtti_ollvm.png) | ![NXIR SSA Microcode & Symbolic Execution SMT](docs/screenshots/nexus_v6_hud_ssa_symexec_smt.png) |
| **CWE 污点源汇漏洞审计 (`CWE-121` / `CWE-190`) & SARIF v2.1.0 导出** | **Lighthouse 硬件覆盖率热力槽 (`1x`/`25x`) & `cov diff` 路径差分** |
| ![CWE Vulnerability Audit & OASIS SARIF v2.1.0](docs/screenshots/nexus_v6_hud_cwe_audit_sarif.png) | ![Lighthouse Code Coverage & cov diff](docs/screenshots/nexus_v5_hud_lighthouse_cov.png) |
| **BinDiff 结构化与红绿指令级补丁对比 (`- je` / `+ nop`)** | **ARM64 (`AArch64`) 反汇编 & 内核跨架构虚拟 CPU 执行 (`xemu`)** |
| ![BinDiff Live Patch Diff & Hex-Lift](docs/screenshots/nexus_v5_hud_bindiff_callgraph.png) | ![ARM64 Disassembly & xemu](docs/screenshots/nexus_v4_hud_arm64_xemu.png) |
| **RISC-V 64 (`RV64IMAC`) 伪 C 反编译 & 跨架构仿真** | **Windows x64 `PE32+` (`.exe`) 基址重定位 & Win32 IAT 仿真** |
| ![RISC-V 64 Pseudo-C Decompiler](docs/screenshots/nexus_v4_hud_riscv64_decomp.png) | ![Windows x64 PE32+ Reverse Engineering](docs/screenshots/nexus_v3_hud_win64_pe32plus.png) |

---

## 五、快速构建、QEMU 启动与 22/22 全自动回归验证

```bash
# 1. 安装编译与四架构交叉工具链 (Ubuntu 24.04)
sudo apt-get install -y build-essential nasm grub-pc-bin grub-common xorriso mtools \
    qemu-system-x86 gdb gcc-mingw-w64-x86-64-win32 \
    binutils-aarch64-linux-gnu binutils-riscv64-linux-gnu python3

# 2. 编译 37 个裸机内核与商业逆向模块、14 款 .rpl 动态插件、9 个四架构样本与可引导 ISO
make -j$(nproc) all

# 3. 启动 4 核 SMP + 1280x800x32bpp 三视图工作台 + ATA 持久化磁盘 + COM1/COM2 双通道
make run

# 4. 运行双次冷重启 4 核 SMP 全自动 22/22 回归测试套件 (GitHub Actions CI 同款验证)
make test
```
