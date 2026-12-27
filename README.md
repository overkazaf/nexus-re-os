<div align="center">

<img src="docs/images/nexus_hero_banner.svg" alt="NEXUS-RE OS Banner" width="100%" />

# NEXUS-RE OS `v10.1 APEX`

**专克高对抗二进制分析深水区的 64 位 4 核 SMP 裸机逆向工程操作系统**  
*A Clean-Room Freestanding C11/C++20 Bare-Metal Reverse Engineering OS for QEMU — Beyond User-Mode Frida & Unidbg*

[![Latest Release](https://img.shields.io/badge/release-v10.1.0_APEX-2563eb?style=flat-square&logo=github)](https://github.com/overkazaf/nexus-re-os/releases)
[![QEMU CI Suite](https://img.shields.io/badge/QEMU_regression-38_%2F_38_PASS-0d9488?style=flat-square&logo=githubactions)](https://github.com/overkazaf/nexus-re-os/actions)
[![Live Portal](https://img.shields.io/badge/GitHub_Pages-Live_Interactive_Portal-4f46e5?style=flat-square&logo=googlechrome&logoColor=white)](https://overkazaf.github.io/nexus-re-os/)
[![Architectures](https://img.shields.io/badge/ISA-x86__64_%7C_PE32%2B_%7C_ARM64_%7C_RISC--V_64-0f172a?style=flat-square)](#)
[![Kernel](https://img.shields.io/badge/kernel-Freestanding_C%2B%2B20_(0_libc_%2F_0_SSE)-0284c7?style=flat-square)](#)
[![Boot ISO](https://img.shields.io/badge/boot_ISO-6.9_MB_(%3C1.2s_boot)-059669?style=flat-square)](#)
[![AI MCP](https://img.shields.io/badge/AI_Agent-12_MCP_Tools_%2B_COM2_.rpl-d97706?style=flat-square)](#)
[![License: MIT](https://img.shields.io/badge/license-MIT-334155?style=flat-square)](LICENSE)

[**🌐 在线交互官网 & 浏览器终端沙盘**](https://overkazaf.github.io/nexus-re-os/) · [**📖 7 章完整中文实战手册 (`USER_GUIDE_CN.md`)**](docs/USER_GUIDE_CN.md) · [**⚡ 60 秒快速开始**](#-60-秒快速开始-quick-start) · [**🧭 10 大症状选型树**](#-什么时候用-frida--unidbg什么时候切到-nexus-re-os) · [**🛡️ 反 Frida 破局**](#️-实战手册一当-frida-搞不定时怎么用) · [**🧬 反 Unidbg 破局**](#-实战手册二当-unidbg-也搞不定时怎么用) · [**📂 源码架构树**](#-系统架构与仓库目录树) · [**🔌 插件 SDK**](#-20-行-c20-开发零重启-ring-0-热插件与-mcp-协议)

</div>

---

## 🌟 为什么需要 `NEXUS-RE OS`？（痛点与定位）

在日常逆向与安全审计中，**Frida** 适合在线挂钩无强自检的完整 App，**Unidbg** 适合模拟调用标准 `libc` 的独立算法 `.so`。然而一旦进入重度保护深水区，纯用户态工具就会触及架构天花板：

- **用户态插桩（Frida）的物理边界**：Inline Hook 改写函数头必触发 `.text` CRC32 自校验崩溃；用户态无法拦截非特权 `RDTSC` 时间差反调试；多波原地覆写自修改代码（SMC）事后 Dump 会丢失前序代码层；严苛环境彻底封死 `ptrace`。
- **纯用户态模拟（Unidbg）的四大死穴**：样本绕过 `libc` 直接内联 ARM64 `SVC #0` 交叉核对 `/proc/self/{maps,status,cmdline}`；直读 `MRS CNTVCT_EL0` 硬件计数器测时；**最隐蔽的是“蜜罐假签名分支”——默认模拟不报错也不崩，却静默走欺骗分支返回服务端必拒的假签名**；最后，交付百兆 JVM 难以直接融入高并发 C/Go/Python 生产微服务。

**`NEXUS-RE OS`** 从零编写了 **46 个零外部依赖 C11/C++20 内核与二进制分析模块** + **16 款 `.rpl` 动态重定位插件**，在一张 **`~6.9 MB` 可引导光盘镜像（QEMU `<1.2s` 冷启动）** 内，以 **Ring-0 硬件特权级 + 跨架构符号/代数求解 + 原生 C99 产物锻造** 给出系统级解法：

| 核心能力支柱 | 解决的真实逆向痛点 | 代表命令 / 入口 |
| :--- | :--- | :--- |
| **🛡️ Ring-0 反 Frida 三大引擎** | `DR0-DR3` 零字节执行 Frida GumJS 脚本（**`.text` 0 字节修改**过 CRC32）、`CR4.TSD` 恒定 `RDTSC` 虚拟时钟（`Δ=16 cycles`）、4-KiB `W⊕X` 多波 SMC 乒乓脱壳、`ELF64 ET_CORE` 真机零注入堆水合 | `frida` · `vclock` · `smc` · `minidump` |
| **🧬 反 Unidbg 四维引擎 (`APEX`)** | 原生接管裸内联 ARM64 `SVC #0` + **三方动态一致 `ProcFS`**（包名 == `cmdline` == `maps` 基址 + `TracerPid:0`）、`CNTVCT_EL0` 恒定计时 + ARM64 SMC、**`jnisolve` 自动识破蜜罐假签名并模逆解锁真签名** | `jnisolve` · `jnivfs` · `jnitrace` · `jnirun` |
| **🔧 `SoFixer` 零 Hook 脱壳重建** | 节表被彻底抹除（`e_shoff=0xDEAD...`）且含 `DT_INIT_ARRAY` 构造器自解密的畸形 `.so`，零 Hook 跑完脱壳并从 `PT_DYNAMIC` 重建完整 `Elf64_Shdr`，直通 IDA/Ghidra 与宿主 `dlopen()` | `sofix status` · `sofix dump` |
| **🧠 四架构 SSA 伪 C & 千函数恢复** | 内置 `x86_64` / `Win64 PE32+` / `ARM64` / `RISC-V 64` 反汇编、`NXIR SSA O2` 微码与 `Hex-Lift` 结构化伪 C；`.eh_frame`/`.pdata` 秒级恢复 `1,067` 个 `-O2` 无符号函数，4 核 `65K` $O(1)$ 索引 | `pdc` (`F6`) · `ir` · `unwind` · `scale` |
| **⚡ `angr` 求解 · 快照 Fuzz · SARIF** | 内置 `Claripy` 64 位双射求逆与 `SimManager` 路径探索；覆盖率引导快照 Fuzzer（77 次变异撞开 42 亿组合 OLLVM 状态机）；`CWE-121`/`190` 污点审计导出 OASIS `SARIF v2.1.0` | `angr` · `symexec` · `fuzz` · `audit` · `sarif` |
| **🤖 AI 自动驾驶 & 无 JVM 产物锻造** | 开放 **12 项标准 MCP 工具 Schema** + `COM2` 零重启热注入 C++20 `.rpl` 插件；一键将 Linux `.so` 或 **Win64 `.dll`** 算法锻造为宿主机 `gcc -O2 -shared` 可编译标准 C99 SDK、Python3 脚本与 `6.2 MB` 微镜像 | `bundle pack` · `make demo` · `make artifacts` |

---

## ⚡ 60 秒快速开始 (Quick Start)

> 🌐 **不想装环境？立即在浏览器体验交互式终端工作台**：打开 **[https://overkazaf.github.io/nexus-re-os/#playground](https://overkazaf.github.io/nexus-re-os/#playground)**，在线点击或输入 `jnisolve`、`frida run`、`sofix dump`、`pdc` 实时体验四视图联动！

### 1. 构建或直接启动预编译镜像

```bash
# Ubuntu 22.04 / 24.04 安装工具链并一键编译微内核、16 款 .rpl 插件、16 个靶机样本与 ISO
sudo apt-get update && sudo apt-get install -y \
    build-essential nasm qemu-system-x86 grub-pc-bin xorriso mtools gdb \
    mingw-w64 gcc-aarch64-linux-gnu binutils-aarch64-linux-gnu \
    gcc-riscv64-linux-gnu binutils-riscv64-linux-gnu python3

make -j$(nproc) all

# 启动方式 A：桌面 1280×800×32bpp 四分屏图形 HUD 工作台 + 串口双向同步交互
make run

# 启动方式 B：纯 SSH 远程服务器无头串口模式（完整 ANSI 彩色伪 C / Trace / SMT 输出）
make run-headless

# 启动方式 C：AI 智能体自动驾驶跑通 5 大全自动逆向与产物锻造案例（约 31 秒）
make demo
```

<details>
<summary>⌨️ <b>展开查看：四分屏图形工作台快捷键速查表（<code>F1</code> – <code>F9</code>）</b></summary>

| 快捷键 | 等价内核命令 | 作用说明 |
| :---: | :--- | :--- |
| `F1` | `help` | 打印所有内核命令与 16 款 `.rpl` 插件扩展命令清单 |
| `F2` | `bp set / del .` | 在当前光标处设置/清除断点（隐身零字节硬件断点请用 `watch` 或 `frida`） |
| `F3` | `view cov` | 开关主面板左侧 Lighthouse 代码覆盖率热力标记槽 |
| `F4` | `view toggle` | 切换右中面板：`Telescoping Stack` → `Bookmarks & Coverage` → `Memory & Entropy` |
| `F5` | `run` / `cont` | 在硬件 Ring-3 (`CPL=3`, `W⊕X`) 沙箱中运行或继续目标进程 |
| `F6` | `view decomp` | 切换左主面板：**四架构反汇编** → **`NXIR SSA O2` 微码** → **`Hex-Lift` 结构化伪 C** |
| `F7` / `F8` | `step 1` / `trace 10` | `RFLAGS.TF` 硬件单步步进 1 条 / 连续追踪 10 条指令并记录寄存器差分 |
| `F9` | `rstep 1` | **Time-Travel 时光倒流调试**：逆向回退 1 条指令并精确恢复寄存器与内存快照 |

</details>

### 2. 如何把你自己的外部 `.so` / `.dll` / `coredump` 放进去，并把产物导回宿主机？

无需重新编译内核，**3 步闭环**：

```bash
# [Step 1 · 宿主机] 一秒将任意外部二进制打包进 ~6.2 MB 专属可启动微镜像并挂载持久盘启动
python3 targets/tools/nxartifact.py mini-iso --target /path/to/your_lib.so -o build/my-case.iso
qemu-system-x86_64 -smp 4 -m 512M -cdrom build/my-case.iso \
    -drive file=build/persist.img,format=raw,if=ide,index=0 \
    -display none -serial stdio -serial unix:/tmp/nexus_com2.sock,server,nowait -no-reboot
```

```text
# [Step 2 · NEXUS-RE OS 内] 分析样本，凡带 disk/ 前缀均带 IEEE CRC32 自动持久化写入 ATA NXFS 磁盘
nexus:0x00000000> open samples/your_lib.so
nexus:0x04000000> sofix dump disk/clean_your_lib.so
nexus:0x04000000> bundle pack disk/your_lib_sdk.tar
nexus:0x04000000> poweroff
```

```bash
# [Step 3 · 宿主机] 一键拉取并自动解包全部 POSIX .tar 工程产物包至 build/exported_artifacts/
make artifacts
```

> 📖 真机 `ELF64 ET_CORE` 内存快照封装（`nxminidump.py`）与运行中 `COM2` 免重启插件推送详见 **[《7 章完整中文实战手册》(`docs/USER_GUIDE_CN.md`)](docs/USER_GUIDE_CN.md)**。

---

## 🧭 什么时候用 Frida / Unidbg，什么时候切到 `NEXUS-RE OS`？

| # | 你在实战中遇到的症状 | 底层对抗根因 | 最优选型与破局命令 |
| :-: | :--- | :--- | :--- |
| 1 | 正常可调试 App，只想点 UI 抓 Java 层入参或明文响应 | 无底层代码自检与 `ptrace` 对抗 | **用 Frida**：`frida -U -f pkg -l hook.js` |
| 2 | 独立 Android `.so`，只调标准 `libc` 与基础 JNI，无环境暗桩 | 无内联 `SVC #0`、无计数器测时与蜜罐门控 | **用 Unidbg**（或本系统 `jnirun` 省去写 Java 桩） |
| 3 | **一挂 `Interceptor.attach` 就闪退，或算出的签名突然变错** | Inline Hook 改写函数头触发 `.text` CRC32 自校验 | **切 `NEXUS-RE OS`**：`frida load xx.js; frida run`（`DR0-DR3` 硬件断点，`.text` **0 字节修改**） |
| 4 | **一开 Frida Stalker / 单步追踪就卡死、超时或进假分支** | 双 `RDTSC`（x86）或 `CNTVCT_EL0`（ARM64）指令级测时 | **切 `NEXUS-RE OS`**：x86 开 `vclock on; vclock step 16`；ARM64 自动恒定 `Δ=16 ticks` |
| 5 | **函数运行中原地反复异或覆写自身指令（多波 SMC）** | 二次原地覆写会销毁前序明文波次，静态反汇编全乱码 | **切 `NEXUS-RE OS`**：`smc arm; smc run; smc waves; pdc smc_wave_2`（`W⊕X` 页表逐波快照） |
| 6 | **强检测封死 `ptrace`，但算法强依赖登录后的实时动态堆密钥** | 在线注入必触发检测，纯静态又缺运行时动态堆结构体 | **切 `NEXUS-RE OS`**：零注入导入 `ET_CORE` → `minidump load` + `rstep` + `angr solve` |
| 7 | **Unidbg 报 `Unhandled syscall` 或报包名 / `maps` 基址校验失败** | 绕过 `libc` 直接内联 `SVC #0` 读 `/proc/self/{maps,status,cmdline}` 三方比对 | **切 `NEXUS-RE OS`**：`jnivfs status` + `jnitrace`（动态合成三方一致虚拟 `ProcFS`） |
| 8 | **Unidbg 不报错也不崩，但算出的签名发给服务端永远 `403`** | **蜜罐假签名分支**：缺隐藏校验因子时静默走欺骗分支返回 `HONEYPOT-FAKE` | **切 `NEXUS-RE OS`**：**`jnisolve <method> "<arg>"`** 自动告警蜜罐并求逆门控解锁真签名 |
| 9 | **IDA / Ghidra / Unidbg 打开 `.so` 报错节表损坏，代码全加密** | `e_shoff=0xDEAD...` 抹除节表 + `DT_INIT_ARRAY` 自解密壳 | **切 `NEXUS-RE OS`**：`sofix dump disk/clean.so` 零 Hook 脱壳重建 13 项标准节表 |
| 10 | **算法跑通后，业务要求交付无 JVM 依赖的高并发 C99 SDK** | Unidbg 强绑百兆 JVM；手写汇编转 C 极易出位宽 Bug | **切 `NEXUS-RE OS`**：`bundle pack disk/sdk.tar <fn>` 直出可 `gcc` 编译标准 C99 `.c`/`.h` |

---

## 🛡️ 实战手册一：当 Frida 搞不定时怎么用？

<div align="center">
<img src="docs/images/nexus_hyperion_antifrida.svg" alt="NEXUS-RE OS v9.0 HYPERION Anti-Frida Ring-0 Architecture" width="100%" />
</div>

进入系统后可一键运行 `script docs/demo_hyperion_antifrida.nx`，或按以下三式分步破局：

```text
# 1. 零注入真机快照水合 + 实时堆密钥 angr 求逆（破局 ptrace 封锁 + 动态堆依赖）
nexus> minidump load samples/live_heap_session.core
nexus> cont                                                  # -> LIVE_DUMP_SESSION_OK (exit_code=1)
nexus> angr solve 0x04001051 --ret 0x054ebb8ea8102d1c        # -> 结合 0x04802000 实时堆秒解 Nonce = 0x5150cafe!

# 2. .text 0 字节修改跑标准 Frida Interceptor.attach 脚本 + CR4.TSD 虚拟时钟 + 多波 SMC 自动脱壳
nexus> open samples/anti_frida_smc_lab
nexus> vclock on ; vclock step 16 ; smc arm
nexus> frida load docs/demo_frida_zero_hook.js ; frida run
#   [GUARD-1] TEXT_CRC_OK crc=0x52748084 (0-byte modification verified!)
#   [GUARD-2] VCLOCK_STEALTH_OK delta=16 (threshold <= 128 cycles)
#   [Frida-R0] onLeave check_auth_pin: orig=0x0 -> retval.replace(1)
#   [HYPERION] ALL_ANTI_FRIDA_GUARDS_PASSED!

# 3. 直接把运行时捕获的第 2 波原地覆写自修改代码反编译为结构化伪 C
nexus> smc waves ; pdc smc_wave_2 ; smc dump 2 disk/smc_wave2.bin
```

<details>
<summary>📋 <b>展开查看：《Frida GumJS 用户 1 分钟无缝迁移对照表》与 <code>.js -> .rpl</code> 离线编译器</b></summary>

| Frida GumJS 写法 | `NEXUS-RE OS` 零痕迹用法 | 底层差异 |
| :--- | :--- | :--- |
| `frida -U -f app -l hook.js` | `frida load hook.js; frida run` | `DR0-DR3` 硬件执行陷阱，`.text` **0 字节改动** |
| `onEnter(args) { args[0] = ptr(1); }` | 原样支持 `args[0] = 0x1` / `context.rdi` | 自动适配 Linux SysV (`RDI`) 与 Win64 (`RCX`) |
| `onLeave(retval) { retval.replace(1); }` | 原样支持 `retval.replace(1)` | 返回栈硬件接管，无需改写函数首尾指令 |
| `Stalker.follow()` 指令追踪 | `vclock on; trace func <fn> <arg>` | 零动态重编译膨胀，天然免疫双 `RDTSC` 测时 |

宿主机还可将标准 Frida `.js` 脚本预编译为独立 Ring-0 `.rpl` 插件模块：
```bash
python3 targets/tools/nxfrida2rpl.py build/initrd_root/docs/demo_frida_zero_hook.js -o build/frida_zero.rpl
```

</details>

---

## 🧬 实战手册二：当 Unidbg 也搞不定时怎么用？

<div align="center">
<img src="docs/images/nexus_anti_unidbg_architecture.svg" alt="NEXUS-RE OS v10.0 APEX Anti-Unidbg 4D Architecture" width="100%" />
</div>

进入系统后可一键运行 `script docs/demo_anti_unidbg.nx`，直观对比**常规纯模拟落入假签名蜜罐**与 **`jnisolve` 代数求逆解锁真签名**：

```text
nexus> open samples/arm64_anti_unidbg_demo.so

# 1. 检视内核实时合成的三方动态一致虚拟 ProcFS（0 行手写 Java IOResolver 补桩）
nexus> jnivfs status
nexus> jnivfs cat /proc/self/maps
# -> 04000000-04010000 r-xp ... /data/app/~~nx==/com.nexus.apex-1/lib/arm64/libnexus_anti_unidbg.so
# -> TracerPid:\t0 | /proc/self/cmdline == JNI ActivityThread.currentPackageName() ("com.nexus.apex")

# 2. 【踩坑对比】常规模拟执行（默认未传入隐藏校验因子 guard=0）：
#    样本顺利通过 12 次裸 SVC #0、CNTVCT_EL0 测时与 ARM64 SMC，故意不报错，却静默落入欺骗分支！
nexus> jnirun signWithGuard "pay=999"
# -> Decoded String : "HONEYPOT-FAKE-0000DEAD"   <-- 纯模拟看似成功，上线即被服务端 403 精准封禁！

# 3. 【v10.1 APEX 破局】运行 jnisolve 自动检测蜜罐分支、模 2^32 求逆耦合门控并重跑解锁真签名：
nexus> jnisolve signWithGuard "pay=999"
# === [JNISOLVE // ANTI-UNIDBG CONCOLIC HONEYPOT & GUARD REPORT] ===
#   • Baseline Decoy Detected : "HONEYPOT-FAKE-0000DEAD" [HONEYPOT TRAP!]
#   • Coupled BV32 Gate       : ((w3 ^ 0x13572468) * 0x045d9f3b) == 0x8b803610 (mod 2^32)
#   • Solved Guard Witness    : auth_factor = 0x41504558 ("APEX") [INVERTED MOD 2^32]
#   • Verified True Signature : "NXAPEX-REAL-9C576F0BFE295662"
#   • Defenses Neutralized    : Raw SVC #0=12, Consistent ProcFS=3, CNTVCT_EL0=2, ARM64-SMC=3

nexus> bundle pack disk/anti_unidbg_bundle.tar
```

<details>
<summary>📋 <b>展开查看：《Unidbg 用户 1 分钟无缝迁移对照表》</b></summary>

| Unidbg 传统 Java 补环境流程 | `NEXUS-RE OS` 零代码命令 | 核心提效与破局点 |
| :--- | :--- | :--- |
| `AndroidEmulatorBuilder` + `vm.loadLibrary()` | `open samples/xxx.so` + `jnirun` | 0 行 Java 样板代码，自动跑完 `DT_INIT_ARRAY` 与 `JNI_OnLoad` |
| 继承 `AbstractJni` 手写几十个属性与反射桩 | 236 槽 `JNIEnv*` 惰性代理 + `UC-SMT` | 自动推导并回填 `release-keys`、包名、`SDK_INT` 等分支约束 |
| 手写 `SyscallHandler` + `IOResolver` 伪造 `/proc` | `jnivfs status`（全自动生效） | 原生接管内联 `SVC #0`，动态保证包名、`cmdline`、`maps` 基址三方一致 |
| 人工排查汇编是否误入假签名暗桩 | **`jnisolve <method> "<payload>"`** | 自动对比默认路径、告警 `HONEYPOT-FAKE` 并求逆隐藏代数门控 |
| 连同百兆 JVM 打包 SpringBoot 容器上线 | `bundle pack` → `gcc -O2 -shared` | 直接脱离 JVM 产出微秒级原生 C99 `.so`/`.h` 与零依赖 Python3 脚本 |

</details>

---

## 🤖 AI 智能体 5 大全自动演示案例与无 JVM 产物锻造 (`make demo`)

<div align="center">
<img src="docs/images/nexus_ai_artifact_pipeline.svg" alt="AI Autonomous RE-OS Pipeline & Artifact Forge" width="100%" />
</div>

运行 `make demo`，宿主机 AI 编排器 [`targets/tools/ai_re_agent.py`](targets/tools/ai_re_agent.py) 通过 `COM1`（12 项 MCP 工具通道）+ `COM2`（零重启 `.rpl` 热插件通道）在 **约 31 秒** 内全自动完成 5 类高对抗样本的逆向与宿主机原生编译对拍：

| 案例 | 目标样本 | 全自动逆向与破局链路 | 宿主机实机验真交付物 (`build/demo_deliverables/`) |
| :-: | :--- | :--- | :--- |
| **01** | `corrupted_packed_demo.so`<br>*(抹除节表 + 自解密壳)* | `sofix` 零 Hook 脱壳重建 13 节表 → **AI 现场合成 C++20 `.rpl` 插件经 `COM2` 免重启热注入** → `trace` + `angr` 反解 `0x1337c0de` | 宿主原生 `dlopen(repaired_vault.so)`、`vault_repro.py` 与 `gcc -O2 -shared` 重编译 C99 输出均为 `0x1df8cfc551541af9` |
| **02** | `arm64_jni_sign_demo.so`<br>*(ARM64 动态注册 JNI)* | `jnitrace` 236 槽免补环境沙箱 + `UC-SMT` 自动反解 3 道系统属性/包名/SDK 约束 | 算出 `"NXSIGN-A64-5EAB6F17592C0E6C"`，导出 `jni_sign_bundle.tar` 并在宿主运行 `jni_sign_repro.py` `[PASS]` |
| **03** | `win64_crypto_sdk.dll`<br>*(Windows x64 商业 DLL)* | 提取导出表、`UTF-16LE` 水印与异或密钥 → MS-x64 `RCX` `trace` + `angr` 反解 `0xcafebabe` | **跨操作系统将 Win64 `.dll` 提升出的 C99 直接用 Linux `gcc` 编译为原生 `.so`**，`dlopen()` 输出 `0xaabe4d5519f72229`！ |
| **04** | `live_heap_session.core` +<br>`anti_frida_smc_lab` | `ET_CORE` 水合 `0x04802000` 实时堆并由 `angr` 反解 `0x5150cafe` → `vclock` (`Δ=16`) + `DR0-DR3` 零字节 Frida Hook + 双波 SMC 脱壳伪 C | `.text` `CRC32=0x52748084` 零破坏通过，归档 `smc_wave2.bin`，并由 `nxfrida2rpl.py` 编译产出 `compiled_frida_zero_hook.rpl` |
| **05** | `arm64_anti_unidbg_demo.so`<br>*(反 Unidbg 四重防线)* | 12 次裸 `SVC #0` + 三方一致 `ProcFS` + `CNTVCT_EL0` + ARM64 SMC → 识破 `"HONEYPOT-FAKE-0000DEAD"` → `jnisolve` 求逆 `"APEX"` | 解锁真签名 `"NXAPEX-REAL-9C576F0BFE295662"`，导出 `anti_unidbg_bundle.tar` 并通过宿主机 `anti_unidbg_repro.py` 校验 |

---

## 🖼️ 实机 `1280×800×32bpp` 裸机工作台画廊与深度架构图集

| `SoFixer` 脱壳修复 · `[F6]` 伪 C · `Trace` · `angr` 64 位求逆 | 覆盖率灰盒快照 Fuzzer (`77` 次破状态机) & C++ RTTI / OLLVM |
| :---: | :---: |
| ![Enterprise SoFixer, Trace & angr](docs/screenshots/nexus_v8_hud_enterprise_scale.png) | ![Greybox Snapshot Fuzzer & C++ RTTI OLLVM](docs/screenshots/nexus_v7_hud_fuzzer_rtti_ollvm.png) |
| **`NXIR SSA O2` 微码 (`PHI` + 死存储消除) & 位向量 SMT 求解** | **`CWE-121` / `CWE-190` 污点漏洞审计 & OASIS `SARIF v2.1.0` 导出** |
| ![NXIR SSA Microcode & Symbolic Execution SMT](docs/screenshots/nexus_v6_hud_ssa_symexec_smt.png) | ![CWE Vulnerability Audit & OASIS SARIF v2.1.0](docs/screenshots/nexus_v6_hud_cwe_audit_sarif.png) |

<details>
<summary>📐 <b>展开浏览更多 60fps 淡色动态矢量架构图（全栈 320MB 微内核 / SoFixer 双流水线 / 千函数扩容 / SSA 编译器）</b></summary>

![NEXUS-RE OS 全栈六层系统架构与 320MB 线性地址空间拓扑图](docs/images/nexus_architecture_blueprint.svg)

![SoFixer 损坏 .so 脱壳重建与类 Unidbg 免补环境 JNI + Trace + angr 流水线](docs/images/nexus_sofix_unidbg_pipeline.svg)

![商业级大型无符号应用六大扩容架构图](docs/images/nexus_enterprise_scaling.svg)

![商业级二进制智能分析流水线](docs/images/nexus_commercial_pipeline.svg)

</details>

---

## 📂 系统架构与仓库目录树

全仓采用 **零标准库依赖（`-ffreestanding -nostdlib -mno-sse`）** 架构，运行在低 `320 MiB` 恒等/高权限映射地址空间（`128 MiB` Ring-3 `W⊕X` 硬件隔离沙箱 + `128 MiB` 企业级并发索引与脱壳竞技场 + `16 MiB` PC32 零跳板 `.rpl` 插件竞技场）：

```text
nexus-re-os/
├── kernel/                     # 64-bit 4-Core SMP 裸机微内核 (0 libc, 0 SSE/FPU)
│   ├── arch/                   # Multiboot2 引导、GDT/IDT、4 核 APIC SMP、DR0-DR3、4-KiB Ring-3 W^X 页表
│   ├── core/                   # 320 MiB 物理/堆内存分配器、klibc、TarFS、CPL=3 硬件隔离沙箱
│   ├── debug/                  # CR4.TSD 虚拟时钟与 W^X SMC 脱壳、32 帧时光倒流 TTD、覆盖率快照 Fuzzer、GDB RSP
│   └── drivers/                # 双 16550A 串口 (COM1 CLI + COM2 热插件/GDB)、1280x800 BGA 帧缓冲、ATA PIO NXFS 磁盘
├── re_core/                    # 19 个核心二进制逆向与编译提升引擎
│   ├── elf_analyzer.cpp        # ELF64 + Phdr-only 畸形无节表装载器
│   ├── pe_loader.cpp           # Windows x64 PE32+ (.exe/.dll) 装载、重定位与 IAT 合成
│   ├── so_rebuilder.cpp        # SoFixer 零 Hook DT_INIT_ARRAY 脱壳与 PT_DYNAMIC -> Elf64_Shdr 重建器
│   ├── ssa_ir.cpp / decompiler.cpp # 四架构 NXIR SSA O2 中间表示优化器与 Hex-Lift 结构化伪 C 反编译器
│   ├── angr_engine.cpp         # 跨架构 SimManager 路径状态机与 Claripy 64 位位向量模逆求解器
│   ├── frida_dsl.cpp           # 兼容 Frida Interceptor.attach 语法的 DR0-DR3 零字节硬件 Hook 引擎
│   ├── minidump_loader.cpp     # Linux ELF64 ET_CORE & NXMD v1 零注入真机进程堆/寄存器水合桥
│   ├── artifact_bundler.cpp    # Artifact Forge：一键合成 C99 .c/.h SDK、Python3 脚本与 POSIX .tar
│   └── unwind_plt.cpp / scale_index.cpp / vuln_audit.cpp / cpp_rtti_vtable.cpp / bindiff.cpp ...
├── plugin_sys/                 # 内核态 ELF64 ET_REL 动态重定位链接器与 16 款内置 .rpl 插件
│   └── plugins/
│       ├── unidbg_jni.cpp      # 236 槽 ARM64 JNIEnv + Raw SVC #0 + 三方一致 ProcFS + CNTVCT + jnisolve 破蜜罐
│       ├── deflat_mba.cpp      # OLLVM 控制流反平坦化与 256 向量 MBA 混合布尔算术等价化简
│       └── symexec_smt.cpp / enterprise_loader.cpp / collab_sync.cpp / cross_emu.cpp / yara_flirt.cpp ...
├── sdk/nexus_plugin.h          # 单头文件 C++20 Ring-0 热插件开发 SDK
├── ui/                         # 1280×800 四分屏图形工作台 (workbench_hud.cpp) 与交互式双头 Shell (shell.cpp)
├── targets/                    # 16 个自研跨架构合成基准靶机 (x86_64 / Win64 DLL / ARM64 JNI / RV64 / ET_CORE) 与宿主机工具
│   └── tools/                  # ai_re_agent.py (AI MCP 编排)、nxartifact.py、nxfrida2rpl.py、nxminidump.py、hotload_plugin.py
├── tests/run_regression.py     # 双次冷重启 QEMU 4 核 SMP + 宿主机 gcc/dlopen 全自动 38/38 回归测试套件
└── docs/                       # 官方 GitHub Pages 交互门户、10 幅淡色 60fps 动态矢量架构图与 USER_GUIDE_CN.md
```

---

## 🔌 20 行 C++20 开发零重启 Ring-0 热插件与 MCP 协议

只需 `#include <nexus_plugin.h>`，即可在 **不重启 QEMU 虚拟机、不丢失当前脱壳/快照现场** 的前提下，通过 `COM2` 串口将新命令或硬件断点分析器热链入 `0x03000000` 内核插件区：

```cpp
#include <nexus_plugin.h>

static const nexus_api_t *g_api = nullptr;

static int cmd_magic(int argc, char **argv) {
    (void)argc; (void)argv;
    if (!g_api || !g_api->has_target()) return 1;
    uint64_t base = g_api->target_base(), qword = 0;
    if (g_api->read_mem(base, &qword, sizeof(qword))) {
        g_api->add_bookmark(base, "LIVE_RPL_INSPECTED");
        g_api->printf("[my_plugin] %s @ 0x%llx -> header=0x%016llx\n",
                      g_api->target_name(), (unsigned long long)base, (unsigned long long)qword);
    }
    return 0;
}
static int on_load(int id, const nexus_api_t *api) {
    g_api = api;
    return api->register_cmd(id, "magic", "magic", "Live COM2 Ring-0 inspection demo", cmd_magic) ? 0 : -1;
}
static void on_unload(int id) { (void)id; }

NEXUS_DECLARE_PLUGIN("my_plugin", "1.0.0", "Researcher", "Zero-reboot Ring-0 plugin", on_load, on_unload);
```

```bash
# 编译并在运行中零重启热注入（先在 OS 终端输入 `plug hotload`）：
make plugin FILE=my_plugin.cpp
python3 targets/tools/hotload_plugin.py build/ext_plugins/my_plugin.rpl --sock /tmp/nexus_com2.sock

# 导出全部 12 项标准 MCP / LLM Function-Calling JSON Schema 接入 Claude / OpenAI / Gemini Agent：
python3 targets/tools/ai_re_agent.py --dump-tools
```

---

## 📊 主流平台横向对比与 `38 / 38` 自动化回归验证

<div align="center">
<img src="docs/images/nexus_competitor_matrix.svg" alt="Competitor Comparison Matrix" width="100%" />
</div>

| 对比维度 | **NEXUS-RE OS v10.1 APEX** | **IDA Pro 9 + Hex-Rays** | **Ghidra 11** | **Frida** | **Unidbg** |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **反 Hook 自检与硬件测时** | **`DR0-DR3` 零字节 Frida DSL (`.text` 0 修改) + `CR4.TSD` `RDTSC` & `CNTVCT_EL0` 恒定虚拟时钟** | 静态为主，动态需外部调试器 | 无硬件反测时沙箱 | Inline Hook 改 `.text` 易崩；拦不住 `RDTSC` | 无 `CNTVCT_EL0` 恒定虚拟时钟与 x86 Ring-0 能力 |
| **裸 `SVC #0` 与环境一致性** | **原生拦截 ARM64 `SVC #0` + 动态合成包名/基址/`TracerPid:0` 三方一致 `ProcFS`** | 无跨架构系统调用模拟 | 无跨架构系统调用模拟 | 真机 `maps` 与注入线程易暴露 | 需手写 `SyscallHandler`/`IOResolver`，静态假文件易穿帮 |
| **蜜罐假签名分支识破** | **`jnisolve` 自动检测默认欺骗分支并求逆 BV32/BV64 隐藏代数门控** | 需人工读伪 C 手推数学逆运算 | 需人工接外部 Z3 脚本 | 仅能观察当前已触发分支 | **极易静默跑出假签名却不自知** |
| **多波 SMC 脱壳与无节表 `.so`** | **4-KiB `W⊕X` 页表乒乓多波 SMC 脱壳 + `SoFixer` 重建无节表 `.so`** | 节表抹除报错，多波 SMC 需脚本 | 无动态内存脱壳与节表修复 | 事后内存 Dump 丢失前序覆写波次 | 无节表修复与 x86/PE32+ 脱壳能力 |
| **无 JVM 工程级产物锻造** | **一键输出可 `gcc` 编译标准 C99 `.c`/`.h`、Python3 脚本与 `6.2MB` 微镜像** | 可导出伪 C，不可直接编译运行 | 可导出伪 C，不可直接编译 | 仅留 JS 脚本，强绑真机 | 强绑百兆 JVM，微服务化成本高 |

每次提交均通过双次冷重启 QEMU `-smp 4 -m 512M` + 宿主机 `gcc` / `dlopen()` / `GNU gdb` 全自动回归套件验证：

```bash
make test   # -> ALL 38/38 NEXUS-RE v10.1 APEX REGRESSION CHECKS PASSED!
```

<details>
<summary>✅ <b>展开查看：<code>38 / 38</code> 双冷重启全自动回归测试覆盖清单</b></summary>

- **Cold Boot #1 (`#01` – `#31`)**：4 核 APIC SMP 并行扫描 (`#01`)、Ring-3 `CPL=3` 4-KiB `W⊕X` 隔离拦截 (`#02`–`#03`)、Win64 `PE32+` 与 ARM64/RISC-V64 跨架构反编译执行 (`#04`–`#06`)、32 帧时光倒流 `rstep` + 硬件观察点 (`#07`)、`.nxproj` 工程数据库 (`#08`)、Lighthouse 覆盖率差分与调用图报告 (`#09`–`#11`)、`NXIR SSA O2` 微码 + `.til` 类型库 + 耦合 SMT 求解 (`#12`–`#14`)、`CWE-121`/`190` 审计与 `SARIF v2.1.0` (`#15`)、C++ RTTI 虚表恢复 + OLLVM 反平坦化 + 256 向量 MBA 证明 (`#16`–`#17`)、覆盖率灰盒快照 Fuzzer (`#18`)、多人协同同步 (`#19`)、`1,067` 无符号函数 `.eh_frame` 恢复与 `65K` $O(1)$ 索引 (`#20`–`#22`)、`SoFixer` 脱壳重建 (`#23`)、236 槽免补环境 ARM64 JNI (`#24`)、多架构 `Trace` + `angr` `Claripy` 64 位双射求逆 (`#25`–`#26`)、`bundle pack` 产物锻造 (`#27`)、`ET_CORE`/`NXMD` 真机堆快照桥 (`#28`)、`DR0-DR3` 零字节 Frida Hook DSL (`#29`)、`CR4.TSD` 虚拟时钟 + `W⊕X` 多波 SMC 脱壳 (`#30`)、**`v10.x APEX` 反 Unidbg 四维引擎与 `jnisolve` 蜜罐假签名求逆 (`#31`)**。
- **Cold Boot #2 (`#32` – `#37`)**：断电冷重启后验证 `anti_unidbg_bundle.tar`、`.nxmd` 快照、Frida C++ 插件源码、`smc_wave2.bin`、`repaired_vault.so`、`.sarif` 与 `.nxproj` 在 `ATA NXFS` 硬件磁盘上的持久化完整性 (`#32`–`#35`)、`bindiff LIVE` 指令级红绿差分 (`#36`)、宿主机真实 `GNU gdb` 远程 RSP 挂载 (`#37`)。
- **Host Verification (`#38`)**：宿主机拉取解包全部 `.tar` 产物，执行原生 `dlopen()`、Python3 验真脚本（含 `JNI` 与 `APEX` 真签名契约）、`gcc -O2 -shared` 重编译 C99 代码对拍，并构建且实机冷启动 `~6.2 MB` `nexus-mini.iso`！

</details>

---

## 🤝 贡献指南、合规声明与开源协议

- **仓库内置靶机说明与合规声明**：本仓库 `targets/` 下所有可执行文件、`.so`、`.dll` 与 `.core` 快照均为**100% 自研编写的清洁合成基准测试样本（Synthetic Benchmarks）**。`NEXUS-RE OS` 专为合法授权的二进制安全审计、恶意代码沙箱逃逸对抗研究、固件安全评估、自有 SDK 加固强度测试与逆向工程教学设计，请严格在法律法规与授权范围内使用。
- **参与贡献**：欢迎提交新架构反编译前端、自定义 `.rpl` 分析插件（存放于 [`plugin_sys/plugins/`](plugin_sys/plugins/)）或 `.til` 平台类型签名库！提交 PR 前请运行 `make -j$(nproc) all && make test && make demo` 确保零警告、内核零浮点/SSE 指令且 38 项回归全绿。
- **开源协议**：本项目基于 **[MIT License](LICENSE)** 开源发布。

<details>
<summary>📚 <b>学术与技术引用 (BibTeX Citation)</b></summary>

```bibtex
@software{nexus_re_os_2026,
  title   = {NEXUS-RE OS: A Clean-Room Bare-Metal 4-Core SMP Reverse Engineering Operating System with Ring-0 Anti-Tamper Stealth, Concolic Honeypot Solving, and Native C99 Artifact Synthesis},
  author  = {overkazaf and NEXUS-RE OS Contributors},
  year    = {2026},
  version = {10.1.0},
  url     = {https://github.com/overkazaf/nexus-re-os}
}
```

</details>
