<div align="center">

<img src="docs/images/nexus_hero_banner.svg" alt="NEXUS-RE OS Architecture Overview" width="100%" />

# NEXUS-RE OS

基于 x86_64 四核 SMP 裸机微内核的二进制逆向分析与跨架构沙箱系统  
*Freestanding C11/C++20 Bare-Metal Reverse Engineering Microkernel for QEMU*

[![Release](https://img.shields.io/badge/release-v10.1.0-2563eb?style=flat-square)](https://github.com/overkazaf/nexus-re-os/releases)
[![CI](https://img.shields.io/badge/QEMU_tests-38%2F38_passed-0d9488?style=flat-square)](https://github.com/overkazaf/nexus-re-os/actions)
[![Docs](https://img.shields.io/badge/docs-GitHub_Pages-475569?style=flat-square)](https://overkazaf.github.io/nexus-re-os/)
[![ISA](https://img.shields.io/badge/target_ISA-x86__64_%7C_PE32%2B_%7C_ARM64_%7C_RV64-0f172a?style=flat-square)](#架构设计与目录结构)
[![Kernel](https://img.shields.io/badge/kernel-freestanding_C%2B%2B20-0284c7?style=flat-square)](#架构设计与目录结构)
[![License](https://img.shields.io/badge/license-MIT-334155?style=flat-square)](LICENSE)

[在线交互工作台](https://overkazaf.github.io/nexus-re-os/) | [用户手册 (`USER_GUIDE_CN.md`)](docs/USER_GUIDE_CN.md) | [构建与运行](#构建与运行) | [样本导入导出](#外部样本导入与产物导出) | [Frida 受限场景](#反插桩场景处理frida-受限场景) | [Unidbg 受限场景](#跨架构-jni-与系统调用模拟unidbg-受限场景) | [目录结构](#架构设计与目录结构) | [插件接口](#插件开发接口与-mcp-工具集)

</div>

---

## 简介与适用范围

`NEXUS-RE OS` 是一个运行在 QEMU `x86_64` 虚拟机中的专用逆向工程微内核系统。全仓无宿主 `libc` 依赖（`-ffreestanding -nostdlib -mno-sse`），编译后的可引导光盘镜像约 `6.9 MB`，冷启动耗时约 1 秒。系统内置四架构反汇编/SSA 伪 C 反编译器、Ring-3 页表隔离沙箱、ELF64 可重定位热插件加载器（`.rpl`）以及 `ATA PIO` 持久化文件系统。

在实际逆向工作中，本系统主要针对用户态插桩（Frida）和纯用户态模拟（Unidbg）难以直接处理的样本提供补充方案：

- **针对反插桩检测（Frida 受限场景）**：用户态 Inline Hook 需要改写目标函数指令字节，容易触发 `.text` 段 CRC32 完整性校验；同时用户态无法拦截非特权 `RDTSC` 测时指令。`NEXUS-RE OS` 在 Ring-0 利用 CPU `DR0-DR3` 硬件调试寄存器执行兼容 Frida `Interceptor.attach` 语法的钩子脚本（代码段零字节修改），通过 `CR4.TSD` 虚拟化 `RDTSC` 返回固定步长，并基于 4-KiB 页表 `W^X` 权限切换捕获多轮自修改代码（SMC）。
- **针对跨架构内联系统调用与伪造分支（Unidbg 受限场景）**：部分 Android ARM64 `.so` 不经过 `libc` PLT，直接通过内联 `SVC #0` 读取 `/proc/self/{maps,status,cmdline}` 并与 JNI 包名及加载基址做交叉比对，或通过 `MRS CNTVCT_EL0` 检测指令耗时；还有部分样本在缺少校验参数时不报错，而是转向伪造分支（Decoy Branch）输出无效签名。`NEXUS-RE OS` 在 `unidbg_jni.rpl` 中集成了内联 `SVC #0` 分发、状态一致的动态虚拟 `ProcFS`、`CNTVCT_EL0` 虚拟计数器，以及基于位向量模逆的伪造分支检测工具 `jnisolve`。

| 子系统模块 | 核心机制 | 主要命令 |
| :--- | :--- | :--- |
| 硬件断点与反测时 | `DR0-DR3` 零字节 Frida 脚本执行、`CR4.TSD` `RDTSC` 虚拟化、`W^X` 页表乒乓捕获 SMC、`ELF64 ET_CORE` 进程快照加载 | `frida` · `vclock` · `smc` · `minidump` |
| ARM64 JNI 沙箱 | 236 槽 `JNIEnv` 惰性句柄、`UC-SMT` 环境约束回填、内联 `SVC #0`、一致虚拟 `ProcFS`、`CNTVCT_EL0`、`jnisolve` 门控求逆 | `jnirun` · `jnitrace` · `jnivfs` · `jnisolve` |
| 畸形 ELF 脱壳修复 | 仅凭 `PT_LOAD`/`PT_DYNAMIC` 装载无节表 `.so`，无 Hook 执行 `DT_INIT_ARRAY` 解密后重建 `Elf64_Shdr` 节头表 | `sofix status` · `sofix dump` |
| 多架构反编译与恢复 | `x86_64` / `Win64 PE32+` / `ARM64` / `RISC-V 64` 反汇编、`NXIR SSA` 优化与伪 C 生成；解析 `.eh_frame`/`.pdata` 恢复无符号函数 | `pd` · `ir` · `pdc` (`F6`) · `unwind` · `scale` |
| 约束求解与灰盒测试 | 内置 `Claripy` 64 位位向量求逆与 `SimManager` 路径探索；基于覆盖率位图的内核快照 Fuzzer；CWE 栈边界审计与 `SARIF 2.1.0` 导出 | `angr` · `symexec` · `fuzz` · `audit` · `sarif` |
| 产物导出与 MCP 控制 | 将目标函数导出为独立 C99 源码/头文件、Python3 验证脚本、POSIX `.tar` 归档包与单样本裁剪微镜像；支持双串口 MCP 控制 | `bundle pack` · `make demo` · `make artifacts` |

---

## 构建与运行

支持在浏览器直接访问 [GitHub Pages 在线工作台](https://overkazaf.github.io/nexus-re-os/#playground) 预览命令与反编译视图；本地构建与运行步骤如下（以 Ubuntu 22.04 / 24.04 为例）：

```bash
sudo apt-get update && sudo apt-get install -y \
    build-essential nasm qemu-system-x86 grub-pc-bin xorriso mtools gdb \
    mingw-w64 gcc-aarch64-linux-gnu binutils-aarch64-linux-gnu \
    binutils-riscv64-linux-gnu python3

# 编译内核、16 个 .rpl 插件、内置基准样本，生成 build/nexus-re.iso 与 build/persist.img
make -j$(nproc) all

# 桌面图形模式（1280x800 四分屏图形界面 + 终端串口同步交互）
make run

# 无头串口模式（适用于纯 SSH 服务器或容器环境）
make run-headless

# 运行 5 组端到端自动化分析与产物导出示例
make demo
```

<details>
<summary>图形界面与串口常用快捷键（F1 - F9）</summary>

| 快捷键 | 对应命令 | 说明 |
| :---: | :--- | :--- |
| `F1` | `help` | 查看内核内置命令与已加载 `.rpl` 插件命令 |
| `F2` | `bp set / del .` | 在当前光标地址切换软件断点（需规避代码自检时请改用 `watch` 或 `frida`） |
| `F3` | `view cov` | 显示或隐藏主代码区左侧覆盖率标记列 |
| `F4` | `view toggle` | 切换右中面板：栈指针透视 / 书签与覆盖率 / 内存十六进制与信息熵 |
| `F5` | `run` / `cont` | 在 Ring-3 (`CPL=3`, `W^X`) 用户态沙箱中启动或继续目标进程 |
| `F6` | `view decomp` | 切换左主面板：反汇编 (`Disasm`) / `NXIR SSA` 微码 / 结构化伪 C (`Pseudo-C`) |
| `F7` / `F8` | `step 1` / `trace 10` | 基于 `RFLAGS.TF` 单步执行 1 条指令 / 连续追踪 10 条指令并输出寄存器变化 |
| `F9` | `rstep 1` | 逆向回退 1 条指令，从环形快照恢复寄存器与内存状态 |

</details>

---

## 外部样本导入与产物导出

无需重新编译内核，可通过宿主机脚本 `targets/tools/nxartifact.py` 将外部样本打入独立镜像，并在分析结束后从 `persist.img` 提取产物：

```bash
# 1. 宿主机：将外部 .so / .dll / .elf 注入裁剪微镜像（约 6.2 MB）并挂载持久盘启动
python3 targets/tools/nxartifact.py mini-iso --target /path/to/target_lib.so -o build/case.iso
qemu-system-x86_64 -smp 4 -m 512M -cdrom build/case.iso \
    -drive file=build/persist.img,format=raw,if=ide,index=0 \
    -display none -serial stdio -serial unix:/tmp/nexus_com2.sock,server,nowait -no-reboot
```

```text
# 2. NEXUS-RE OS 终端内：凡以 disk/ 开头的路径均写入 ATA NXFS 持久化磁盘（含 CRC32 校验）
nexus:0x00000000> open samples/target_lib.so
nexus:0x04000000> sofix dump disk/clean_target_lib.so
nexus:0x04000000> bundle pack disk/target_sdk.tar
nexus:0x04000000> poweroff
```

```bash
# 3. 宿主机：将持久化磁盘中的文件与 .tar 工程包导出并解包至 build/exported_artifacts/
make artifacts
```

关于 `ELF64 ET_CORE` 进程转储的封装方法（`nxminidump.py`）以及运行态 `COM2` 插件热加载，请参见 [`docs/USER_GUIDE_CN.md`](docs/USER_GUIDE_CN.md)。

---

## 工具选型参考

| 编号 | 样本特征与分析现象 | 原因分析 | 建议方案 |
| :-: | :--- | :--- | :--- |
| 1 | 常规可调试应用，需结合 UI 操作观察高层 API 参数 | 无底层完整性自检与 `ptrace` 限制 | 使用 Frida (`frida -U -f pkg -l hook.js`) |
| 2 | 独立 Android `.so`，仅调用标准 `libc` 与常规 JNI 接口 | 无内联 `SVC`、硬件计时检测或伪造分支 | 使用 Unidbg，或用本系统 `jnirun` 免去编写 Java 桩代码 |
| 3 | 挂载 `Interceptor.attach` 后进程崩溃或计算结果异常 | 函数入口被写入跳板指令，触发 `.text` CRC32 校验 | `NEXUS-RE OS`：`frida load xx.js; frida run`（`DR0-DR3` 硬件断点） |
| 4 | 开启 Stalker 或单步追踪后超时阻塞、进入错误分支 | 相邻 `RDTSC` 或 `CNTVCT_EL0` 检测指令执行耗时差 | `NEXUS-RE OS`：x86 开启 `vclock on; vclock step 16`；ARM64 由 `jnitrace` 固定步长 |
| 5 | 运行时在同一地址多次原地覆写指令（多波 SMC） | 后一波覆写会抹除前一波明文指令，静态与事后转储均不完整 | `NEXUS-RE OS`：`smc arm; smc run; smc waves; pdc smc_wave_2` |
| 6 | 目标环境禁止 `ptrace`，但算法依赖运行期堆内存结构体 | 无法在线注入，而纯静态分析缺少动态分配的会话密钥 | `NEXUS-RE OS`：离线采集 `ET_CORE` 后执行 `minidump load` + `angr solve` |
| 7 | Unidbg 提示未处理系统调用，或 `/proc/self/maps` 校验不通过 | 绕过 `libc` 直接内联 `SVC #0` 比对包名、`cmdline` 与加载基址 | `NEXUS-RE OS`：`jnivfs status` + `jnitrace`（动态生成一致虚拟 `ProcFS`） |
| 8 | 模拟执行无报错且返回签名字符串，但服务端校验始终拒绝 | 未传入隐藏校验参数时，样本静默转向伪造签名分支 | `NEXUS-RE OS`：`jnisolve <method> "<arg>"` 检测伪造分支并求逆门控参数 |
| 9 | IDA / Ghidra 打开 `.so` 提示节头表损坏，代码段呈高熵加密态 | `e_shoff` 被抹除，且依赖 `DT_INIT_ARRAY` 构造函数在加载期自解密 | `NEXUS-RE OS`：`sofix dump disk/clean.so` 执行构造器脱壳并重建节头表 |
| 10 | 算法还原后需要不依赖 JVM 的原生 C 接口用于服务端集成 | Unidbg 运行时依赖 JVM；人工将汇编改写为 C 易产生位宽误差 | `NEXUS-RE OS`：`bundle pack disk/sdk.tar <fn>` 导出可由 `gcc` 编译的 C99 源码 |

---

## 反插桩场景处理（Frida 受限场景）

<div align="center">
<img src="docs/images/nexus_hyperion_antifrida.svg" alt="Ring-0 Anti-Frida Instrumentation Architecture" width="100%" />
</div>

终端内可直接运行 `script docs/demo_hyperion_antifrida.nx`，也可按步骤单独执行：

```text
# 1. 加载离线 Linux ELF64 ET_CORE 进程转储，水合 0x04802000 堆内存并用 angr 反解输入参数
nexus> minidump load samples/live_heap_session.core
nexus> cont                                                  # -> exit_code=1 (会话校验通过)
nexus> angr solve 0x04001051 --ret 0x054ebb8ea8102d1c        # -> 读取堆上密钥求逆得出 RDI = 0x5150cafe

# 2. 开启 CR4.TSD 虚拟时钟与 W^X 页表监控，使用 DR0 硬件断点零字节执行 Frida 脚本
nexus> open samples/anti_frida_smc_lab
nexus> vclock on ; vclock step 16 ; smc arm
nexus> frida load docs/demo_frida_zero_hook.js ; frida run
#   [GUARD-1] TEXT_CRC_OK crc=0x52748084 (0-byte modification)
#   [GUARD-2] VCLOCK_STEALTH_OK delta=16 (threshold <= 128 cycles)
#   [Frida-R0] onLeave check_auth_pin: orig=0x0 -> retval.replace(1)

# 3. 查看捕获的多波自修改代码层，并对第 2 波代码直接反编译为伪 C
nexus> smc waves ; pdc smc_wave_2 ; smc dump 2 disk/smc_wave2.bin
```

<details>
<summary>Frida GumJS 常用写法与本系统命令对照</summary>

| Frida GumJS 用法 | `NEXUS-RE OS` 等价方式 | 实现机制差异 |
| :--- | :--- | :--- |
| `frida -U -f app -l hook.js` | `frida load hook.js; frida run` | 使用 `DR0-DR3` 硬件执行断点，不改写 `.text` 字节 |
| `onEnter(args) { args[0] = ptr(1); }` | 支持 `args[0] = 0x1` 或 `context.rdi` | 自动按目标文件格式匹配 SysV (`RDI`) 或 Win64 (`RCX`) |
| `onLeave(retval) { retval.replace(1); }` | 支持 `retval.replace(1)` | 通过返回地址断点在函数返回处修改 `RAX` |
| `Stalker.follow()` | `vclock on; trace func <fn> <arg>` | 无动态二进制重编译膨胀，配合 `CR4.TSD` 规避 `RDTSC` 检测 |

宿主机也可通过离线编译器将 `.js` 钩子脚本转换为独立 `.rpl` 内核插件：
```bash
python3 targets/tools/nxfrida2rpl.py build/initrd_root/docs/demo_frida_zero_hook.js -o build/frida_zero.rpl
```

</details>

---

## 跨架构 JNI 与系统调用模拟（Unidbg 受限场景）

<div align="center">
<img src="docs/images/nexus_anti_unidbg_architecture.svg" alt="ARM64 JNI Syscall, Coherent ProcFS and Guard Solver Architecture" width="100%" />
</div>

终端内可执行 `script docs/demo_anti_unidbg.nx`，对比默认参数具体值模拟与 `jnisolve` 约束求逆的结果差异：

```text
nexus> open samples/arm64_anti_unidbg_demo.so

# 1. 查看动态合成的虚拟 ProcFS（包名、/proc/self/cmdline 与 /proc/self/maps 基址保持一致）
nexus> jnivfs status
nexus> jnivfs cat /proc/self/maps
# -> 04000000-04010000 r-xp ... /data/app/~~nx==/com.nexus.apex-1/lib/arm64/libnexus_anti_unidbg.so
# -> TracerPid:\t0 | cmdline: com.nexus.apex

# 2. 默认具体值模拟（未提供隐藏整数校验参数，默认传入 0）：
#    样本通过了 12 次内联 SVC #0、CNTVCT_EL0 计时检测与 ARM64 SMC 解密，但转向了伪造签名分支
nexus> jnirun signWithGuard "pay=999"
# -> Decoded String : "HONEYPOT-FAKE-0000DEAD"

# 3. 使用 jnisolve 追踪参数算术约束、对 32 位乘法异或门控求模逆并重跑真分支：
nexus> jnisolve signWithGuard "pay=999"
# === [JNISOLVE // ANTI-UNIDBG CONCOLIC HONEYPOT & GUARD REPORT] ===
#   Baseline Output           : "HONEYPOT-FAKE-0000DEAD" (decoy branch detected)
#   Coupled BV32 Gate         : ((w3 ^ 0x13572468) * 0x045d9f3b) == 0x8b803610 (mod 2^32)
#   Solved Guard Witness      : auth_factor = 0x41504558 ("APEX")
#   Unlocked True Signature   : "NXAPEX-REAL-9C576F0BFE295662"
#   Handled Runtime Events    : Raw SVC #0=12, Consistent ProcFS=3, CNTVCT_EL0=2, ARM64-SMC=3

nexus> bundle pack disk/anti_unidbg_bundle.tar
```

<details>
<summary>Unidbg 常见补环境流程与本系统命令对照</summary>

| Unidbg Java 工作流 | `NEXUS-RE OS` 对应操作 | 说明 |
| :--- | :--- | :--- |
| `AndroidEmulatorBuilder` + `vm.loadLibrary()` | `open samples/xxx.so` + `jnirun` | 无需编写 Java 驱动类，自动执行 `DT_INIT_ARRAY` 与 `JNI_OnLoad` |
| 继承 `AbstractJni` 补齐系统属性与方法桩 | 236 槽 `JNIEnv*` 惰性句柄 + `UC-SMT` | 在分支比较处自动记录约束并回填字符串与整型属性 |
| 实现 `SyscallHandler` 与 `IOResolver` | `jnivfs status`（默认启用） | 内置常见 AArch64 Linux 系统调用与三方一致 `/proc/self/*` |
| 人工核对汇编排查是否落入伪造签名分支 | `jnisolve <method> "<payload>"` | 自动比对默认入参与门控求逆入参的输出差异 |
| 封装 JVM 服务提供外部调用 | `bundle pack` 后使用 `gcc -O2 -shared` | 导出无 JVM 依赖的标准 C99 代码、头文件与 Python3 校验脚本 |

</details>

---

## 批处理流水线与 C99 代码导出 (`make demo`)

<div align="center">
<img src="docs/images/nexus_ai_artifact_pipeline.svg" alt="Automated Analysis and Artifact Export Pipeline" width="100%" />
</div>

执行 `make demo` 时，宿主机脚本 [`targets/tools/ai_re_agent.py`](targets/tools/ai_re_agent.py) 通过 `COM1` 命令串口与 `COM2` 插件热加载串口驱动 QEMU 实例，按顺序完成 5 组基准样本的分析、产物导出与宿主机本地编译验证：

| 序号 | 基准样本 | 执行流程 | 宿主机验证结果 (`build/demo_deliverables/`) |
| :-: | :--- | :--- | :--- |
| 01 | `corrupted_packed_demo.so` | `sofix` 脱壳重建 13 项节表 -> `COM2` 在线编译注入 `.rpl` 插件 -> `trace` + `angr` 求逆 `0x1337c0de` | 宿主机 `dlopen(repaired_vault.so)`、`vault_repro.py` 与 `gcc` 重编译 C99 结果均为 `0x1df8cfc551541af9` |
| 02 | `arm64_jni_sign_demo.so` | `jnitrace` 捕获 `RegisterNatives` 隐藏入口，`UC-SMT` 自动回填 3 项 Android 环境属性 | 输出 `"NXSIGN-A64-5EAB6F17592C0E6C"`，宿主机运行 `jni_sign_repro.py` 校验通过 |
| 03 | `win64_crypto_sdk.dll` | 解析 PE 导出表与 `UTF-16LE` 字符串 -> MS-x64 `RCX` 调用约定追踪与 `angr` 求逆 `0xcafebabe` | 将导出的 C99 代码在 Linux 宿主机用 `gcc -shared` 编译为 `.so`，`dlopen()` 返回 `0xaabe4d5519f72229` |
| 04 | `live_heap_session.core` + `anti_frida_smc_lab` | `ET_CORE` 堆水合求逆 `0x5150cafe` -> `vclock` (`Δ=16`) + `DR0` 零字节 Frida 钩子 + 双波 SMC 脱壳反编译 | `.text` `CRC32=0x52748084` 未被修改，导出 `smc_wave2.bin` 与离线编译的 `.rpl` 插件 |
| 05 | `arm64_anti_unidbg_demo.so` | 处理 12 次内联 `SVC #0`、`CNTVCT_EL0` 与 ARM64 SMC -> 识别 `"HONEYPOT-FAKE-0000DEAD"` -> `jnisolve` 求逆 | 求得校验参数 `0x41504558 ("APEX")`，输出 `"NXAPEX-REAL-9C576F0BFE295662"` 并打包 `anti_unidbg_bundle.tar` |

---

## 架构设计与目录结构

内核与核心分析模块运行在低 `320 MiB` 地址空间内：包含 `128 MiB` Ring-3 `W^X` 用户态沙箱（`0x04000000..0x0C000000`）、`128 MiB` 并发符号索引与脱壳分配区（`0x0C000000..0x14000000`）以及 `16 MiB` ELF64 `R_X86_64_PC32` 零跳板插件区（`0x03000000..0x04000000`）。

```text
nexus-re-os/
├── kernel/                     # 64 位 4 核 SMP 裸机微内核（无 libc、无浮点/SSE 指令）
│   ├── arch/                   # Multiboot2 引导、GDT/IDT、APIC 多核启动、DR0-DR3、4-KiB Ring-3 W^X 页表
│   ├── core/                   # 物理页与堆内存管理、klibc、TarFS、CPL=3 用户态执行沙箱
│   ├── debug/                  # CR4.TSD 虚拟时钟与 W^X SMC 脱壳、32 帧逆向单步 TTD、快照 Fuzzer、GDB RSP
│   └── drivers/                # 双 16550A 串口 (COM1 终端 + COM2 插件/GDB)、1280x800 BGA 帧缓冲、ATA PIO 磁盘
├── re_core/                    # 二进制装载、中间表示提升与求解模块
│   ├── elf_analyzer.cpp        # 标准 ELF64 与无节表 Phdr-only 容错装载器
│   ├── pe_loader.cpp           # Windows x64 PE32+ (.exe/.dll) 装载、基址重定位与 IAT 合成
│   ├── so_rebuilder.cpp        # SoFixer：无 Hook 执行 DT_INIT_ARRAY 并从 PT_DYNAMIC 重建 Elf64_Shdr
│   ├── ssa_ir.cpp / decompiler.cpp # 四架构 NXIR SSA 中间表示优化与结构化伪 C 反编译
│   ├── angr_engine.cpp         # 跨架构 SimManager 路径状态机与 Claripy 64 位位向量模逆求解
│   ├── frida_dsl.cpp           # Frida Interceptor.attach 子集解析与 DR0-DR3 硬件断点绑定
│   ├── minidump_loader.cpp     # Linux ELF64 ET_CORE 与 NXMD v1 进程内存快照加载器
│   ├── artifact_bundler.cpp    # 导出标准 C99 源码、头文件、Python3 验证脚本与 POSIX .tar 归档
│   └── unwind_plt.cpp / scale_index.cpp / vuln_audit.cpp / cpp_rtti_vtable.cpp / bindiff.cpp
├── plugin_sys/                 # 内核态 ELF64 ET_REL 重定位链接器与 16 个内置 .rpl 插件
│   └── plugins/                # unidbg_jni.cpp, deflat_mba.cpp, symexec_smt.cpp, enterprise_loader.cpp 等
├── sdk/nexus_plugin.h          # 单头文件 C++20 插件开发接口
├── ui/                         # 1280x800 四分屏图形界面 (workbench_hud.cpp) 与交互式 Shell (shell.cpp)
├── targets/                    # 16 个自研跨架构合成测试样本与宿主机辅助脚本 (targets/tools/)
├── tests/run_regression.py     # 双次冷重启 QEMU 4 核 SMP + 宿主机编译对拍 38 项回归测试
└── docs/                       # GitHub Pages 静态站点、矢量架构图与 USER_GUIDE_CN.md
```

| `SoFixer` 节表重建 · `[F6]` 伪 C · `Trace` · `angr` 求解 | 覆盖率快照 Fuzzer & C++ RTTI / OLLVM 状态机分析 |
| :---: | :---: |
| ![Enterprise SoFixer, Trace & angr](docs/screenshots/nexus_v8_hud_enterprise_scale.png) | ![Greybox Snapshot Fuzzer & C++ RTTI OLLVM](docs/screenshots/nexus_v7_hud_fuzzer_rtti_ollvm.png) |
| **`NXIR SSA` 微码与位向量 SMT 求解** | **CWE 栈边界审计与 `SARIF v2.1.0` 报告导出** |
| ![NXIR SSA Microcode & Symbolic Execution SMT](docs/screenshots/nexus_v6_hud_ssa_symexec_smt.png) | ![CWE Vulnerability Audit & OASIS SARIF v2.1.0](docs/screenshots/nexus_v6_hud_cwe_audit_sarif.png) |

<details>
<summary>展开查看系统内存布局与编译分析流水线矢量图</summary>

![320MB 线性地址空间与六层系统架构](docs/images/nexus_architecture_blueprint.svg)

![SoFixer 脱壳重建与免补环境 JNI 流水线](docs/images/nexus_sofix_unidbg_pipeline.svg)

![无符号大型二进制索引扩容架构](docs/images/nexus_enterprise_scaling.svg)

![NXIR SSA、SMT、Fuzzer 与 SARIF 分析流水线](docs/images/nexus_commercial_pipeline.svg)

</details>

---

## 插件开发接口与 MCP 工具集

包含 `sdk/nexus_plugin.h` 即可编写运行在内核态的 `.rpl` 模块，在不重启虚拟机的情况下通过 `COM2` 动态加载：

```cpp
#include <nexus_plugin.h>

static const nexus_api_t *g_api = nullptr;

static int cmd_inspect_hdr(int argc, char **argv) {
    (void)argc; (void)argv;
    if (!g_api || !g_api->has_target()) return 1;
    uint64_t base = g_api->target_base(), qword = 0;
    if (g_api->read_mem(base, &qword, sizeof(qword))) {
        g_api->add_bookmark(base, "HDR_CHECKED");
        g_api->printf("[inspect_hdr] %s @ 0x%llx -> 0x%016llx\n",
                      g_api->target_name(), (unsigned long long)base, (unsigned long long)qword);
    }
    return 0;
}

static int on_load(int id, const nexus_api_t *api) {
    g_api = api;
    return api->register_cmd(id, "hdr", "hdr", "Read target image header qword", cmd_inspect_hdr) ? 0 : -1;
}
static void on_unload(int id) { (void)id; }

NEXUS_DECLARE_PLUGIN("inspect_hdr", "1.0.0", "Author", "COM2 hot-loadable plugin example", on_load, on_unload);
```

```bash
# 编译为无标准库依赖的 ELF64 ET_REL (.rpl)，并在 OS 执行 `plug hotload` 后从宿主机推入：
make plugin FILE=inspect_hdr.cpp
python3 targets/tools/hotload_plugin.py build/ext_plugins/inspect_hdr.rpl --sock /tmp/nexus_com2.sock

# 导出 12 项 MCP / Function-Calling JSON Schema 供外部自动化脚本或 LLM 客户端调用：
python3 targets/tools/ai_re_agent.py --dump-tools
```

---

## 平台能力对比与回归测试

<div align="center">
<img src="docs/images/nexus_competitor_matrix.svg" alt="Platform Feature Comparison" width="100%" />
</div>

| 对比项 | NEXUS-RE OS | IDA Pro + Hex-Rays | Ghidra | Frida | Unidbg |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 代码自检与硬件测时处理 | `DR0-DR3` 零字节断点 + `CR4.TSD` `RDTSC` / `CNTVCT_EL0` 固定步长 | 以静态分析为主，动态依赖外部调试器 | 无动态反测时沙箱 | Inline Hook 修改代码段；用户态无法拦截 `RDTSC` | 无 `CNTVCT_EL0` 虚拟时钟与 x86 内核态支持 |
| 内联 `SVC #0` 与 `/proc` 一致性 | 内置 ARM64 `SVC #0` 分发与包名/基址一致的合成 `ProcFS` | 无跨架构系统调用模拟 | 无跨架构系统调用模拟 | 依赖真机内核，易在 `maps` 与线程列表中留下特征 | 需手工实现 `SyscallHandler` 与 `IOResolver` |
| 伪造签名分支检测 | `jnisolve` 自动比对默认路径并对耦合算术门控求模逆 | 需结合伪代码人工推导逆运算 | 需自行编写脚本接入外部求解器 | 仅观测当前已触发的执行路径 | 默认具体值模拟不会报错，易拿到伪造结果 |
| 多波 SMC 与无节表 `.so` | 4-KiB `W^X` 页表切换逐波归档 + `SoFixer` 重建 `Elf64_Shdr` | 节表抹除时需先借助外部工具修复 | 无动态内存脱壳与节表重建 | 事后内存转储无法保留已被覆写的前序代码层 | 不含 ELF 节表修复与 x86/PE32+ 装载 |
| 算法产物形态 | 导出独立 C99 `.c`/`.h`、Python3 脚本与单样本微镜像 | 导出伪 C 文本，不可直接编译 | 导出伪 C 文本，不可直接编译 | JS 脚本，运行时依赖目标进程 | 依赖 JVM 运行时 |

运行全套双冷重启 QEMU + 宿主机编译对拍回归测试（共 38 项）：

```bash
make test
```

<details>
<summary>查看 38 项自动化回归测试覆盖范围</summary>

- **第一次冷启动 (`#01` – `#31`)**：4 核 APIC SMP 并行扫描 (`#01`)、Ring-3 `CPL=3` `W^X` 页权限隔离 (`#02`–`#03`)、Win64 `PE32+` 与 ARM64/RISC-V64 反编译及虚拟执行 (`#04`–`#06`)、32 帧逆向单步 `rstep` 与硬件观察点 (`#07`)、`.nxproj` 工程持久化 (`#08`)、覆盖率差分与调用图导出 (`#09`–`#11`)、`NXIR SSA` 优化 + `.til` 类型库 + 位向量 SMT 求解 (`#12`–`#14`)、`CWE-121`/`190` 审计与 `SARIF v2.1.0` (`#15`)、C++ RTTI 虚表恢复 + OLLVM 反平坦化 + MBA 等价验证 (`#16`–`#17`)、覆盖率引导快照 Fuzzer (`#18`)、增量注释同步 (`#19`)、`1,067` 个无符号函数 `.eh_frame` 恢复与 `65K` 哈希索引 (`#20`–`#22`)、`SoFixer` 脱壳重建 (`#23`)、236 槽免补环境 ARM64 JNI (`#24`)、跨架构 `Trace` 与 `angr` `Claripy` 64 位求逆 (`#25`–`#26`)、`bundle pack` 产物打包 (`#27`)、`ET_CORE`/`NXMD` 堆快照桥接 (`#28`)、`DR0-DR3` 零字节 Frida 钩子 (`#29`)、`CR4.TSD` 虚拟时钟与 `W^X` 多波 SMC 脱壳 (`#30`)、反 Unidbg 四维模拟与 `jnisolve` 伪造分支求逆 (`#31`)。
- **第二次冷启动 (`#32` – `#37`)**：断电重启后校验 `anti_unidbg_bundle.tar`、`.nxmd` 快照、Frida C++ 插件源码、`smc_wave2.bin`、`repaired_vault.so`、`.sarif` 与 `.nxproj` 在 `ATA NXFS` 磁盘上的完整性 (`#32`–`#35`)、`bindiff LIVE` 指令差分 (`#36`)、宿主机 `GNU gdb` 远程 RSP 调试挂载 (`#37`)。
- **宿主机验证 (`#38`)**：解包导出的 `.tar` 归档，执行宿主机原生 `dlopen()`、Python3 校验脚本、`gcc -O2 -shared` 重编译 C99 代码对拍，并构建及冷启动裁剪版 `nexus-mini.iso`。

</details>

---

## 声明与开源许可

- **测试样本与合规说明**：仓库 `targets/` 目录下的全部可执行文件、`.so`、`.dll` 及 `.core` 快照均为项目自研编写的合成基准测试代码（Synthetic Benchmarks），不包含任何第三方商业软件代码。本项目仅面向合法授权的二进制安全审计、沙箱对抗研究、固件评估与逆向工程教学。
- **贡献代码**：提交 Pull Request 前请运行 `make -j$(nproc) all && make test && make demo`，确保编译零警告、内核 ELF 不含浮点/SSE 指令且 38 项回归测试全部通过。
- **开源许可**：[MIT License](LICENSE)。
