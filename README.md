<div align="center">

<img src="docs/images/nexus_hero_banner.svg" alt="NEXUS-RE OS Architecture Overview" width="100%" />

# NEXUS-RE OS

基于 x86_64 四核 SMP 裸机微内核的二进制逆向分析与跨架构沙箱系统  
*Freestanding C11/C++20 Bare-Metal Reverse Engineering Microkernel for QEMU*

[![Release](https://img.shields.io/badge/release-v11.0.0-2563eb?style=flat-square)](https://github.com/overkazaf/nexus-re-os/releases)
[![CI](https://img.shields.io/badge/QEMU_tests-42%2F42_passed-0d9488?style=flat-square)](https://github.com/overkazaf/nexus-re-os/actions)
[![Docs](https://img.shields.io/badge/docs-GitHub_Pages-475569?style=flat-square)](https://overkazaf.github.io/nexus-re-os/)
[![ISA](https://img.shields.io/badge/target_ISA-x86__64_%7C_PE32%2B_%7C_ARM64_%7C_RV64-0f172a?style=flat-square)](#架构设计与目录结构)
[![Kernel](https://img.shields.io/badge/kernel-freestanding_C%2B%2B20-0284c7?style=flat-square)](#架构设计与目录结构)
[![License](https://img.shields.io/badge/license-MIT-334155?style=flat-square)](LICENSE)

[在线交互工作台](https://overkazaf.github.io/nexus-re-os/) | [用户手册 (`USER_GUIDE_CN.md`)](docs/USER_GUIDE_CN.md) | [构建与运行](#构建与运行) | [宿主机 `nxre` 与样本导入](#宿主机-nxre-工具与样本导入导出) | [Frida 受限场景](#反插桩场景处理frida-受限场景) | [Unidbg 受限场景](#跨架构-jni-与系统调用模拟unidbg-受限场景) | [目录结构](#架构设计与目录结构) | [插件接口](#插件开发接口与-mcp-工具集)

</div>

---

## 这是什么

`NEXUS-RE OS` 是一个运行在 QEMU 中的轻量级逆向工程专用系统（镜像 `7.1 MB`，约 1 秒启动）。  
它主要解决日常逆向中最耗时的三件事：**Frida 一挂就崩、Unidbg 补环境繁琐、反编译伪代码没法直接编译复用**。

### 核心功能

- **把函数直接提取成可编译的 C 代码**：IDA / Ghidra 的伪代码通常编不过。本系统支持把带循环、查表（如 S-Box）和 SSE2 向量指令的二进制函数直接导出为标准 C99 代码，并自动用 **1,000 组随机输入对比原程序**，验证结果完全一致才输出。
- **不改代码字节的无痕 Hook**：针对会自检代码段 CRC 或测算执行耗时的样本，从内核层直接拦截（最多同时监控 64 个函数，目标代码零字节改动），并能逐层抓出运行期自修改（SMC）的代码。
- **Android `.so` 免补环境与假签名识别**：直接运行 ARM64 JNI 动态库，自动补齐系统属性与一致的虚拟 `/proc` 文件；若样本在缺少隐藏参数时偷偷返回“假签名”，`jnisolve` 可自动反推正确参数拿到真结果。
- **损坏 / 无节表 `.so` 自动脱壳修复**：针对抹掉节头表、IDA 打不开的加壳 `.so`，跑完初始化解密函数后自动修复为标准可加载 `.so`。
- **宿主机一条命令即用**：不用手动打包镜像或进虚拟机，直接在宿主机执行 `./nxre inspect`、`./nxre slice`、`./nxre solve` 就能传入本地 `.so` / `.dll` / `.elf` 并拿回结果。

| 你想做的事 | 用哪条命令 | 底层原理（简述） |
| :--- | :--- | :--- |
| 提取函数为可编译 C99 并做千次验算 | `./nxre slice <文件> <函数> --verify 1000` | 多基本块 CFG 切片 + Ring-3 原生执行差分对拍 |
| 反推函数输入参数 / 导出 Z3 约束 | `./nxre solve <文件> <函数> --ret <目标值>` | 内置 64 位位向量求解器 + 标准 `SMT-LIB2` 导出 |
| 多函数无痕监控（规避代码自检与测时） | `./nxre hook <文件> <函数1,函数2...>` / `vclock` | 64 槽页表执行拦截 + `DR0-DR3` 断点 + 虚拟时钟 |
| Android ARM64 JNI 模拟与假分支排查 | `jnirun` · `jnitrace` · `jnisolve` | 236 槽惰性 `JNIEnv` + 内联 `SVC #0` + 虚拟 `ProcFS` |
| 修复无节表 `.so` / 查看四架构伪 C | `sofix dump` · `pdc` (`F6`) · `unwind` | 构造器脱壳重建节头表 + x86_64/Win64/ARM64/RV64 反编译 |
| 自动跑测试找漏洞或状态机输入 | `fuzz` · `deflat` · `audit` · `cowsnap` | 内核态覆盖率快照 Fuzzer + OLLVM 反平坦化 + 增量快照 |

---

## 构建与运行

支持在浏览器直接访问 [GitHub Pages 在线工作台](https://overkazaf.github.io/nexus-re-os/#playground) 预览命令与代码切片视图；本地构建与运行步骤如下（以 Ubuntu 22.04 / 24.04 为例）：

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

# 运行 6 组端到端自动化分析、C99 切片 1000 向量对拍与产物导出示例
make demo
```

<details>
<summary>图形界面与串口常用快捷键（F1 - F9）</summary>

| 快捷键 | 对应命令 | 说明 |
| :---: | :--- | :--- |
| `F1` | `help` | 查看内核内置命令与已加载 `.rpl` 插件命令 |
| `F2` | `bp set / del .` | 在当前光标地址切换软件断点（需规避代码自检时请改用 `pghook`、`watch` 或 `frida`） |
| `F3` | `view cov` | 显示或隐藏主代码区左侧覆盖率标记列 |
| `F4` | `view toggle` | 切换右中面板：栈指针透视 / 书签与覆盖率 / 内存十六进制与信息熵 |
| `F5` | `run` / `cont` | 在 Ring-3 (`CPL=3`, `W^X`, `FXSAVE64`, `FS_BASE` TLS) 用户态沙箱中启动或继续目标进程 |
| `F6` | `view decomp` | 切换左主面板：反汇编 (`Disasm`) / `NXIR SSA` 微码 / 结构化伪 C (`Pseudo-C`) |
| `F7` / `F8` | `step 1` / `trace 10` | 基于 `RFLAGS.TF` 单步执行 1 条指令 / 连续追踪 10 条指令并输出寄存器变化 |
| `F9` | `rstep 1` | 逆向回退 1 条指令，从环形快照恢复寄存器与内存状态（32 MiB 范围快照可使用 `cowsnap`） |

</details>

---

## 宿主机 `nxre` 工具与样本导入导出

针对本地任意路径下的 `.so`、`.dll` 或 `.elf` 文件，可直接使用宿主机统一命令行入口 `./nxre`：后台通过 `COM2` `NXIO` 串口分块协议将二进制流式推入内存 `TarFS` 并拉回结果，无需重建 ISO 或挂载持久化磁盘：

```bash
# 1. 快速检视任意宿主机二进制文件（自动识别 ELF64 / PE32+ / ARM64，输出节表、导出表与函数列表）
./nxre inspect /path/to/target_lib.so

# 2. 将包含循环、.rodata S-Box 与 SSE2 指令的目标函数切片为独立 C99 源码，
#    由宿主机 gcc -O2 编译为 lib<func>_sliced.so 并与 Ring-3 硬件执行结果做 1,000 组随机向量对拍验证
./nxre slice build/initrd_root/samples/wild_simd_tls_cipher.so wild_seal_simd -o build/sliced_out --verify 1000

# 3. 对目标函数求逆输入参数并导出标准 QF_BV SMT-LIB2 约束脚本（无节表加壳 .so 自动触发 sofix 脱壳；ARM64 JNI 支持 --arg）
./nxre solve build/initrd_root/samples/corrupted_packed_demo.so compute_vault_token --ret 0x1df8cfc551541af9 -o build/smt_out
./nxre solve build/initrd_root/samples/arm64_anti_unidbg_demo.so signWithGuard --arg "pay=999"

# 4. 对多个导出函数同时挂载零字节页表钩子（突破 4 个 DR0-DR3 寄存器上限，验证 .text modified_bytes=0）
./nxre hook build/initrd_root/samples/wild_simd_tls_cipher.so wild_sbox_stream,wild_seal_simd,wild_verify_token,wild_stage_0,wild_stage_1
```

需要制作单样本可引导归档镜像或通过 `ATA NXFS` 持久化磁盘批量导出 `.tar` 工程包时，仍可使用 `nxartifact.py` 与 `make artifacts`：

```bash
python3 targets/tools/nxartifact.py mini-iso --target /path/to/target_lib.so -o build/case.iso
make artifacts
```

关于 `ELF64 ET_CORE` 进程转储的封装方法（`nxminidump.py`）以及运行态 `COM2` 插件热加载，请参见 [`docs/USER_GUIDE_CN.md`](docs/USER_GUIDE_CN.md)。

---

## 工具选型参考

| 编号 | 样本特征与分析现象 | 原因分析 | 建议方案 |
| :-: | :--- | :--- | :--- |
| 1 | 常规可调试应用，需结合 UI 操作观察高层 API 参数 | 无底层完整性自检与 `ptrace` 限制 | 使用 Frida (`frida -U -f pkg -l hook.js`) |
| 2 | 独立 Android `.so`，仅调用标准 `libc` 与常规 JNI 接口 | 无内联 `SVC`、硬件计时检测或伪造分支 | 使用 Unidbg，或用本系统 `jnirun` 免去编写 Java 桩代码 |
| 3 | 挂载 `Interceptor.attach` 后崩溃，或需同时监控 >4 个函数且保持 `.text` 零修改 | Inline Hook 触发 `.text` CRC32 自检；x86 硬件断点仅 4 个槽位 | `NEXUS-RE OS`：`frida run`（<=4 点 `DR0-DR3`）或 `pghook add`（最多 64 点零字节页表陷阱） |
| 4 | 开启 Stalker 或单步追踪后超时阻塞、进入错误分支 | 相邻 `RDTSC` 或 `CNTVCT_EL0` 检测指令执行耗时差 | `NEXUS-RE OS`：x86 开启 `vclock on; vclock step 16`；ARM64 由 `jnitrace` 固定步长 |
| 5 | 运行时在同一地址多次原地覆写指令（多波 SMC） | 后一波覆写会抹除前一波明文指令，静态与事后转储均不完整 | `NEXUS-RE OS`：`smc arm; smc run; smc waves; pdc smc_wave_2` |
| 6 | 目标环境禁止 `ptrace`，但算法依赖运行期堆内存结构体 | 无法在线注入，而纯静态分析缺少动态分配的会话密钥 | `NEXUS-RE OS`：离线采集 `ET_CORE` 后执行 `minidump load` + `angr solve` |
| 7 | Unidbg 提示未处理系统调用，或 `/proc/self/maps` 校验不通过 | 绕过 `libc` 直接内联 `SVC #0` 比对包名、`cmdline` 与加载基址 | `NEXUS-RE OS`：`jnivfs status` + `jnitrace`（动态生成一致虚拟 `ProcFS`） |
| 8 | 模拟执行无报错且返回签名字符串，但服务端校验始终拒绝 | 未传入隐藏校验参数时，样本静默转向伪造签名分支 | `NEXUS-RE OS`：`jnisolve <method> "<arg>"` 检测伪造分支并求逆门控参数 |
| 9 | IDA / Ghidra 打开 `.so` 提示节头表损坏，代码段呈高熵加密态 | `e_shoff` 被抹除，且依赖 `DT_INIT_ARRAY` 构造函数在加载期自解密 | `NEXUS-RE OS`：`sofix dump disk/clean.so` 执行构造器脱壳并重建节头表 |
| 10 | 需要将含循环、S-Box 查表与 SSE2 指令的 `-O2` 函数独立编译为原生 C 库 | 反编译器伪 C 无法直接通过编译，手工改写易产生标志位或向量位宽误差 | `NEXUS-RE OS`：`./nxre slice <bin> <fn> --verify 1000` 提取 C99 并完成千组硬件对拍 |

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

执行 `make demo` 时，宿主机脚本 [`targets/tools/ai_re_agent.py`](targets/tools/ai_re_agent.py) 通过 `COM1` 命令串口与 `COM2` 插件热加载串口驱动 QEMU 实例，按顺序完成 6 组基准样本的分析、产物导出与宿主机本地编译对拍验证：

| 序号 | 基准样本 | 执行流程 | 宿主机验证结果 (`build/demo_deliverables/`) |
| :-: | :--- | :--- | :--- |
| 01 | `corrupted_packed_demo.so` | `sofix` 脱壳重建 13 项节表 -> `COM2` 在线编译注入 `.rpl` 插件 -> `trace` + `angr` 求逆 `0x1337c0de` | 宿主机 `dlopen(repaired_vault.so)`、`vault_repro.py` 与 `gcc` 重编译 C99 结果均为 `0x1df8cfc551541af9` |
| 02 | `arm64_jni_sign_demo.so` | `jnitrace` 捕获 `RegisterNatives` 隐藏入口，`UC-SMT` 自动回填 3 项 Android 环境属性 | 输出 `"NXSIGN-A64-5EAB6F17592C0E6C"`，宿主机运行 `jni_sign_repro.py` 校验通过 |
| 03 | `win64_crypto_sdk.dll` | 解析 PE 导出表与 `UTF-16LE` 字符串 -> MS-x64 `RCX` 调用约定追踪与 `angr` 求逆 `0xcafebabe` | 将导出的 C99 代码在 Linux 宿主机用 `gcc -shared` 编译为 `.so`，`dlopen()` 返回 `0xaabe4d5519f72229` |
| 04 | `live_heap_session.core` + `anti_frida_smc_lab` | `ET_CORE` 堆水合求逆 `0x5150cafe` -> `vclock` (`Δ=16`) + `DR0` 零字节 Frida 钩子 + 双波 SMC 脱壳反编译 | `.text` `CRC32=0x52748084` 未被修改，导出 `smc_wave2.bin` 与离线编译的 `.rpl` 插件 |
| 05 | `arm64_anti_unidbg_demo.so` | 处理 12 次内联 `SVC #0`、`CNTVCT_EL0` 与 ARM64 SMC -> 识别 `"HONEYPOT-FAKE-0000DEAD"` -> `jnisolve` 求逆 | 求得校验参数 `0x41504558 ("APEX")`，输出 `"NXAPEX-REAL-9C576F0BFE295662"` 并打包 `anti_unidbg_bundle.tar` |
| 06 | `wild_simd_tls_cipher.so` | 原生执行 `-O2 -fstack-protector-strong -msse2` 产物 -> 9 槽零字节 `pghook` -> `slice` 提取含 S-Box 与 22 条 SSE2 指令的 C99 | 宿主机 `gcc -O2 -shared` 编译 `libwild_seal_simd_sliced.so`，`1000/1000` 随机向量对拍一致（`0x98cb7db1c80c765c`） |

---

## 架构设计与目录结构

内核与核心分析模块运行在低 `320 MiB` 地址空间内：包含 `128 MiB` Ring-3 `W^X` 用户态沙箱（`0x04000000..0x0C000000`，含 `FXSAVE64` 上下文与 `0x05F02000` Linux TLS TCB 页）、`128 MiB` 并发符号索引与快照/切片分配区（`0x0C000000..0x14000000`）以及 `16 MiB` ELF64 `R_X86_64_PC32` 零跳板插件区（`0x03000000..0x04000000`）。

```text
nexus-re-os/
├── nxre                        # 宿主机统一 CLI 入口（COM2 NXIO 免重打包推送、C99 切片千组对拍、SMT2 求解）
├── kernel/                     # 64 位 4 核 SMP 裸机微内核（无 libc、内核态零 XMM 指令）
│   ├── arch/                   # Multiboot2 引导、FPU/SSE FXSAVE64、GDT/IDT、APIC 多核、DR0-DR3、4-KiB W^X 页表
│   ├── core/                   # 物理页与堆内存管理、klibc、扩容 TarFS、支持 SIMD 与 FS_BASE TLS 的 CPL=3 沙箱
│   ├── debug/                  # COM2 NXIO 流总线、64 槽位零字节 pghook、4-KiB 脏页 cowsnap、QF_BV smt2、VClock/SMC、Fuzzer
│   └── drivers/                # 双 16550A 串口 (COM1 终端 + COM2 NXIO/插件/GDB)、1280x800 BGA 帧缓冲、ATA PIO 磁盘
├── re_core/                    # 二进制装载、中间表示提升、函数切片与求解模块
│   ├── func_slicer.cpp         # 多基本块循环 + .rodata 常量表 + SSE2 向量 C99 切片器与 1,000 向量差分验证器
│   ├── disasm_x86_64.cpp       # x86_64 / SSE2 / FS:GS 段前缀表驱动反汇编器
│   ├── elf_analyzer.cpp / pe_loader.cpp / so_rebuilder.cpp  # ELF64、无节表 Phdr-only、Win64 PE32+ 与 SoFixer 重建
│   ├── ssa_ir.cpp / decompiler.cpp # 四架构 NXIR SSA 中间表示优化与结构化伪 C 反编译
│   ├── angr_engine.cpp         # 跨架构 SimManager 路径状态机与 Claripy 64 位位向量模逆求解
│   ├── frida_dsl.cpp / minidump_loader.cpp / artifact_bundler.cpp
│   └── unwind_plt.cpp / scale_index.cpp / vuln_audit.cpp / cpp_rtti_vtable.cpp / bindiff.cpp
├── plugin_sys/                 # 内核态 ELF64 ET_REL 重定位链接器与 16 个内置 .rpl 插件
│   └── plugins/                # unidbg_jni.cpp, deflat_mba.cpp, symexec_smt.cpp, enterprise_loader.cpp 等
├── sdk/nexus_plugin.h          # 单头文件 C++20 插件开发接口
├── ui/                         # 1280x800 四分屏图形界面 (workbench_hud.cpp) 与交互式 Shell (shell.cpp)
├── targets/                    # 17 个自研跨架构合成测试样本（含标准 -O2 SSE2/TLS .so）与宿主机工具集 (targets/tools/)
├── tests/run_regression.py     # 双次冷重启 QEMU 4 核 SMP + 免重打包 nxre + 宿主机编译对拍 42 项回归测试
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

# 导出 14 项 MCP / Function-Calling JSON Schema 供外部自动化脚本或 LLM 客户端调用：
python3 targets/tools/ai_re_agent.py --dump-tools
```

---

## 平台能力对比与回归测试

<div align="center">
<img src="docs/images/nexus_competitor_matrix.svg" alt="Platform Feature Comparison" width="100%" />
</div>

| 对比项 | NEXUS-RE OS | IDA Pro + Hex-Rays | Ghidra | Frida | Unidbg |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 代码自检与多点零字节插桩 | 64 槽 `pghook` 页表陷阱 + `DR0-DR3` 断点 + `CR4.TSD` / `CNTVCT_EL0` 固定步长 | 以静态分析为主，动态依赖外部调试器 | 无动态反测时沙箱 | Inline Hook 修改代码段；用户态无法拦截 `RDTSC` | 无 `CNTVCT_EL0` 虚拟时钟与 x86 内核态支持 |
| 内联 `SVC #0` 与 `/proc` 一致性 | 内置 ARM64 `SVC #0` 分发与包名/基址一致的合成 `ProcFS` | 无跨架构系统调用模拟 | 无跨架构系统调用模拟 | 依赖真机内核，易在 `maps` 与线程列表中留下特征 | 需手工实现 `SyscallHandler` 与 `IOResolver` |
| 伪造签名分支与标准 SMT 协作 | `jnisolve` 自动检测伪造分支并求模逆；`smt2` 导出标准 `QF_BV` 脚本 | 需结合伪代码人工推导逆运算 | 需自行编写脚本接入外部求解器 | 仅观测当前已触发的执行路径 | 默认具体值模拟不会报错，易拿到伪造结果 |
| 多波 SMC、无节表 `.so` 与增量快照 | 4-KiB `W^X` 逐波脱壳 + `SoFixer` 节表重建 + 32 MiB 脏页 `cowsnap` | 节表抹除时需先借助外部工具修复 | 无动态内存脱壳与节表重建 | 事后内存转储无法保留已被覆写的前序代码层 | 不含 ELF 节表修复与 x86/PE32+ 装载 |
| 函数提取与可编译验证形态 | `./nxre slice` 提取多块循环/S-Box/SSE2 为 C99 并做 1,000 向量硬件对拍 | 导出伪 C 文本，不可直接通过编译 | 导出伪 C 文本，不可直接通过编译 | JS 脚本，运行时依赖目标进程 | 依赖 JVM 运行时 |

运行全套双冷重启 QEMU + 免重打包 `nxre` + 宿主机编译对拍回归测试（共 42 项）：

```bash
make test
```

<details>
<summary>查看 42 项自动化回归测试覆盖范围</summary>

- **第一次冷启动 (`#01` – `#31`)**：4 核 APIC SMP 并行扫描 (`#01`)、Ring-3 `CPL=3` `W^X` 页权限隔离 (`#02`–`#03`)、Win64 `PE32+` 与 ARM64/RISC-V64 反编译及虚拟执行 (`#04`–`#06`)、32 帧逆向单步 `rstep` 与硬件观察点 (`#07`)、`.nxproj` 工程持久化 (`#08`)、覆盖率差分与调用图导出 (`#09`–`#11`)、`NXIR SSA` 优化 + `.til` 类型库 + 位向量 SMT 求解 (`#12`–`#14`)、`CWE-121`/`190` 审计与 `SARIF v2.1.0` (`#15`)、C++ RTTI 虚表恢复 + OLLVM 反平坦化 + MBA 等价验证 (`#16`–`#17`)、覆盖率引导快照 Fuzzer (`#18`)、增量注释同步 (`#19`)、`1,067` 个无符号函数 `.eh_frame` 恢复与 `65K` 哈希索引 (`#20`–`#22`)、`SoFixer` 脱壳重建 (`#23`)、236 槽免补环境 ARM64 JNI (`#24`)、跨架构 `Trace` 与 `angr` `Claripy` 64 位求逆 (`#25`–`#26`)、`bundle pack` 产物打包 (`#27`)、`ET_CORE`/`NXMD` 堆快照桥接 (`#28`)、`DR0-DR3` 零字节 Frida 钩子 (`#29`)、`CR4.TSD` 虚拟时钟与 `W^X` 多波 SMC 脱壳 (`#30`)、反 Unidbg 四维模拟与 `jnisolve` 伪造分支求逆 (`#31`)。
- **第二次冷启动 (`#32` – `#40`)**：断电重启后校验 `anti_unidbg_bundle.tar`、`.nxmd` 快照、Frida C++ 插件源码、`smc_wave2.bin`、`repaired_vault.so`、`.sarif` 与 `.nxproj` 在 `ATA NXFS` 磁盘上的完整性 (`#32`–`#35`)、`bindiff LIVE` 指令差分 (`#36`)、标准 `-O2 -fstack-protector-strong -msse2` 产物 Ring-3 原生执行与 SSE2/`fs:[0x28]` 反汇编 (`#37`)、多块循环 + `.rodata` S-Box + SSE2 C99 函数切片与 128 向量硬件对拍 (`#38`)、9 槽并发零字节 `pghook`（`modified_bytes=0`）+ 4-KiB 脏页 `cowsnap` + `QF_BV` `smt2` 导出 (`#39`)、宿主机 `GNU gdb` 远程 RSP 调试挂载 (`#40`)。
- **宿主机验证 (`#41` – `#42`)**：解包导出的 `.tar` 归档，执行宿主机原生 `dlopen()`、Python3 校验脚本、`gcc -O2 -shared` 重编译 C99 代码对拍与 `nexus-mini.iso` 冷启动验证 (`#41`)；通过 `./nxre` 对外部二进制执行 `COM2` `NXIO` 免重打包流式注入、1,000 组随机向量 C99 差分等价对拍（`dlopen` 核验）与加壳 `.so` 自动脱壳 `QF_BV` SMT-LIB2 见证求值 (`#42`)。

</details>

---

## 声明与开源许可

- **测试样本与合规说明**：仓库 `targets/` 目录下的全部可执行文件、`.so`、`.dll` 及 `.core` 快照均为项目自研编写的合成基准测试代码（Synthetic Benchmarks），不包含任何第三方商业软件代码。本项目仅面向合法授权的二进制安全审计、沙箱机制研究、固件评估与逆向工程教学。
- **贡献代码**：提交 Pull Request 前请运行 `make -j$(nproc) all && make test && make demo`，确保编译零警告、内核 ELF 不含 XMM/SSE 指令且 42 项回归测试全部通过。
- **开源许可**：[MIT License](LICENSE)。
