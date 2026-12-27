# NEXUS-RE OS v10.0 APEX // 当 Frida 与 Unidbg 双双遇到对抗死穴时的 Ring-0 隐身逆向、真机快照、蜜罐求逆与工程产物锻造裸机操作系统

![NEXUS-RE OS Dynamic Light-Theme Hero Banner](docs/images/nexus_hero_banner.svg)

> **官方网站（淡色主题 60fps 动态矢量架构图 + 反 Frida / 反 Unidbg / AI 锻造七大交互沙盘）**：**[https://overkazaf.github.io/nexus-re-os/](https://overkazaf.github.io/nexus-re-os/)**  
> **完整 7 章实战操作手册（从零安装、导入自有样本、反 Frida 四式、反 Unidbg 四式、C99 SDK 集成与 FAQ）**：**[`docs/USER_GUIDE_CN.md`](docs/USER_GUIDE_CN.md)**  
> **正式发行版（预编译可启动 `nexus-re.iso` 光盘镜像下载）**：**[GitHub Releases (`v10.0.0`)](https://github.com/overkazaf/nexus-re-os/releases/tag/v10.0.0)**

```text
  _   _ _______  ___   _ ____        ____  _____    ___  ____  
 | \ | | ____\ \/ / | | / ___|      |  _ \| ____|  / _ \/ ___| 
 |  \| |  _|  \  /| | | \___ \ _____| |_) |  _|   | | | \___ \ 
 | |\  | |___ /  \| |_| |___) |_____|  _ <| |___  | |_| |___) |
 |_| \_|_____/_/\_\\___/|____/      |_| \_\_____|  \___/|____/ 
 :: NEXUS-RE OS v10.0 APEX | 4-Core SMP | Anti-Frida (DR0-DR3 · VClock · SMC · ET_CORE) + Anti-Unidbg (Raw SVC · Dynamic ProcFS · CNTVCT · jnisolve) + Artifact Forge ::
```

---

## 一、实战选型决策树：什么时候用 Frida / Unidbg，什么时候切到 `NEXUS-RE OS`？

`NEXUS-RE OS v10.0 APEX` 由纯 `C/C++20` 与四架构汇编从零构建（`~6.9 MB` 可引导 ISO，QEMU 1 秒冷启动），并非要在所有场景替代 Frida 或 Unidbg，而是专为**用户态插桩（Frida）一挂就崩**、**纯用户态模拟（Unidbg）补环境耗时或误入假签名蜜罐**的深水区提供系统级破局闭环：

| 你在实战中遇到的现象 / 痛点 | 底层对抗根因 | 最优选型与破局命令 |
| :--- | :--- | :--- |
| **正常可调试 App，想在线点 UI 抓 Java 层明文参数** | 无底层代码自校验与 `ptrace` 封锁 | **首选 Frida**：`frida -U -f app -l hook.js` |
| **轻量无对抗 Android `.so`，仅调标准 `libc` 与基础 JNI** | 无内联 `SVC #0`、无硬件计数器测时、无蜜罐假分支 | **用 Unidbg**，或用本系统 `jnirun` 省去写 Java 桩代码 |
| **【Frida 死穴 1】一挂 `Interceptor.attach` 就闪退或结果变错** | Inline Hook 改写函数头 `0xE9`/`0xCC`，触发 `.text` IEEE CRC32 自校验 | **`NEXUS-RE OS`**：`frida load hook.js; frida run`（CPU `DR0-DR3` 硬件断点，**`.text` 0 字节修改**） |
| **【Frida 死穴 2】一开 Stalker / 单步追踪就超时卡死或进暗桩** | 双 `RDTSC` 指令级测时（要求 `Δ <= 128 cycles`），用户态无法拦截 `RDTSC` | **`NEXUS-RE OS`**：`vclock on; vclock step 16`（Ring-0 `CR4.TSD` 拦截返回恒定 `16 cycles`） |
| **【Frida 死穴 3】多波自修改代码（SMC）原地二次覆写** | 运行时在同一地址反复异或解密覆写，静态全乱码，事后 Dump 丢失前序波次 | **`NEXUS-RE OS`**：`smc arm; smc run; smc waves; pdc smc_wave_2`（4-KiB `W⊕X` 硬件乒乓逐波脱壳） |
| **【Frida 死穴 4】强检测封死 `ptrace`，但算法依赖登录后实时堆密钥** | 在线注入必触发环境检测，纯静态分析又缺少真机登录后的动态堆结构体 | **`NEXUS-RE OS`**：零注入导入 `ELF64 ET_CORE` → `minidump load` + `rstep` + `angr solve` |
| **【Unidbg 死穴 1】报 `Unhandled syscall` 或 `maps`/包名校验失败** | 绕过 `libc` 直接内联 ARM64 `SVC #0` 读 `/proc/self/{maps,status,cmdline}` 三方比对 | **`NEXUS-RE OS`**：`jnivfs status` + `jnitrace`（动态合成基址、`TracerPid:0` 与包名三方一致 `ProcFS`） |
| **【Unidbg 死穴 2】`MRS CNTVCT_EL0` 硬件计时反模拟 + ARM64 SMC** | 直读 ARMv8 虚拟计数器测耗时 + `TPIDR_EL0` 金丝雀 + `SVC mprotect` & `IC IVAU` 自解密 | **`NEXUS-RE OS`**：`jnitrace` 原生虚拟化 `CNTVCT_EL0`（恒定 `Δ=16 ticks`）+ Bionic TLS + SMC 同步 |
| **【Unidbg 死穴 3】不报错也不崩，但算出的签名服务端永远 `403` 拒收** | **蜜罐假签名分支**：缺少隐藏校验因子时静默走欺骗分支输出 `HONEYPOT-FAKE-*` | **`NEXUS-RE OS`**：**`jnisolve <method> "<arg>"`** 自动告警假分支并求逆耦合门控解锁真签名 `NXAPEX-REAL-*` |
| **【Unidbg 死穴 4】`.so` 节表被抹除 / 跨平台 Win64 `.dll` / 去 JVM 交付** | `e_shoff=0xDEAD...` 导致加载失败；业务要求交付微秒级无 JVM 原生 C99 SDK | **`NEXUS-RE OS`**：`sofix dump` 重建节表 + `bundle pack` 直出标准 C99 `.c`/`.h`、Python3 脚本与 `6.3MB` 微镜像 |

---

## 二、5 分钟从零上手：构建启动、导入你自己的样本与导出工程产物

> 更详尽的快捷键说明、排错 FAQ 与 C++20 热插件开发模板请直接参阅 **[《NEXUS-RE OS v10.0 APEX 实战操作指南》(`docs/USER_GUIDE_CN.md`)](docs/USER_GUIDE_CN.md)**。

### 2.1 一键安装依赖、构建与三种启动方式

```bash
# 1. Ubuntu 22.04 / 24.04 安装构建与 QEMU 运行工具链
sudo apt-get update && sudo apt-get install -y \
    build-essential nasm qemu-system-x86 grub-pc-bin xorriso mtools gdb \
    mingw-w64 gcc-aarch64-linux-gnu binutils-aarch64-linux-gnu \
    binutils-riscv64-linux-gnu python3

# 2. 编译 64 位 4 核微内核、16 款 .rpl 插件、16 个多架构靶机与可启动 ISO
make -j$(nproc) all

# 3A. 桌面图形模式启动（1280x800 四分屏 HUD 工作台 + 终端串口同步交互，支持 F1..F9 快捷键）
make run

# 3B. 纯 SSH 服务器无头模式启动（全部彩色反汇编、伪 C、Trace 与 SMT 求解直接输出在当前终端）
make run-headless

# 3C. 一键体验 AI 智能体自动驾驶 5 大全自动逆向案例（加壳 .so / ARM64 JNI / Win64 .dll / 反 Frida / 反 Unidbg）
make demo
```

### 2.2 如何导入你自己的 `.so` / `.dll` / `coredump`，并把产物导回宿主机？

1. **一行命令把你的外部 `.so` / `.dll` / `.elf` 打包进专属可启动微镜像（无需重编内核）**：
   ```bash
   python3 targets/tools/nxartifact.py mini-iso --target /path/to/your_lib.so -o build/my-case.iso
   qemu-system-x86_64 -smp 4 -m 512M -cdrom build/my-case.iso \
       -drive file=build/persist.img,format=raw,if=ide,index=0 \
       -display none -serial stdio -serial unix:/tmp/nexus_com2.sock,server,nowait -no-reboot
   # 进入系统后直接执行: open samples/your_lib.so
   ```
   *(批量样本亦可直接拷入 `build/initrd_root/samples/` 后执行 `make iso`；真机进程内存快照可用 `python3 targets/tools/nxminidump.py` 封装校验后通过 `minidump load` 加载。)*

2. **在 OS 内分析完毕后，以 `disk/` 前缀落盘并在宿主机一键拉取编译**：
   ```text
   # [在 NEXUS-RE OS 终端内执行] —— 凡带 disk/ 前缀均自动带 CRC32 持久化写入 ATA NXFS 磁盘
   nexus:0x04000000> sofix dump disk/clean_repaired.so
   nexus:0x04000000> bundle pack disk/my_sdk_bundle.tar
   nexus:0x04000000> poweroff
   ```
   ```bash
   # [在宿主机终端执行] —— 一键导出并自动解包所有 POSIX .tar 产物包至 build/exported_artifacts/
   make artifacts
   ```

---

## 三、当 Frida 搞不定时怎么用？（v9.0 HYPERION 三大 Ring-0 隐身破局）

![NEXUS-RE OS v9.0 HYPERION 超越用户态 Frida 的三大 Ring-0 破局架构](docs/images/nexus_hyperion_antifrida.svg)

在 `NEXUS-RE OS` 终端可直接运行 `script docs/demo_hyperion_antifrida.nx`，或按你的样本特征分步使用：

### 1. 样本有 `.text` CRC32 代码自校验，一挂 `Interceptor.attach` 就崩？
直接复用你熟悉的 Frida GumJS 脚本（`onEnter` / `onLeave` / `retval.replace`），内核将其绑定到 **CPU `DR0-DR3` 硬件调试寄存器**，**目标代码段修改字节数 = `0`**：
```text
nexus> open samples/anti_frida_smc_lab
nexus> vclock on; vclock step 16
nexus> frida load docs/demo_frida_zero_hook.js
nexus> frida run
# -> [GUARD-1] TEXT_CRC_OK crc=0x52748084 (0-byte modification verified!)
# -> [Frida-R0] onLeave check_auth_pin: retval.replace(1)
```
*(宿主机亦可通过 `python3 targets/tools/nxfrida2rpl.py my_hook.js -o build/my_hook.rpl` 将 `.js` 直接编译为独立 Ring-0 `.rpl` 插件！)*

### 2. 样本用双 `RDTSC` 测时反 Stalker，且含多波原地覆写自修改代码（SMC）？
`vclock on` 开启 `CR4.TSD` 硬件陷阱接管所有用户态 `RDTSC`（恒定步进 `Δ=16 cycles`）；`smc arm` 开启 4-KiB 页表 `RW+NX <-> RO+EXEC` 硬件乒乓，每次写完首次执行瞬间自动归档每一波代码并直出伪 C：
```text
nexus> vclock on; vclock step 16; smc arm
nexus> smc run HYPERION
nexus> smc waves
nexus> pdc smc_wave_2
nexus> smc dump 2 disk/smc_wave2.bin
```

### 3. 样本封死 `ptrace` / `frida-server`，但算法强依赖登录后的实时动态堆？
无需向真机注入任何代码，直接加载离线 `ELF64 ET_CORE`（或 `.nxmd`）进程快照水合实时堆（如 `0x04802000` 会话密钥结构体），并用 `angr Claripy` 直接读取堆中密钥反解未知参数：
```text
nexus> minidump load samples/live_heap_session.core
nexus> minidump status
nexus> cont
nexus> angr solve 0x04001051 --ret 0x054ebb8ea8102d1c
# -> Claripy BV64 solved live heap-keyed Nonce: arg0_rdi = 0x5150cafe [SAT VERIFIED]!
```

---

## 四、当 Unidbg 也搞不定时怎么用？（v10.0 APEX 四维反模拟破局）

![NEXUS-RE OS v10.0 APEX 四维反 Unidbg 破局架构与实战选型矩阵](docs/images/nexus_anti_unidbg_architecture.svg)

现代高强度 Android 核心 `.so` 往往专门针对 Unidbg 设计了**裸内联 `SVC #0` 三方交叉自检、`CNTVCT_EL0` 硬件计数器测时、运行时 ARM64 SMC** 以及最容易让逆向者踩坑的**蜜罐假签名分支（Honeypot Branch）**。在终端可直接执行 `script docs/demo_anti_unidbg.nx` 体验完整破局流程：

### 1. 裸内联 `SVC #0` 直读 `/proc/self/{maps,status,cmdline}` 三方交叉校验（`jnivfs`）
样本不走 `libc` PLT，直接硬编码 `SVC #0`（`NR=56 openat` / `63 read` / `160 uname` / `172 getpid` / `278 getrandom`），并交叉核对 `JNI currentPackageName()` == `/proc/self/cmdline` == `/proc/self/maps` 中的真实加载基址与 `TracerPid: 0`。`unidbg_jni.rpl` 内置动态合成一致 `ProcFS`，**0 行手写 `IOResolver` 补桩**自动对齐：
```text
nexus> open samples/arm64_anti_unidbg_demo.so
nexus> jnivfs status
nexus> jnivfs cat /proc/self/maps
nexus> jnivfs cat /proc/self/status
```

### 2. `MRS CNTVCT_EL0` 虚拟计时 + `TPIDR_EL0` Bionic TLS 金丝雀 + ARM64 SMC 直跑
内置 ARM64 执行引擎原生拦截 `MRS CNTVCT_EL0` / `CNTFRQ_EL0`（恒定返回 `Δ=16 ticks`，无视 Trace 开销）、预置 `TPIDR_EL0 + 0x28` 栈保护金丝雀，并支持 `SVC #226 (mprotect)` + `IC IVAU` 指令缓存同步的自修改代码直跑：
```text
nexus> jnitrace signWithGuard "pay=999"
```

### 3. `jnisolve` 识破“不报错却返回假签名”的蜜罐陷阱（`HONEYPOT-FAKE` -> `NXAPEX-REAL`）
当纯模拟执行（如 Unidbg 默认喂 `0` 或未满足隐藏门控因子）时，高阶样本**故意不崩溃**，而是静默跳入欺骗分支返回假签名 `HONEYPOT-FAKE-0000DEAD`。使用 **`jnisolve`** 可自动检测蜜罐欺骗分支、对 32/64 位耦合乘法异或门控求模逆（解出隐藏因子 `0x41504558` `"APEX"`），并重跑解锁真实生产签名：
```text
nexus> open samples/arm64_anti_unidbg_demo.so

# [对比 1] 常规纯模拟运行（未满足隐藏代数门控）—— 看似跑出结果，实则误入假签名蜜罐！
nexus> jnirun signWithGuard "pay=999"
# -> Decoded String: "HONEYPOT-FAKE-0000DEAD"

# [对比 2] v10.0 APEX 代数门控求逆与蜜罐识破 —— 自动反解 "APEX" 密钥解锁真实签名！
nexus> jnisolve signWithGuard "pay=999"
# -> [!] HONEYPOT DECOY DETECTED on baseline run ("HONEYPOT-FAKE-0000DEAD")
# -> [SAT] Inverted coupled BV32 guard -> auth_factor = 0x41504558 ("APEX")
# -> [REAL] Unlocked production signature -> "NXAPEX-REAL-..."
nexus> bundle pack disk/anti_unidbg_bundle.tar
```

---

## 五、AI 自动驾驶 5 大全自动案例（`make demo`）与工程级产物锻造

![AI 驱动全自动 DLL / .so 逆向编排与三类工程产物锻造流水线](docs/images/nexus_ai_artifact_pipeline.svg)

运行 `make demo`（或 `python3 targets/tools/ai_re_agent.py --dump-tools` 导出 **12 项标准 MCP / Function-Calling JSON Schema**），AI 智能体通过 `COM1` 命令总线 + `COM2` 零重启热插件注入总线全自动跑通 **5 大端到端案例** 并导出至 `build/demo_deliverables/`：

1. **Case 01 · 节表抹除 + `DT_INIT_ARRAY` 自解密 `.so`**（`corrupted_packed_demo.so`）：`sofix` 零 Hook 脱壳重建 13 项 `Elf64_Shdr` → **AI 现场编写 C++20 插件经 `COM2` 零重启热注入** → `trace` + `angr` 反解 `0x1337c0de` → 宿主机原生 `dlopen()` 与 `gcc -O2 -shared` 重编译 C99 结果 100% 一致。
2. **Case 02 · Android ARM64 JNI 免补环境签名还原**（`arm64_jni_sign_demo.so`）：236 槽 `JNIEnv` + `UC-SMT` 自动反解 3 道系统属性/包名/SDK 校验 → 产出 `"NXSIGN-A64-5EAB6F17592C0E6C"` 与 `jni_sign_bundle.tar`。
3. **Case 03 · Windows x64 `PE32+` 商业 `.dll` 跨系统重编译为 Linux `.so`**（`win64_crypto_sdk.dll`）：解析导出表与 `UTF-16LE` → MS-x64 `RCX` `trace` + `angr` 反解 `0xcafebabe` → 宿主机将还原出的标准 C99 直接编译为 Linux `.so` 并 `dlopen()` 验证比特级吻合！
4. **Case 04 · v9.0 HYPERION 反 Frida 三重防线突围**（`live_heap_session.core` + `anti_frida_smc_lab`）：导入零注入 `ET_CORE` 结合实时堆 `angr` 反解 `0x5150cafe` → `CR4.TSD` `vclock` (`Δ=16`) + `DR0-DR3` 零字节 Frida Hook（`.text` `CRC32=0x52748084` 零破坏）+ `W⊕X` 双波 SMC 脱壳直出伪 C。
5. **Case 05 · v10.0 APEX 反 Unidbg 四重防线与蜜罐假签名破局**（`arm64_anti_unidbg_demo.so`）：通过内联 `SVC #0` + 三方一致 `ProcFS` + `CNTVCT_EL0` 恒定计时 + ARM64 SMC，自动对比识破 `jnirun` 默认落入的 `"HONEYPOT-FAKE-0000DEAD"` 欺骗分支，由 `jnisolve` 求逆隐藏因子 `0x41504558 ("APEX")` 解锁 `"NXAPEX-REAL-*"` 真签名并打包 `anti_unidbg_bundle.tar`！

---

## 六、全栈架构图集、主流平台对比与 `38 / 38` 双冷重启回归测试

![SoFixer 损坏 .so 脱壳重建与类 Unidbg 免补环境 JNI + Trace + angr 流水线](docs/images/nexus_sofix_unidbg_pipeline.svg)

![商业级大型无符号应用六大扩容架构图](docs/images/nexus_enterprise_scaling.svg)

![NEXUS-RE OS 全栈六层系统架构与 320MB 线性地址空间拓扑图](docs/images/nexus_architecture_blueprint.svg)

![主流逆向工程平台全景对比矩阵](docs/images/nexus_competitor_matrix.svg)

| 对比维度 | **NEXUS-RE OS v10.0 APEX** | **IDA Pro 9 + Hex-Rays** | **Ghidra 11** | **Frida** | **Unidbg** |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **反 Hook 自检与硬件测时** | **`DR0-DR3` 零字节 Frida DSL (`.text` 0 修改) + `CR4.TSD` `RDTSC` & `CNTVCT_EL0` 恒定虚拟时钟** | 静态为主，动态需配外部调试器 | 无内置硬件反测时沙箱 | Inline Hook 改 `.text` 易崩；拦不住 `RDTSC` | 无 `CNTVCT_EL0` 恒定虚拟时钟与 x86 Ring-0 能力 |
| **内联 `SVC #0` 与环境一致性** | **原生拦截 ARM64 `SVC #0` + 动态合成包名/基址/`TracerPid:0` 三方一致 `ProcFS`** | 无跨架构模拟与虚拟 `ProcFS` | 无跨架构系统调用模拟 | 真机有内核，但 `frida` 线程名与 `maps` 易暴露 | 需手写 `SyscallHandler` 与 `IOResolver`，静态假 `maps` 易穿帮 |
| **蜜罐假签名分支识破** | **`jnisolve` 自动检测默认欺骗分支并求逆 BV32/BV64 隐藏代数门控** | 需人工读伪 C 手推数学逆运算 | 需人工接外部 Z3 脚本 | 仅能被动观察当前运行分支 | **极易静默跑出假签名却不自知** |
| **多波 SMC 脱壳与损坏 `.so`** | **4-KiB `W⊕X` 页表乒乓多波 SMC 脱壳 + `SoFixer` 重建无节表 `.so`** | 节表抹除报错，多波 SMC 需手工脚本 | 无动态内存脱壳与节表修复 | 事后内存 Dump 丢失被覆写的前序 SMC 波次 | 无节表修复与 x86/PE32+ 脱壳能力 |
| **无 JVM 工程产物锻造** | **一键输出标准 C99 `.c`/`.h`（可 `gcc` 编译 `.so`）、Python3 脚本与 `6.3MB` 微镜像** | 可导出伪 C，不可直接编译运行 | 可导出伪 C，不可直接编译 | 仅留 JS Hook 脚本，强绑真机 | 强绑定百兆 JVM，高并发微服务化成本高 |

| `SoFixer` `.so` 脱壳修复 · 左窗 `[F6]` 伪 C · `Trace` · `angr` 64位求逆 | 覆盖率灰盒快照 Fuzzer (`"FUZ!"`) & C++ RTTI 虚表 / OLLVM 反平坦化 |
| :---: | :---: |
| ![Enterprise SoFixer, Trace & angr](docs/screenshots/nexus_v8_hud_enterprise_scale.png) | ![Greybox Snapshot Fuzzer & C++ RTTI OLLVM](docs/screenshots/nexus_v7_hud_fuzzer_rtti_ollvm.png) |

```bash
# 运行双次冷重启 4 核 SMP + 反 Frida + 反 Unidbg + 宿主机 gcc/dlopen/微镜像全自动 38/38 回归验证套件
make test
```
