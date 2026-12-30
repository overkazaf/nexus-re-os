<div align="center">

<img src="docs/images/nexus_hero_banner.svg" alt="NEXUS-RE OS Architecture Overview" width="100%" />

# NEXUS-RE OS

运行在 QEMU 中的轻量级逆向工程专用微内核系统（`7.1 MB` 镜像，约 1 秒启动）  
*Freestanding C11/C++20 Bare-Metal Reverse Engineering Microkernel for QEMU*

[![Release](https://img.shields.io/badge/release-v11.0.0-2563eb?style=flat-square)](https://github.com/overkazaf/nexus-re-os/releases)
[![CI](https://img.shields.io/badge/QEMU_tests-42%2F42_passed-0d9488?style=flat-square)](https://github.com/overkazaf/nexus-re-os/actions)
[![Docs](https://img.shields.io/badge/docs-GitHub_Pages-475569?style=flat-square)](https://overkazaf.github.io/nexus-re-os/)
[![ISA](https://img.shields.io/badge/target_ISA-x86__64_%7C_PE32%2B_%7C_ARM64_%7C_RV64-0f172a?style=flat-square)](#系统架构目录结构与插件扩展)
[![Kernel](https://img.shields.io/badge/kernel-freestanding_C%2B%2B20-0284c7?style=flat-square)](#系统架构目录结构与插件扩展)
[![License](https://img.shields.io/badge/license-MIT-334155?style=flat-square)](LICENSE)

[在线交互工作台](https://overkazaf.github.io/nexus-re-os/) | [实机运行录屏](#实机运行录屏图形工作台与宿主机一键切片--ai-agent-实录) | [用户操作手册 (`USER_GUIDE_CN.md`)](docs/USER_GUIDE_CN.md) | [五个实战场景详解](#五个实战场景没用它时具体怎么崩底层是什么原因用了怎么解决) | [搭配 AI Agent 使用](#如何搭配-ai-agent-使用接入方式与四个实战样例) | [三分钟上手](#三分钟上手编译启动与一键体验)

</div>

---

## 目录

- [为什么做这个项目：主流工具的局限、以前的改法与本项目的初衷](#为什么做这个项目主流工具的局限以前的改法与本项目的初衷)
  - [以前用 Frida、Unidbg / Unicorn、IDA / radare2 卡在哪，大家是怎么改的](#以前用-fridaunidbg--unicornida--radare2-卡在哪大家是怎么改的)
  - [做 NEXUS-RE OS 的目的：把逆向能力下沉到专用 Ring-0 微内核](#做-nexus-re-os-的目的把逆向能力下沉到专用-ring-0-微内核)
- [实机运行录屏：图形工作台与宿主机一键切片 / AI Agent 实录](#实机运行录屏图形工作台与宿主机一键切片--ai-agent-实录)
- [五个实战场景：没用它时具体怎么崩、底层是什么原因、用了怎么解决](#五个实战场景没用它时具体怎么崩底层是什么原因用了怎么解决)
  - [场景一：Frida 一挂就闪退、单步一停就超时、代码边跑边自修改](#场景一frida-一挂就闪退单步一停就超时代码边跑边自修改)
  - [场景二：Android .so 补环境没完没了，跑出的签名还是“假的”](#场景二android-so-补环境没完没了跑出的签名还是假的)
  - [场景三：拿到的 .so 头部被抹掉打不开，或进程禁止挂载调试器](#场景三拿到的-so-头部被抹掉打不开或进程禁止挂载调试器)
  - [场景四：算法看懂了，但手写改写成 C 代码总是算不对](#场景四算法看懂了但手写改写成-c-代码总是算不对)
  - [场景五：发布版程序符号被删光，还套了平坦化混淆状态机](#场景五发布版程序符号被删光还套了平坦化混淆状态机)
- [三分钟上手：编译、启动与一键体验](#三分钟上手编译启动与一键体验)
- [宿主机命令行 `nxre` 与全参数说明](#宿主机命令行-nxre-与全参数说明)
- [如何搭配 AI Agent 使用：接入方式与四个实战样例](#如何搭配-ai-agent-使用接入方式与四个实战样例)
  - [三种接入方式：MCP Server、终端 Agent、Python Function-Calling](#三种接入方式mcp-server终端-agentpython-function-calling)
  - [样例一：让 Agent 排查 Android .so 零报错却报 401 的“假签名”陷阱](#样例一让-agent-排查-android-so-零报错却报-401-的假签名陷阱)
  - [样例二：让 Agent 无幻觉提取 -O2 SSE2 加密函数并封装为 Python SDK](#样例二让-agent-无幻觉提取--o2-sse2-加密函数并封装为-python-sdk)
  - [样例三：用 Python 对接 OpenAI / DeepSeek / 本地 Ollama 自动脱壳求逆](#样例三用-python-对接-openai--deepseek--本地-ollama-自动脱壳求逆)
  - [样例四：让 Agent 现场写 C++ .rpl 插件并免重启热注入内核](#样例四让-agent-现场写-c-rpl-插件并免重启热注入内核)
- [工具选型建议：什么时候该用 Frida / Unidbg，什么时候用它](#工具选型建议什么时候该用-frida--unidbg什么时候用它)
- [六组自动化案例流水线 (`make demo`)](#六组自动化案例流水线-make-demo)
- [系统架构、目录结构与插件扩展](#系统架构目录结构与插件扩展)
  - [什么是 `.rpl` 插件文件，为什么不用普通 `.so` 或 `.ko`](#什么是-rpl-插件文件为什么不用普通-so-或-ko)
- [与主流逆向工具的对比及 42 项回归测试](#与主流逆向工具的对比及-42-项回归测试)
- [合规声明与开源许可](#合规声明与开源许可)

---

## 为什么做这个项目：主流工具的局限、以前的改法与本项目的初衷

平时做二进制逆向或安全审计，大家最顺手的经典工具组合无非三类：**用 `IDA Pro` / `Ghidra` / `radare2` 做静态反编译与调试，用 `Frida` 做进程内动态挂钩，用 `Unicorn` / `Unidbg` 做离线指令集模拟**。

分析没有保护的普通程序时，这套工具链非常成熟；但只要遇上带反调试、环境校验或加壳混淆的目标，每一种工具都会撞上各自的架构边界。过去为了绕开这些限制，逆向人员不得不投入大量精力去魔改工具源码或拼凑脚本：

### 以前用 Frida、Unidbg / Unicorn、IDA / radare2 卡在哪，大家是怎么改的

1. **`Frida`（进程内动态插桩）：去特征魔改永远在和自检赛跑**
   - **原生局限**：`Frida` 必须把代理库注入目标进程内部，不仅会在 `/proc/self/maps`、后台线程名（`gmain`、`gum-js-loop`）和 `27042` 端口留下明显痕迹，而且 `Interceptor.attach` 依赖覆写目标函数开头的 5～16 字节机器码（Inline Hook），`Stalker` 动态重编译插桩又会让代码执行耗时暴涨几十倍。
   - **以前怎么改**：大家通常是自己拉源码编译**去特征魔改版 `frida-server`（如 `hluda` 等改版）**——改默认端口、随机化 `frida-agent.so` 文件名与线程名、抹掉 `D-Bus` 协议字符串，再额外挂一层 `libc` Hook 去过滤 `/proc/self/maps` 的输出；再遇到更严的检测，就只能找测试机刷自己编译的定制 Android 内核（如植入 eBPF / Kprobes 无痕探针）。
   - **为什么还是不够**：只要 Hook 逻辑还和目标程序挤在同一个用户态地址空间里，样本直接发内联汇编 `SVC #0` 扫内存里的匿名 `rwxp` 跳板页、拿指针把 `.text` 代码段从头到尾算一遍 `CRC32`（只要函数头被改了 1 个字节就自杀）、或者用两条用户态根本拦不住的 `RDTSC` 指令测耗时，用户态魔改就全部失效；而刷定制手机内核又死死绑定特定真机硬件，换个系统版本或改成分析 Linux x86 / Windows `.dll` 样本就完全用不上。

2. **`Unicorn` 与 `Unidbg`（用户态指令集模拟）：手工补桩耗时耗力，还防不住“静默假签名”**
   - **原生局限**：`Unicorn` 本质只是一个裸 CPU 指令解释器，没有操作系统加载器、没有虚拟文件系统，也没有 JNI 环境；`Unidbg` 在 Unicorn 之上用 Java 封装了 Android 加载器与系统调用模拟，但它没有真实的硬件页表隔离，没有能自动推理分支条件的求解器，而且高度绑死 Android ARM 生态（遇到 Windows x64 `.dll` 或含 `SSE2` 向量指令的 x86 库就得换工具重头搭）。
   - **以前怎么改**：直接用 `Unicorn` 时，得自己写几百行 Python 脚本手工 `mem_map` 划分堆栈、注册 `UC_HOOK_MEM_UNMAPPED` 缺哪页填哪页；用 `Unidbg` 时，标准做法是建一个庞大的 Java 工程继承 `AbstractJni`“跑崩一次、反编译 APK 找返回值、手写补一个桩方法”，遇到样本绕过 `libc` 直发 `SVC #0` 读 `/proc/self/maps` 交叉核对包名与加载基址，还得自己去改写 `ARM64SyscallHandler` 拦截 `openat` 重定向到手工拼凑的假文本文件（基址稍微没对齐就崩）。
   - **为什么还是不够**：除了补环境动辄耗掉两三天，最隐蔽的坑是**“静默假签名分支”**——当缺少某个隐藏校验入参或环境指纹不符时，样本根本不抛异常，而是悄悄走入欺骗分支算出一段格式一模一样的假签名。纯指令模拟器只管把指令跑完，完全不知道自己走错了分支；而且就算跑通了，调用它还得带着一整套沉重的 JVM 模拟工程，没法直接剥离成干净的纯 C 代码交付上线。

3. **`IDA Pro` / `Ghidra` / `radare2`（静态反编译与常规 `ptrace` 调试）：进不去残损壳，伪代码也编不成真程序**
   - **原生局限**：`IDA` 与 `Ghidra` 静态反编译很强，但严重依赖完整的 ELF 节头表（`Elf64_Shdr`）和静态明文代码——一旦加固壳把 `e_shoff / e_shnum` 抹成 `0` 或采用运行期原地多波自修改（SMC），静态打开要么弹窗报错，要么全是没法反编译的红字乱码；`radare2` 虽然命令行与脚本自动化很灵活，但它的动态调试底层依然走宿主系统的用户态 `ptrace` 与 `0xCC` 软件断点，遇到占死 `ptrace`、检查 `TracerPid` 或校验代码 `CRC32` 的目标同样挂不上去。更现实的一点是：**所有静态反编译器导出的伪 C 代码（充斥着 `LODWORD`、`_OWORD`、`__ROL4__` 等私有宏且缺失 `.rodata` 常量表）都只能给人阅读，没法直接交给 `gcc` 编译复用**。
   - **以前怎么改**：大家只能在宿主机拼凑一条很碎的手工流水线——先想办法在真机内存 Dump -> 找开源 `SoFixer` 修节表（碰到动态段变形还得自己改 SoFixer C++ 源码重编）-> 拖进 IDA 写 `IDAPython` 或 `r2pipe` 脚本去 OLLVM 平坦化 -> 最后盯着反编译窗口里的伪代码和 `-O2` `SSE2` 向量汇编，**人工一行行手抄改写成 C 或 Python**，一旦算出来的结果和原程序对不上，只能两边打日志肉眼逐轮比对中间变量。

### 做 NEXUS-RE OS 的目的：把逆向能力下沉到专用 Ring-0 微内核

回顾上面所有的折腾，痛点的根源其实只有一个：**分析工具一直试图在“常规用户态”里和目标程序博弈，并且动态挂钩、环境模拟、脱壳修复、符号求解和代码提取被割裂在五六个互不相通的工具里**。

我做 `NEXUS-RE OS` 的目的，就是干脆用 C/C++ 从零写一个跑在 QEMU 里的 **`7.1 MB` 逆向工程专用微内核操作系统（约 1 秒启动）**——让待分析的目标二进制单独运行在受控的 Ring-3 用户态沙箱里，把以前靠魔改和手写脚本硬凑的能力，直接做成底层 **Ring-0 操作系统内核**的原生机制，并允许通过 [`.rpl` 内核插件（`Ring-0 Relocatable Plugin`）](#什么是-rpl-插件文件为什么不用普通-so-或-ko)随时热插拔扩展：

1. **用硬件特权级替代反复魔改 `Frida`**：沙箱进程内零模块注入、零额外线程；支持直接跑 Frida JS 脚本，底层自动走 `DR0–DR3` 硬件断点或 **64 槽内核页表钩子 `pghook`**，**目标代码段 1 个字节都不改**；CPU 计时器（`RDTSC`）由内核 `CR4.TSD` 接管返回固定步长，多波自修改代码由内核 `W^X` 页异常在跳转瞬间逐层自动抓拍。
2. **用内核自洽运行时与求解器替代 `Unicorn` / `Unidbg` 手工补桩**：内核原生集成多格式/跨架构加载与执行引擎（Linux/Android `x86_64`、Windows `PE32+ .dll`、`ARM64 .so`、`RISC-V64` 以及离线 `ET_CORE` 进程堆快照），内置底层 `SVC #0` 分发、自动对齐沙箱真实加载基址的虚拟 `/proc`、236 槽自动属性回填 `JNIEnv`，并用 `jnisolve` / `angr` / `smt2` 自动求逆隐藏校验参数、当场识破“假签名分支”。
3. **打通从 `IDA` / `radare2`“看懂算法”到“直接交付可编译 C 代码”的最后一步**：内核自带 `sofix` 无痕跑完初始化解密并重建 13 项标准节表、`.eh_frame` 千级去符号函数恢复、4KB 脏页快照灰盒 Fuzzer 与 `[F6]` 伪 C 反编译；更内置了 **`func_slicer` 可编译 C99 切片器**——在宿主机敲一条 `./nxre slice` 命令，就能把含循环、256 字节 S-Box 查表和 128 位 `SSE2` 向量的函数剥离成零依赖纯 C99 源码，自动调用宿主机 `gcc` 编译成新 `.so`，并用 **1,000 组随机输入硬件对拍**确认 100% 一致。

---

## 实机运行录屏：图形工作台与宿主机一键切片 / AI Agent 实录

### 录屏一：QEMU `1280x800` 裸机微内核四分屏工作台实时交互（`make run`）

从 QEMU 冷启动 `7.1 MB` 镜像进入四分屏工作台，依次完成：**(1) 零字节修改运行 Frida 脚本 + `CR4.TSD` 虚拟时钟 + 双波自修改代码（`smc_wave_2`）实时反编译伪 C** -> **(2) 免补环境跑 Android ARM64 `.so`，用 `jnisolve` 识破 `HONEYPOT-FAKE` 假签名并反推出隐藏参数 `"APEX"`** -> **(3) `sofix` 修复无节表 `.so` 并对 `-O2 SSE2` 函数执行 1,000 组随机输入硬件对拍**（[下载高清 MP4 原片](docs/recordings/nexus_qemu_workbench_demo.mp4)）：

<div align="center">
<img src="docs/recordings/nexus_qemu_workbench_demo.gif" alt="NEXUS-RE OS QEMU 1280x800 四分屏图形工作台实机录屏" width="100%" />
</div>

### 录屏二：宿主机 `./nxre` 一条命令提取可编译 C99 动态库 + AI Agent（MCP）自动破除假签名

无需打开虚拟机窗口，直接在宿主机 Linux 终端执行 `./nxre slice --verify 1000` 将含 `SSE2 XMM` 向量与 `S-Box` 查表的函数导出为原生 `.so` 并立即由 Python `ctypes` 调用，随后由 AI Agent 通过标准 MCP 工具链自动查出 Android `.so` 的假签名分支（[下载高清 MP4 原片](docs/recordings/nexus_host_cli_agent_demo.mp4)）：

<div align="center">
<img src="docs/recordings/nexus_host_cli_agent_demo.gif" alt="宿主机 nxre 一键切片千次对拍与 AI Agent MCP 实机录屏" width="100%" />
</div>

---

## 五个实战场景：没用它时具体怎么崩、底层是什么原因、用了怎么解决

### 场景一：Frida 一挂就闪退、单步一停就超时、代码边跑边自修改

<div align="center">
<img src="docs/images/nexus_hyperion_antifrida.svg" alt="内核层无痕 Hook、虚拟时钟与自修改代码捕获流程" width="100%" />
</div>

遇到强保护程序时，“一调试就崩”通常不是单一原因，而是下面三种检测同时在起作用：

#### 1. 具体闪退情况一：刚执行 `frida` 注入或 `Interceptor.attach`，进程瞬间闪退（`SIGSEGV` / `SIGABRT` / 直接退出）
- **你看到的现象**：不挂 Frida 时程序运行一切正常；刚执行 `frida -U -f` 附加，或者脚本里刚对校验函数 `check_auth_pin` 调 `Interceptor.attach`，终端立刻提示 `Process terminated`，甚至连崩溃堆栈都没有（或者故意崩在一个毫不相干的空指针地址 `0x0` 上误导排查）。
- **底层是什么原因导致的**：
  1. **进程内存映射与线程特征暴露**：Frida 注入后会在目标进程内加载 `frida-agent-64.so`，创建 `gmain`、`gum-js-loop` 等后台线程，并默认监听 `27042` 端口。加固模块里的巡检线程会定时读取 `/proc/self/maps`、`/proc/self/task/*/comm`；一旦扫到 `"frida"`、`"gum-js"` 字样或可疑的匿名可执行内存页（`rwxp`），立刻调用内联汇编 `syscall(__NR_exit_group, 0)` 直接退出，或故意执行 `*(volatile int*)0 = 0` 伪造空指针段错误闪退。
  2. **Inline Hook 改写机器码触发 `.text` 代码段 `CRC32` 自检**：用户态 Inline Hook 的原理是把目标函数开头的 5～16 个字节强行覆盖成跳转指令（例如 x86_64 写入 `E9 xx xx xx xx`，ARM64 写入 `LDR X16, #8; BR X16`；普通 GDB 软件断点也会写入 `0xCC` `INT3` 字节）。而目标程序在进入核心逻辑前，会先拿指针把自己的 `.text` 代码段从头到尾算一遍 `CRC32` 校验和（如内置样本校验 `.text` 是否等于出厂值 `0x52748084`）。哪怕只被改了 **1 个字节**，哈希值就会完全变样，程序当场清栈自毁或故意把密钥清零。
  3. **CPU 硬件断点数量上限卡死**：如果改用 CPU 硬件断点（x86 `DR0–DR3`）虽然不改内存，但物理寄存器只有 **4 个**；想同时监控 10 个候选函数梳理调用链时根本不够挂。
- **`NEXUS-RE OS` 怎么解决**：
  - **进程内零注入**：沙箱内只装载目标程序本身，不存在任何 `agent.so`、注入线程或监听端口，怎么扫内存都是干净的。
  - **代码段 0 字节修改挂钩**：监控 4 个以内函数时，直接加载原汁原味的 Frida JS 脚本（`onEnter` / `onLeave`），内核自动将其绑定到 CPU `DR0–DR3` 硬件寄存器；需要同时监控 **5 到 64 个函数**时，`pghook`（或宿主机 `./nxre hook`）直接在 Ring-0 内核页表上去掉目标代码页的用户执行权限，CPU 跑到目标函数时触发 `#PF` 页异常陷入内核完成参数记录与返回值替换——**目标 `.text` 段全程改动字节数为 `0`（`modified_bytes=0`），`CRC32` 自检每次都原样通过**。

#### 2. 具体异常情况二：不挂钩能跑通，一开 GDB 单步或 `Stalker` 指令追踪就卡死、报超时或跳进错误分支
- **你看到的现象**：只在最后结果处看输出是正常的，但只要你在关键函数里按 `ni/si` 单步跟几步，或者开启 `Frida Stalker` 记录指令流，程序突然走入认证失败分支，或者干脆死循环卡死。
- **底层是什么原因导致的**：
  - 样本在敏感代码块前后紧挨着放了两条直接读取 CPU 硬件时钟计数器的汇编指令（x86 下是 `RDTSC` / `RDTSCP`，ARM64 下是 `MRS CNTVCT_EL0`）。这两条指令不走任何系统库函数，用户态没法 Hook。
  - 正常原生全速跑过中间那十几条指令只需几十个时钟周期（例如样本判定阈值 `t1 - t0 <= 128` 周期）；只要你在中间单步停顿了哪怕 1 毫秒，或者挂了动态重编译插桩，两次读表差值就会飙升到几百万周期以上，反调试逻辑立即判定有人在跟踪。
- **`NEXUS-RE OS` 怎么解决**：
  - 执行 `vclock on ; vclock step 16` 后，内核置位 CPU 控制寄存器 `CR4.TSD`，禁止用户态直接读取硬件时钟。此后样本每次执行 `RDTSC` 都会陷入内核异常处理器，由内核返回一个每次固定只加 `16` 周期的虚拟计数值——不管你在断点上停了十分钟还是做完了全套符号分析，样本算出的耗时永远是 `16` 周期（小于 `128` 阈值）。

#### 3. 具体异常情况三：代码边跑边在原地址反复解密覆盖（多波自修改代码 SMC），静态看是乱码、跑完再 Dump 又丢了前序逻辑
- **你看到的现象**：静态拖进 IDA 看核心地址（如 `0x04002000`）全是一堆无法反编译的数据；如果在那里下软件断点 `0xCC`，程序跑着跑着直接报 `SIGILL`（非法指令）崩掉；如果等程序跑完再把内存 Dump 出来，只看得到最后一层收尾代码，前面的核心变换逻辑全没了。
- **底层是什么原因导致的**：
  - 样本采用“单缓冲区多波自修改（Multi-Wave SMC）”保护：运行时先在 `0x04002000` 解密出第 1 层函数跳进去算完中间状态，紧接着**在同一个地址 `0x04002000` 原地用异或密钥把第 1 层覆盖改写成第 2 层函数**再跳进去跑。事后转储内存自然只剩最后一次覆盖的内容；而如果提前打入 `0xCC` 软件断点，`0xCC` 字节本身会被样本拿去参与下一轮异或解密，直接把新指令算坏导致非法指令崩溃。
- **`NEXUS-RE OS` 怎么解决**：
  - 执行 `smc arm` 后，内核利用 `W^X`（写与执行互斥）页表权限跟踪该区域：允许写入时关闭执行位（`RW + NX`）；每一层代码刚解密写完、CPU 跳转过去执行第 1 条指令的瞬间，触发 `#PF` 页异常被内核截获。内核当场拍下这一层完整干净的指令快照（自动生成符号 `smc_wave_1`、`smc_wave_2`...），再切回可执行放行，下一轮再次覆写时自动重复捕获，随时可用 `pdc smc_wave_2` 直接反编译任意一层的伪 C 代码。

```text
# 在系统终端内执行（也可直接运行批处理脚本：script docs/demo_hyperion_antifrida.nx）
nexus> open samples/anti_frida_smc_lab                       # 将含 CRC32 自检 + RDTSC 测时 + 双层 SMC 的样本装入隔离沙箱
nexus> vclock on ; vclock step 16                            # 开启虚拟时钟；step 16 表示每次读 CPU 时钟固定只加 16 周期
nexus> smc arm                                               # 开启自修改代码监控，自动拍下每一层动态解密出来的指令
nexus> frida load docs/demo_frida_zero_hook.js ; frida run   # 零字节修改运行 Frida 脚本（CRC32=0x52748084 不变，onLeave 改返回值为 1）
nexus> smc waves ; pdc smc_wave_2                            # 查看抓到的所有代码层，并直接把第 2 层 (smc_wave_2) 反编译成伪 C
nexus> smc dump 2 disk/smc_wave2.bin                         # 2=第 2 层编号；disk/ 前缀表示保存到持久化磁盘供宿主机提取
```

```bash
# 宿主机一次性无痕监控超过 4 个函数（最多支持 64 个，目标代码 0 字节改动）：
# 第 1 参数为本地文件；第 2 参数为逗号分隔的函数名（支持写 fn:ret=1 在返回时强改返回值）
./nxre hook build/initrd_root/samples/wild_simd_tls_cipher.so wild_sbox_stream,wild_seal_simd,wild_stage_0,wild_stage_1,wild_stage_2
```

---

### 场景二：Android `.so` 补环境没完没了，跑出的签名还是“假的”

<div align="center">
<img src="docs/images/nexus_anti_unidbg_architecture.svg" alt="ARM64 免补环境与假签名分支反推流程" width="100%" />
</div>

离线调用 Android ARM64 核心算法 `.so`（如请求签名、风控 token 库）时，通常会连续撞上三道墙：

#### 1. 具体报错情况一：模拟器一跑 `JNI_OnLoad` 就连续抛未实现 JNI/Java 异常，补完一个又崩下一个
- **你看到的现象**：在导出符号表里根本找不到 `Java_com_xxx` 函数（全靠 `JNI_OnLoad` 动态调用 `RegisterNatives` 注册）；刚放进模拟框架运行，控制台就不停抛出缺少 `android/app/ActivityThread`、`PackageManager`、`Build$VERSION` 等 Java 类或系统属性的异常。
- **底层是什么原因导致的**：
  - 业务 `.so` 在初始化与签名计算期间，会频繁通过 `JNIEnv*` 指针回调宿主 Java 层核对运行环境（例如读取包名、`ro.build.tags` 是否包含 `"test-keys"` Root 标记、当前 `SDK_INT` 版本号等）。传统模拟框架默认没有这些业务上下文，每遇到一个未绑定方法就只能中断报错，逼着分析人员反编译 APK 去手写几十甚至上百行 Java 桩代码。
- **`NEXUS-RE OS` 怎么解决**：
  - 内置完整的 **236 槽 `JNIEnv*` / `JavaVM*` 分发表**，加载 `.so` 时自动跑完初始化与 `JNI_OnLoad`，直接拦下 `RegisterNatives` 列出所有隐藏 JNI 方法名与真实函数地址；遇到环境属性读取分支时，通过欠约束追踪自动推导出能满足校验条件的属性值并回填，免去手写 Java 补环境代码。

#### 2. 具体报错情况二：报 `Unimplemented syscall`，或者手动挂了假的 `/proc/self/maps` 文件依然校验失败退出
- **你看到的现象**：明明已经在模拟层 Hook 了 `libc.so` 的 `fopen` / `open` 准备重定向文件，样本却根本没触发你的 Hook，反而报未处理系统调用或直接返回空值退出；就算把真机上拷出来的 `maps` 文本文件挂进去，校验还是不过。
- **底层是什么原因导致的**：
  - **绕过 `libc` 直发 `SVC #0` 内联系统调用**：加固 `.so` 不信任用户态的 `libc.so`（怕被 PLT/GOT Hook），直接在函数里写汇编 `MOV X8, #56 ; SVC #0` 向内核发起 `openat`、`read`、`getpid`、`mprotect` 调用去读 `/proc/self/maps`、`/proc/self/cmdline` 和 `/proc/self/status`。
  - **跨文件基址与包名交叉核对**：样本先读 `cmdline` 拿到包名，再拿当前正在执行的指令指针（`PC` 寄存器）去 `maps` 里查找自己所在的内存段（例如沙箱实际加载在 `04000000-04005000 r-xp`），核对该行末尾映射的 `.so` 路径是否包含同一个包名，同时检查 `status` 里的 `TracerPid:` 是否为 `0`。手工挂载真机拷来的静态假文件（里面写着 `7f9b200000-`）一比对当前 `PC` 地址对不上，当场穿帮。
- **`NEXUS-RE OS` 怎么解决**：
  - 内核级 ARM64 执行器原生拦截并处理底层 `SVC #0` 系统调用，同时由 `jnivfs` **根据当前沙箱真实的 `.so` 加载基址（`04000000-`）、PID 与包名实时合成前后完全一致的虚拟 `/proc/self/{maps,cmdline,status}`**，交叉校验一次通过。

#### 3. 具体踩坑情况三：全程零报错、也顺利返回了一串签名字符串，但发给服务端永远提示 `签名无效 / 401`
- **你看到的现象**：模拟器日志干干净净，调用签名接口也返回了一串格式整齐的十六进制签名字符串；但把这串签名带进实际 HTTP 请求发给服务器时，100% 被拒收。
- **底层是什么原因导致的**：
  - 很多风控 `.so` 为了拖延逆向排查时间，特意设计了**“静默假签名分支（Honeypot / Decoy Branch）”**：当它发现某个隐藏校验参数（例如前置初始化算出的 32 位校验因子 `auth_factor`）没传或数值不对时，**故意不报错、不崩溃**，而是走入另一条分支，用一套假常数拼出一段格式一模一样的假签名返回给你（例如内置样本在默认 `guard=0` 时正常返回 `"HONEYPOT-FAKE-0000DEAD"`），让你误以为环境已经补通了。
- **`NEXUS-RE OS` 怎么解决**：
  - 运行 `jnisolve signWithGuard "pay=999"`：内核先记录默认参数下的基准输出，同时自动提取参数上的 32 位算术门控条件（如捕获到 `((w3 ^ 0x13572468) * 0x045d9f3b) == 0x8b803610`），通过模逆运算直接反推出隐藏校验参数 `0x41504558`（ASCII `"APEX"`），自动重跑并对比两条分支差异——既能当场识破默认结果是假签名，又能直接拿到真实签名 `"NXAPEX-REAL-9C576F0BFE295662"`。

```text
# 在系统终端内执行（或直接运行：script docs/demo_anti_unidbg.nx）
nexus> open samples/arm64_anti_unidbg_demo.so    # 加载 ARM64 .so（自动跑完初始化函数与 JNI_OnLoad 动态注册）
nexus> jnivfs cat /proc/self/maps                # 查看自动对齐了包名与 04000000- 加载基址的虚拟内存映射表

# 1. 普通模拟运行：signWithGuard 是 JNI 方法名，"pay=999" 是传给它的明文业务参数
#    （此时未传隐藏的第 2 个整数参数，默认填 0，样本不报错但走入了假分支）：
nexus> jnirun signWithGuard "pay=999"            # -> 输出假签名 "HONEYPOT-FAKE-0000DEAD"

# 2. 传入同样的方法名与业务参数，用 jnisolve 自动反推隐藏校验参数：
nexus> jnisolve signWithGuard "pay=999"          # -> 反推出隐藏参数 0x41504558 ("APEX")，拿到真签名 "NXAPEX-REAL-9C576F0BFE295662"
```

---

### 场景三：拿到的 `.so` 头部被抹掉打不开，或进程禁止挂载调试器

当样本连静态反编译大门都不让你进，或者核心密钥根本不在磁盘文件里时，常见的是以下两种具体故障：

#### 1. 具体报错情况一：`.so` 拖进 IDA / Ghidra 弹窗报节头表损坏（`SHT invalid`），打开后无导出函数且代码段全是乱码
- **你看到的现象**：从加固包提取或从内存粗暴抠出来的 `.so`，用 `readelf -S` 查看显示节数量为 `0` 或偏移越界；拖进 IDA / Ghidra 要么报错拒绝加载，要么强行按二进制打开后没有函数列表，跳去代码段看到的也不是合法指令。
- **底层是什么原因导致的**：
  1. **利用加载器与反编译器的解析差异抹除 `Elf64_Shdr`**：Android 系统的动态链接器 `linker64` 在运行程序时只读程序头表（`PT_LOAD` 决定怎么映射内存、`PT_DYNAMIC` 决定怎么找动态符号和重定位），完全忽略文件末尾的节头表（`Section Header Table`）。加固壳趁机把 ELF 头部的 `e_shoff`、`e_shnum`、`e_shstrndx` 全部抹成 `0` 或填上垃圾值，专卡依赖节头表工作的 IDA、Ghidra 和 `objdump`。
  2. **代码段加壳加密，依赖 `DT_INIT_ARRAY` 运行期原地解密**：磁盘文件里的核心代码段（如 `.upxtext`）保存的是异或/流加密后的密文，必须等 `.so` 被装入内存并跑完 `.init_array` 里的初始化构造函数后，内存里才会出现真正的机器码。光修文件头不跑初始化，打开看到的依然是密文。
- **`NEXUS-RE OS` 怎么解决**：
  - 内核加载器与 `linker64` 一样仅凭 `PT_LOAD` + `PT_DYNAMIC` 直接把无节表的 `.so` 映射进隔离沙箱，在无任何断点篡改的环境下先跑完 `DT_INIT_ARRAY` 把代码段原地解密为明文；
  - 随后执行 `sofix dump disk/repaired_vault.so`：内核从内存里的 `PT_DYNAMIC` 标签（`DT_SYMTAB`、`DT_STRTAB`、`DT_GNU_HASH`、`DT_RELA` 等）反向推算各区段精确边界，**自动重建 13 项标准 `Elf64_Shdr` 节头表并修复段偏移对齐**，输出一个 IDA 能直接打开看伪 C、宿主机也能直接 `dlopen` 调用的标准 `.so`。

#### 2. 具体报错情况二：`gdb -p` / `frida -p` 报 `Operation not permitted` 挂不上，单拿静态文件跑又因空指针崩溃
- **你看到的现象**：目标进程在运行中，你想挂调试器上去看参数，系统直接拒绝附加（`ptrace: Operation not permitted`），强行绕过还会触发 `TracerPid` 检测导致进程退出；而如果你只把磁盘上的静态可执行文件拿出来单独调它的校验函数（如 `verify_session_mac`），一跑就崩在空指针读取上，符号执行也算不出结果。
- **底层是什么原因导致的**：
  - 加固进程启动时通过 `prctl(PR_SET_DUMPABLE, 0)` 或双进程互相 `ptrace` 占满调试槽位，堵死了在线动态挂载。
  - 同时，该校验函数并不是纯无状态函数——它内部会读取一个全局变量指针，指向程序启动握手后才通过 `malloc` 动态分配在堆内存（例如 `0x04802000`）里的会话密钥结构体。只加载磁盘静态文件时，还没跑过前置网络握手，这个堆指针是 `0x0`、堆内存也是空的，自然一跑就崩、没法求逆。
- **`NEXUS-RE OS` 怎么解决**：
  - 绕开在线 `ptrace` 对抗，直接将离线转储的 Linux `ET_CORE`（进程 core dump 内存快照）通过 `minidump load` 载入沙箱：内核把快照里的堆内存页（含 `0x04802000` 处的现成动态会话密钥）、栈内存与寄存器原址恢复，紧接着直接运行 `angr solve` 即可结合堆上现成密钥反推出正确输入参数。

```text
# A. 修复抹掉节头表的加壳 .so，并根据期望返回值反推输入参数：
nexus> open samples/corrupted_packed_demo.so
nexus> sofix dump disk/repaired_vault.so                         # 跑完初始化解密并重建 13 项节表，存到持久化盘 disk/repaired_vault.so
nexus> angr solve compute_vault_token --ret 0x1df8cfc551541af9   # compute_vault_token=目标函数；--ret=期望返回值 -> 反推出输入 0x1337c0de

# B. 加载离线进程 core dump 快照，结合 0x04802000 堆内存里的动态密钥反推输入：
nexus> minidump load samples/live_heap_session.core              # 原址恢复进程堆、栈与寄存器
nexus> angr solve 0x04001051 --ret 0x054ebb8ea8102d1c            # 0x04001051=无符号函数起始地址；--ret=期望返回值 -> 反推出输入 0x5150cafe
```

---

### 场景四：算法看懂了，但手写改写成 C 代码总是算不对

很多时候逆向的最终目的不是“看懂就完事”，而是要把 `.so` 或 Windows `.dll` 里的核心签名/加密函数独立剥离出来，编译成自己服务端或测试工具能直接调用的 C 库。手工搬运时最常卡在下面两步：

#### 1. 具体报错情况一：复制 IDA / Ghidra 导出的伪 C 代码去编译，`gcc` 报满屏未定义宏与类型冲突错误
- **你看到的现象**：把反编译器窗口里的伪 C 代码保存成 `algo.c` 跑 `gcc -c algo.c`，立刻报几十条 `implicit declaration of function 'HIBYTE' / '__ROL4__' / '_OWORD'` 以及指针强转左值错误。
- **底层是什么原因导致的**：
  - 反编译伪代码的设计目标是辅助人工阅读，里面大量使用反编译器私有的截断/拼接宏（`LODWORD`、`BYTE2`、`__PAIR64__`），还会忽略只读数据段（`.rodata`）里的全局查表数组定义，无法直接作为合法 C99 源码交给编译器。

#### 2. 具体出错情况二：花一天照着汇编手工改写成能编译的 C 代码，但算出来的结果跟原程序完全对不上
- **你看到的现象**：自己改写的 C 函数编译没任何警告，喂入同样的测试入参，原 `.so` 算出 `0x98cb7db1c80c765c`，你改写的 C 函数却算出另一串完全不同的数；对着几百行循环逐行肉眼排查也找不到哪一步偏了。
- **底层是什么原因导致的**：
  - 现代编译器开启 `-O2 -msse2 -fstack-protector-strong` 编译算法函数时，生成的底层指令有三个极易写错的细节：
    1. **隐式位宽截断与符号扩展误差**：x86_64 汇编里写 32 位寄存器（如 `add eax, ecx`）会自动把 `rax` 高 32 位清零，带符号读取 `movsx` 与无符号读取 `movzx` 只差一个字母；手写改写成 `uint64_t` 或 Python 整数运算时只要漏写一处 `& 0xFFFFFFFFU` 或写反一次有符号右移，经过 6 轮循环扩散后结果就会完全失真。
    2. **128 位 SSE2 向量指令（`XMM0..XMM15`）通道语义弄混**：编译器常把多轮混淆优化成 `movdqu`、`paddd`（4 个 32 位整数并行相加，**通道之间不进位**）、`pshufd xmm1, xmm0, 0x4e`（按四进制掩码重排 4 个 32 位通道顺序）和向量移位 `pslld`/`psrld`；人工翻译掩码顺序或小端字节序只要错一位就会全盘算错。
    3. **漏抠 `.rodata` 非线性常量表或崩在 TLS 栈保护上**：算法通过 `RIP` 相对偏移访问 `.rodata` 段里的 256 字节自定义 `S-Box` 和轮密钥表（手抄二进制起止偏移错 1 个字节就全错）；同时函数开头带有 `mov rax, qword ptr fs:[0x28]` 读取 Linux 线程局部存储（TLS）栈保护金丝雀，如果自建的简易沙箱没配置好 `IA32_FS_BASE` 与 `FXSAVE64` 向量上下文，原函数连跑都跑不起来，根本没法逐轮对答案。
- **`NEXUS-RE OS` 怎么解决**：
  - Ring-3 沙箱原生开启硬件 `SSE2`（`XMM0..XMM15`）并自动初始化 Linux `fs:[0x28]` 栈金丝雀，常规 `-O2` 编译的 `.so` 与 Windows x64 `.dll` 无需特殊编译参数即可原样运行；
  - 宿主机执行一条 `./nxre slice`：内核切片器自动提取目标函数的完整多基本块循环、内部子函数调用以及它引用的 `.rodata` 常量表（自动内联为 `static const uint8_t[]` 数组），把 `XMM` 128 位向量指令精确还原为标准 C99 通道联合体运算，生成**零外部依赖的标准 C99 源码**；
  - **自动完成 1,000 组随机输入硬件对拍**：宿主机自动用 `gcc -O2 -shared` 把导出的 `.c` 编译成原生 `.so`，并随机生成 **1,000 组输入向量**，逐组比对“新编译 C 代码”与“沙箱内原二进制”的硬件执行返回值——**1,000 / 1,000 组全部零误差吻合**后才交付结果。

```bash
# 宿主机一条命令提取可编译 C 代码（支持常规 -O2 编译的 Linux/Android .so、ELF 以及 Windows x64 .dll）：
#   第 1 参数 : 待提取的本地二进制文件
#   第 2 参数 : 目标函数名（或十六进制起始地址，如 0x040012c0）
#   -o        : 导出的 .c 源码、编译好的新 .so 与验算程序的保存目录
#   --verify  : 自动生成 1000 组随机输入，对比“新 C 代码”与“原二进制”结果是否 100% 一致
./nxre slice build/initrd_root/samples/wild_simd_tls_cipher.so wild_seal_simd -o build/sliced_out --verify 1000
```

---

### 场景五：发布版程序符号被删光，还套了平坦化混淆状态机

分析正式发布的商业客户端、大型后台服务或固件二进制时，往往还没开始看算法，就先被“找不到函数在哪”和“控制流绕晕”拦住了：

#### 1. 具体困境一：`strip --strip-all` 删光符号表 + C++ 虚表间接跳转，打开满屏全是 `sub_401xxx`
- **你看到的现象**：用 `nm` 或 `readelf -s` 查看文件提示 `no symbols`；反编译列表里几千个函数全叫 `sub_401050`、`sub_4023a0`，代码里到处是 `call qword ptr [rax + 0x18]` 这种寄存器间接调用，既不知道当前类叫什么，也不知道这一跳究竟调到了哪个函数。
- **底层是什么原因导致的**：
  - 发布构建流程执行了 `strip` 移除 `.symtab` 和 `.strtab` 调试符号表；同时 C++ 多态方法调用在底层编译为通过对象头部的 `vptr` 虚表指针偏移寻址，不解析只读段里的 RTTI 类型元数据就无法关联类名与虚函数槽位。
- **`NEXUS-RE OS` 怎么解决**：
  - 就算 `.symtab` 被删光，现代编译器为了支持栈回溯与异常处理，仍会在二进制中保留 `.eh_frame`（ELF）或 `.pdata`（Windows PE）异常展开帧表。执行 `unwind` 与 `rtti` 后，内核自动从展开帧精确恢复出 **`1,067` 个无符号函数的起止边界**、关联 `.rela.plt` 还原外部导入函数名，并利用 4 核 CPU 并行扫描交叉引用与 C++ `typeinfo` 结构体，直接把匿名虚表还原回可读的类继承结构（如 `ZenithVaultCipher : public CipherModule`）。

#### 2. 具体困境二：点进核心函数只有一个几百行的 `while-switch` 死循环（OLLVM 控制流平坦化）和算术混淆
- **你看到的现象**：函数原本只有十几行逻辑，被混淆器改写成了一个巨大的 `while(1) { switch(state) { case 0x1100: ... case 0x2200: ... } }` 分发器，所有代码块都被拍平塞进几十个并列 `case` 里靠状态号跳来跳去；连一句简单的加法 `x + y` 都被替换成 `(x ^ y) + 2 * (x & y)` 这类复杂的位运算组合（MBA 混合布尔算术），人工根本没法顺着读，用传统进程级 Fuzz 重启跑一次又要好几毫秒，很难快速撞开多层校验。
- **`NEXUS-RE OS` 怎么解决**：
  - 执行 `deflat` 自动识别状态分发变量（如 `0x1100 -> 0x2200 -> 0x3300 -> 0x4400 -> 0x7777`）并重建真实前后跳转关系；执行 `mba` 对混淆表达式做 256 组全向量代数等价测试，自动将其化简回最简算式（如 `x + y`）；
  - 执行 `fuzz 400 AAAA` 启动内核态覆盖率引导灰盒 Fuzzer：基于 **4KB 页级写时复制脏页快照（`cowsnap`）**，每轮变异输入无需重新加载进程，仅微秒级回滚被写脏的内存页，实测 **77 次快照执行**即可自动演化跑通 4 层平坦化状态机，找出目标输入 `"FUZ!"`。

```text
# A. 恢复去符号大型程序的函数边界、导入名、UTF-16 宽字符串与 4 核并行交叉引用：
nexus> open samples/commercial_stripped_app.elf
nexus> unwind ; wstrings ; scale bench             # 找回 1,067 个无符号函数并在 4 核上并行建立 O(1) 哈希索引

# B. 还原 C++ 类虚表、去除 OLLVM 平坦化与算术混淆，并用快照 Fuzzer 自动撞开多层状态机：
nexus> open samples/cpp_ollvm_lab
nexus> rtti ; deflat ; mba                         # 还原类名/vtable、重连 switch 状态机转移边、化简 MBA 混淆算式
nexus> fuzz 400 AAAA                               # 从初始种子 AAAA 出发跑最多 400 轮快照变异（第 77 轮命中目标 "FUZ!"）
```

---

## 三分钟上手：编译、启动与一键体验

也可以先在浏览器打开 [GitHub Pages 在线交互终端](https://overkazaf.github.io/nexus-re-os/#playground) 免安装体验；本地构建步骤如下（Ubuntu 22.04 / 24.04 或 Debian）：

```bash
# 1. 安装编译工具链与 QEMU
sudo apt-get update && sudo apt-get install -y \
    build-essential nasm qemu-system-x86 grub-pc-bin xorriso mtools gdb \
    mingw-w64 gcc-aarch64-linux-gnu binutils-aarch64-linux-gnu \
    binutils-riscv64-linux-gnu python3

# 2. 编译微内核、16 个插件与 17 个练习样本，生成 build/nexus-re.iso (7.1 MB)
make -j$(nproc) all

# 3. 任选一种方式运行：
./nxre inspect build/initrd_root/samples/wild_simd_tls_cipher.so   # 方式 A（最常用）：宿主机一条命令直接分析文件
make demo                                                          # 方式 B：一键自动跑通 6 组实战案例并在宿主机编译验算
make run                                                           # 方式 C：打开 1280x800 图形工作台 + 终端同步交互
make run-headless                                                  # 方式 D：纯命令行无头模式（适合 SSH 服务器 / 容器）
```

<details>
<summary>图形工作台与终端常用快捷键（F1 - F9）</summary>

| 快捷键 | 等价命令 | 作用说明 |
| :---: | :--- | :--- |
| `F1` | `help` | 查看内核内置命令与已加载插件命令 |
| `F2` | `bp set / del .` | 下普通软件断点（若目标有代码段 CRC 自检，请改用 `pghook` 或 `frida`） |
| `F3` / `F4` | `view cov` / `view toggle` | 显示代码执行覆盖率 / 切换右侧栈透视、书签、内存熵视图 |
| `F5` | `run` / `cont` | 在隔离用户态沙箱中启动或继续运行目标程序 |
| `F6` | `view decomp` | 切换左侧主视图：反汇编 (`Disasm`) / `NXIR SSA` 中间层 / 伪 C 代码 (`Pseudo-C`) |
| `F7` / `F8` | `step 1` / `trace 10` | 单步执行 1 条指令 / 连续追踪 10 条指令并打印寄存器变化 |
| `F9` | `rstep 1` | **时间倒流回退**：往回退 1 条指令，恢复之前的寄存器与栈内存（大范围快照用 `cowsnap`） |

</details>

---

## 宿主机命令行 `nxre` 与全参数说明

分析你自己电脑上的 `.so`、`.dll` 或 `.elf` 文件时，不需要把文件打包进 ISO 镜像，直接在宿主机用 `./nxre` 即可（底层通过 `COM2` 串口自动把文件流式推入虚拟机内存并拉回结果）：

```bash
# 1. 快速查看文件格式、节表、导出接口与函数列表
./nxre inspect /path/to/target_lib.so --json

# 2. 提取目标函数为独立 C99 源码，自动调用 gcc 编译新 .so 并做 1000 组随机输入对拍
./nxre slice /path/to/target_lib.so target_func -o build/sliced_out --verify 1000

# 3. 已知返回值反推输入参数，并导出标准 Z3 (.smt2) 求解脚本（加壳 .so 会自动先脱壳）
./nxre solve /path/to/corrupted.so compute_vault_token --ret 0x1df8cfc551541af9 -o build/smt_out
./nxre solve /path/to/libarm64.so signWithGuard --arg "pay=999"

# 4. 同时挂载多个零字节修改钩子（最多 64 个）
./nxre hook /path/to/target_lib.so fn_a,fn_b,fn_c:ret=1

# 5. 对本地任意文件批量执行自定义内核命令（用分号分隔）
./nxre cmd /path/to/target_elf "unwind; pdc main; audit"
```

| 参数 / 选项 | 填什么 | 具体作用说明 |
| :--- | :--- | :--- |
| `<文件>`（第 1 位置参数） | 本地二进制路径（`.so` / `.dll` / `.elf`） | 通过串口送入沙箱内存分析，不改动宿主机上的原文件 |
| `<函数>`（第 2 位置参数） | 函数名（如 `wild_seal_simd`）或地址（如 `0x04001051`） | 指定要提取 C 代码或反推参数的目标函数；去符号文件直接填起始地址 |
| `-o <目录>` | 宿主机输出目录（默认 `build/nxre_out`） | 存放导出的 `.c` 源码、编译好的 `lib*_sliced.so` 或 Z3 `.smt2` 脚本 |
| `--verify <次数>` | 正整数（默认 `64`，推荐 `1000`） | 用于 `slice`：生成 N 组随机输入，核对新 C 代码与原程序的返回值是否完全一致 |
| `--ret <返回值>` | 十六进制或十进制数（如 `0x1df8cfc551541af9`） | 用于 `solve`：设定想要函数算出的目标返回值，反推出对应的输入参数 |
| `--arg "<字符串>"` | 明文字符串（如 `"pay=999"`） | 用于 ARM64 JNI `solve`（传业务入参以反推隐藏校验参数），或 `hook` 时传给 `run` 的启动参数 |
| `fn1,fn2[:ret=值]` | 逗号分隔的函数名（最多 64 个） | 用于 `hook`：零字节修改监控多个函数；末尾加 `:ret=1` 可在返回时强改返回值 |
| `--json` / `--iso <路径>` | 可选开关 | `--json` 让 `inspect` 输出 JSON 结构；`--iso` 指定自定义启动镜像 |

> 若你在 `make run` 交互界面内手工导出了文件（路径带 `disk/` 前缀，如 `bundle pack disk/out.tar`），关机后在宿主机运行 `make artifacts` 即可一键提取至 `build/exported_artifacts/`；也可用 `python3 targets/tools/nxartifact.py mini-iso --target ./xxx.so -o build/my.iso` 生成单样本独立启动微镜像。

---

## 如何搭配 AI Agent 使用：接入方式与四个实战样例

平时直接让大模型（如 Claude Code、Cursor 或自建 Agent）在宿主机上跑 `gdb` / 看 IDA 伪代码做逆向，很容易撞上三个实际问题：
1. **不敢让 AI 在本机乱跑未知二进制**：Agent 试跑未知程序或变异输入时一旦触发恶意逻辑可能污染宿主机；而在 `NEXUS-RE OS` 中，所有执行都关在独立 QEMU 虚拟机的 Ring-3 页表沙箱里，崩了约 1 秒就能无状态冷启动重来。
2. **大模型直接翻译汇编极易出“算术幻觉”**：让 LLM 照着 `-O2` `SSE2` 汇编自己写 C/Python 代码，经常漏掉 32 位截断或搞反向量通道，生成的代码看似能编译，算出的哈希却全错。搭配本系统时，Agent 不靠猜去改写算法，而是直接调用 `nxre_slice_c99` 由内核切片导出 C99 并完成 **1,000 组随机输入硬件对拍（`mismatches=0`）**，用硬件真值兜底。
3. **内置命令不够用时，Agent 可自己写 `.rpl` 插件扩展内核**：遇到特殊常量扫描或定制断点逻辑，Agent 可现场生成几十行 C++ 代码，调用 `nxre_hotload_rpl` 在 1 秒内编译并经 `COM2` 串口免重启推入内核运行。

### 三种接入方式：MCP Server、终端 Agent、Python Function-Calling

#### 方式 A：挂载标准 `stdio` MCP Server（适用于 Claude Code / Cursor / Cline / Windsurf）

仓库内置零第三方依赖的 MCP 服务端 [`targets/tools/nxre_mcp_server.py`](targets/tools/nxre_mcp_server.py)，暴露 6 个原子逆向工具（`nxre_inspect`、`nxre_slice_c99`、`nxre_solve_input`、`nxre_stealth_hook`、`nxre_kernel_cmd`、`nxre_hotload_rpl`）：

```bash
# 1. 先在本地自检 MCP 握手与实机 QEMU 调用是否正常：
python3 targets/tools/nxre_mcp_server.py --self-test

# 2. 一条命令注册到 Claude Code：
claude mcp add nxre -- python3 $(pwd)/targets/tools/nxre_mcp_server.py
```

如果在 **Cursor**（`.cursor/mcp.json`）或 **Claude Desktop / Cline** 中配置，填入以下 JSON 即可：

```json
{
  "mcpServers": {
    "nexus-re-os": {
      "command": "python3",
      "args": ["/你的绝对路径/nexus-re-os/targets/tools/nxre_mcp_server.py"]
    }
  }
}
```

#### 方式 B：终端编程 Agent 直接调用 `./nxre`（适用于 Claude Code / Codex CLI / OpenCode）

无需配置 MCP 时，只需在项目根目录的 `CLAUDE.md` 或 `.cursorrules` 中加入 4 行工具约束，Agent 就会自动调 `./nxre` 分析任意二进制：

```markdown
分析本地 .so / .dll / .elf 二进制时，请调用仓库下的 ./nxre 在 QEMU 隔离微内核中执行，不要在宿主机直接运行未知样本，也不要手工凭猜测改写汇编算法：
1. 查格式、导出表与节区健康度：`./nxre inspect <file> --json`
2. 提取函数为可编译 C99（带 1000 组硬件对拍）：`./nxre slice <file> <func> -o build/sliced_out --verify 1000`
3. 反推输入参数或排查 Android JNI 假签名分支：`./nxre solve <file> <func> [--ret <hex>] [--arg "<payload>"]`
4. 零字节修改同时监控多函数（最多 64 个）：`./nxre hook <file> fn1,fn2[:ret=1]`
```

#### 方式 C：Python 脚本对接 OpenAI / DeepSeek / 本地 Ollama Function-Calling

仓库提供了零依赖示例脚本 [`targets/tools/examples/agent_auto_triage.py`](targets/tools/examples/agent_auto_triage.py)（也可运行 `nxre_mcp_server.py --openai-schema` 导出标准 OpenAI `tools` JSON）：

```bash
# 不配置 API Key 也可直接运行离线实机工具调用链演示：
python3 targets/tools/examples/agent_auto_triage.py --offline-demo

# 接入 DeepSeek / OpenAI / 本地 Ollama (例如 qwen2.5-coder) 跑自然语言任务：
OPENAI_BASE_URL="http://localhost:11434/v1" OPENAI_MODEL="qwen2.5-coder:14b" \
python3 targets/tools/examples/agent_auto_triage.py \
    build/initrd_root/samples/arm64_anti_unidbg_demo.so \
    "排查 signWithGuard(\"pay=999\") 为什么算出的签名发给服务器总报 401，找出真实签名参数"
```

---

### 样例一：让 Agent 排查 Android `.so` 零报错却报 401 的“假签名”陷阱

- **发给 Claude Code / Cursor 的自然语言指令**：
  > “我手头有个 `build/initrd_root/samples/arm64_anti_unidbg_demo.so`，调用 `signWithGuard("pay=999")` 时模拟器没报错也拿到了签名，但线上服务器一直返 401。帮我用 `nxre` 工具查清楚原因，并把正确的签名结果拿出来。”
- **Agent 自动执行的工具调用链与实机返回**：
  1. **调用 `nxre_inspect`** -> 返回 JSON 显示 `arch: "arm64"`，导出表仅有一个 `JNI_OnLoad @ 0x04000694`（说明走 `RegisterNatives` 动态注册），内部发现函数 `raw_svc_read_file` 与 `fn_apex_anti_unidbg_signer @ 0x040002cc`。
  2. **调用 `nxre_solve_input(function="signWithGuard", jni_arg="pay=999")`** -> 内核自动处理 12 次内联 `SVC #0` 系统调用与自洽 `/proc/self/maps`，返回诊断报告：
     ```text
     Baseline (Naive Unidbg arg=0) : "HONEYPOT-FAKE-0000DEAD" [DECOY / HONEYPOT BRANCH]
     Solved Guard Witness          : auth_factor = 0x41504558 ("APEX") [INVERTED MOD 2^32]
     Verified True Signature       : "NXAPEX-REAL-9C576F0BFE295662" [REAL PRODUCTION BRANCH UNLOCKED]
     ```
  3. **Agent 输出结论**：明确指出 `signWithGuard` 的真实 JNI 签名为 `(Ljava/lang/String;I)Ljava/lang/String;`，包含第 2 个隐藏整型校验因子；默认传 `0` 会静默落入欺骗分支返回假签名，传入模逆解出的 `0x41504558`（`"APEX"`）即可拿到真实签名。

### 样例二：让 Agent 无幻觉提取 `-O2 SSE2` 加密函数并封装为 Python SDK

- **发给 Agent 的自然语言指令**：
  > “把 `build/initrd_root/samples/wild_simd_tls_cipher.so` 里的 `wild_seal_simd` 签名函数剥离成独立 C 动态库，确保结果跟原 `.so` 完全一致，再帮我写个能直接调它的 Python 函数并验证输出。”
- **Agent 自动执行流程**：
  1. Agent 不去肉眼猜汇编，直接调用 **`nxre_slice_c99(binary_path=".../wild_simd_tls_cipher.so", function="wild_seal_simd", out_dir="build/sliced_out", verify_vectors=1000)`**。
  2. 内核自动提取 9 个基本块循环、22 条 `SSE2 XMM` 向量指令、`fs:[0x28]` 栈金丝雀与 `.rodata` 中的 288 字节 S-Box/轮密钥表，编译出 `build/sliced_out/libwild_seal_simd_sliced.so`，并返回 **`1000 / 1000 randomized vector pairs MATCHED (mismatches=0)`**。
  3. Agent 拿到已通过千次硬件对拍的 `.so` 后，直接编写 8 行 `ctypes` 绑定代码并在本地实测跑出 `wild_seal_simd(0x1337cafebabe0001, 0x4e45585553524531) == 0x98cb7db1c80c765c`，全程零算术误差。

### 样例三：用 Python 对接 OpenAI / DeepSeek / 本地 Ollama 自动脱壳求逆

想把 `NEXUS-RE OS` 嵌进你自己的自动化批量分析流水线时，可直接导入 [`nxre_mcp_server.py`](targets/tools/nxre_mcp_server.py) 中的 `to_openai_tools()` 与 `dispatch_tool()`，只需二十几行 Python 即可构建一个能自动“查壳 -> `sofix` 脱壳修节表 -> `angr` 反推序列号”的 Agent：

```python
import json
from openai import OpenAI  # 也可用标准库 urllib（参考 targets/tools/examples/agent_auto_triage.py）
import sys; sys.path.insert(0, "targets/tools")
import nxre_mcp_server as nxre_mcp

client = OpenAI(base_url="https://api.deepseek.com/v1", api_key="YOUR_KEY")
messages = [
    {"role": "system", "content": "你是二进制逆向 Agent，优先调用 nxre_* 工具在沙箱内实测取证。"},
    {"role": "user", "content": "文件 build/initrd_root/samples/corrupted_packed_demo.so 被抹了节表，"
                                "请修复它并反推哪个输入能让 compute_vault_token 返回 0x1df8cfc551541af9。"}
]

while True:
    resp = client.chat.completions.create(model="deepseek-chat", messages=messages, tools=nxre_mcp.to_openai_tools())
    msg = resp.choices[0].message
    messages.append(msg)
    if not msg.tool_calls:
        print(msg.content)  # -> 输出修复后的路径与反推出的输入参数 0x1337c0de
        break
    for tc in msg.tool_calls:
        out = nxre_mcp.dispatch_tool(tc.function.name, json.loads(tc.function.arguments))
        messages.append({"role": "tool", "tool_call_id": tc.id, "content": out})
```

### 样例四：让 Agent 现场写 C++ `.rpl` 插件并免重启热注入内核

当内置命令满足不了某个特殊样本的定制取证需求时（例如需要在 `sofix` 脱壳后的内存里自动扫描特定 64 位乘法魔数并打上书签），Agent 可以直接调用 **`nxre_hotload_rpl`** 工具，把现场生成的 C++20 代码热注入正在运行的微内核：

```json
{
  "name": "nxre_hotload_rpl",
  "arguments": {
    "target_sample": "samples/corrupted_packed_demo.so",
    "plugin_name": "ai_magic_scanner",
    "invoke_cmd": "aimagic",
    "cpp_source": "#include <nexus_plugin.h>\nstatic const nexus_api_t *g_api;\nstatic int cmd_aimagic(int, char**) {\n  uint64_t base = g_api->target_base(), val = 0;\n  for (size_t off = 0x1000; off < 0x1800; ++off) {\n    if (g_api->read_mem(base + off, &val, 8) && val == 0x517cc1b727220a95ULL) {\n      g_api->add_bookmark(base + off, \"AI_FOUND_MAGIC\");\n      g_api->printf(\"[AI-RPL] Found 64-bit cipher constant @ 0x%llx\\n\", (unsigned long long)(base + off));\n    }\n  }\n  return 0;\n}\nstatic int on_load(int id, const nexus_api_t *api) { g_api = api; return api->register_cmd(id, \"aimagic\", \"aimagic\", \"Scan cipher magic\", cmd_aimagic) ? 0 : -1; }\nstatic void on_unload(int) {}\nNEXUS_DECLARE_PLUGIN(\"ai_magic_scanner\", \"1.0.0\", \"AI-Agent\", \"Live hotload scanner\", on_load, on_unload);\n"
  }
}
```

- **实机返回**：`COM2_ACK=OK`（1 秒内完成 `ELF64 ET_REL .rpl` 编译与 `COM2` 注入，无需重启 QEMU），紧接着执行新注册的 `aimagic` 命令直接打印 `[AI-RPL] Found 64-bit cipher constant @ 0x400112a`（完整自动化流程可直接运行 `python3 targets/tools/ai_re_agent.py --case sofix` 观看）。

---

## 工具选型建议：什么时候该用 Frida / Unidbg，什么时候用它

`NEXUS-RE OS` 不是为了替代常规场景下的 IDA、Frida 或 Unidbg，而是专门在它们遇到底层对抗或交付瓶颈时补位：

| 序号 | 你手头的任务场景 | 推荐工具 | 原因说明 |
| :-: | :--- | :--- | :--- |
| 1 | 常规可调试 App，想边点界面边抓 Java / 高层 API 参数 | **Frida** | 无底层代码自检时，真机动态挂钩最快 |
| 2 | 普通 Android `.so`，只依赖常规 `libc` 和少量简单 JNI 接口 | **Unidbg**（或本系统 `jnirun`） | 常规模拟即可跑通；用本系统可省去写 Java 桩代码 |
| 3 | Frida 一挂就闪退，或要同时无痕监控 >4 个函数 | **NEXUS-RE OS** (`frida` / `./nxre hook`) | 内核层硬件断点与 64 槽页表钩子，进程零注入且代码 0 字节修改 |
| 4 | 一开 Stalker 或单步调试就超时卡死、跳进错误分支 | **NEXUS-RE OS** (`vclock step 16`) | 内核接管 `RDTSC` / `CNTVCT_EL0` 计时，每次读取固定递增 |
| 5 | 代码边跑边在同一地址反复解密覆盖（多波 SMC） | **NEXUS-RE OS** (`smc arm` / `smc waves`) | 页表权限切换自动拍下每一层代码快照，不丢前序逻辑 |
| 6 | 进程禁止 `ptrace` 挂载，但计算依赖运行期堆内存里的密钥 | **NEXUS-RE OS** (`minidump load` + `angr`) | 直接离线加载 core dump 快照，结合堆内存反推输入 |
| 7 | Unidbg 报未处理系统调用，或 `/proc/self/maps` 校验不过 | **NEXUS-RE OS** (`jnivfs` + `jnitrace`) | 内置 ARM64 `SVC #0` 分发，自动对齐包名与加载基址 |
| 8 | 模拟没报错、也拿到了签名字符串，但服务器校验总失败 | **NEXUS-RE OS** (`jnisolve`) | 自动识别“假签名分支”并反推出隐藏校验参数 |
| 9 | IDA / Ghidra 打开 `.so` 报错节表损坏，代码段全是密文 | **NEXUS-RE OS** (`sofix dump`) | 无痕跑完初始化解密函数后，自动补齐 13 项标准节头表 |
| 10 | 想把含循环、S-Box 查表和 SSE2 指令的函数转成 C 代码复用 | **NEXUS-RE OS** (`./nxre slice --verify 1000`) | 直接导出独立可编译 C99 源码，并完成 1,000 组硬件随机对拍 |
| 11 | 发布版二进制被 `strip` 删光符号，且含大量 C++ 虚表调用 | **NEXUS-RE OS** (`unwind` + `rtti`) | 从 `.eh_frame` / `.pdata` 找回千级无符号函数并还原 C++ 类虚表 |
| 12 | 核心函数被 OLLVM 平坦化成巨型 `switch` 循环 + 算术混淆 | **NEXUS-RE OS** (`deflat` + `mba` + `fuzz`) | 自动重连状态转移边、化简混淆算式，并用 4KB 页级快照 Fuzz 撞开状态机 |

---

## 六组自动化案例流水线 (`make demo`)

<div align="center">
<img src="docs/images/nexus_ai_artifact_pipeline.svg" alt="六组自动化案例分析与 C 代码导出验证流水线" width="100%" />
</div>

运行 `make demo` 时，宿主机脚本 [`targets/tools/ai_re_agent.py`](targets/tools/ai_re_agent.py) 会自动启动虚拟机，一口气跑完上面全部典型场景，并在宿主机本地用 `gcc` 编译导出的 C 代码做交叉验算：

```bash
make demo                                              # 跑完全部 6 组案例（所有导出产物存放在 build/demo_deliverables/）
python3 targets/tools/ai_re_agent.py --case wild       # --case 可指定只跑某一组：all | sofix | jni | dll | hyperion | antiunidbg | wild
python3 targets/tools/ai_re_agent.py --dump-tools      # --dump-tools 不启动虚拟机，仅打印 14 个自动化 MCP JSON 工具定义
```

| 案例 (`--case`) | 对应样本 | 自动完成的操作与参数含义 | 宿主机最终验证结果 |
| :-: | :--- | :--- | :--- |
| 01 (`sofix`) | `corrupted_packed_demo.so` | `sofix dump` 修复被抹掉节表的 `.so` -> 在线热注入自定义插件 -> `angr solve --ret 0x1df8cfc551541af9` 反推出输入 `0x1337c0de` | 宿主机 `dlopen` 加载修复库与 `gcc` 编译 C99 输出完全一致 |
| 02 (`jni`) | `arm64_jni_sign_demo.so` | `jnitrace signRequest "order_id=9527&amt=100"` 自动捕获隐藏注册函数并回填 3 项 Android 属性 | 算出签名 `"NXSIGN-A64-5EAB6F17592C0E6C"`，Python 脚本复核通过 |
| 03 (`dll`) | `win64_crypto_sdk.dll` | 解析 Windows `.dll` 导出表与宽字符串 -> `trace func ComputeLicenseMac 0xcafebabe` 追踪并导出 C99 | 在 Linux 上用 `gcc -shared` 编译为原生 `.so`，返回 `0xaabe4d5519f72229` |
| 04 (`hyperion`) | `live_heap_session.core` + `anti_frida_smc_lab` | `minidump load` 恢复堆密钥反推 `0x5150cafe` -> `vclock step 16` + 零字节 Frida 钩子 + `smc dump 2` 抓取第 2 层动态代码 | `.text` `CRC32=0x52748084` 零改动，成功导出动态代码层与插件 |
| 05 (`antiunidbg`) | `arm64_anti_unidbg_demo.so` | 处理 12 次底层 `SVC #0` 与虚拟 `/proc` -> 识别默认假签名 `"HONEYPOT-FAKE-..."` -> `jnisolve` 反推出隐藏参数 `"APEX"` | 拿到真实签名 `"NXAPEX-REAL-9C576F0BFE295662"` 并打包工程 |
| 06 (`wild`) | `wild_simd_tls_cipher.so` | 原生运行标准 `-O2 -fstack-protector-strong -msse2` 动态库 -> 9 函数同时零字节 `pghook` -> `slice` 提取含 S-Box 与 SSE2 的 C99 | 宿主机 `gcc -O2 -shared` 编译新 `.so`，`1000 / 1000` 随机输入对拍通过 |

---

## 系统架构、目录结构与插件扩展

系统运行在低 `320 MiB` 物理内存布局中：将待分析程序隔离在 `128 MiB` 用户态 `W^X` 沙箱区（支持 `FXSAVE64` `XMM0..XMM15` 向量上下文隔离与 Linux `IA32_FS_BASE` `fs:[0x28]` 栈保护），与内核分析区、`128 MiB` 大文件符号/快照分配区和 `16 MiB` 热加载插件区严格隔离。

```text
nexus-re-os/
├── nxre                        # 宿主机统一命令行入口（串口免重打包直传文件、C99 切片千次对拍、参数求解、无痕 Hook）
├── kernel/                     # 64 位 4 核 SMP 裸机微内核（无宿主 libc 依赖，内核态 0 条 XMM 指令）
│   ├── arch/                   # Multiboot2 引导、FPU/SSE 上下文切换、GDT/IDT、APIC 多核、DR0-DR3、4-KiB W^X 页表
│   ├── core/                   # 物理页与堆分配器、扩容 TarFS、支持 SSE2 与 TLS 栈保护的 Ring-3 用户态沙箱
│   ├── debug/                  # COM2 NXIO 文件流总线、64 槽零字节 pghook、4-KiB 脏页 cowsnap、Z3 smt2、VClock/SMC、Fuzzer
│   └── drivers/                # 双串口驱动 (COM1 命令交互 + COM2 文件流/热插件/GDB)、1280x800 帧缓冲、ATA 持久化磁盘
├── re_core/                    # 核心逆向分析引擎
│   ├── func_slicer.cpp         # 多基本块循环 + .rodata 查表 + SSE2 向量 C99 函数切片器与 1,000 向量硬件对拍器
│   ├── disasm_x86_64.cpp       # x86_64 / SSE2 / FS:GS 段前缀反汇编器
│   ├── elf_analyzer.cpp / pe_loader.cpp / so_rebuilder.cpp  # ELF64、无节表加载、Win64 PE32+ 与 SoFixer 节表重建
│   ├── ssa_ir.cpp / decompiler.cpp # 四架构 (x86_64/Win64/ARM64/RV64) NXIR SSA 优化与结构化伪 C 反编译
│   ├── angr_engine.cpp         # 路径状态探索与 64 位位向量模逆求解器
│   └── unwind_plt.cpp / scale_index.cpp / vuln_audit.cpp / cpp_rtti_vtable.cpp / bindiff.cpp
├── plugin_sys/                 # 内核态 ELF64 动态重定位加载器与 16 个内置 .rpl 插件 (unidbg_jni, deflat_mba 等)
├── sdk/nexus_plugin.h          # 单头文件 C++20 插件开发接口（几十行代码即可扩展新命令）
├── ui/                         # 1280x800 四分屏图形界面与串口同步 Shell
├── targets/                    # 17 个自研跨架构基准测试样本与宿主机自动化工具
│   └── tools/                  # nxre_mcp_server.py (标准 MCP 服务端)、ai_re_agent.py、examples/agent_auto_triage.py
├── tests/run_regression.py     # 双次断电冷重启 + 宿主机 gcc 编译对拍 42 项端到端回归测试
└── docs/                       # GitHub Pages 在线站点、架构矢量图与 USER_GUIDE_CN.md
```

| 损坏 `.so` 修复 · `[F6]` 伪 C · `Trace` · 参数反推 | 内置快照灰盒 Fuzzer 自动跑通四层平坦化混淆 |
| :---: | :---: |
| ![Enterprise SoFixer, Trace & angr](docs/screenshots/nexus_v8_hud_enterprise_scale.png) | ![Greybox Snapshot Fuzzer & C++ RTTI OLLVM](docs/screenshots/nexus_v7_hud_fuzzer_rtti_ollvm.png) |
| **`NXIR SSA` 中间表示与多变量约束求解** | **栈溢出边界扫描与 `SARIF v2.1.0` 报告导出** |
| ![NXIR SSA Microcode & Symbolic Execution SMT](docs/screenshots/nexus_v6_hud_ssa_symexec_smt.png) | ![CWE Vulnerability Audit & OASIS SARIF v2.1.0](docs/screenshots/nexus_v6_hud_cwe_audit_sarif.png) |

### 什么是 `.rpl` 插件文件，为什么不用普通 `.so` 或 `.ko`

在目录结构与架构图里经常出现的 **`.rpl`**，是 **`Ring-0 Relocatable Plugin`（内核态可重定位插件）** 的缩写，定位类似于 Linux 内核的 `.ko` 模块或 IDA 的插件文件，专门用来在不改动微内核主体的前提下动态扩展逆向分析能力：

1. **底层二进制格式是什么**：`.rpl` 不是私有黑盒格式，而是标准的 **`x86_64 ELF64 ET_REL` 可重定位目标文件**（可直接用宿主机 `readelf -S` 或 `objdump -d` 查看），内部额外包含一个名为 **`.nexus_plugin`** 的专用元数据节区（保存魔数 `0x5058454E` `"NEXP"`、ABI 版本号以及插件的 `on_load` / `on_unload` 入口指针）。
2. **为什么不用普通 Linux `.so` 或 `.ko`**：
   - 普通用户态 `.so` 依赖宿主操作系统的 `glibc` 与动态链接器 `ld.so`，而 `NEXUS-RE OS` 是零外部依赖的裸机微内核，内部没有 Linux `glibc`；
   - 传统 Linux `.ko` 内核模块编译时必须配置庞大的内核源码头文件树，版本稍微不对就拒绝加载；
   - `.rpl` 采用**单头文件零依赖设计**：开发者只需 `#include <nexus_plugin.h>`（[`sdk/nexus_plugin.h`](sdk/nexus_plugin.h)），执行一条 `make plugin FILE=xxx.cpp`（底层以 `-ffreestanding -mcmodel=kernel -c` 编译），1 秒即可生成几 KB 大小的独立 `.rpl` 文件。
3. **内核如何加载与免重启热插拔**：
   - 微内核在物理地址 `0x03000000` 划分了独立的 **`16 MiB` 插件内存池（Plugin Arena）**；
   - 加载 `.rpl` 时，内核内置的 ELF64 动态重定位器（[`plugin_sys/plugin_mgr.cpp`](plugin_sys/plugin_mgr.cpp)）会校验 `"NEXP"` 魔数与 ABI 版本，将代码与数据段拷入插件内存池，现场完成 `SHT_RELA`（`R_X86_64_64` / `PC32` / `PLT32` / `32S`）地址重定位，并把包含 30 余项内核能力的 **`nexus_api_t` 函数指针表**传给插件（可读写沙箱内存、反汇编、查符号、操控沙箱单步执行、注册终端新命令 `register_cmd` 或挂载硬件异常钩子 `register_trap_hook`）；
   - 系统开机自带 **16 个内置 `.rpl` 插件**（如 `unidbg_jni.rpl`、`deflat_mba.rpl`、`symexec_smt.rpl`、`enterprise_loader.rpl` 等），分析中途无需重新打 ISO 镜像、无需重启虚拟机，随时可通过 `COM2` 串口在线热加载（`plug hotload`）或卸载（`plug unload <id>`）。

<details>
<summary>展开查看：如何用 25 行 C++ 写一个不重启热加载的 .rpl 内核插件</summary>

只需包含 `sdk/nexus_plugin.h`，编译成 `.rpl` 后即可通过 `COM2` 推入正在运行的系统并立即注册新命令：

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
    return api->register_cmd(id, "hdr", "hdr", "Read target header qword", cmd_inspect_hdr) ? 0 : -1;
}
static void on_unload(int id) { (void)id; }

NEXUS_DECLARE_PLUGIN("inspect_hdr", "1.0.0", "Author", "Live hot-loadable plugin example", on_load, on_unload);
```

```bash
make plugin FILE=inspect_hdr.cpp
# 在 OS 终端输入 `plug hotload` 后，在宿主机推送：
python3 targets/tools/hotload_plugin.py build/ext_plugins/inspect_hdr.rpl --sock /tmp/nexus_com2.sock
```

</details>

<details>
<summary>展开查看：内存隔离布局、.so 脱壳修复与大文件多核索引架构图</summary>

![320MB 线性地址空间与六层系统架构](docs/images/nexus_architecture_blueprint.svg)

![SoFixer 脱壳重建与免补环境 JNI 流水线](docs/images/nexus_sofix_unidbg_pipeline.svg)

![无符号大型二进制索引扩容架构](docs/images/nexus_enterprise_scaling.svg)

![NXIR SSA、SMT、Fuzzer 与 SARIF 分析流水线](docs/images/nexus_commercial_pipeline.svg)

</details>

---

## 与主流逆向工具的对比及 42 项回归测试

<div align="center">
<img src="docs/images/nexus_competitor_matrix.svg" alt="Platform Feature Comparison" width="100%" />
</div>

| 对比维度 | NEXUS-RE OS | IDA Pro + Hex-Rays | Ghidra | Frida | Unidbg |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 代码自检与多函数无痕 Hook | 最多 64 点零字节页表钩子 + `DR0-DR3` 断点 + 固定步长虚拟时钟 | 偏静态分析，动态依赖外部调试器 | 无动态反测时沙箱 | 改写代码段易触发自检；用户态拦不住 `RDTSC` | 无虚拟计时器与 x86 内核级拦截 |
| Android 底层 `SVC #0` 与 `/proc` 校验 | 内置 ARM64 `SVC #0` 分发，自动生成包名与基址一致的虚拟 `/proc` | 不能跨架构模拟系统调用 | 无 Android 运行环境 | 依赖真机，易在 `maps` 与线程名留下特征 | 需手写 `SyscallHandler` 与文件挂载逻辑 |
| “假签名”分支识别与 Z3 协同 | `jnisolve` 自动识别假分支并反推隐藏参数；`smt2` 导出 Z3 标准脚本 | 需人工看伪代码推导逆运算 | 需自己写脚本接外部求解器 | 只能看到当前已触发的那条分支 | 默认参数不报错，容易把假签名当真结果 |
| 自修改代码、损坏 `.so` 与快照 | 逐层拍下自修改代码 + `sofix` 重建节头表 + 4KB 脏页增量快照 | 节表被抹除时需先用外部工具修复 | 无动态脱壳与节表修复 | 事后转储留不住已被覆盖的前序代码层 | 不含 ELF 节表修复，不支持 x86 / `.dll` |
| 算法提取与可编译交付 | `./nxre slice` 导出独立可编译 C99 代码，自动跑 1,000 组随机输入对拍 | 导出伪 C 仅供阅读，不能直接编译 | 导出伪 C 仅供阅读，不能直接编译 | JS 脚本依赖目标进程运行 | 调用依赖 Java 虚拟机 (JVM) |

运行全套自动化回归测试（包含两次断电冷重启、宿主机 `./nxre` 免重打包流式调用与 `gcc` 编译对拍，共 42 项检查）：

```bash
make test
```

<details>
<summary>展开查看 42 项自动化回归测试覆盖明细</summary>

- **第一次冷启动 (`#01` – `#31`)**：4 核并行扫描 (`#01`)、Ring-3 `W^X` 页权限隔离 (`#02`–`#03`)、Win64 `.dll` 与 ARM64/RISC-V64 反编译及运行 (`#04`–`#06`)、32 帧时间倒流 `rstep` 与硬件观察点 (`#07`)、工程持久化 (`#08`)、覆盖率与调用图导出 (`#09`–`#11`)、`NXIR SSA` 优化 + 类型库 + 方程求解 (`#12`–`#14`)、栈/整数溢出扫描与 `SARIF v2.1.0` (`#15`)、C++ 虚表还原 + OLLVM 反平坦化 + 算术混淆化简 (`#16`–`#17`)、内置快照灰盒 Fuzzer (`#18`)、注释同步 (`#19`)、`1,067` 个无符号函数 `.eh_frame` 恢复与哈希索引 (`#20`–`#22`)、`sofix` 脱壳修节表 (`#23`)、236 槽免补环境 JNI (`#24`)、函数级 `Trace` 与 `angr` 64 位求逆 (`#25`–`#26`)、`bundle pack` 工程打包 (`#27`)、`ET_CORE` 堆快照求逆 (`#28`)、零字节 Frida 钩子 (`#29`)、虚拟时钟与多波自修改代码捕获 (`#30`)、ARM64 `SVC #0` 与 `jnisolve` 假签名反推 (`#31`)。
- **第二次冷启动 (`#32` – `#40`)**：断电重启后核验持久化磁盘上全部归档包、修复库与工程文件的 CRC32 完整性 (`#32`–`#35`)、`bindiff LIVE` 补丁对比 (`#36`)、标准 `-O2 -fstack-protector-strong -msse2` 动态库原生运行与 SSE2/`fs:[0x28]` 反汇编 (`#37`)、含循环 + S-Box + SSE2 的 C99 函数切片对拍 (`#38`)、9 函数并发零字节 `pghook`（`modified_bytes=0`）+ 4KB 脏页 `cowsnap` + Z3 `smt2` 导出 (`#39`)、宿主机 `GNU gdb` 远程挂载调试 (`#40`)。
- **宿主机端到端验证 (`#41` – `#42`)**：解包导出的 `.tar` 工程，执行宿主机原生 `dlopen()`、Python3 验算脚本、`gcc -O2 -shared` 编译 C99 对拍与 `nexus-mini.iso` 微镜像冷启动 (`#41`)；通过 `./nxre` 对外部二进制执行免重打包流式注入、1,000 组随机输入 C99 差分等价对拍与加壳 `.so` 自动脱壳 `QF_BV` SMT-LIB2 求值验证 (`#42`)。

</details>

---

## 合规声明与开源许可

- **测试样本说明**：仓库 `targets/` 目录下的全部可执行文件、`.so`、`.dll` 与 `.core` 快照均为项目自研编写的合成基准测试代码（Synthetic Benchmarks），不含任何第三方商业软件代码。本项目仅用于合法授权的二进制安全审计、沙箱机制研究、固件评估与逆向工程教学。
- **参与贡献**：提交 Pull Request 前请运行 `make -j$(nproc) all && make test && make demo`，确保编译零警告、内核 ELF 不含 XMM/SSE 指令且 42 项回归测试全部通过。
- **开源许可**：[MIT License](LICENSE)。
