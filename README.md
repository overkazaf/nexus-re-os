# NEXUS-RE OS v6.0 ZENITH // Commercial-Grade Bare-Metal 4-Core SMP Reverse Engineering OS

![NEXUS-RE OS Hero Banner](docs/images/nexus_hero_banner.jpg)

```text
  _   _ _______  ___   _ ____        ____  _____    ___  ____  
 | \ | | ____\ \/ / | | / ___|      |  _ \| ____|  / _ \/ ___| 
 |  \| |  _|  \  /| | | \___ \ _____| |_) |  _|   | | | \___ \ 
 | |\  | |___ /  \| |_| |___) |_____|  _ <| |___  | |_| |___) |
 |_| \_|_____/_/\_\\___/|____/      |_| \_\_____|  \___/|____/ 
 :: NEXUS-RE OS v6.0 ZENITH | 4-Core SMP | NXIR SSA · Symbolic SMT · CWE/SARIF 2.1.0 · TIL TypeLibs ::
```

**NEXUS-RE OS v6.0 ZENITH** 是一款对标专业商业级二进制分析软件核心架构（**IDA Pro 9 / Hex-Rays Microcode**、**Binary Ninja Enterprise**、**angr / Triton**、**CodeQL SARIF**），使用 **纯 C/C++20 + 多架构汇编（62,132 行零警告源码）** 从零构建、无任何 Linux 内核或 `glibc` 依赖的 **64-bit 多核裸机逆向工程专用操作系统**。

系统通过 GRUB2 Multiboot2 直接在 **QEMU (`-smp 4`)** 硬件层启动，原生具备：
- **四指令集通吃装载器**：`Linux ELF64 (x86_64)`、`Windows x64 PE32+ (.exe/.dll)`、`ARM64 (AArch64)`、`RISC-V 64 (RV64IMAC + 16-bit RVC)`
- **NXIR 中间表示 SSA 微码与两阶段编译器优化引擎 (`O2`)**：`PHI` 汇合节点合成、常量/拷贝传播折叠、迭代定点死标志与死存储消除（**`F6`** 汇编 / SSA 微码 / 伪 C 三视图实时切换）
- **符号执行与耦合位向量 SMT 约束求解闭环 (`symexec_smt.rpl`)**：无需任何明文或 XOR 字典表，自动探索多变量耦合代数路径并合成满足解，一键回灌硬件 Ring-3 沙箱实机验证
- **商业级 CWE 污点源汇漏洞审计与 OASIS SARIF v2.1.0 合规导出 (`audit` / `sarif`)**：静态栈帧边界与数据流切片检测 `CWE-121`、`CWE-190`、`CWE-476`、`CWE-327`、`CWE-798`，输出标准 SARIF 2.1.0 JSON 直通 GitHub Security / VS Code
- **内置平台 `.til` 类型库与活跃寄存器调用约定自动推导 (`til`)**：内置 SysV AMD64、Win64 SDK、ARM64 AAPCS64、RISC-V LP64 类型库，自动恢复函数参数个数与类型签名
- **Diaphora 风格 BinDiff 补丁差分 + IDA Lighthouse 风格硬件覆盖率差分 (`cov diff`) + 32 帧时间旅行调试 (`rstep`) + 原生 GDB RSP 服务端 + 12 款 C++20 动态 `.rpl` 插件**

---

## 一、商业级全栈系统架构与硬件隔离拓扑（图文详解）

![NEXUS-RE OS v6.0 ZENITH 全栈系统架构与硬件隔离拓扑图](docs/images/nexus_architecture_blueprint.png)

1. **01 商业级三视图工作台与双通道联调总线 (`ui/` · `kernel/debug/gdb_stub.cpp`)**：`1280×800×32bpp` 真彩四分屏 HUD，左窗支持 **`F6` 三视图循环**（反汇编 <-> `NXIR SSA 微码 O2` <-> `Hex-Lift v6.0 伪 C`）与 **`F3` Lighthouse 指令覆盖率热力槽**；右中窗支持 **`F4` 三态面板**（十六进制熵视图 / `pwndbg` 多级指针透视栈 / 书签与漏洞覆盖率情报）；`COM2` 双模支持 `.rpl` 插件免重启热打入与宿主机 `GNU gdb 15` / IDA 直连调试。
2. **02 四架构 SSA 微码、伪 C 与漏洞审计核心 (`re_core/*.cpp`)**：集成 `NXIR SSA` 抬升与优化器（`ssa_ir.cpp`）、`Hex-Lift v6.0` 结构化反编译器（`decompiler.cpp`）、平台 `.til` 类型库与 Live-Before-Def 原型推导（`typelib_sig.cpp`）、`CWE` 污点源汇漏洞审计与 `OASIS SARIF v2.1.0` 导出器（`vuln_audit.cpp`）、三阶段 CFG 拓扑 `BinDiff`（`bindiff.cpp`）及全程序调用图/Markdown 审计报告（`callgraph_report.cpp`）。
3. **03 裸机 ELF64 动态重定位插件系统 (`0x03000000` · `12 .rpl`)**：内核自研 `ET_REL` 动态链接器，暴露 33 项内核回调 API 与三大扩展钩子，内置 **12 款动态插件**。
4. **04 Ring-3 硬件沙箱与时间旅行引擎 (`CPL=3` · `0x04000000`)**：真 `CPL=3` 用户态 + 4-KiB `IA32_EFER.NXE` (`W^X`) 页表保护、Win64 `TEB`/`PEB` 与 Win32 IAT 跳板仿真、32 帧零碎片时间倒流（`rstep` / `F9`）、`DR0-DR7` 硬件读写监视与 1-Byte 精度 Lighthouse 覆盖率分析。
5. **05 & 06 4 核 SMP 微内核、ATA `NXFS v3.0` 持久化卷与低 2 GiB 零跳板线性空间**：`ACPI MADT` + `0x8000` 跳板唤醒 4 颗 vCPU 无锁并行工作窃取；全部核心内存区位于 `< 96 MiB`，确保任意 `.rpl` 插件 `R_X86_64_PC32` 重定位零跳板直达。

---

## 二、商业级二进制智能分析流水线（SSA · SMT · CWE/SARIF）

![NEXUS-RE OS v6.0 ZENITH 商业级二进制智能分析流水线](docs/images/nexus_commercial_pipeline.png)

| NXIR SSA 微码 (`O2` `PHI` + 死存储消除) & 符号执行 SMT 求解实机验证 | CWE 污点源汇漏洞审计 (`CWE-121` / `CWE-190`) & SARIF v2.1.0 导出 |
| :---: | :---: |
| ![NXIR SSA Microcode & Symbolic Execution SMT](docs/screenshots/nexus_v6_hud_ssa_symexec_smt.png) | ![CWE Vulnerability Audit & OASIS SARIF v2.1.0](docs/screenshots/nexus_v6_hud_cwe_audit_sarif.png) |

---

## 三、四大商业级逆向与安全审计实战场景（图文详解）

![NEXUS-RE OS v6.0 ZENITH 四大商业级逆向与安全审计实战场景](docs/images/nexus_usage_scenarios.png)

### 场景 01：商业级漏洞污点审计、TIL 类型恢复与 SARIF v2.1.0 合规导出
```text
nexus> open samples/sym_cwe_audit_lab     # 自动挂载 linux_x64_sysv.til 并执行活跃寄存器参数推导
nexus> til sigs                           # 查看推导出的 __sysv_amd64 / __ms_fastcall 函数原型与参数类型
nexus> audit                              # 静态对比栈帧大小与读写汇点边界，检出 CWE-121 / CWE-190 等漏洞
nexus> sarif cwe_audit.sarif              # 导出标准 OASIS SARIF v2.1.0 JSON 至 /disk/cwe_audit.sarif
nexus> report enterprise_audit.md         # 导出 7 章节深度 Markdown 审计报告并跨冷重启永久保存
```

### 场景 02：NXIR SSA 微码优化、符号执行 SMT 自动求解与 1-Day 补丁差分
```text
nexus> open samples/sym_cwe_audit_lab
nexus> ir verify_algebraic_gate           # (或按 F6 切至 SSA 视图) 观察 PHI 汇合节点与 O2 死标志消除
nexus> symexec verify_algebraic_gate verify
# -> 符号化执行 9 组多变量耦合位向量方程，自动合成满足解 "NX6Z-SMT" 并回灌 Ring-3 沙箱实机验证!

nexus> open samples/crackme_01_xor
nexus> cov profile fail wrong  |  cov profile pass NEXUS{r1ng0_dyn4m1c_pwn}
nexus> cov diff fail pass                 # 秒级剥离公共路径噪声，高亮新覆盖的 <grant_access>
nexus> asm 0x040011b9 nop2  |  bindiff samples/crackme_01_xor LIVE
```

| Lighthouse 硬件覆盖率热力槽 (`1x`/`25x`) & `cov diff` 差分窗 | BinDiff 指令级红绿补丁对比 (`- je` / `+ nop`) & Hex-Lift 伪 C |
| :---: | :---: |
| ![Lighthouse Code Coverage & cov diff](docs/screenshots/nexus_v5_hud_lighthouse_cov.png) | ![BinDiff Live Patch Diff & Hex-Lift](docs/screenshots/nexus_v5_hud_bindiff_callgraph.png) |

### 场景 03：IoT / 路由器跨架构固件逆向与虚拟 CPU 仿真 (`ARM64` & `RISC-V 64`)
```text
nexus> open samples/arm64_iot_vault.elf   # 或 open samples/riscv64_boot_auth.elf
nexus> ir verify_iot_key                  # 将 AArch64 / 混合 16&32-bit RV64IMAC 统一抬升为 NXIR SSA 微码
nexus> pdc verify_iot_key                 # 结构化伪 C 反编译
nexus> smp sweep  |  imix                 # 4 核 APIC 并行香农熵扫描 + 指令微架构类型占比分析
nexus> xemu NEXUS{arm64_x15a_v4ult!}      # 内核虚拟 CPU 直接运行跨架构固件并拦截 Linux svc / ecall
```

### 场景 04：时间旅行调试、寄存器差分轨迹、宿主机 GDB 联调与插件热扩展
```text
nexus> itrace 16 NEXUS{r1ng0_dyn4m1c_pwn} # 逐指令录制执行轨迹并仅高亮每步发生变化的寄存器增量
nexus> snap save s1  |  step 8  |  snap diff s1  |  rstep 8
nexus> gdbstub                            # 宿主机执行: gdb -ex "target remote /tmp/nexus_com2.sock"
host$  python3 targets/tools/hotload_plugin.py targets/tools/sample_hot_plugin.cpp
```

---

## 四、更多实机 `1280×800×32bpp` 裸机真彩四分屏工作台画廊

| 4-Core SMP 并行引擎 & `.nxproj` 重命名伪 C 反编译 | ARM64 (`AArch64`) 反汇编 & 内核跨架构虚拟 CPU 执行 (`xemu`) |
| :---: | :---: |
| ![4-Core SMP & .nxproj Decompiler](docs/screenshots/nexus_v4_hud_smp4_nxproj.png) | ![ARM64 Disassembly & xemu](docs/screenshots/nexus_v4_hud_arm64_xemu.png) |
| **RISC-V 64 (`RV64IMAC`) 伪 C 反编译 & 跨架构仿真** | **Windows x64 `PE32+` (`.exe`) 基址重定位 & Win32 IAT 仿真** |
| ![RISC-V 64 Pseudo-C Decompiler](docs/screenshots/nexus_v4_hud_riscv64_decomp.png) | ![Windows x64 PE32+ Reverse Engineering](docs/screenshots/nexus_v3_hud_win64_pe32plus.png) |
| **pwndbg 风格多级指针透视栈 (`F4`) & 时间旅行调试 (`rstep`)** | **硬件 Ring-3 (`CPL=3`) + 4-KiB `W^X` (`EFER.NXE`) 栈取指保护** |
| ![Telescoping Stack & Time-Travel](docs/screenshots/nexus_v3_hud_telescoping_stack_ttd.png) | ![Ring-3 W^X Hardware Isolation](docs/screenshots/nexus_v2_hud_ring3_nx_trap.png) |

---

## 五、对标商业级逆向平台功能矩阵与内置 12 款 `.rpl` 插件

| 商业级逆向核心能力维度 | 行业标杆参考 | NEXUS-RE OS v6.0 ZENITH 对应子系统与命令 |
| :--- | :--- | :--- |
| **中间表示微码与优化器 (SSA IR)** | Hex-Rays Microcode / BN MLIL | `re_core/ssa_ir.cpp` (`ir` / `ssa` / **`F6`** Mode 1，`PHI` + 常量折叠 + `DSE`) |
| **符号执行与约束求解 (SymExec + SMT)** | angr / Triton / Ponce | `symexec_smt.rpl` (`symexec` / `smt`，耦合 `BV8` 路径谓词求解 + Ring-3 闭环验证) |
| **CWE 污点源汇漏洞审计 & SARIF** | BN Sidekick / CodeQL SARIF | `re_core/vuln_audit.cpp` (`audit` / `sarif`，标准 OASIS SARIF v2.1.0 JSON) |
| **平台类型库与原型推导 (TypeLibs)** | IDA `.til` & Type Recovery | `re_core/typelib_sig.cpp` (`til list\|apply\|sigs\|proto`，四平台 `.til` + 活跃寄存器推导) |
| **结构化补丁差分 (Patch Diffing)** | BinDiff / Diaphora | `re_core/bindiff.cpp` (`bindiff`，三阶段 CFG 拓扑哈希 + 红绿指令级 Diff) |
| **硬件覆盖率与路径差分 (Coverage)** | IDA Lighthouse / DynamoRIO | `kernel/debug/coverage.cpp` (`cov profile\|diff\|summary` + **`F3`** 热力槽) |
| **时间旅行逆向调试 (Time-Travel)** | WinDbg TTD / rr | `kernel/debug/timetravel.cpp` (`rstep` / **`F9`** + `snap diff` 内存差分) |
| **指令差分轨迹与微架构统计** | IDA Trace Replayer | `trace_profiler.rpl` (`itrace` 寄存器增量轨迹 + `imix` 指令分布直方图) |
| **字符串交叉引用与内存审计** | IDA `Shift+F12` / Process Hacker | `mem_forensics.rpl` (`strxref` 四架构串引用 + `memmap` + `memscan`) |
| **跨架构固件反编译与虚拟执行** | QEMU User / Unicorn | `re_core/cross_arch.cpp` + `cross_emu.rpl` (`ARM64` & `RISC-V64` `pdc` + `xemu`) |
| **YARA 规则与 FLIRT 库函数识别** | YARA / IDA FLIRT | `yara_flirt.rpl` (`yara` + `flirt`) + `crypto_find.rpl` + `deobf_xor.rpl` |
| **工程数据库与远程 GDB 联调** | `.idb` / `.bndb` + GDB RSP | `re_core/project_db.cpp` (`.nxproj` 跨重启持久化) + `gdb_stub.cpp` (`gdbstub`) |

---

## 六、快速构建、启动与 18/18 全自动回归测试

```bash
# 1. 安装依赖 (Ubuntu 24.04)
sudo apt-get install -y build-essential nasm grub-pc-bin grub-common xorriso mtools \
    qemu-system-x86 gdb gcc-mingw-w64-x86-64-win32 \
    binutils-aarch64-linux-gnu binutils-riscv64-linux-gnu python3

# 2. 编译 35 个裸机内核与商业逆向模块、12 款 .rpl 动态插件、8 个四架构样本与可引导 ISO
make -j$(nproc) all

# 3. 启动 4 核 SMP + 1280x800x32bpp 三视图工作台 + ATA 持久化磁盘 + COM1/COM2 双通道
make run

# 4. 运行双次冷重启 4 核 SMP 全自动 18/18 回归测试套件 (GitHub Actions CI 同款验证)
make test
```
