# NEXUS-RE OS v5.0 TITAN // Bare-Metal 4-Core SMP Reverse Engineering Operating System

![NEXUS-RE OS v5.0 TITAN Hero Banner](docs/images/nexus_hero_banner.jpg)

```text
  _   _ _______  ___   _ ____        ____  _____    ___  ____  
 | \ | | ____\ \/ / | | / ___|      |  _ \| ____|  / _ \/ ___| 
 |  \| |  _|  \  /| | | \___ \ _____| |_) |  _|   | | | \___ \ 
 | |\  | |___ /  \| |_| |___) |_____|  _ <| |___  | |_| |___) |
 |_| \_|_____/_/\_\\___/|____/      |_| \_\_____|  \___/|____/ 
 :: NEXUS-RE OS v5.0 TITAN | 4-Core SMP | x86_64 · Win64 PE32+ · ARM64 · RISC-V64 | BinDiff & Lighthouse ::
```

**NEXUS-RE OS v5.0 TITAN** 是一款使用 **纯 C/C++20 + 多架构汇编（约 47,000 行零警告源码）** 从零构建、无任何 Linux 内核或 `glibc` 运行时依赖的 **64-bit 多核裸机逆向工程专用操作系统**。系统通过 GRUB2 Multiboot2 直接在 **QEMU (`-smp 4`)** 硬件层启动，原生集成 **四架构静态反汇编与结构化伪 C 反编译（`x86_64` / `Win64 PE32+` / `ARM64` / `RISC-V 64`）**、**Diaphora 风格函数与指令级补丁差分（`BinDiff`）**、**IDA Lighthouse 风格硬件覆盖率热力图与差分分析器（`cov diff`）**、**全程序调用图与一键 Markdown 深度审计报告导出**、**硬件级 Ring-3 (`CPL=3`) `4-KiB W^X` 隔离沙箱**、**32 帧时间旅行逆向调试**、**原生 GDB RSP 远程调试服务端**，以及 **裸机 ELF64 动态重定位插件架构（10 款内置 `.rpl` 插件 + `COM2` 免重启热注入）**。

---

## 一、全栈系统架构与硬件隔离拓扑（图文详解）

![NEXUS-RE OS v5.0 TITAN 全栈系统架构与硬件隔离拓扑图](docs/images/nexus_architecture_blueprint.png)

NEXUS-RE OS v5.0 TITAN 采用 **六层硬核裸机分层架构** 与 **低 2 GiB 零跳板统一地址空间** 设计：

1. **01 双头同步交互工作台与宿主机联调总线 (`ui/` · `kernel/debug/gdb_stub.cpp`)**
   - **`1280×800×32bpp` VBE/BGA 真彩双缓冲四分屏 HUD**：左窗支持汇编与 **`F6` Hex-Lift v5.0 伪 C 反编译** 秒切，内置 **`F3` Lighthouse 指令执行频次热力槽**（同时覆盖汇编与伪 C 行）；右中窗支持 **`F4` 三态循环**（内存十六进制熵视图 / `pwndbg` 多级指针透视栈 / 书签与覆盖率情报面板）。
   - **`COM1` + PS/2 双头同步 Shell 与 `.nx` 剧本自动化**：所有输出在物理图形界面与宿主机 ANSI 彩色串口实时镜像，支持 `script` 批量执行逆向分析剧本。
   - **`COM2 (0x2F8)` 双模高速桥**：平时监听 `NEXP + CRC32` 帧实现宿主机 `.rpl` 插件免重启热打入；执行 `gdbstub` 后无缝切换为原生 `x86_64` **GDB RSP 服务端**，供宿主机 `GNU gdb` / IDA 远程单步与热改内存。
2. **02 四架构静态逆向与反编译核心 (`re_core/*.cpp`)**
   - **四指令集原生装载器**：同时支持 Linux `ELF64 (x86_64)`、Windows `x64 PE32+ (.exe/.dll)`（含 `.reloc` 基址重定位）、`ARM64 (AArch64)` 与 `RISC-V 64 (RV64IMAC + 16-bit RVC 压缩指令)`。
   - **Hex-Lift v5.0 结构化伪 C 反编译器**：自动折叠函数序言、识别循环回边与条件结构，实时融合自定义函数/变量重命名、C 结构体成员偏移、`DWARF v4/v5` 源码行号与在线热补丁标记。
   - **BinDiff 结构化函数与指令级补丁差分 (`re_core/bindiff.cpp`)**：结合精确字节 `CRC32`、地址无关助记符序列 `FNV-1a` 哈希与 CFG 基本块拓扑特征，实现三阶段函数匹配与红绿双栏指令级 Diff（`- old` / `+ new`），自动在修改点打上 `BINDIFF_MOD` 书签。
   - **全程序 Call-Graph 与一键 Markdown 审计报告 (`re_core/callgraph_report.cpp`)**：构建完整调用树、计算扇入/扇出并发现孤立未引用函数；`report` 命令一键汇总哈希、安全缓解、节区香农熵、Win32 IAT/系统调用面、调用图、YARA 情报与核心函数伪 C 代码，直接持久化落盘至 `/disk`。
3. **03 裸机 ELF64 动态重定位插件系统 (`0x03000000` · `plugin_sys/`)**
   - 内核自研 `ET_REL` 动态链接器（支持 `R_X86_64_64` / `PC32` / `PLT32` / `32` / `32S`），通过 [`sdk/nexus_plugin.h`](sdk/nexus_plugin.h) 暴露 **33 项内核逆向回调 API** 与三大扩展钩子（Shell 命令、二进制装载自动分析器、硬件 `#DB/#BP` 调试陷阱拦截器），内置 **10 款 C++20 动态插件**。
4. **04 Ring-3 硬件沙箱与时间旅行引擎 (`CPL=3` · `0x04000000`)**
   - **硬件级 `CPL=3` + 4-KiB `IA32_EFER.NXE` (`W^X`) 页表隔离**：低 64 MiB 内核区全部标记 `PTE_USER = 0`，用户栈与数据段强制 `PTE_NX` 防执行，配合 `0x0` 空指针警戒页与独立 `TSS.RSP0` / `IST1` 异常栈，目标样本崩溃或违规访存绝不波及内核。
   - **Windows x64 `PE32+` 运行时仿真**：在 `0x05F00000` 合成 Ring-3 Win32 IAT 跳板并在 `IA32_GS_BASE (0x05F01000)` 构造 `TEB`/`PEB`，原生运行 `.exe` 目标并仿真 `KERNEL32.dll` / `USER32.dll`。
   - **32 帧时间旅行调试 (`rstep` / `F9`) + `DR0-DR7` 硬件监视点 + Lighthouse 覆盖率采样器**：`1-Byte` 精度记录 Ring-3 指令执行频次，支持命名 Profile 保存与多路径集合差分（`cov diff`）。
5. **05 Ring-0 多核微内核基座与持久化存储 (`kernel/`)**
   - **4-Core SMP APIC 多核引擎**：解析 ACPI `MADT` 表并经 `0x00008000` 跳板唤醒全部 AP 核心，无锁工作窃取队列并行执行全二进制熵扫描与哈希计算；配合 **28-bit LBA ATA PIO + `NXFS v3.0` 文件系统**，跨冷重启持久保存 `.nxproj` 工程库、热补丁样本、插件与审计报告。
6. **06 低 2 GiB 零跳板线性地址布局**
   - 将内核（`0x00100000`）、32 MiB 内核堆（`0x01000000`）、16 MiB 插件竞技场（`0x03000000`）与 32 MiB Ring-3 沙箱（`0x04000000`）紧凑排布在 `< 96 MiB` 区间内，使任意动态 `.rpl` 插件的 32 位有符号 `PC32` 重定位无需 PLT 跳板即可零开销直连内核符号。

---

## 二、四大核心专业使用场景与实战工作流（图文详解）

![NEXUS-RE OS v5.0 TITAN 四大核心专业逆向应用场景与实战工作流](docs/images/nexus_usage_scenarios.png)

### 场景 01：跨平台可疑二进制与高熵样本安全分诊 (`ELF64` & `Win64 PE32+`)
面向未知 Linux ELF64 或 Windows x64 `.exe/.dll` 二进制程序的一站式隔离分诊与自动报告生成：
```text
nexus> open samples/win64_vault.exe       # 自动解析 PE32+ 头并完成 .reloc 重定位与 IAT 跳板绑定
nexus> ent                                # 审计各节区香农熵，告警 >7.0 bits/byte 疑似加壳/加密段
nexus> yara                               # 扫描反调试特征、系统调用特征与密码学魔数规则
nexus> cryptscan                          # 定位 AES S-Box / ChaCha20 / TEA / SHA-256 常量表
nexus> deobf                              # 自动还原单字节 XOR / ROL / ADD 编码配置串并注入内联注释
nexus> strxref                            # 生成 IDA Shift+F12 风格字符串 -> 引用函数交叉索引表
nexus> run NEXUS{w1n64_p3_r1ng3_pwn!}     # 在 CPL=3 + 4K W^X 硬件沙箱中安全运行并拦截 Win32 API
nexus> report win64_triage.md             # 一键生成 7 章节 Markdown 深度审计报告并落盘 /disk/win64_triage.md
```

### 场景 02：1-Day 安全补丁差分与 Lighthouse 覆盖率制导逻辑定位 (`BinDiff` & `cov diff`)
面向固件/软件补丁前后对比（1-Day 漏洞点/修复点定位）以及复杂验证逻辑的输入路径差分剥离：
```text
# 工作流 A：多输入路径硬件覆盖率差分（秒级剥离公共噪声，锁定新解锁分支）
nexus> open samples/crackme_01_xor
nexus> cov profile fail_run wrong_input
nexus> cov profile pass_run NEXUS{r1ng0_dyn4m1c_pwn}
nexus> cov diff fail_run pass_run         # 高亮仅在 pass_run 中新覆盖的 <grant_access> 并自动加书签
nexus> cov summary                        # 输出函数覆盖率进度条与未探索 Frontier 边界条件分支

# 工作流 B：原版二进制 vs 内存热补丁 / 磁盘新版二进制的指令级 BinDiff
nexus> asm 0x040011b9 nop2                # 原地热打 2-Byte NOP 补丁（亦可对比两个独立磁盘文件）
nexus> bindiff samples/crackme_01_xor LIVE
```

| Lighthouse 硬件指令覆盖率热力槽 (`1x`/`25x`) & `cov diff` 差分窗 | BinDiff 指令级红绿补丁对比 (`- je` / `+ nop`) & Hex-Lift v5.0 伪 C |
| :---: | :---: |
| ![Lighthouse Code Coverage & cov diff](docs/screenshots/nexus_v5_hud_lighthouse_cov.png) | ![BinDiff Live Patch Diff & Hex-Lift v5.0](docs/screenshots/nexus_v5_hud_bindiff_callgraph.png) |

### 场景 03：IoT / 路由器跨架构固件逆向与内核虚拟 CPU 仿真 (`ARM64` & `RISC-V 64`)
无需外部 QEMU User-Mode 模拟器，直接在 `x86_64` 裸机内核中完成嵌入式 `AArch64` 与 `RV64IMAC` 固件的静态反编译与动态执行：
```text
nexus> open samples/arm64_iot_vault.elf   # 或 open samples/riscv64_boot_auth.elf
nexus> cfg verify_iot_key                 # 渲染跨架构基本块 ASCII 控制流图
nexus> pdc verify_iot_key                 # Hex-Lift v5.0 直接将 ARM64 / 混合 16&32-bit RISC-V 抬升为伪 C
nexus> deobf                              # 提取固件数据段内嵌编码密钥
nexus> smp sweep                          # 调度 4 颗 SMP APIC 核心并行扫描固件熵与指令密度
nexus> xemu NEXUS{arm64_x15a_v4ult!}      # 内核态虚拟 CPU 直接仿真执行固件并拦截 Linux svc/ecall
```

### 场景 04：时间旅行逆向调试、宿主机 GNU GDB 联调与 C++20 插件热扩展
面向深层状态回溯、宿主机工具链协同调试以及现场快速定制专用逆向插件：
```text
# 1. 硬件监视点 + 32 帧时间旅行倒流 + 内存字节差分
nexus> watch 0 ENC_VAULT_KEY rw           # 设置硬件 DR0 读写监视点
nexus> snap save pre_check
nexus> step 10
nexus> snap diff pre_check                # 字节级对比两个时刻间寄存器与栈/数据内存变化
nexus> rstep 10                           # (或按 F9) 确定性时间倒流回 10 条指令前的精确状态

# 2. 宿主机真实 GNU GDB 15 / IDA 跨虚拟机直连调试
nexus> gdbstub                            # 宿主机执行: gdb -ex "target remote /tmp/nexus_com2.sock"

# 3. 宿主机编译 C++20 新插件并经 COM2 免重启热打入内核 + 工程持久化
host$ python3 targets/tools/hotload_plugin.py targets/tools/sample_hot_plugin.cpp
nexus> proj save audit_session.nxproj     # 函数/变量重命名、结构体、注释、书签与补丁永久落盘 ATA 磁盘
```

---

## 三、更多实机 `1280×800×32bpp` 裸机真彩四分屏工作台画廊

| 4-Core SMP 并行引擎 & `.nxproj` 重命名伪 C 反编译 | ARM64 (`AArch64`) 反汇编 & 内核跨架构虚拟 CPU 执行 (`xemu`) |
| :---: | :---: |
| ![4-Core SMP & .nxproj Decompiler](docs/screenshots/nexus_v4_hud_smp4_nxproj.png) | ![ARM64 Disassembly & xemu](docs/screenshots/nexus_v4_hud_arm64_xemu.png) |
| **RISC-V 64 (`RV64IMAC`) 伪 C 反编译 & 跨架构仿真** | **Windows x64 `PE32+` (`.exe`) 基址重定位 & Win32 IAT 仿真** |
| ![RISC-V 64 Pseudo-C Decompiler](docs/screenshots/nexus_v4_hud_riscv64_decomp.png) | ![Windows x64 PE32+ Reverse Engineering](docs/screenshots/nexus_v3_hud_win64_pe32plus.png) |
| **pwndbg 风格多级指针透视栈 (`F4`) & 时间旅行调试 (`rstep`)** | **硬件 Ring-3 (`CPL=3`) + 4-KiB `W^X` (`EFER.NXE`) 栈取指保护** |
| ![Telescoping Stack & Time-Travel](docs/screenshots/nexus_v3_hud_telescoping_stack_ttd.png) | ![Ring-3 W^X Hardware Isolation](docs/screenshots/nexus_v2_hud_ring3_nx_trap.png) |

---

## 四、内置 10 款动态 `.rpl` 插件与核心命令速查

| 动态插件 (`.rpl`) | 核心命令 / 自动钩子 | 专业逆向能力说明 |
| :--- | :--- | :--- |
| `mem_forensics.rpl` *(v5.0 新增)* | `strxref` · `memmap` · `memscan` | 四架构 IDA `Shift+F12` 字符串到代码交叉引用表、Ring-3 `W^X` 内存映射审计、通配符字节码/内存特征搜寻 |
| `cross_emu.rpl` | `xemu <arg>` · `xtrace [N] [arg]` | 内置 64KB 虚拟栈与 COW 数据层的 `ARM64` & `RISC-V 64` 虚拟 CPU 执行器 |
| `yara_flirt.rpl` | `yara` · `flirt` + 自动分析器 | 字节码通配符 YARA 规则扫描引擎 & 静态库函数序言 FLIRT 指纹识别 |
| `dwarf_sym.rpl` | `dwarf` + 自动分析器 | 解析 DWARF v4/v5 `.debug_line` 状态机，向汇编与伪 C 注入 `file.c:line` 行号 |
| `dataflow_trace.rpl` | `dflow <input>` | 动态单步追踪候选输入各字节在寄存器与内存中的传播脉络 |
| `deobf_xor.rpl` | `deobf` + 自动分析器 | 自动识别并还原 `.rodata`/`.data` 中的 XOR / ROL / ADD 混淆常量串 |
| `crypto_find.rpl` | `cryptscan` + 自动分析器 | 识别 AES / Rijndael S-Box、ChaCha20、TEA/XTEA、SHA-256、CRC32 算法常量 |
| `cfg_ascii.rpl` | `cfg [func\|addr]` | 构建函数基本块有向图并渲染 True/False 分支彩色 ASCII 控制流图 |
| `rop_gadget.rpl` | `gadgets [depth]` | 扫描可执行节区指令尾序列，辅助评估二进制控制流加固强度 |
| `dynamic_bypass.rpl` | `bypass antidebug on\|off` | 硬件 `#DB` 陷阱钩子，稳定仿真 `RDTSC` 时间戳步进以支持动态一致性分析 |

**v5.0 TITAN 新增内核级核心命令**：
- **结构化补丁差分**：`bindiff [path_a] [path_b|LIVE]`
- **Lighthouse 覆盖率与路径差分**：`cov run [arg]` · `cov profile <name> [arg]` · `cov summary` · `cov diff <prof_a> <prof_b>` · `cov clear`（快捷键 **`F3`** 切换 HUD 热力槽）
- **全程序调用图与深度审计报告**：`cg [root_sym] [depth]` · `report [filename.md]`
- **书签管理与自动化剧本**：`bm [list|add|go|clear]`（快捷键 **`F4`** 切至书签/覆盖率面板） · `script <playbook.nx>`

---

## 五、快速构建、QEMU 启动与 14/14 自动化回归验证

### 1. 安装编译与跨架构工具链 (Ubuntu 24.04)
```bash
sudo apt-get install -y build-essential nasm grub-pc-bin grub-common xorriso mtools \
    qemu-system-x86 gdb gcc-mingw-w64-x86-64-win32 \
    binutils-aarch64-linux-gnu binutils-riscv64-linux-gnu python3
```

### 2. 一键构建、运行与全自动测试
```bash
# 编译 32 个裸机内核与逆向引擎对象、10 款 .rpl 动态插件、7 个四架构样本与可引导 ISO
make -j$(nproc) all

# 启动 4 核 SMP + 1280x800x32bpp 图形工作台 + ATA 持久化磁盘 + COM1/COM2 双通道
make run

# 纯终端 ANSI 彩色无头模式
make run-headless

# 运行双次冷重启 4 核 SMP 全自动 14/14 回归测试套件 (含 GitHub Actions CI 同款验证)
make test
```

---

## 六、工程目录结构

```text
nexus-re-os/
├── .github/workflows/ci.yml    # GitHub Actions 自动化构建、零浮点指令审计与 14 项 QEMU SMP 回归流水线
├── docs/
│   ├── images/                 # 系统主视觉横幅、六层全栈系统架构拓扑图、四大专业使用场景工作流图
│   └── screenshots/            # 实机 QEMU 1280x800x32bpp 裸机图形工作台高清实测截图集
├── sdk/nexus_plugin.h          # C/C++20 动态插件 ABI 契约 (33 项内核回调 API & 3 类扩展钩子)
├── include/                    # 内核、4K W^X 页表、SMP、PE32+、跨架构、时间旅行、BinDiff、覆盖率与报告头文件
├── kernel/
│   ├── arch/                   # Multiboot2 64-bit 引导、GDT/IDT/TSS、DR0-DR7、4K W^X 页表、4-Core SMP APIC
│   ├── core/                   # 独立 klibc、32MB 堆与插件竞技场、TarFS、Ring-3 硬件异常隔离沙箱
│   ├── debug/                  # 原生 GDB RSP 服务端、32 帧时间旅行调试器、Lighthouse 指令覆盖率与差分引擎
│   └── drivers/                # VBE/BGA 1280x800x32 双缓冲驱动、PS/2 键盘、双 16550A UART、ATA PIO + NXFS v3.0
├── re_core/                    # 4-ISA 装载器与反汇编、CFG/XREF、Hex-Lift v5.0 反编译、BinDiff、Call-Graph/Report、.nxproj
├── plugin_sys/                 # 裸机 ELF64 ET_REL 动态链接器、COM2 热加载器与 10 款内置 .rpl 逆向插件
├── ui/                         # 8x16 CP437 点阵字库、1280x800 赛博朋克四分屏工作台 (含覆盖率槽与三态窗)、Shell & 脚本引擎
├── targets/                    # x86_64 ELF64、Windows PE32+ (.exe)、ARM64、RISC-V64 样本源码及 COM2 热注入工具
└── tests/run_regression.py     # 双次冷重启 4 核 SMP 全自动 14/14 端到端回归测试套件
```
