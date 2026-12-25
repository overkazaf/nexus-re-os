# NEXUS-RE OS v4.0 OMEGA // Bare-Metal 4-Core SMP Reverse Engineering Operating System

```text
  _   _ _______  ___   _ ____        ____  _____    ___  ____  
 | \ | | ____\ \/ / | | / ___|      |  _ \| ____|  / _ \/ ___| 
 |  \| |  _|  \  /| | | \___ \ _____| |_) |  _|   | | | \___ \ 
 | |\  | |___ /  \| |_| |___) |_____|  _ <| |___  | |_| |___) |
 |_| \_|_____/_/\_\\___/|____/      |_| \_\_____|  \___/|____/ 
 :: NEXUS-RE OS v4.0 OMEGA | 4-Core SMP APIC | x86_64 + Win64 PE32+ + ARM64 + RISC-V64 ::
```

**NEXUS-RE OS v4.0 OMEGA** 是一款使用 **纯 C/C++20 + x86_64 NASM 汇编** 从零构建（无任何 Linux 内核、glibc 或外部运行时依赖）的极客向 **64-bit 多核裸机逆向工程专用操作系统**，可直接通过 GRUB2 Multiboot2 在 **QEMU (`-smp 4`)** 中加载运行。

---

## 实机 `1280×800×32bpp` 裸机真彩四分屏工作台画廊

| 4-Core SMP 并行引擎 & `.nxproj` 重命名伪 C 反编译 | ARM64 (`AArch64`) 反汇编 & 内核跨架构虚拟 CPU 执行 (`xemu`) |
| :---: | :---: |
| ![4-Core SMP & .nxproj Decompiler](docs/screenshots/nexus_v4_hud_smp4_nxproj.png) | ![ARM64 Disassembly & xemu](docs/screenshots/nexus_v4_hud_arm64_xemu.png) |
| **RISC-V 64 (`RV64IMAC`) 伪 C 反编译 & 跨架构仿真** | **Windows x64 `PE32+` (`.exe`) 基址重定位 & Win32 IAT 仿真** |
| ![RISC-V 64 Pseudo-C Decompiler](docs/screenshots/nexus_v4_hud_riscv64_decomp.png) | ![Windows x64 PE32+ Reverse Engineering](docs/screenshots/nexus_v3_hud_win64_pe32plus.png) |
| **pwndbg 风格多级指针透视栈 (`F4`) & 时间旅行调试 (`rstep`)** | **硬件 Ring-3 (`CPL=3`) + 4-KiB `W^X` (`EFER.NXE`) 栈取指保护** |
| ![Telescoping Stack & Time-Travel](docs/screenshots/nexus_v3_hud_telescoping_stack_ttd.png) | ![Ring-3 W^X Hardware Isolation](docs/screenshots/nexus_v2_hud_ring3_nx_trap.png) |

---

## 八大极客架构亮点

1. **4 核 SMP APIC + 无锁并行分析引擎 (`kernel/arch/smp.cpp`)**
   - 解析 ACPI `MADT` 表发现全部 Local APIC，经物理 `0x00008000` 实模式 -> 保护模式 -> 64 位长模式 `INIT-SIPI-SIPI` 跳板唤醒全部 AP 辅助核，通过原子无锁工作队列（`smp status | sweep | bench`）多核并发执行分块熵扫描、指令密度审计与 FNV-1a 校验。
2. **四架构通吃引擎：`x86_64 ELF64` + `Windows x64 PE32+ (.exe/.dll)` + `ARM64 (AArch64)` + `RISC-V 64 (RV64IMAC)`**
   - **原生 `x86_64` 与 `Win64 PE32+` (`re_core/pe_loader.cpp`)**：自动执行 `.reloc` `DIR64` 基址重定位、构建 `GS:[0x60]` `TEB`/`PEB`，合成 Ring-3 Win32 IAT 跳板以仿真 Microsoft x64 ABI 下的 `KERNEL32.dll` / `USER32.dll` API。
   - **跨架构 `ARM64` & `RISC-V 64` (`re_core/cross_arch.cpp` + `cross_emu.rpl`)**：完整支持 AArch64 与 RV64IMAC（含 16-bit `RVC` 压缩指令）静态反汇编、ASCII CFG 控制流图、Hex-Lift 结构化伪 C 反编译，以及内核虚拟 CPU 仿真器（`xemu` / `xtrace`）。
3. **Hex-Lift v4.0 结构化 `Pseudo-C` 反编译器 (`re_core/decompiler.cpp`)**
   - 支持 `x86_64`、`Win64 PE32+`、`ARM64`、`RISC-V 64` 四大指令集向高亮伪 C 抬升；支持 `pdc [func]` 与图形界面 **`F6`** 一键秒切，自动融合 DWARF v5 源码行号、结构体成员偏移解引用与在线 `NOP` 热补丁标记。
4. **IDA 风格交互式重命名、C 结构体类型系统与 `.nxproj` 工程数据库 (`re_core/project_db.cpp`)**
   - 支持 `rename` 重命名函数与寄存器/参数变量、`struct def/show/bind` 定义结构体并覆盖内存/指针解引用，通过 `proj save/load` 将完整逆向数据库持久化至 ATA 硬盘。
5. **硬件级 Ring-3 (`CPL=3`) 用户态隔离与 4-KiB `IA32_EFER.NXE` (`W^X`) 页表沙箱 (`kernel/arch/paging_ring3.cpp`)**
   - 低 64 MiB 内核/堆/插件区与 `0x0` 空指针警戒页均设 `PTE_USER = 0`，用户栈与数据段开启硬件 `PTE_NX`，配合独立 `TSS.RSP0` 与 `IST1` 异常栈，任何越权访存、特权指令或非可执行页取指均被硬件即时捕获且绝不引发内核崩溃。
6. **时间旅行逆向调试 (`rstep` / `F9`)、硬件监视点 (`DR0-DR7`) 与 pwndbg 多级透视栈 (`bt` / `F4`)**
   - 32 帧零碎片环形快照支持 `rstep [N]` 指令级时间倒流，以及 `snap save/restore/diff` 字节级内存差分对比。
7. **内核原生远程 GDB RSP 服务端 (`kernel/debug/gdb_stub.cpp`)**
   - 执行 `gdbstub` 即可通过宿主机真实 `GNU gdb` (`target remote /tmp/nexus_com2.sock`) 跨虚拟机直连调试并远程热打补丁。
8. **裸机 ELF64 动态重定位插件架构 (`.rpl`) + `COM2` 免重启热注入 + ATA `NXFS v3.0` 持久化硬盘**
   - 内置 **9 款动态重定位 `.rpl` 插件**（`cross_emu`、`yara_flirt`、`dwarf_sym`、`dataflow_trace`、`deobf_xor`、`crypto_find`、`cfg_ascii`、`rop_gadget`、`dynamic_bypass`）及宿主机实时热注入脚本 `targets/tools/hotload_plugin.py`。

---

## 快速构建、启动与 10 项全自动回归测试

### 依赖安装 (Ubuntu 24.04)
```bash
sudo apt-get install -y build-essential nasm grub-pc-bin grub-common xorriso mtools \
    qemu-system-x86 gdb gcc-mingw-w64-x86-64-win32 \
    binutils-aarch64-linux-gnu binutils-riscv64-linux-gnu python3
```

### 一键编译与 QEMU 启动
```bash
# 编译 29 个内核模块、9 款 .rpl 动态插件、7 个四架构靶机样本、16MB ATA 磁盘与可引导 ISO
make -j$(nproc) all

# 启动 4 核 SMP + 1280x800x32bpp 图形工作台 + ATA 持久化硬盘 + COM1/COM2 双通道
make run

# 纯终端 ANSI 彩色无头模式
make run-headless

# 运行 2 次冷启动 4 核 SMP 全自动 10/10 回归测试套件
make test
```

---

## 目录结构

```text
nexus-re-os/
├── sdk/nexus_plugin.h          # C/C++20 动态插件 ABI 契约 (25+ 内核逆向 API & 3 类 Hook)
├── include/                    # 内核、Ring-3 页表、SMP、PE32+、跨架构、时间旅行与工程数据库头文件
├── kernel/
│   ├── arch/                   # Multiboot2 长模式引导、GDT/IDT/TSS、DR0-DR7、4K W^X 页表、4-Core SMP APIC
│   ├── core/                   # 独立 klibc、32MB 堆与插件竞技场、TarFS、Ring-3 硬件异常隔离沙箱
│   ├── debug/                  # 原生 x86_64 GDB RSP 服务端、时间旅行调试器与内存差分快照引擎
│   └── drivers/                # VBE/BGA 1280x800x32 双缓冲帧缓冲、PS/2 键盘、双 16550A UART、ATA PIO + NXFS
├── re_core/                    # ELF64 & Win64 PE32+ 装载器、x86_64/ARM64/RISC-V64 反汇编、CFG/XREF、Hex-Lift 反编译器、.nxproj 数据库
├── plugin_sys/                 # 裸机 ELF64 ET_REL 动态链接器、COM2 热加载器与 9 款内置 .rpl 逆向插件
├── ui/                         # 8x16 CP437 编程点阵字库、1280x800 赛博朋克四分屏工作台、交互式 Shell
├── targets/                    # x86_64 ELF64、Windows PE32+ (.exe)、ARM64、RISC-V64 靶机源码及 COM2 热注入工具
└── tests/run_regression.py     # 双次冷重启 4 核 SMP 全自动 10 项端到端回归测试套件
```
