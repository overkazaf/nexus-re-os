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

[在线交互工作台](https://overkazaf.github.io/nexus-re-os/) | [用户操作手册 (`USER_GUIDE_CN.md`)](docs/USER_GUIDE_CN.md) | [四个实战场景](#四个实战场景没用它时卡在哪用了怎么解决) | [三分钟上手](#三分钟上手编译启动与一键体验) | [`nxre` 参数说明](#宿主机命令行-nxre-与全参数说明) | [工具选型建议](#工具选型建议什么时候该用-frida--unidbg什么时候用它)

</div>

---

## 目录

- [为什么做这个项目：逆向工程里的四个常见卡点](#为什么做这个项目逆向工程里的四个常见卡点)
- [四个实战场景：没用它时卡在哪，用了怎么解决](#四个实战场景没用它时卡在哪用了怎么解决)
  - [场景一：Frida 一挂就闪退、单步一停就超时、代码边跑边自修改](#场景一frida-一挂就闪退单步一停就超时代码边跑边自修改)
  - [场景二：Android .so 补环境没完没了，跑出的签名还是“假的”](#场景二android-so-补环境没完没了跑出的签名还是假的)
  - [场景三：拿到的 .so 头部被抹掉打不开，或进程禁止挂载调试器](#场景三拿到的-so-头部被抹掉打不开或进程禁止挂载调试器)
  - [场景四：算法看懂了，但手写改写成 C 代码总是算不对](#场景四算法看懂了但手写改写成-c-代码总是算不对)
- [三分钟上手：编译、启动与一键体验](#三分钟上手编译启动与一键体验)
- [宿主机命令行 `nxre` 与全参数说明](#宿主机命令行-nxre-与全参数说明)
- [工具选型建议：什么时候该用 Frida / Unidbg，什么时候用它](#工具选型建议什么时候该用-frida--unidbg什么时候用它)
- [六组自动化案例流水线 (`make demo`)](#六组自动化案例流水线-make-demo)
- [系统架构、目录结构与插件扩展](#系统架构目录结构与插件扩展)
- [与主流逆向工具的对比及 42 项回归测试](#与主流逆向工具的对比及-42-项回归测试)
- [合规声明与开源许可](#合规声明与开源许可)

---

## 为什么做这个项目：逆向工程里的四个常见卡点

平时做二进制逆向或安全审计，大多数人的标准工具链是：**用 IDA / Ghidra 看静态伪代码，用 Frida 挂钩看动态参数，用 Unidbg 离线跑 Android `.so`**。

分析普通程序时，这套组合效率很高。但只要目标程序做过基础保护，工作流往往会在四个地方断掉：

1. **想挂钩看一眼参数，程序直接崩了**：传统用户态 Hook 必须改写目标函数开头的机器码，程序自己算一遍代码段校验和（CRC32）或测一下 CPU 时钟耗时，立刻闪退。
2. **想离线跑一个 `.so`，补环境花掉两三天**：缺少系统属性、直接走底层汇编系统调用查 `/proc/self/maps`，甚至在参数不对时故意返回一段“假签名”误导你。
3. **文件本身被破坏，静态工具连门都进不去**：壳把 ELF 节头表抹成乱码，IDA 打开直接报错；或者关键密钥要在运行期才生成在堆内存里，而线上进程又禁止挂载调试器。
4. **好不容易看懂了算法，却搬不回自己的项目里**：反编译器生成的伪 C 代码通不过 `gcc` 编译，照着汇编手抄成 C 语言，稍不留神写错一个移位或向量位宽，算出来的结果就全错。

这些问题之所以难缠，是因为**分析工具和目标程序处在同一个用户态层面**——你改它的内存，它就能看见；它读硬件时钟，你拦不住。

`NEXUS-RE OS` 的思路很简单：**把逆向分析器下沉到操作系统内核层**。我们做了一个只有 `7.1 MB`、在 QEMU 里 1 秒启动的专用微内核，让待分析的二进制在受控沙箱里运行，而断点拦截、时钟欺骗、环境补齐、内存脱壳和 C 代码提取全部由底层内核静默完成。你甚至不用进虚拟机界面，在宿主机敲一条 `./nxre` 命令就能直接拿到结果。

---

## 四个实战场景：没用它时卡在哪，用了怎么解决

### 场景一：Frida 一挂就闪退、单步一停就超时、代码边跑边自修改

<div align="center">
<img src="docs/images/nexus_hyperion_antifrida.svg" alt="内核层无痕 Hook、虚拟时钟与自修改代码捕获流程" width="100%" />
</div>

- **没用本系统时**：
  - 你对校验函数 `check_auth_pin` 挂上 `Interceptor.attach`，进程当场崩溃——因为函数头被写入了跳板字节，触发了 `.text` 段的 CRC32 自检。
  - 你改用单步追踪，程序在逻辑前后读了两次 `RDTSC` 计时指令，发现耗时超过 128 个时钟周期，直接跳进错误分支。
  - 程序还在同一块内存里先解密跑第 1 层代码，跑完立刻原地覆盖成第 2 层代码。静态看全是乱码，等跑完再 Dump 内存又把第 1 层丢了。
- **用 `NEXUS-RE OS` 怎么解决**：
  - **代码零修改挂钩**：直接加载同样的 Frida JS 脚本，底层自动改用 CPU 硬件断点（4 个以内函数）或内核页表拦截 `pghook`（最多同时监控 64 个函数），**目标代码段 1 个字节都不改**，CRC 自检原样通过。
  - **冻结感知时间**：开启 `vclock`，不管你在后台单步停了多久，程序每次读时钟固定只增加 16 个周期。
  - **逐层自动抓拍**：开启 `smc arm`，每一层自修改代码刚写完、准备执行的那一刻，内核自动拍照存档，随时能反编译任意一层的伪 C 代码。

```text
# 在系统终端内执行（也可直接运行批处理脚本：script docs/demo_hyperion_antifrida.nx）
nexus> open samples/anti_frida_smc_lab                       # 将待分析程序装入隔离沙箱
nexus> vclock on ; vclock step 16                            # 开启虚拟时钟；step 16 表示每次读 CPU 时钟固定只加 16 周期
nexus> smc arm                                               # 开启自修改代码监控，自动拍下每一层动态解密出来的指令
nexus> frida load docs/demo_frida_zero_hook.js ; frida run   # 零字节修改运行 Frida 脚本（onLeave 把返回值改为 1）
nexus> smc waves ; pdc smc_wave_2                            # 查看抓到的所有代码层，并直接把第 2 层 (smc_wave_2) 反编译成伪 C
nexus> smc dump 2 disk/smc_wave2.bin                         # 2=第 2 层编号；disk/ 前缀表示保存到持久化磁盘供宿主机提取
```

```bash
# 如果需要在宿主机一次性无痕监控超过 4 个函数（最多支持 64 个，目标代码 0 字节改动）：
# 第 1 参数为本地文件；第 2 参数为逗号分隔的函数名（支持写 fn:ret=1 在返回时强改返回值）
./nxre hook build/initrd_root/samples/wild_simd_tls_cipher.so wild_sbox_stream,wild_seal_simd,wild_stage_0,wild_stage_1,wild_stage_2
```

---

### 场景二：Android `.so` 补环境没完没了，跑出的签名还是“假的”

<div align="center">
<img src="docs/images/nexus_anti_unidbg_architecture.svg" alt="ARM64 免补环境与假签名分支反推流程" width="100%" />
</div>

- **没用本系统时**：
  - 用模拟框架跑一个 Android ARM64 签名库，缺一个 Java 方法就得手写一段桩代码。
  - 样本不调 `libc` 的 `open/read`，而是直接用 `SVC #0` 汇编指令读取 `/proc/self/maps` 和 `cmdline`，交叉核对包名与当前 `.so` 的加载基址。手工挂上去的静态假文件一旦基址对不上就报错。
  - 更隐蔽的是：有时明明没报错、也返回了一串签名字符串，发给服务端却永远提示签名无效——因为少传了一个隐藏校验参数，样本悄悄走了“假签名分支”（例如返回 `HONEYPOT-FAKE-0000DEAD`），单靠普通模拟根本看不出异常。
- **用 `NEXUS-RE OS` 怎么解决**：
  - **免写 Java 桩代码**：内置 236 个常用 JNI 接口，遇到读取系统版本、编译标签或包名的判断分支，自动推导出能过检的值并回填；同时自动生成与当前包名、加载基址（`04000000-`）完全一致的虚拟 `/proc` 文件。
  - **自动识破假签名**：跑一条 `jnisolve`，系统自动收集参数上的算术校验约束并求逆，找出隐藏参数，对比默认分支与真分支的输出差异。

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

- **没用本系统时**：
  - 拿到的加壳 `.so` 被故意抹掉了 ELF 节头表（`e_shnum=0`），拖进 IDA / Ghidra 直接弹窗报错，代码段也还是加密状态。
  - 另一个程序线上禁止 `ptrace` 挂载调试，但它的校验函数必须读取运行期才分配在堆内存（如 `0x04802000`）里的动态会话密钥，只拿静态二进制文件根本没法分析。
- **用 `NEXUS-RE OS` 怎么解决**：
  - **无痕脱壳并补齐节表（`sofix`）**：模仿手机 `linker64` 只凭运行段把损坏的 `.so` 装入沙箱，不挂钩子先让它自己的初始化函数把代码段解密干净，再自动重建出 13 项标准节头表，存成一个 IDA 能开、宿主机也能 `dlopen` 调用的标准 `.so`。
  - **加载离线内存快照求逆（`minidump`）**：把离线转储的 Linux `ET_CORE`（core dump）加载进沙箱，堆、栈与寄存器原样恢复，直接结合堆上现成密钥反推出输入参数。

```text
# A. 修复抹掉节头表的加壳 .so，并根据期望返回值反推输入参数：
nexus> open samples/corrupted_packed_demo.so
nexus> sofix dump disk/repaired_vault.so                         # 跑完初始化解密并重建节表，存到持久化盘 disk/repaired_vault.so
nexus> angr solve compute_vault_token --ret 0x1df8cfc551541af9   # compute_vault_token=目标函数；--ret=期望返回值 -> 反推出输入 0x1337c0de

# B. 加载离线进程 core dump 快照，结合 0x04802000 堆内存里的动态密钥反推输入：
nexus> minidump load samples/live_heap_session.core              # 原址恢复进程堆、栈与寄存器
nexus> angr solve 0x04001051 --ret 0x054ebb8ea8102d1c            # 0x04001051=无符号函数起始地址；--ret=期望返回值 -> 反推出输入 0x5150cafe
```

---

### 场景四：算法看懂了，但手写改写成 C 代码总是算不对

- **没用本系统时**：
  - 你需要把 `.so` 或 Windows `.dll` 里的核心签名/哈希函数剥离出来，编译成独立 C 库给服务端或测试脚本调用。
  - 反编译器导出的伪 C 代码满是内部宏和类型误差，没法直接用 `gcc` 编译；而现代编译器 `-O2` 编出来的函数里既有循环、256 字节 S-Box 查表，又有栈保护（`fs:[0x28]`）和 128 位 SSE2 向量指令（`xmm0..xmm15`）。手工照着汇编改写成 C，只要错一个移位或符号位扩展，结果就完全对不上。
- **用 `NEXUS-RE OS` 怎么解决**：
  - 在宿主机直接运行一条 `./nxre slice` 命令。系统自动把目标函数的多块循环逻辑、内部辅助子函数和只读查表数据打包提取成**无外部依赖的标准 C99 源码**，自动调宿主机 `gcc` 编译成新 `.so`，并**生成 1,000 组随机输入，把新 C 代码和原二进制逐组对比运行结果**——1,000 组零误差通过后才输出。

```bash
# 宿主机一条命令提取可编译 C 代码（支持常规 -O2 编译的 Linux/Android .so、ELF 以及 Windows x64 .dll）：
#   第 1 参数 : 待提取的本地二进制文件
#   第 2 参数 : 目标函数名（或十六进制起始地址，如 0x040012c0）
#   -o        : 导出的 .c 源码、编译好的新 .so 与验算程序的保存目录
#   --verify  : 自动生成 1000 组随机输入，对比“新 C 代码”与“原二进制”结果是否 100% 一致
./nxre slice build/initrd_root/samples/wild_simd_tls_cipher.so wild_seal_simd -o build/sliced_out --verify 1000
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

## 工具选型建议：什么时候该用 Frida / Unidbg，什么时候用它

`NEXUS-RE OS` 不是为了替代常规场景下的 IDA、Frida 或 Unidbg，而是专门在它们遇到底层对抗或交付瓶颈时补位：

| 序号 | 你手头的任务场景 | 推荐首选工具 | 原因说明 |
| :-: | :--- | :--- | :--- |
| 1 | 常规可调试 App，想边点界面边抓 Java / 高层 API 参数 | **Frida** | 无底层代码自检时，真机动态挂钩最快 |
| 2 | 普通 Android `.so`，只依赖常规 `libc` 和少量简单 JNI 接口 | **Unidbg**（或本系统 `jnirun`） | 常规模拟即可跑通；用本系统可省去写 Java 桩代码 |
| 3 | Frida 一挂就闪退，或要同时无痕监控 >4 个函数 | **NEXUS-RE OS** (`frida` / `./nxre hook`) | 内核层硬件断点与 64 槽页表钩子，目标代码 0 字节修改 |
| 4 | 一开 Stalker 或单步调试就超时卡死、跳进错误分支 | **NEXUS-RE OS** (`vclock step 16`) | 内核接管 `RDTSC` / `CNTVCT_EL0` 计时，每次读取固定递增 |
| 5 | 代码边跑边在同一地址反复解密覆盖（多波 SMC） | **NEXUS-RE OS** (`smc arm` / `smc waves`) | 页表权限切换自动拍下每一层代码快照，不丢前序逻辑 |
| 6 | 进程禁止 `ptrace` 挂载，但计算依赖运行期堆内存里的密钥 | **NEXUS-RE OS** (`minidump load` + `angr`) | 直接离线加载 core dump 快照，结合堆内存反推输入 |
| 7 | Unidbg 报未处理系统调用，或 `/proc/self/maps` 校验不过 | **NEXUS-RE OS** (`jnivfs` + `jnitrace`) | 内置 ARM64 `SVC #0` 分发，自动对齐包名与加载基址 |
| 8 | 模拟没报错、也拿到了签名字符串，但服务器校验总失败 | **NEXUS-RE OS** (`jnisolve`) | 自动识别“假签名分支”并反推出隐藏校验参数 |
| 9 | IDA / Ghidra 打开 `.so` 报错节表损坏，代码段全是密文 | **NEXUS-RE OS** (`sofix dump`) | 无痕跑完初始化解密函数后，自动补齐 13 项标准节头表 |
| 10 | 想把含循环、S-Box 查表和 SSE2 指令的函数转成 C 代码复用 | **NEXUS-RE OS** (`./nxre slice --verify 1000`) | 直接导出独立可编译 C99 源码，并完成 1,000 组硬件随机对拍 |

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
├── targets/                    # 17 个自研跨架构基准测试样本与宿主机辅助脚本 (targets/tools/)
├── tests/run_regression.py     # 双次断电冷重启 + 宿主机 gcc 编译对拍 42 项端到端回归测试
└── docs/                       # GitHub Pages 在线站点、架构矢量图与 USER_GUIDE_CN.md
```

| 损坏 `.so` 修复 · `[F6]` 伪 C · `Trace` · 参数反推 | 内置快照灰盒 Fuzzer 自动跑通四层平坦化混淆 |
| :---: | :---: |
| ![Enterprise SoFixer, Trace & angr](docs/screenshots/nexus_v8_hud_enterprise_scale.png) | ![Greybox Snapshot Fuzzer & C++ RTTI OLLVM](docs/screenshots/nexus_v7_hud_fuzzer_rtti_ollvm.png) |
| **`NXIR SSA` 中间表示与多变量约束求解** | **栈溢出边界扫描与 `SARIF v2.1.0` 报告导出** |
| ![NXIR SSA Microcode & Symbolic Execution SMT](docs/screenshots/nexus_v6_hud_ssa_symexec_smt.png) | ![CWE Vulnerability Audit & OASIS SARIF v2.1.0](docs/screenshots/nexus_v6_hud_cwe_audit_sarif.png) |

<details>
<summary>展开查看：如何用 25 行 C++ 写一个不重启热加载的内核插件</summary>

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
