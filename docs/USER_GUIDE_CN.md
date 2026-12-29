# NEXUS-RE OS 用户操作手册

![NEXUS-RE OS 跨架构 JNI 系统调用与门控求逆架构](images/nexus_anti_unidbg_architecture.svg)

本文档说明 `NEXUS-RE OS` 的本地构建、运行方式、外部样本导入导出流程，以及在用户态插桩（Frida）和用户态模拟（Unidbg）受限场景下的具体操作步骤。

## 目录

1. [构建、启动与外部样本导入导出](#第一章构建启动与外部样本导入导出)
2. [工具选型参考](#第二章工具选型参考)
3. [反插桩场景操作指南（Frida 受限场景）](#第三章反插桩场景操作指南frida-受限场景)
4. [跨架构 JNI 与系统调用模拟指南（Unidbg 受限场景）](#第四章跨架构-jni-与系统调用模拟指南unidbg-受限场景)
5. [C99 代码导出、宿主机编译与微镜像打包](#第五章c99-代码导出宿主机编译与微镜像打包)
6. [MCP 自动化接口与 C++20 热插件开发](#第六章mcp-自动化接口与-c20-热插件开发)
7. [命令速查表与常见问题（FAQ）](#第七章命令速查表与常见问题faq)

---

## 第一章：构建、启动与外部样本导入导出

### 1.1 依赖安装与编译

在 Ubuntu 22.04 / 24.04 或 Debian 环境下安装交叉编译工具链与 QEMU/GRUB 镜像打包工具，随后编译微内核、16 个 `.rpl` 插件与内置测试样本：

```bash
sudo apt-get update && sudo apt-get install -y \
    build-essential nasm qemu-system-x86 grub-pc-bin xorriso mtools gdb \
    mingw-w64 gcc-aarch64-linux-gnu binutils-aarch64-linux-gnu \
    gcc-riscv64-linux-gnu binutils-riscv64-linux-gnu python3

# 生成 build/nexus-re.iso 与 16 MiB 持久化磁盘镜像 build/persist.img
make -j$(nproc) all
```

### 1.2 运行模式与快捷键

| 启动命令 | 适用环境 | 说明 |
| :--- | :--- | :--- |
| `./nxre <subcmd> <file>` | 宿主机单命令批处理 | 免重打包经 `COM2` `NXIO` 直传本地任意 `.so`/`.dll`/`.elf`，执行 `inspect` / `slice --verify 1000` / `solve` / `hook` / `cmd` |
| `make run` | 本地图形桌面 | 启动 `1280x800x32bpp` 四分屏图形界面与宿主机终端串口交互，自动挂载 `build/persist.img` 与 `/tmp/nexus_com2.sock` |
| `make run-headless` | 纯 SSH 服务器 / 容器 | 关闭 VGA 窗口（`-display none`），反汇编、伪 C、追踪日志与求解结果通过当前终端标准输入输出交互 |
| `make demo` | 自动化功能验证 | 运行 `targets/tools/ai_re_agent.py`，依次执行 6 组内置样本的分析、C99 千组对拍与导出，产物保存在 `build/demo_deliverables/` |

图形窗口与串口终端支持以下功能键：

| 快捷键 | 等价命令 | 说明 |
| :--- | :--- | :--- |
| `F1` | `help` | 列出内核内置命令与已加载 `.rpl` 插件注册命令 |
| `F2` | `bp set / del .` | 在当前地址设置或清除软件断点（涉及代码段校验的样本建议改用 `pghook`、`watch` 或 `frida`） |
| `F3` | `view cov` | 切换代码面板左侧覆盖率标记列 |
| `F4` | `view toggle` | 切换右中面板：`Telescoping Stack` / `Bookmarks & Coverage` / `Memory & Entropy` |
| `F5` | `run` / `cont` | 在 Ring-3 (`CPL=3`, `W^X`, `FXSAVE64`, `FS_BASE` TLS) 用户态沙箱中启动或继续目标进程 |
| `F6` | `view decomp` | 切换左主面板：反汇编 (`Disasm`) / `NXIR SSA` 微码 / 结构化伪 C |
| `F7` | `step 1` | 基于 `RFLAGS.TF` 单步执行 1 条指令 |
| `F8` | `trace 10` | 连续单步执行 10 条指令并记录寄存器变化 |
| `F9` | `rstep 1` | 逆向回退 1 条指令，从环形快照恢复寄存器与内存状态（32 MiB 脏页增量快照可使用 `cowsnap`） |
| `Tab` | — | 在四个图形子面板之间切换焦点 |
| `PgUp` / `PgDn` | `seek` | 上下滚动当前焦点面板；`↑` / `↓` 方向键翻阅终端历史命令 |

### 1.3 导入外部样本与导出分析结果

#### 方式 0（推荐）：使用 `./nxre` 免重打包直传本地文件并拉回结果

仓库根目录的 `./nxre`（`targets/tools/nxre.py`）通过 `COM2` `NXIO` 串口分块流协议将宿主机任意路径的文件直接推入内存 `TarFS`（`>256 KiB` 自动存入 `128 MiB` Enterprise Arena），无需重新生成 ISO，也不会污染 `build/persist.img`：

```bash
# 1. 查看本地二进制格式、节表、导出符号与函数列表（支持 --json）
./nxre inspect /path/to/libtarget.so

# 2. 提取含循环、.rodata S-Box 与 SSE2 向量运算的函数为独立 C99 源码，
#    自动使用宿主机 gcc -O2 编译为 lib<func>_sliced.so 并执行 1,000 组随机向量硬件对拍验证
./nxre slice /path/to/libtarget.so wild_seal_simd -o build/sliced_out --verify 1000

# 3. 求解逆向参数并导出标准 QF_BV SMT-LIB2 脚本（加壳 .so 自动脱壳；ARM64 JNI 支持 --arg）
./nxre solve /path/to/corrupted.so compute_vault_token --ret 0x1df8cfc551541af9 -o build/smt_out
./nxre solve /path/to/libarm64.so signWithGuard --arg "pay=999"

# 4. 同时挂载多个零字节页表钩子（最多 64 个，突破 DR0-DR3 4 槽位限制，验证 .text modified_bytes=0）
./nxre hook /path/to/libtarget.so fn_a,fn_b,fn_c,fn_d,fn_e,fn_f
```

#### 方式 A：生成单样本独立镜像（无需重新编译内核）

通过 `targets/tools/nxartifact.py mini-iso --target` 可将外部 `.so`、`.dll`、`.elf` 或 `.nx` 批处理脚本写入镜像的 `samples/` 目录，生成约 `6.5 MB` 的可启动 ISO（批量样本也可直接复制至 `build/initrd_root/samples/` 后执行 `make iso`）：

```bash
python3 targets/tools/nxartifact.py mini-iso --target /path/to/libtarget.so -o build/my-case.iso

qemu-system-x86_64 -smp 4 -m 512M -cdrom build/my-case.iso \
    -drive file=build/persist.img,format=raw,if=ide,index=0 \
    -display none -serial stdio -serial unix:/tmp/nexus_com2.sock,server,nowait -no-reboot
```

#### 方式 B：导入进程内存快照（`ELF64 ET_CORE` / `.nxmd`）

若目标函数依赖运行期初始化的堆内存数据，可将离线采集的进程内存段或 Linux core dump 通过 `nxminidump.py` 打包校验后载入：

```bash
python3 targets/tools/nxminidump.py pack-elf --elf /path/to/target_binary \
    --out build/initrd_root/samples/my_live.nxmd --core-out build/initrd_root/samples/my_live.core \
    --entry-sym verify_session_mac --rdi 0x5150cafe --heap-va 0x04802000 --heap-hex @/path/to/dumped_heap.bin
python3 targets/tools/nxminidump.py inspect build/initrd_root/samples/my_live.core
```

#### 方式 C：运行期通过 `COM2` 动态加载插件或钩子模块

在系统运行过程中，先于 OS 终端执行 `plug hotload`，随后可在宿主机将 `.rpl` 模块直接推入内核内存并立即注册新命令：

```bash
python3 targets/tools/nxfrida2rpl.py my_hook.js -o build/my_hook.rpl
python3 targets/tools/hotload_plugin.py build/my_hook.rpl --sock /tmp/nexus_com2.sock
```

#### 导出文件回宿主机：`disk/` 前缀 + `make artifacts`

在 `NEXUS-RE OS` 内，带 `disk/` 前缀的路径会直接写入 `16 MiB` `ATA NXFS` 持久化分区（附带 IEEE CRC32 校验）。关机后在宿主机执行 `make artifacts` 即可提取文件并自动解包 `.tar` 归档：

```text
nexus:0x04001000> sofix dump disk/clean_repaired.so
nexus:0x04001000> bundle pack disk/my_case_bundle.tar
nexus:0x04001000> poweroff
```

```bash
python3 targets/tools/nxartifact.py list build/persist.img
make artifacts  # 等价于: python3 targets/tools/nxartifact.py pull build/persist.img -o build/exported_artifacts
```

---

## 第二章：工具选型参考

下表按常见样本特征列出 Frida、Unidbg 与 `NEXUS-RE OS` 的适用边界：

| 编号 | 分析现象 | 原因分析 | 建议方案 |
| :-: | :--- | :--- | :--- |
| 1 | 常规可调试应用，需配合界面交互观察 Java 层入参 | 无代码段自检与 `ptrace` 限制 | 使用 Frida：`frida -U -f pkg -l hook.js` |
| 2 | 独立 Android `.so`，仅依赖标准 `libc` 与常规 `JNIEnv` | 无内联 `SVC`、硬件计数器测时或伪造分支 | 使用 Unidbg，或使用本系统 `jnirun` 免去编写 Java 桩代码 |
| 3 | 挂载 `Interceptor.attach` 后崩溃，或需同时追踪 >4 个函数且保持代码零修改 | Inline Hook 触发 `.text` CRC32 自校验；`DR0-DR3` 仅有 4 槽位 | `NEXUS-RE OS`：`frida run`（<=4 点）或 `pghook add`（最多 64 点零字节页表陷阱） |
| 4 | 开启 Stalker 或单步调试后超时阻塞、转向错误分支 | 双 `RDTSC`（x86）或 `MRS CNTVCT_EL0`（ARM64）检测执行耗时差 | `NEXUS-RE OS`：x86 开启 `vclock on; vclock step 16`；ARM64 由 `jnitrace` 固定步长 |
| 5 | 运行时在原地址多次异或覆写指令（多波 SMC） | 二次覆写会覆盖前一波明文代码层，静态反汇编与事后转储均不完整 | `NEXUS-RE OS`：`smc arm; smc run; smc waves; pdc smc_wave_2` |
| 6 | 目标进程禁止 `ptrace`，但算法依赖运行期堆上密钥结构体 | 无法在线挂钩，而纯静态分析缺少动态堆上下文 | `NEXUS-RE OS`：加载离线 `ET_CORE`/`.nxmd` -> `minidump load` + `angr solve` |
| 7 | Unidbg 报 `Unhandled syscall` 或 `/proc/self/maps` 校验失败 | 样本绕过 `libc` 直接内联 `SVC #0` 比对包名、`cmdline` 与加载基址 | `NEXUS-RE OS`：`jnivfs status` + `jnitrace`（动态合成三方一致虚拟 `ProcFS`） |
| 8 | 模拟执行无报错且返回签名字符串，但服务端校验始终失败 | 未传入隐藏校验因子时，样本静默进入伪造签名分支（Decoy Branch） | `NEXUS-RE OS`：`jnisolve <method> "<arg>"` 检测伪造分支并求逆门控参数 |
| 9 | IDA / Ghidra 打开 `.so` 报节头表损坏，`.text` 为密文 | `Elf64_Shdr` 被抹除（如 `e_shoff=0xDEAD...`），由 `DT_INIT_ARRAY` 自解密 | `NEXUS-RE OS`：`sofix status` -> `sofix dump disk/clean.so` 脱壳并重建节表 |
| 10 | 需将含循环、S-Box 查表与 SSE2 指令的 `-O2` 函数编译为独立原生 C 库 | 反编译器伪 C 无法直接通过编译，手工改写易产生标志位或位宽偏差 | `NEXUS-RE OS`：`./nxre slice <bin> <fn> --verify 1000` 提取 C99 并完成千组硬件对拍 |

---

## 第三章：反插桩场景操作指南（Frida 受限场景）

![Ring-0 硬件断点、虚拟时钟与离线快照架构](images/nexus_hyperion_antifrida.svg)

### 场景 F1：函数入口存在 `.text` CRC32 自校验

- **技术背景**：用户态 `Interceptor` 需要在目标函数头部写入跳板指令（`0xE9` 或 `0xCC`）。若样本在运行过程中计算 `.text` 段的 IEEE CRC32，内存修改会被检出。
- **处理方式**：`frida` 命令解析 `Interceptor.attach` 脚本，将钩子绑定到 CPU `DR0-DR3` 硬件调试寄存器与栈返回地址断点，不修改 `.text` 段字节。

内置示例脚本 `docs/demo_frida_zero_hook.js`：

```javascript
Interceptor.attach(Module.findExportByName(null, "check_auth_pin"), {
  onEnter(args) {
    console.log("[Frida-R0] enter check_auth_pin pin=" + args[0]);
  },
  onLeave(retval) {
    console.log("[Frida-R0] leave check_auth_pin orig=" + retval);
    retval.replace(1);
  }
});
```

在终端中加载并执行：

```text
nexus:0x00000000> open samples/anti_frida_smc_lab
nexus:0x04001000> vclock on
nexus:0x04001000> vclock step 16
nexus:0x04001000> frida load docs/demo_frida_zero_hook.js
nexus:0x04001000> frida run
```

输出摘要：

```text
  [Frida-R0] Armed DR0 HW_BP_EXEC @ check_auth_pin (0 bytes modified in .text)
  [GUARD-1] TEXT_CRC_OK crc=0x52748084
  [Frida-R0] enter check_auth_pin pin=0x0
  [Frida-R0] leave check_auth_pin orig=0x0 -> replaced retval=0x1
```

宿主机也可使用 `nxfrida2rpl.py` 将 `.js` 脚本预编译为独立 `.rpl` 插件（支持 `--win64` 参数切换微软 `RCX/RDX/R8/R9` 调用约定）：

```bash
python3 targets/tools/nxfrida2rpl.py build/initrd_root/docs/demo_frida_zero_hook.js \
    --emit-cpp build/frida_zero.cpp -o build/frida_zero.rpl
```

### 场景 F2：`RDTSC` / `RDTSCP` 指令级时间差检测

- **技术背景**：样本在关键逻辑前后执行两次 `RDTSC` 并检查差值（例如要求 `t2 - t1 <= 128 cycles`）。用户态动态插桩无法拦截非特权 `RDTSC`。
- **处理方式**：执行 `vclock on` 设置控制寄存器 `CR4.TSD=1`，使 Ring-3 的 `RDTSC`/`RDTSCP` 陷入 Ring-0 `#GP` 异常处理程序，按指定步长（如每次递增 `16 cycles`）返回确定性计数值：

```text
nexus:0x04001000> vclock on
nexus:0x04001000> vclock step 16
nexus:0x04001000> vclock status
nexus:0x04001000> run
# 输出: [GUARD-2] VCLOCK_STEALTH_OK delta=16 (threshold <= 128 cycles)
```

### 场景 F3：多层原地覆写自修改代码（SMC）

- **技术背景**：多波自修改代码先在缓冲区解密执行第 1 波指令（`Wave #1`），随后在同一虚拟地址二次覆写出第 2 波指令（`Wave #2`），导致事后内存转储丢失前序代码层。
- **处理方式**：`smc arm` 将目标可写页设为 `RW+NX`，当写入完成并首次跳转执行触发缺页异常（`#PF`）时，内核自动保存当前波次快照并切换为 `RO+EXEC`，当下一轮写入发生时再次捕获切换：

```text
nexus:0x04001000> open samples/anti_frida_smc_lab
nexus:0x04001000> vclock on; vclock step 16; smc arm
nexus:0x04001000> frida load docs/demo_frida_zero_hook.js
nexus:0x04001000> frida run
nexus:0x04001000> smc waves
nexus:0x04001000> pdc smc_wave_2
nexus:0x04001000> smc dump 2 disk/smc_wave2.bin
nexus:0x04001000> frida clear; vclock off; smc off
```

`smc waves` 会列出归档的 `smc_wave_1` 与 `smc_wave_2` 符号，`pdc smc_wave_2` 可直接输出反编译后的 C 伪代码。

### 场景 F4：离线进程转储水合与堆密钥求逆

- **技术背景**：校验函数（如 `verify_session_mac(nonce)`）需读取运行期分配在堆地址 `0x04802000` 上的会话结构体 `SessionVaultCtx`。
- **处理方式**：使用 `minidump load` 加载 `ELF64 ET_CORE` 或 `.nxmd` 快照，将堆、栈与寄存器原址映射至沙箱，随后结合 `rstep` 或 `angr solve` 进行离线分析：

```text
nexus:0x00000000> minidump load samples/live_heap_session.core
nexus:0x04001051> minidump status
nexus:0x04001051> minidump regions
nexus:0x04001051> cont
# 输出: LIVE_DUMP_SESSION_OK (exit_code=1)

# 结合 0x04802000 堆内存中的 session_key 反解目标输入参数:
nexus:0x04001051> angr solve 0x04001051 --ret 0x054ebb8ea8102d1c
# 输出: [SAT VERIFIED] Solved RDI (nonce) = 0x000000005150cafe
```

### 附：Frida GumJS 操作对照表

| Frida GumJS 操作 | `NEXUS-RE OS` 命令或写法 | 说明 |
| :--- | :--- | :--- |
| `frida -U -f app -l hook.js` | `frida load hook.js; frida run` | 基于 `DR0-DR3` 硬件断点，不修改 `.text` |
| `onEnter(args) { args[0] = ptr(1); }` | 支持 `args[0] = 0x1` 或 `context.rdi = 0x1` | 自动区分 SysV (`RDI..R9`) 与 Win64 (`RCX..R9`) |
| `onLeave(retval) { retval.replace(1); }` | 支持 `retval.replace(1)` | 在函数返回断点处替换返回值寄存器 |
| `console.log(hexdump(args[0], {length:32}))` | 支持 `hexdump(args[0], {length: 32})` 或 `px 32 $rdi` | 通过内核页表检查安全读取目标内存 |
| `Stalker.follow()` | `vclock on; trace func <fn> <arg>` | 结合虚拟时钟记录指令与内存读写轨迹 |
| `Memory.scanSync(range, pattern)` | `find 48 89 ?? E8 ??` | 支持字节通配符搜索 |
| 读取运行期堆上全局数据 | `minidump load xxx.core` + `struct show` + `angr solve` | 离线复现快照状态，支持 `rstep` 逆向单步 |

---

## 第四章：跨架构 JNI 与系统调用模拟指南（Unidbg 受限场景）

### 场景 U1：内联 `SVC #0` 读取 `/proc/self/{maps,status,cmdline}` 交叉比对

- **技术背景**：
  1. 样本不调用 `libc.so` 的 `open`/`read` 导出符号，而是直接使用 ARM64 `SVC #0` 指令（`X8=56 openat`、`X8=63 read`、`X8=57 close`），基于 PLT/GOT 的挂钩不会触发；
  2. 样本会交叉比对 `JNI ActivityThread.currentPackageName()`、`/proc/self/cmdline`、`/proc/self/maps` 中当前 `.so` 的实际加载基址以及 `/proc/self/status` 中的 `TracerPid: 0`。手工挂载静态伪造文件时，若基址或包名不一致即会校验失败。
- **处理方式**：`unidbg_jni.rpl` 内置虚拟文件系统（`jnivfs`），在映射 `.so` 并由 `UC-SMT` 推导出包名时，同步生成基址、包名、`PID` 与 `TracerPid: 0` 一致的虚拟 `ProcFS` 内容：

```text
nexus:0x00000000> open samples/arm64_anti_unidbg_demo.so
nexus:0x04000000> jnivfs status
nexus:0x04000000> jnivfs cat /proc/self/maps
nexus:0x04000000> jnivfs cat /proc/self/status
nexus:0x04000000> jnivfs cat /proc/self/cmdline
```

### 场景 U2：`MRS CNTVCT_EL0` 计时检测、`TPIDR_EL0` 栈保护与 ARM64 自修改代码

- **技术背景**：样本通过 `MRS Xn, CNTVCT_EL0` 读取 ARMv8 虚拟计数器检查指令耗时；通过 `MRS Xn, TPIDR_EL0` 读取 `+0x28` 偏移处的 Bionic 栈保护金丝雀；并通过 `SVC #226 (mprotect)` 解密指令块后执行 `IC IVAU` / `DC CVAU` 刷新缓存。
- **处理方式**：`jnitrace` 原生处理上述系统寄存器与指令缓存维护指令，并在日志中输出审计记录：

```text
nexus:0x04000000> open samples/arm64_anti_unidbg_demo.so
nexus:0x04000000> jnitrace signWithGuard "pay=999"
```

输出事件示例：

```text
  [BIONIC-TLS]   MRS TPIDR_EL0 (+0x28) -> stack canary verified
  [RAW-SVC]      SVC #0 NR=56 (openat) "/proc/self/maps" -> vfd=101
  [RAW-SVC]      SVC #0 NR=63 (read)   vfd=101 -> matched load base & package identity
  [ARM64-VTIMER] MRS CNTVCT_EL0 spoofed (+16 ticks/read)
  [ARM64-SMC]    SVC #0 NR=226 (mprotect) + IC IVAU / DC CVAU cache sync
```

### 场景 U3：检测伪造签名分支并求逆门控参数（`jnisolve`）

- **技术背景**：部分加固 `.so` 在辅助校验参数不匹配时不会抛异常或崩溃，而是进入伪造分支（Decoy Branch）返回格式相似但无效的签名（如示例中的 `HONEYPOT-FAKE-0000DEAD`）。仅使用默认参数（如 `0`）做具体值模拟容易误将伪造输出当作有效结果。
- **对比操作**：

```text
# 1. 默认具体值模拟（未传入隐藏整数校验因子，默认 arg=0）：
nexus:0x04000000> open samples/arm64_anti_unidbg_demo.so
nexus:0x04000000> jnirun signWithGuard "pay=999"
# 输出:
#   Decoded String : "HONEYPOT-FAKE-0000DEAD"

# 2. 使用 jnisolve 捕获参数上的 32 位算术约束并求模逆：
nexus:0x04000000> jnisolve signWithGuard "pay=999"
```

`jnisolve` 输出摘要：

```text
=== [JNISOLVE // ANTI-UNIDBG CONCOLIC HONEYPOT & GUARD REPORT] ===
  [1] Baseline Default Run (guard=0x00000000) -> "HONEYPOT-FAKE-0000DEAD"
  [!] Decoy branch detected on default execution
  [2] Captured 32-bit Coupled Mul/XOR Gate: ((guard ^ 0x13572468) * 0x045d9f3b) == 0x8b803610 (mod 2^32)
  [3] Modular Multiplicative Inverse (mod 2^32) Solved Guard = 0x41504558 ("APEX")
  [4] Re-executing Unlocked Branch with guard=0x41504558 ("APEX"):
  Decoded String : "NXAPEX-REAL-9C576F0BFE295662"
```

### 场景 U4：无节表 `.so` 修复与跨平台 Win64 `.dll` 分析导出

对于节头表被抹除（`e_shoff=0xDEAD...`）的 `.so` 或桌面端 Windows `PE32+` `.dll`，可组合使用 `sofix`、`trace`、`angr` 与 `bundle`：

```text
# 修复无节表且含 DT_INIT_ARRAY 自解密构造函数的 .so 并打包 C99 工程
nexus:0x00000000> open samples/corrupted_packed_demo.so
nexus:0x04000000> sofix status
nexus:0x04000000> sofix dump disk/repaired_vault.so
nexus:0x04000000> trace func compute_vault_token 0x1337c0de
nexus:0x04000000> angr solve compute_vault_token --ret 0x1df8cfc551541af9
nexus:0x04000000> bundle pack disk/vault_bundle.tar compute_vault_token

# 分析 Windows x64 .dll 并导出可在 Linux 下编译的 C99 工程包
nexus:0x04000000> open samples/win64_crypto_sdk.dll
nexus:0x04001000> exports; wstrings; deobf
nexus:0x04001000> trace func ComputeLicenseMac 0xcafebabe
nexus:0x04001000> angr solve ComputeLicenseMac --ret 0xaabe4d5519f72229
nexus:0x04001000> bundle pack disk/win64_dll_bundle.tar ComputeLicenseMac
```

### 附：Unidbg 工作流对照表

| Unidbg Java 工作流 | `NEXUS-RE OS` 命令 | 说明 |
| :--- | :--- | :--- |
| `AndroidEmulatorBuilder.for64Bit()` + `vm.loadLibrary()` | `open samples/xxx.so` + `jnirun [method] "[arg]"` | 自动执行 `DT_INIT_ARRAY` 与 `JNI_OnLoad` |
| 继承 `AbstractJni` 编写环境属性与方法桩 | 236 槽 `JNIEnv*` 惰性句柄 + `UC-SMT` 约束回填 | 自动推导并回填 `release-keys`、包名、`SDK_INT` 等比较分支 |
| 实现 `IOResolver` 伪造 `/proc/self/maps` 与 `status` | `jnivfs status` / `jnivfs cat /proc/self/maps` | 拦截内联 `SVC #0`，保持 JNI 包名、`cmdline` 与 `maps` 基址一致 |
| `emulator.traceCode()` + `emulator.traceRead/Write()` | `jnitrace <method> "<payload>"` | 输出指令流、内存读写、`[RAW-SVC]`、`[ARM64-VTIMER]` 与 `[ARM64-SMC]` |
| 人工核对汇编排查是否落入伪造签名分支 | `jnisolve <method> "<payload>"` | 提取 32/64 位算术门控并求模逆，比对默认路径与解锁路径输出 |
| 封装 JVM 进程对外提供接口 | `bundle pack disk/jni_bundle.tar` -> `gcc -O2 -shared` | 导出独立 C99 `.c`/`.h` 与 Python3 验证脚本 |

---

## 第五章：多块函数 C99 切片对拍、工程打包与微镜像生成

### 5.1 多基本块循环 / S-Box / SSE2 函数 C99 切片与千组向量对拍（`slice`）

当目标函数包含多轮循环、`.rodata` 常量表（如 256 字节 S-Box）、栈局部数组、`fs:[0x28]` 栈金丝雀以及 SSE2 128 位向量指令时，结构化伪 C 通常无法直接交给 `gcc` 编译。`slice` 模块可将目标函数的多块控制流闭包、所引用的 `.rodata` 数据段以及 SSE2 向量运算一并提升为无外部依赖的可移植 C99 代码，并在内核内使用 SplitMix64 随机向量将切片语义与 Ring-3 硬件真实执行结果逐一对拍：

```bash
# 方式 1：在宿主机通过 ./nxre 一键推送本地 .so、提取 C99、调用宿主机 gcc -O2 编译共享库并做 1,000 组随机输入对拍
./nxre slice build/initrd_root/samples/wild_simd_tls_cipher.so wild_seal_simd -o build/sliced_out --verify 1000
# 输出文件：
#   build/sliced_out/wild_seal_simd_sliced.c       (独立可编译 C99 源码，内联 256B S-Box 与 SSE2 向量逻辑)
#   build/sliced_out/libwild_seal_simd_sliced.so   (gcc -O2 -shared -fPIC 编译产物)
#   build/sliced_out/wild_seal_simd_harness        (1000/1000 硬件黄金向量差分验证程序)
```

```text
# 方式 2：在 NEXUS-RE OS 交互终端内查看闭包结构、生成 C99 源码并执行硬件对拍
nexus:0x04001000> open samples/wild_simd_tls_cipher.so
nexus:0x040018b0> slice info wild_seal_simd
nexus:0x040018b0> slice c wild_seal_simd disk/wild_seal_simd_sliced.c
nexus:0x040018b0> slice verify wild_seal_simd 1000 disk/wild_seal_simd_harness.c
```

### 5.2 完整工程归档导出（`bundle pack`）与宿主机调用

执行 `bundle pack disk/vault_bundle.tar compute_vault_token` 并在宿主机运行 `make artifacts` 后，`build/exported_artifacts/bundles/vault_bundle/` 目录结构如下：

```text
build/exported_artifacts/bundles/vault_bundle/
├── manifest.json                 # 架构、基址、导出符号、CRC32 与验证记录清单
├── Makefile                      # 宿主机编译 C99 共享库与回归对拍 Makefile
├── lib/
│   └── repaired_vault.so         # 经 SoFixer 重建 13 项 Elf64_Shdr、可直接 dlopen() 的共享库
├── include/
│   └── vault_sdk.h               # 恢复函数原型与调用约定的 C/JNI 头文件
├── src/
│   └── vault_reconstructed.c     # 标准 C99 算法实现源码
└── scripts/
    ├── vault_repro.py            # 无第三方依赖的 Python 3 还原与输入输出对拍脚本
    └── vault_replay.nx           # NEXUS-RE OS 内置 `script` 命令复现脚本
```

导出的标准 C99 源码（包括从 Linux/Android `.so` 或 Windows x64 `.dll` 提升出的函数）可直接在宿主机编译为原生 `.so`：

```bash
# 1. 运行 Python 3 对拍验证脚本
python3 build/exported_artifacts/bundles/vault_bundle/scripts/vault_repro.py

# 2. 编译标准 C99 源码为原生 Linux 共享库
gcc -O2 -shared -fPIC -Wall \
    -Ibuild/exported_artifacts/bundles/vault_bundle/include \
    build/exported_artifacts/bundles/vault_bundle/src/vault_reconstructed.c \
    -o build/libvault_rebuilt.so

# 3. 通过 Python ctypes 调用编译后的共享库
python3 -c '
import ctypes
lib = ctypes.CDLL("./build/libvault_rebuilt.so")
lib.compute_vault_token.argtypes = [ctypes.c_uint64]
lib.compute_vault_token.restype  = ctypes.c_uint64
print("Native C99 output:", hex(lib.compute_vault_token(0x1337C0DE)))
'
```

### 5.3 打包单样本微镜像（`nexus-mini.iso`）

需要将当前样本、所需插件与 `.nx` 复现脚本归档为独立可引导镜像时，可执行：

```bash
python3 targets/tools/nxartifact.py mini-iso \
    --from-nxfs build/persist.img \
    --include repaired_vault.so \
    --playbook build/exported_artifacts/bundles/vault_bundle/scripts/vault_replay.nx \
    -o build/nexus-mini.iso
```

---

## 第六章：MCP 自动化接口与 C++20 热插件开发

### 6.1 导出 14 项 MCP / Function-Calling JSON Schema

宿主机编排脚本通过双串口与持久化磁盘控制虚拟机（`COM1` 命令串口、`COM2` `NXIO` 文件流与插件热加载串口、`ATA NXFS` 产物分区）。执行以下命令可导出 14 项 JSON 工具定义或单独运行指定测试案例：

```bash
python3 targets/tools/ai_re_agent.py --dump-tools

# 按名称单独运行内置案例（all | sofix | jni | dll | hyperion | antiunidbg | wild）
python3 targets/tools/ai_re_agent.py --case wild
```

### 6.2 编写与热加载 C++20 `.rpl` 内核插件

包含 `sdk/nexus_plugin.h` 即可访问内存读写、反汇编、硬件断点与界面书签接口。保存以下示例为 `my_magic_scan.cpp`：

```cpp
#include <nexus_plugin.h>

static const nexus_api_t *g_api = nullptr;

static int cmd_myscan(int argc, char **argv) {
    (void)argc; (void)argv;
    if (!g_api || !g_api->has_target()) return 1;
    uint64_t base = g_api->target_base(), val = 0;
    if (g_api->read_mem(base, &val, sizeof(val))) {
        g_api->add_bookmark(base, "MY_PLUGIN_CHECKED");
        g_api->printf_color(0xFF00FF9CU, "\x1b[92m",
            "[my_magic_scan] %s @ 0x%llx header_qword=0x%016llx\n",
            g_api->target_name(), (unsigned long long)base, (unsigned long long)val);
    }
    return 0;
}

static int on_load(int id, const nexus_api_t *api) {
    g_api = api;
    return api->register_cmd(id, "myscan", "myscan", "Scan target base header & add HUD bookmark", cmd_myscan) ? 0 : -1;
}
static void on_unload(int id) { (void)id; }

NEXUS_DECLARE_PLUGIN("my_magic_scan", "1.0.0", "SecTeam", "Live COM2 Ring-0 plugin demo", on_load, on_unload);
```

编译并在运行中加载：

```bash
# 1. 编译为无标准库依赖的 ELF64 ET_REL (.rpl) 模块
make plugin FILE=my_magic_scan.cpp

# 2. 在 NEXUS-RE OS 终端执行 `plug hotload` 后，于宿主机推送模块：
python3 targets/tools/hotload_plugin.py build/ext_plugins/my_magic_scan.rpl --sock /tmp/nexus_com2.sock
# 随后即可在 NEXUS-RE OS 终端直接执行 `myscan` 命令。
```

---

## 第七章：命令速查表与常见问题（FAQ）

### 7.1 命令分类速查表

| 分类 | 命令语法 | 功能说明 |
| :--- | :--- | :--- |
| 免重打包传输与切片对拍 | `hostio <push\|pull\|ls>` / `slice <info\|c\|verify> <fn>` | `COM2` `NXIO` 串口流式传文件；提取含循环/S-Box/SSE2 的函数为可编译 C99 并做硬件随机向量对拍 |
| 多点零字节钩子与脏页快照 | `pghook <add\|list\|status\|clear>` / `cowsnap <base\|save\|restore\|diff>` | 最多 64 槽 `RO+NX` 页表零字节执行钩子（`.text` 零改动）；覆盖 32 MiB 沙箱的 4-KiB 增量脏页快照 |
| 样本加载与文件信息 | `open <path>` / `info` / `sec` / `ent` | 加载 `ELF64`（x86_64/ARM64/RISC-V）、`PE32+`（`.exe`/`.dll`）或 `.core`/`.nxmd`，查看节表与信息熵 |
| 符号、宽字符与展开表 | `exports` / `imports` / `sym [kw]` / `wstrings` / `unwind` | 查看导入导出表、扫描 `UTF-16LE` 宽字符串引用、解析 `.eh_frame`/`.pdata` 恢复无符号函数 |
| 反汇编、SSA 与伪 C | `pd [n] [sym]` / `ir [fn] opt` / `pdc [fn]` / `rename` | 四架构（含 SSE2 与 `fs:[0x28]`）反汇编、`NXIR SSA` 优化、`Hex-Lift` 伪 C 反编译与符号重命名 |
| 沙箱调试与逆向回退 | `run [arg]` / `step [n]` / `rstep [n]` / `watch 0 <va> x` / `bt` | Ring-3 `W^X` (`FXSAVE64` + `FS_BASE` TLS) 沙箱执行、单步、逆向回退、`DR0-DR3` 硬件断点与调用栈回溯 |
| 反插桩与进程快照 | `frida <load\|run\|list\|clear>` / `vclock <on\|step 16>` / `smc <arm\|waves\|dump>` / `minidump load` | `DR0-DR3` 零字节执行 Frida 脚本、`CR4.TSD` 虚拟 `RDTSC`、`W^X` 多波 SMC 脱壳、进程快照加载 |
| ARM64 JNI 与系统调用 | `jnirun` / `jnitrace <m> "<arg>"` / `jnisolve <m> "<arg>"` / `jnivfs <status\|cat>` | 236 槽 ARM64 JNI 模拟、内联 `SVC #0` + 一致动态 `ProcFS`、`CNTVCT_EL0` 虚拟计时、伪造分支检测与门控求逆 |
| 脱壳修复、求解与 SMT2 | `sofix <status\|dump>` / `trace func <fn> <arg>` / `angr solve` / `smt2 export` | 无节表 `.so` 脱壳重建、寄存器/内存轨迹记录、`Claripy` 64 位位向量模逆求解、导出标准 `QF_BV` SMT-LIB2 |
| 灰盒测试与静态审计 | `fuzz [iters] [seed]` / `audit` / `sarif disk/out.sarif` | 覆盖率引导快照 Fuzzer、`CWE-121`/`CWE-190` 栈与整数边界审计、导出 `SARIF v2.1.0` |
| 产物打包与磁盘管理 | `bundle pack disk/xx.tar [fn]` / `disk <ls\|save>` / `proj save` | 打包 `.so` + C99 `.c`/`.h` + Python3 脚本 `.tar` 归档并写入 `ATA NXFS` 磁盘 |

### 7.2 常见问题（FAQ）

1. **Q：如何最快分析本机上的一个外部 `.so` 或 `.dll` 而不用每次重新打包 ISO？**  
   **A**：直接在宿主机运行 `./nxre inspect /path/to/file.so` 或 `./nxre slice /path/to/file.so <func> -o out/ --verify 1000`。`./nxre` 会通过 `COM2` `NXIO` 串口通道在约 1 秒内将文件直接流式推入内存并拉回产物。
2. **Q：在交互终端内导出了 `.tar` 或修复后的 `.so`，但在宿主机目录中未找到？**  
   **A**：交互模式下请确认保存路径带有 `disk/` 前缀（例如 `bundle pack disk/my_bundle.tar` 或 `sofix dump disk/clean.so`），关机后运行 `make artifacts` 即可提取至 `build/exported_artifacts/`；或使用 `hostio pull` 经 `COM2` 直接拉回。
3. **Q：标准 GCC `-O2 -fstack-protector-strong` 编译的 `.so` 含有 `xmm` 指令与 `fs:0x28` 栈金丝雀，能否直接运行并切片？**  
   **A**：可以。内核在启动阶段开启硬件 SSE/SSE2 并通过 `FXSAVE64`/`FXRSTOR64` 隔离用户态 `XMM0..XMM15` 上下文，同时在 `0x05F02000` 映射 Linux TLS TCB 页写入 `IA32_FS_BASE`（含 `fs:[0x28]` 金丝雀与 `SYS_arch_prctl` 支持）；`slice` 也会将 `xmm` 指令与 `fs:[0x28]` 降级为可移植 C99 代码。
4. **Q：需要同时监控超过 4 个函数，且目标二进制带有 `.text` 段 CRC32 校验时应选哪个命令？**  
   **A**：x86 硬件调试寄存器 `DR0-DR3` 最多容纳 4 个硬件断点；超过 4 个监控点时请使用 `pghook add <fn>`（或宿主机 `./nxre hook <file> fn1,fn2,...`），它利用 4-KiB 页表 `RO+NX` 取指故障与单步重武装实现最多 64 个零字节函数钩子，`.text` 段字节保持零修改。
5. **Q：使用 `jnirun` 执行某个 ARM64 `.so` 未报错且返回了签名字符串，但服务端校验不通过？**  
   **A**：样本可能在辅助校验参数为默认值 `0` 时静默进入了伪造签名分支。可改用 `jnisolve <method> "<payload>"` 检查是否存在算术门控约束并对比求逆前后的输出差异。
6. **Q：打开剥离符号（stripped `-O2`）的大型二进制文件后没有函数名？**  
   **A**：加载后先执行 `unwind` 与 `scale index`，内核会解析 `.eh_frame`（ELF）或 `.pdata`（Win64 PE32+）异常展开表恢复函数边界并建立哈希索引，随后即可对生成的 `sub_0x...` 函数执行 `pdc`、`slice`、`trace` 与 `angr solve`。
