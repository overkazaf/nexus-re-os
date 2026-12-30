# NEXUS-RE OS 用户操作手册

![NEXUS-RE OS 跨架构 JNI 系统调用与假签名反推流程](images/nexus_anti_unidbg_architecture.svg)

**一句话说明**：`NEXUS-RE OS` 是一个跑在 QEMU 里的轻量级逆向专用微内核系统（镜像 `7.1 MB`，约 1 秒启动），把原本分散在用户态的动态挂钩、跨架构环境模拟、脱壳修复、参数求解与可编译 C 代码提取统一下沉到 Ring-0 内核层。

## 目录

0. [前言：现有工具的局限、以前的改法与本系统的设计目的](#前言现有工具的局限以前的改法与本系统的设计目的)
1. [安装、启动与本地文件导入导出](#第一章安装启动与本地文件导入导出)
2. [什么情况该用哪个工具](#第二章什么情况该用哪个工具)
3. [解决 Frida 一挂就崩与动态自修改代码](#第三章解决-frida-一挂就崩与动态自修改代码)
4. [解决 Android .so 补环境报错与“假签名”](#第四章解决-android-so-补环境报错与假签名)
5. [把二进制函数提取成可编译 C 代码并处理大型混淆程序](#第五章把二进制函数提取成可编译-c-代码并处理大型混淆程序)
6. [搭配 AI Agent 使用（MCP / Function-Calling）与编写 .rpl 插件](#第六章搭配-ai-agent-使用mcp--function-calling与编写-rpl-插件)
7. [常用命令速查表与常见问题（FAQ）](#第七章常用命令速查表与常见问题faq)

---

## 前言：现有工具的局限、以前的改法与本系统的设计目的

面对带保护的二进制样本时，传统用户态工具链往往会撞上各自的结构边界，过去常见的改法也有明显上限：

- **`Frida` 的局限与传统改法**：注入目标进程会留下 `frida-agent.so`、`gmain` 线程和 `27042` 端口特征，`Interceptor` 覆写函数头 5～16 字节机器码，`Stalker` 又大幅拉长指令耗时。过去大家常自己编译去特征魔改版 `hluda-server` 或挂 `libc` 过滤 `maps`，但只要仍在同一用户态，样本直发内联 `SVC #0` 扫匿名 `rwxp` 页、算 `.text` 段 `CRC32`（改 1 字节即退出）或用两条用户态拦不住的 `RDTSC` 测时，魔改就全部失效；刷定制手机内核又绑死单一硬件。
- **`Unicorn` / `Unidbg` 的局限与传统改法**：`Unicorn` 仅是裸 CPU 解释器，需写几百行 Python 手工映射堆栈与处理缺页；`Unidbg` 虽用 Java 封装了 Android 环境，但仍需继承 `AbstractJni`“崩一次补一个 Java 桩”、改 `SyscallHandler` 拼凑假 `maps`。不仅补桩耗时数天、绑死 Android ARM 生态，遇到缺少隐藏参数触发的**静默假签名分支**时模拟器零报错照跑不误，且跑通后算法仍依赖沉重的 JVM，没法直接抽成纯 C 代码。
- **`IDA Pro` / `Ghidra` / `radare2` 的局限与传统改法**：静态工具依赖完整 ELF 节头表（`Elf64_Shdr`），遇到抹零 `e_shnum=0` 或运行期多波自修改（SMC）即报错或乱码；`radare2` 动态调试底层仍走宿主机用户态 `ptrace` 与 `0xCC` 断点，挂不上占死 `ptrace` 的进程；且伪 C 代码满是 `LODWORD` / `_OWORD` 私有宏，`gcc` 编不过。以前只能“真机 Dump -> 改 `SoFixer` C++ 源码修头 -> 写 `IDAPython` / `r2pipe` 脚本 -> 人工照着 `-O2` `SSE2` 汇编手抄 C 代码”，错一个位宽就全盘失真。

**做 `NEXUS-RE OS` 的目的**：直接在 QEMU 中提供一个 `7.1 MB` 的 **Ring-0 逆向专用微内核**，把待分析程序单独关进干净的 Ring-3 沙箱（进程零注入），用内核页表钩子 `pghook`（64 点代码 0 修改）、`CR4.TSD` 虚拟时钟、`W^X` 多波 SMC 抓拍、原生 `SVC #0` + 自洽 `/proc` + 236 槽自动回填 `JNIEnv`、`jnisolve` 假签名求逆、`sofix` 节表重建以及 **`./nxre slice` 可编译 C99 切片 + 1,000 组随机输入硬件对拍**，把整条链路在内核层一次走通。

---

## 第一章：安装、启动与本地文件导入导出

### 1.1 安装依赖并编译（Ubuntu 22.04 / 24.04 或 Debian）

```bash
sudo apt-get update && sudo apt-get install -y \
    build-essential nasm qemu-system-x86 grub-pc-bin xorriso mtools gdb \
    mingw-w64 gcc-aarch64-linux-gnu binutils-aarch64-linux-gnu \
    gcc-riscv64-linux-gnu binutils-riscv64-linux-gnu python3

# 编译生成系统镜像 build/nexus-re.iso 与 16MB 持久化磁盘 build/persist.img
make -j$(nproc) all
```

### 1.2 四种运行方式

| 命令 | 适用场景 | 一句话说明 |
| :--- | :--- | :--- |
| `./nxre <子命令> <本地文件>` | **最常用：直接分析本地文件** | 不用进虚拟机、不用重打镜像，一条命令传入本地 `.so` / `.dll` / `.elf` 并拿回结果 |
| `make run` | 本地桌面交互分析 | 打开 `1280x800` 四分屏图形窗口 + 当前终端串口同步输入输出 |
| `make run-headless` | 纯 SSH 服务器 / 容器 | 不开图形窗口，所有伪代码、追踪与求解输出直接打在当前终端 |
| `make demo` | 一键体验全部功能 | 自动跑完 6 个典型案例，并在宿主机用 `gcc` 编译导出的 C 代码做验算 |

**实机录屏 A：`make run` 启动 `1280x800` 四分屏图形工作台（无痕 Frida Hook / `jnisolve` 识破假签名 / `sofix` + C99 千次对拍）**

![QEMU 1280x800 图形工作台实机录屏](recordings/nexus_qemu_workbench_demo.gif)

**实机录屏 B：宿主机 `./nxre slice --verify 1000` 一键提取可编译 C 动态库 + AI Agent（MCP）自动破除假签名**

![宿主机 nxre CLI 与 AI Agent MCP 实机录屏](recordings/nexus_host_cli_agent_demo.gif)

<details>
<summary>图形窗口与终端快捷键（F1 - F9）</summary>

| 快捷键 | 等价命令 | 作用 |
| :--- | :--- | :--- |
| `F1` | `help` | 查看所有可用命令 |
| `F2` | `bp set / del .` | 下普通断点（若样本有代码自检，请改用 `pghook` 或 `frida`） |
| `F3` / `F4` | `view cov` / `view toggle` | 显示执行覆盖率 / 切换右侧栈、书签、内存视图 |
| `F5` | `run` / `cont` | 在隔离沙箱中运行或继续执行目标程序 |
| `F6` | `view decomp` | 在 **反汇编 / SSA 中间表示 / 伪 C 代码** 之间切换 |
| `F7` / `F8` | `step 1` / `trace 10` | 单步走 1 条指令 / 连续追踪 10 条指令并打印寄存器变化 |
| `F9` | `rstep 1` | **时间倒流**：往回退 1 条指令，恢复之前的寄存器和内存 |
| `Tab` / `PgUp` / `PgDn` | — | 切换面板焦点 / 上下翻页 |

</details>

### 1.3 怎么分析你自己电脑上的文件

#### 方式 1（最省事）：宿主机直接用 `./nxre`

无需把文件塞进镜像，直接在仓库根目录运行：

```bash
# 1. 看文件架构、节区、导出接口和函数列表（加 --json 可输出结构化数据）
./nxre inspect /path/to/libtarget.so --json

# 2. 把某个函数提取成可编译的 C99 代码，自动调 gcc 编译成新 .so，并跑 1000 次随机输入对拍
./nxre slice /path/to/libtarget.so wild_seal_simd -o build/sliced_out --verify 1000

# 3. 已知函数返回值反推输入参数，并导出 Z3 求解脚本（加壳损坏的 .so 会自动先脱壳）
./nxre solve /path/to/corrupted.so compute_vault_token --ret 0x1df8cfc551541af9 -o build/smt_out
./nxre solve /path/to/libarm64.so signWithGuard --arg "pay=999"

# 4. 同时无痕 Hook 多个函数（不改代码一字节，最多支持 64 个函数）
./nxre hook /path/to/libtarget.so fn_a,fn_b,fn_c,fn_d,fn_e
```

**`./nxre` 各个参数的作用：**

| 参数 | 填什么 | 作用说明 |
| :--- | :--- | :--- |
| `<文件>`（第 1 参数） | 本地二进制路径（如 `libtarget.so`、`sdk.dll`） | 通过串口临时送入虚拟机内存分析，不会修改宿主机原文件 |
| `<函数>`（第 2 参数） | 函数名（如 `wild_seal_simd`）或地址（如 `0x04001051`） | 指定要提取代码或求解的目标函数；去符号文件直接填十六进制起始地址 |
| `-o <目录>` | 宿主机文件夹路径（默认 `build/nxre_out`） | 指定导出的 `.c` 源码、新编译 `.so` 或 Z3 `.smt2` 求解脚本存放在哪里 |
| `--verify <次数>` | 整数（默认 `64`，推荐 `1000`） | 自动生成 N 组随机输入，逐一对比“导出的 C 代码”和“原程序”结果是否完全一致 |
| `--ret <返回值>` | 十六进制或十进制数（如 `0x1df8cfc551541af9`） | 用于 `solve`：告诉求解器“我想要函数算出这个返回值”，让它反推输入参数 |
| `--arg "<字符串>"` | 业务明文入参（如 `"pay=999"`） | 用于 ARM64 JNI `solve`（传入业务字符串以反推隐藏参数），或 `hook` 时传给目标程序的启动参数 |
| `<函数1,函数2,...>` | 逗号分隔的函数名（可加 `:ret=1` 强改返回值） | 用于 `hook`：同时在多个函数入口挂零字节修改钩子，打印每次调用的入参与返回值 |
| `--json` / `--iso` | 可选参数 | `--json` 让 `inspect` 输出 JSON；`--iso <路径>` 可指定自定义启动镜像 |

#### 方式 2：交互模式下把结果存回宿主机（`disk/` 目录）

如果你用 `make run` 进了系统交互终端：
1. 保存任何文件时加上 **`disk/` 前缀**（表示写入 `16 MB` 持久化磁盘，若不加则只存在当前内存里）；
2. 退出虚拟机后执行 **`make artifacts`**，所有文件会自动提取并解包到宿主机的 `build/exported_artifacts/` 目录。

```text
nexus> sofix dump disk/clean_repaired.so       # disk/clean_repaired.so: 修复后的 .so 保存名
nexus> bundle pack disk/my_case_bundle.tar     # disk/my_case_bundle.tar: 打包导出的工程归档名
nexus> poweroff
```

```bash
make artifacts
```

#### 方式 3：打包单样本微镜像或导入进程内存快照

```bash
# 打包 6.4MB 单样本可启动 ISO
#   --target: 要放进镜像 samples/ 目录的外部文件
#   -o      : 生成的新 ISO 文件路径
python3 targets/tools/nxartifact.py mini-iso --target /path/to/libtarget.so -o build/my-case.iso

# 将离线采集的堆内存打包为 core dump 快照
#   --elf       : 对应的原始二进制文件
#   --core-out  : 输出的标准 Linux ELF64 core dump 路径
#   --entry-sym : 恢复执行时的起始函数名（如 verify_session_mac）
#   --rdi       : 恢复执行时的第 1 个寄存器参数值（如 0x5150cafe）
#   --heap-va   : 堆数据在原进程中的虚拟地址（如 0x04802000）
#   --heap-hex  : 堆内存二进制文件路径（前面加 @ 号表示读文件）
python3 targets/tools/nxminidump.py pack-elf --elf /path/to/target_binary \
    --out build/initrd_root/samples/my_live.nxmd --core-out build/initrd_root/samples/my_live.core \
    --entry-sym verify_session_mac --rdi 0x5150cafe --heap-va 0x04802000 --heap-hex @/path/to/dumped_heap.bin
```

---

## 第二章：什么情况该用哪个工具

不是所有场景都需要上本系统——普通样本用 Frida / Unidbg 更快，碰到下面第 3–12 类具体卡点时再用对应命令：

| 序号 | 你遇到的现象 | 为什么会卡住（底层原因） | 推荐做法 |
| :-: | :--- | :--- | :--- |
| 1 | 普通 App，想边点界面边看高层接口参数 | 没有底层反调试与内存自检 | 直接用 Frida (`frida -U -f pkg -l hook.js`) |
| 2 | 普通 Android `.so`，只调常规系统库 | 没有底层内联系统调用或假分支 | 用 Unidbg，或用本系统 `jnirun` 省去写 Java 桩代码 |
| 3 | **Frida 一挂钩就无日志闪退**，或要同时无痕监控 >4 个函数 | 注入暴露 `frida-agent.so` / `gmain` 线程，或函数头跳板改坏了 `.text` 段 `CRC32` | 4 个以内用 `frida run`；5–64 个用 `./nxre hook`（进程零注入、代码 0 修改） |
| 4 | **一按单步或开指令追踪就卡死超时**、跳进错误分支 | 核心逻辑前后执行两次 `RDTSC` / `CNTVCT_EL0`，耗时超过阈值（如 128 周期）触发反调试 | x86 开启 `vclock on; vclock step 16`；ARM64 用 `jnitrace` |
| 5 | **代码边跑边在原地址反复解密覆盖**，下断点报 `SIGILL` | 同一缓冲区多波异或覆写，事后 Dump 丢前序层，`0xCC` 断点还会参杂进解密算坏指令 | `smc arm; smc run; smc waves` 利用 `W^X` 页异常逐层抓拍明文 |
| 6 | **进程禁止 ptrace 附加**，单跑静态文件又崩在空指针 | `prctl` / 双进程互挂堵死附加；而校验函数依赖运行后 `malloc` 在堆上的动态密钥 | 离线转储 core dump 后执行 `minidump load` + `angr solve` |
| 7 | **Unidbg 报未处理系统调用**，或挂静态 `maps` 校验失败 | 样本绕过 `libc` 直发 `SVC #0` 汇编调用，交叉核对当前 `PC` 加载基址与包名是否一致 | 用 `jnivfs` + `jnitrace`，自动合成包名与 `04000000-` 基址自洽的虚拟 `/proc` |
| 8 | **模拟全程零报错、也拿到了签名，但服务器总拒收** | 缺少隐藏校验入参时，样本故意不崩，静默走入“假签名分支”吐出逼真假结果 | 用 `jnisolve <方法> "<入参>"` 自动求逆隐藏门控参数拿到真签名 |
| 9 | **IDA 打不开 `.so` 报节表损坏**，代码段全是乱码 | 壳利用 `linker64` 只看 `PT_LOAD` 的特性抹零 `e_shnum`，并靠 `DT_INIT_ARRAY` 运行期解密 | 用 `sofix dump disk/clean.so` 无痕跑完初始化解密并重建 13 项标准节表 |
| 10 | **伪代码编不过，手写改写成 C 代码总算不对** | `-O2` 汇编含 32 位隐式截断、`SSE2` 128 位通道混洗与 `.rodata` S-Box 查表，人工极易抄错 | 用 `./nxre slice <文件> <函数> --verify 1000` 导出 C99 并做千次随机对拍 |
| 11 | **发布版二进制被 `strip` 删光符号**，满屏 `sub_xxx` | `.symtab` 被删且含大量 C++ `vptr` 虚表间接调用，看不出函数边界与类名 | 用 `unwind` + `rtti` 从 `.eh_frame` 找回千级函数边界并还原 C++ 类虚表 |
| 12 | **函数被 OLLVM 平坦化成巨型 `switch` 循环 + 算术混淆** | 真实逻辑被打碎进几十个并列 `case`，简单加法膨胀为位运算组合，常规 Fuzz 重启慢 | 用 `deflat` + `mba` 还原控制流与算式，再用 `fuzz 400 AAAA` 页级快照撞开状态机 |

---

## 第三章：解决 Frida 一挂就崩与动态自修改代码

![无痕 Hook、虚拟时钟与离线内存快照流程](images/nexus_hyperion_antifrida.svg)

### 3.1 为什么 Frida 一挂就闪退：零字节修改跑 Frida 脚本 / 64 点无痕 Hook

- **具体闪退现象与三个底层原因**：
  1. **注入模块与线程暴露**：传统 `frida-server` 注入后会在目标进程映射 `frida-agent-64.so`、创建 `gmain` / `gum-js-loop` 线程并监听 `27042` 端口。加固程序后台线程循环扫描 `/proc/self/maps` 和 `/proc/self/task/*/comm`，一旦匹配到特征字符串或匿名 `rwxp` 页，直接发内联 `syscall(__NR_exit_group)` 退出，或故意写 `0x0` 空指针制造无意义的 `SIGSEGV` 崩溃。
  2. **Inline Hook 改坏代码段 `CRC32`**：`Interceptor.attach` 必须把目标函数开头 5～16 字节覆写成跳转指令（如 x86 `E9` 跳板或 ARM64 `LDR X16; BR X16`；软件断点则会写入 `0xCC`）。目标程序在计算签名前会扫描 `.text` 段计算 `CRC32`（如内置样本核对是否等于 `0x52748084`），哪怕改动 **1 个字节**也会校验失败当场自毁。
  3. **硬件断点数量不够**：改用 CPU `DR0–DR3` 硬件断点虽然不改内存，但物理上限只有 **4 个**，无法同时跟踪十几个候选函数。
- **解法 A（4 个以内函数，直接复用 Frida JS 脚本）**：沙箱内不注入任何代理库或线程，由内核将 JS 脚本绑定到 `DR0–DR3` 硬件断点，代码段 0 字节改动。

```javascript
// docs/demo_frida_zero_hook.js
Interceptor.attach(Module.findExportByName(null, "check_auth_pin"), {
  onEnter(args)  { console.log("pin=" + args[0]); }, // args[0]: 函数第 1 个入参
  onLeave(retval){ retval.replace(1); }              // retval.replace(1): 函数返回时把返回值强改为 1
});
```

```text
nexus> open samples/anti_frida_smc_lab
nexus> vclock on ; vclock step 16
nexus> frida load docs/demo_frida_zero_hook.js ; frida run
# 参数说明：
#   frida load <脚本路径> : 解析 JS 钩子脚本并把目标函数绑定到 DR0-DR3 硬件断点（.text 修改字节数 = 0）
#   frida run [启动参数]  : 启动程序并在命中断点时自动执行 onEnter / onLeave
```

- **解法 B（需要同时监控 5 到 64 个函数）**：使用内核页表拦截 `pghook`——在 Ring-0 页表上去掉目标代码页的用户执行权限，执行到目标函数时触发 `#PF` 页异常由内核记录入参或改返回值，同样 **0 字节修改目标代码**。

```bash
# 参数说明：第 1 参数为目标 .so；第 2 参数为逗号分隔的多个函数名（也支持写 wild_verify:ret=1 强改返回值）
./nxre hook build/initrd_root/samples/wild_simd_tls_cipher.so wild_sbox_stream,wild_seal_simd,wild_stage_0,wild_stage_1,wild_stage_2
```

### 3.2 为什么单步/追踪一开就超时卡死：虚拟时钟接管（`vclock`）

- **具体现象与底层原因**：全速运行一切正常，一旦在 GDB 里按单步或开启 `Frida Stalker` 指令追踪，程序立刻走入失败分支或死循环。原因是程序在敏感逻辑前后紧挨着执行了两次 `RDTSC` / `RDTSCP` 汇编指令直接读 CPU 硬件时钟计数器（不走系统库，用户态拦不住）；正常跑过中间指令只需几十周期（如阈值 `<= 128`），单步停顿或重编译插桩会让差值暴涨到数百万周期。
- **解法**：置位 `CR4.TSD` 禁止用户态直读硬件时钟，让每次 `RDTSC` 陷入内核并按固定步长返回虚拟周期。

```text
nexus> vclock on ; vclock step 16 ; run
# 参数说明：
#   vclock on      : 锁死用户态直读硬件时钟权限，由内核接管 RDTSC / RDTSCP 指令
#   vclock step 16 : 不管你在断点停了多久，每次读时钟只固定增加 16 个周期（稳稳小于 128 周期反调试阈值）
```

### 3.3 为什么自修改代码静态看瞎、下断点就崩：逐层 `W^X` 抓拍（`smc`）

- **具体现象与底层原因**：核心地址（如 `0x04002000`）在 IDA 静态打开全是加密数据；往该处下 `0xCC` 软件断点运行会直接报 `SIGILL`（非法指令）崩溃；等程序跑完再 Dump 内存，又只剩最后一层收尾代码。原因是样本先在 `0x04002000` 解密跑完第 1 层函数，随后**在同一地址原地异或覆盖成第 2 层函数**——事后转储留不住第 1 层，而提前写入的 `0xCC` 字节会混入异或解密把新指令直接算坏。
- **解法**：`smc arm` 利用 `W^X` 页表权限（允许写入时禁执行），在每一层代码刚写完、CPU 跳过去执行第 1 条指令触发 `#PF` 的瞬间自动拍照存档。

```text
nexus> open samples/anti_frida_smc_lab
nexus> vclock on ; smc arm ; frida load docs/demo_frida_zero_hook.js ; frida run
nexus> smc waves                         # 列出捕获到的所有层（自动命名为 smc_wave_1、smc_wave_2...）
nexus> pdc smc_wave_2                    # pdc <函数名>: 把第 2 层动态代码直接反编译成伪 C
nexus> smc dump 2 disk/smc_wave2.bin     # 2: 第 2 层编号；disk/smc_wave2.bin: 保存到持久化盘的路径
```

### 3.4 为什么 `gdb -p` 挂不上、单跑静态文件又空指针崩溃：离线快照求逆（`minidump`）

- **具体现象与底层原因**：线上进程通过 `prctl(PR_SET_DUMPABLE, 0)` 或双进程互挂 `ptrace` 占坑，外部附加直接报 `Operation not permitted`；但如果只拿磁盘上的静态二进制去调校验函数，函数内部需要解引用一个运行期才 `malloc` 在堆内存（如 `0x04802000`）里的动态会话密钥指针，静态下该指针为 `NULL`，一跑就段错误崩溃。
- **解法**：加载离线采集的 Linux `ET_CORE`（core dump）快照，将堆、栈与寄存器按原虚拟地址恢复进沙箱，直接结合堆上现成密钥反推输入参数。

```text
nexus> minidump load samples/live_heap_session.core      # 加载 core dump 文件，原址恢复堆、栈与寄存器现场
nexus> cont                                              # 从快照位置继续执行，验证快照状态正常
nexus> angr solve 0x04001051 --ret 0x054ebb8ea8102d1c
# 参数说明：
#   0x04001051              : 目标校验函数的起始内存地址（有符号表时也可直接填函数名）
#   --ret 0x054ebb8ea8102d1c: 期望函数算出的返回值 -> 求解器读取 0x04802000 堆密钥反推出输入 0x5150cafe
```

---

## 第四章：解决 Android `.so` 补环境报错与“假签名”

### 4.1 为什么 Hook 了 `libc` 或挂了静态 `maps` 还是报错：底层 `SVC #0` 与自洽虚拟 `/proc`

- **具体现象与底层原因**：
  1. **动态注册与环境回调繁琐**：导出表里搜不到 `Java_com_*`（全在 `JNI_OnLoad` 里调 `RegisterNatives` 动态绑定），且运行中不停通过 `JNIEnv*` 回调 Java 层查包名、`Build.TAGS`（看是否含 `"test-keys"`）与 `SDK_INT`，在传统模拟框架里缺一个就崩一次。
  2. **绕过 `libc` 直发 `SVC #0` 并交叉核对基址**：加固 `.so` 不调 `libc.so` 的 `open/read`（因此 PLT/GOT Hook 完全抓不到），而是直接用内联汇编 `MOV X8, #56 ; SVC #0` 读 `/proc/self/maps`、`cmdline` 与 `status`；接着拿当前指令 `PC` 地址去 `maps` 里核对自己所在的内存段是否属于 `cmdline` 里的包名路径。如果你挂的是真机拷来的静态 `maps` 文件（基址写着 `7f9b...`），跟模拟器实际加载基址一对不上立刻报错退出。
- **解法**：内置 236 槽 `JNIEnv*` 自动捕获 `RegisterNatives` 并推导回填环境属性；内核直接拦截 `SVC #0`，由 `jnivfs` 根据当前沙箱真实加载基址（`04000000-`）、PID 与包名实时生成前后完全自洽的虚拟 `/proc` 文件。

```text
nexus> open samples/arm64_anti_unidbg_demo.so
nexus> jnivfs status                             # 查看当前自动对齐的包名、PID 与虚拟文件状态
nexus> jnivfs cat /proc/self/maps                # 查看与 04000000- 真实加载基址完全一致的虚拟映射表
nexus> jnitrace signWithGuard "pay=999"          # signWithGuard: JNI 方法名；"pay=999": 传入的明文业务字符串
```

### 4.2 为什么零报错跑出的签名发给服务器全被拒：识破“假签名”分支（`jnisolve`）

- **具体现象与底层原因**：模拟器全程没有任何异常报错，也顺利返回了一串格式整齐的签名字符串，但发给线上接口永远返回 `401 / 签名错误`。原因是风控 `.so` 检测到某个隐藏校验入参（如前置初始化传来的 `auth_factor`）缺失或为默认值 `0` 时，**故意不崩溃报错**，而是静默跳进“欺骗分支（Decoy Branch）”，用假常数算出一串外观高度相似的假签名（如 `HONEYPOT-FAKE-0000DEAD`）误导分析者。
- **解法**：用 `jnisolve` 自动提取参数上的 32 位算术门控约束（如 `((w3 ^ 0x13572468) * 0x045d9f3b) == 0x8b803610`）并做模逆求解，对比默认分支与真分支的输出差异。

```text
nexus> open samples/arm64_anti_unidbg_demo.so

# 1. 普通模拟运行：第 1 参数 signWithGuard 是 JNI 方法名，第 2 参数 "pay=999" 是业务入参
#    （未传隐藏整数参数时默认填 0，样本不报错但静默掉进假分支）：
nexus> jnirun signWithGuard "pay=999"
# 输出: "HONEYPOT-FAKE-0000DEAD"

# 2. 保持相同的方法名和业务入参，改用 jnisolve 自动反推隐藏校验参数：
nexus> jnisolve signWithGuard "pay=999"
# 输出:
#   反推出隐藏第 2 参数 auth_factor = 0x41504558 ("APEX")
#   重跑真分支拿到真实签名 -> "NXAPEX-REAL-9C576F0BFE295662"
```

### 4.3 为什么 `.so` 拖进 IDA 报错打不开：无痕脱壳与节表重建（`sofix`）及 Win64 `.dll` 分析

- **具体现象与底层原因**：Android `linker64` 加载 `.so` 时只看程序头表（`PT_LOAD` / `PT_DYNAMIC`），不看节头表；加固壳故意把 ELF 头的 `e_shoff` / `e_shnum` 抹成 `0` 让 IDA / Ghidra 报错无法识别函数，同时把代码段加密，靠加载期 `DT_INIT_ARRAY` 构造函数在内存里自解密。
- **解法**：内核仅凭 `PT_LOAD` 装载残损 `.so`，无痕跑完 `DT_INIT_ARRAY` 把代码段原地解密后，从 `PT_DYNAMIC` 动态标签反推并重建 13 项标准 `Elf64_Shdr` 节头表。

```text
# 1. 自动跑完壳的初始化解密函数，并补齐 13 项标准 ELF 节头表：
nexus> open samples/corrupted_packed_demo.so
nexus> sofix dump disk/repaired_vault.so                         # disk/repaired_vault.so: 修复后新 .so 的保存路径
nexus> trace func compute_vault_token 0x1337c0de                 # 单独调用 compute_vault_token 并喂入测试参数 0x1337c0de
nexus> angr solve compute_vault_token --ret 0x1df8cfc551541af9   # --ret 指定返回值 -> 反推出输入 0x1337c0de

# 2. 直接加载 Windows x64 .dll，查看导出接口、宽字符串并反推参数：
nexus> open samples/win64_crypto_sdk.dll
nexus> exports ; wstrings                                        # 列出 DLL 导出函数表与 UTF-16LE 宽字符串
nexus> angr solve ComputeLicenseMac --ret 0xaabe4d5519f72229     # 反推出微软 RCX 入参 0xcafebabe
```

---

## 第五章：把二进制函数提取成可编译 C 代码并处理大型混淆程序

### 5.1 为什么伪代码编不过、手抄 C 代码总算不对：独立 C99 切片 + 千次对拍（`slice`）

- **具体出错现象与三个底层原因**：
  1. **反编译器私有宏无法编译**：IDA / Ghidra 伪代码包含大量 `HIBYTE`、`LODWORD`、`__ROL4__`、`_OWORD` 等非标准宏且缺少 `.rodata` 全局查表定义，`gcc` 直接报错。
  2. **位宽截断与 128 位 `SSE2` 向量通道极易抄错**：`-O2` 编译的算法大量混用 32 位寄存器写入自动清高 32 位、`movsx/movzx` 符号扩展，以及 `paddd`（4 通道并行不进位加）、`pshufd 0x4e`（通道重排）等 `XMM0..XMM15` 指令；人工改写只要错一次掩码或移位符号，多轮循环后结果就完全失真。
  3. **`.rodata` 查表偏移与 `fs:[0x28]` 栈保护崩溃**：手抄 256 字节自定义 `S-Box` 容易偏字节；而函数头部的 `mov rax, fs:[0x28]` 读取 Linux TLS 栈金丝雀，在未配置 `IA32_FS_BASE` 的简易沙箱里一跑就段错误。

用 `./nxre slice` 可以把目标函数连同子函数与 `.rodata` 只读常量表自动打包成**零外部依赖的标准 C99 文件**，自动调宿主机 `gcc` 编译成新 `.so`，并用 **1,000 组随机输入**对比原二进制硬件运行结果（1,000 组零误差才输出）：

```bash
# 参数拆解：
#   samples/wild_simd_tls_cipher.so : 待提取的源二进制文件（支持 Linux/Android .so、ELF 与 Win64 .dll）
#   wild_seal_simd                  : 要提取的目标函数名（也可填函数起始地址如 0x040012c0）
#   -o build/sliced_out             : 导出 C 源码与新编译 .so 的存放目录
#   --verify 1000                   : 自动生成 1000 组随机输入做“原二进制 vs 新 C 代码”对比验算
./nxre slice build/initrd_root/samples/wild_simd_tls_cipher.so wild_seal_simd -o build/sliced_out --verify 1000
```

生成在 `build/sliced_out/` 下的 3 个文件：
- `wild_seal_simd_sliced.c`：独立可编译的纯 C99 源码（已自动内联 256 字节 S-Box 与 128 位向量通道运算）；
- `libwild_seal_simd_sliced.so`：可直接被 C / Python `ctypes` 调用的原生动态库；
- `wild_seal_simd_harness`：包含 1,000 组硬件实测输入输出的独立验算程序。

**在 OS 交互终端内的分步命令参数：**
- `slice info <函数>`：查看该函数包含多少个基本块、循环、查表区域和向量指令；
- `slice c <函数> disk/out.c`：导出独立 C99 源码到指定路径；
- `slice verify <函数> 1000`：在沙箱内跑 1,000 组随机输入做差分等价验证。

### 5.2 去符号（`strip`）大型二进制恢复与 OLLVM 平坦化状态机 Fuzzing

- **具体困境与底层原因**：发布版程序执行 `strip --strip-all` 删光了 `.symtab`，打开全是上千个匿名 `sub_401xxx` 和 C++ `call [rax+0x18]` 虚表间接调用；核心函数又被 OLLVM 拍平成几百行 `while(1) { switch(state) ... }` 状态机并混入 `(x^y)+2*(x&y)` 算术混淆，人工难跟、传统进程级重启 Fuzz 又太慢。
- **解法**：`unwind` 从 `.eh_frame` / `.pdata` 异常展开帧恢复出 `1,067` 个真实函数边界，`rtti` 还原 C++ 类虚表；`deflat` + `mba` 重连状态转移边并化简算式；`fuzz` 利用 4KB 写时复制脏页快照（`cowsnap`）微秒级回滚内存，77 轮即可撞开 4 层状态机。

```text
nexus> open samples/commercial_stripped_app.elf
nexus> unwind ; wstrings ; scale bench             # 找回 1,067 个无符号函数并在 4 核上并行建立 O(1) 哈希索引

nexus> open samples/cpp_ollvm_lab
nexus> rtti ; deflat ; mba                         # 还原 C++ 类虚表、去除 switch 平坦化、化简 MBA 算式
nexus> fuzz 400 AAAA                               # 从种子 AAAA 出发跑 4KB 页级快照变异（77 轮找出通关输入 "FUZ!"）
```

### 5.3 打包完整工程（`bundle pack`）并在宿主机调用

```text
# 参数拆解：
#   disk/vault_bundle.tar : 导出的工程压缩包路径（带 disk/ 前缀以便关机后提取到宿主机）
#   compute_vault_token   : （可选）指定要一并生成 C99 还原源码与 Python 对拍脚本的目标函数名
nexus> bundle pack disk/vault_bundle.tar compute_vault_token
```

关机运行 `make artifacts` 后，宿主机 `build/exported_artifacts/bundles/vault_bundle/` 会生成完整工程目录：

- `lib/repaired_vault.so`：修复好的干净 `.so`
- `include/vault_sdk.h` + `src/vault_reconstructed.c`：标准 C99 头文件与源码
- `scripts/vault_repro.py`：零依赖 Python 3 验算脚本

在宿主机直接编译并用 Python 调用：

```bash
gcc -O2 -shared -fPIC \
    -Ibuild/exported_artifacts/bundles/vault_bundle/include \
    build/exported_artifacts/bundles/vault_bundle/src/vault_reconstructed.c \
    -o build/libvault_rebuilt.so

python3 -c '
import ctypes
lib = ctypes.CDLL("./build/libvault_rebuilt.so")
lib.compute_vault_token.argtypes = [ctypes.c_uint64]
lib.compute_vault_token.restype  = ctypes.c_uint64
print(hex(lib.compute_vault_token(0x1337C0DE)))
'
```

---

## 第六章：搭配 AI Agent 使用（MCP / Function-Calling）与编写 `.rpl` 插件

把 `NEXUS-RE OS` 接给大模型 Agent 使用有三个核心好处：(1) **QEMU 硬件隔离**，Agent 试跑未知程序不会污染宿主机；(2) **千次硬件对拍防幻觉**，Agent 不靠猜汇编去手写算法，而是调 `nxre_slice_c99` 拿到经 1,000 组随机输入核验零误差的 C99 代码；(3) **Agent 可现场写 `.rpl` 插件热注入内核**，动态扩展定制扫描能力。

### 6.1 三种 AI Agent 接入配置与四个实战样例

#### 接入方式 A：挂载标准 `stdio` MCP Server（Claude Code / Cursor / Cline / Windsurf）

仓库自带零第三方依赖的标准 MCP 服务端 `targets/tools/nxre_mcp_server.py`，暴露 6 个工具（`nxre_inspect`、`nxre_slice_c99`、`nxre_solve_input`、`nxre_stealth_hook`、`nxre_kernel_cmd`、`nxre_hotload_rpl`）：

```bash
# 1. 自检本地 MCP 握手与实机 QEMU 调用：
python3 targets/tools/nxre_mcp_server.py --self-test

# 2. 注册到 Claude Code：
claude mcp add nxre -- python3 $(pwd)/targets/tools/nxre_mcp_server.py
```

在 **Cursor**（`.cursor/mcp.json`）或 **Claude Desktop / Cline** 中添加：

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

#### 接入方式 B：用 Python 脚本对接 OpenAI / DeepSeek / 本地 Ollama Function-Calling

直接运行内置示例 `targets/tools/examples/agent_auto_triage.py`（仅用 Python 标准库，无需 `pip install`）：

```bash
# 免 API Key 运行实机工具调用链演示：
python3 targets/tools/examples/agent_auto_triage.py --offline-demo

# 接入本地 Ollama / DeepSeek / OpenAI 执行自然语言逆向任务：
OPENAI_BASE_URL="http://localhost:11434/v1" OPENAI_MODEL="qwen2.5-coder:14b" \
python3 targets/tools/examples/agent_auto_triage.py \
    build/initrd_root/samples/arm64_anti_unidbg_demo.so \
    "排查 signWithGuard(\"pay=999\") 为什么算出的签名发给服务器总报 401，找出真签名"

# 导出标准 OpenAI Function-Calling JSON Schema 供你自己的 Agent 框架使用：
python3 targets/tools/nxre_mcp_server.py --openai-schema
```

#### 接入方式 C：一键跑完内置 6 组端到端自动化案例（`ai_re_agent.py`）

```bash
python3 targets/tools/ai_re_agent.py --case all        # 等价于 make demo（可选: sofix | jni | dll | hyperion | antiunidbg | wild）
python3 targets/tools/ai_re_agent.py --dump-tools      # 打印全部 14 项底层控制面 JSON 工具定义
```

#### 四个可直接复用的 AI Agent 实战样例

1. **样例 1（自然语言排查 Android 假签名陷阱）**：
   - *Prompt*：`"分析 build/initrd_root/samples/arm64_anti_unidbg_demo.so，为什么调 signWithGuard('pay=999') 没报错但服务器一直返 401？找出真签名。"`
   - *Agent 调用链*：先调 `nxre_inspect` 识别出 ARM64 `JNI_OnLoad` 动态注册 -> 再调 `nxre_solve_input(function="signWithGuard", jni_arg="pay=999")` -> 内核报告默认 `arg=0` 落入 `"HONEYPOT-FAKE-0000DEAD"` 欺骗分支，模逆解出隐藏第 2 参数 `0x41504558`（`"APEX"`），直接拿到真签名 `"NXAPEX-REAL-9C576F0BFE295662"`。
2. **样例 2（无幻觉剥离 `-O2 SSE2` 算法并封装 Python SDK）**：
   - *Prompt*：`"把 wild_simd_tls_cipher.so 里的 wild_seal_simd 提取成独立 C 动态库（跑 1000 组对拍验证），再写一个 Python ctypes 调用函数并验证。"`
   - *Agent 调用链*：调 `nxre_slice_c99(..., verify_vectors=1000)` 导出含 256 字节 S-Box 与 128 位 `XMM` 向量逻辑的纯 C99 并编译 `.so`，拿到 `1000/1000 MATCHED (mismatches=0)` 硬件证明后，生成 8 行 `ctypes` 封装代码。
3. **样例 3（损坏加壳 `.so` 自动修复 + 序列号求逆）**：
   - *Prompt*：`"修复被抹掉节表的 corrupted_packed_demo.so，并反推什么输入能让 compute_vault_token 返回 0x1df8cfc551541af9，导出 Z3 脚本。"`
   - *Agent 调用链*：调 `nxre_inspect` 发现 `e_shnum=0` -> 调 `nxre_solve_input(..., target_ret="0x1df8cfc551541af9")` 自动触发 `sofix` 无痕脱壳重建 13 项节表，反推出输入 `0x1337c0de` 并生成 `.smt2` 文件。
4. **样例 4（Agent 现场生成 C++ `.rpl` 插件免重启热注入内核）**：
   - *Prompt*：`"写一个 .rpl 内核插件热注入到正在分析的样本里，扫描代码段里的 64 位魔数 0x517cc1b727220a95 并自动打书签。"`
   - *Agent 调用链*：Agent 现场生成 25 行 `#include <nexus_plugin.h>` C++ 代码 -> 调 `nxre_hotload_rpl` 在 1 秒内编成 `.rpl` 经 `COM2` 推入内核 -> 执行新命令返回 `[AI-RPL] Found 64-bit cipher constant @ 0x400112a`。

### 6.2 什么是 `.rpl` 插件文件，如何写几十行 C++ 免重启热加载新命令

**`.rpl` 是什么文件？**
- **全称与格式**：`.rpl` 即 **`Ring-0 Relocatable Plugin`（内核态可重定位插件）**，作用类似于 Linux 的 `.ko` 内核模块或 IDA 插件。它不是私有格式，而是标准的 **`x86_64 ELF64 ET_REL` 可重定位目标文件**（可用宿主机 `readelf` / `objdump` 直接查看），内部额外嵌有一个 `.nexus_plugin` 元数据节区（存放魔数 `0x5058454E` `"NEXP"`、ABI 版本与 `on_load` / `on_unload` 入口）。
- **为什么不用 `.so` 或 `.ko`**：普通 `.so` 依赖用户态 `glibc`（裸机微内核中不存在），Linux `.ko` 则依赖庞大的内核头文件树；而编译 `.rpl` **只需要引入单头文件 `sdk/nexus_plugin.h`**，一条 `make plugin` 命令 1 秒编好。
- **如何运行与热加载**：加载时，内核动态重定位器将 `.rpl` 拷入 `0x03000000` 处的 `16 MiB` 插件内存池，现场完成 `SHT_RELA` 重定位并注入 `nexus_api_t` 内核函数表（可读写目标沙箱内存、反汇编、查符号、注册新命令或挂载异常钩子）。系统预装了 16 个 `.rpl` 插件，也可在运行期通过 `COM2` 串口免重启热加载或卸载。

新建 `my_scan.cpp` 编写自定义插件示例：

```cpp
#include <nexus_plugin.h>

static const nexus_api_t *g_api = nullptr;

static int cmd_myscan(int argc, char **argv) {
    (void)argc; (void)argv;
    if (!g_api || !g_api->has_target()) return 1;
    uint64_t base = g_api->target_base(), val = 0;
    if (g_api->read_mem(base, &val, sizeof(val))) {
        g_api->add_bookmark(base, "HEADER_CHECKED");
        g_api->printf("[myscan] %s @ 0x%llx -> 0x%016llx\n",
                      g_api->target_name(), (unsigned long long)base, (unsigned long long)val);
    }
    return 0;
}

static int on_load(int id, const nexus_api_t *api) {
    g_api = api;
    return api->register_cmd(id, "myscan", "myscan", "Read target header", cmd_myscan) ? 0 : -1;
}
static void on_unload(int id) { (void)id; }

NEXUS_DECLARE_PLUGIN("my_scan", "1.0.0", "Dev", "Hot-load plugin demo", on_load, on_unload);
```

编译为 `.rpl` 并推入正在运行的系统：

```bash
make plugin FILE=my_scan.cpp
# 先在 OS 终端输入 `plug hotload`，再在宿主机执行：
python3 targets/tools/hotload_plugin.py build/ext_plugins/my_scan.rpl --sock /tmp/nexus_com2.sock
```

---

## 第七章：常用命令速查表与常见问题（FAQ）

### 7.1 命令速查表

| 你想做的事 | 命令 | 说明 |
| :--- | :--- | :--- |
| 提取可编译 C 代码 + 千次验算 | `slice <info\|c\|verify> <函数>` | 宿主机直接用 `./nxre slice <文件> <函数> --verify 1000` |
| 多函数零修改无痕 Hook | `pghook <add\|list\|status\|clear>` | 最多同时监控 64 个函数，代码段 0 字节改动 |
| 秒级保存 / 恢复内存现场 | `cowsnap <base\|save\|restore\|diff>` | 只记录被改过的 4KB 内存页，快速回滚对比状态 |
| 打开文件与查看基本信息 | `open <路径>` · `info` · `sec` · `exports` | 支持 Linux/Android `.so`、Win64 `.dll`/`.exe`、ARM64、RISC-V、`.core` |
| 看反汇编 / SSA / 伪 C 代码 | `pd [行数] [函数]` · `ir [函数]` · `pdc [函数]` | 图形模式下按 `F6` 键一键切换视图 |
| 运行、单步与时间倒流回退 | `run [参数]` · `step [步数]` · `rstep [步数]` | `rstep`（或 `F9`）可往回退指令，恢复寄存器和栈 |
| 跑 Frida 脚本 / 防耗时检测 / 抓 SMC | `frida <load\|run>` · `vclock on` · `smc <arm\|waves>` | 过代码 CRC 自检、过 `RDTSC` 测时、保存每一层自修改代码 |
| 跑 Android ARM64 `.so` 与识破假签名 | `jnirun` · `jnitrace` · `jnisolve` · `jnivfs` | 免写 Java 补环境代码，自动反推隐藏校验参数 |
| 修复损坏 `.so` / 反推参数 / 导出 Z3 | `sofix dump` · `angr solve` · `smt2 export` | 重建被抹掉的 ELF 节表；反推输入或导出 `.smt2` 给 Z3 |
| 去符号恢复 / Fuzz 测试 / 漏洞扫描 | `unwind` · `deflat` · `fuzz` · `audit` · `bundle pack` | 找回无符号函数、去平坦化混淆、跑灰盒 Fuzz、打包 C 工程 |
| 查看 / 热加载 / 卸载 `.rpl` 插件 | `plug <list\|load\|hotload\|unload>` | 管理运行在 `0x03000000` 插件池中的 `.rpl` 内核扩展模块 |

### 7.2 常见问题（FAQ）

1. **Q：分析我电脑上的一个 `.so` 或 `.dll`，怎么操作最快？**  
   **A**：不用打开虚拟机界面，也不用重打镜像。直接在宿主机执行 `./nxre inspect 你的文件.so` 看函数列表，再执行 `./nxre slice 你的文件.so 函数名 -o out/ --verify 1000` 就能直接拿到可编译的 C 代码和编译好的新 `.so`。
2. **Q：我在系统终端里导出了文件，为什么在宿主机文件夹里没看到？**  
   **A**：在交互终端保存文件时，路径前要加 `disk/`（例如 `sofix dump disk/clean.so`），关机后在宿主机运行 `make artifacts`，文件就会出现在 `build/exported_artifacts/` 里。
3. **Q：普通 GCC `-O2` 编译出来的真实 `.so`（带 `xmm` 向量指令和栈保护）能直接跑吗？**  
   **A**：可以直接跑，也能直接用 `slice` 提取成 C 代码。沙箱已经原生支持 SSE2 向量寄存器和 Linux 栈保护（`fs:[0x28]`），不需要用特殊参数重新编译目标库。
4. **Q：想同时 Hook 十几个函数，但目标程序有代码自检，一改字节就崩怎么办？**  
   **A**：用 `pghook add <函数名>`（或者宿主机 `./nxre hook 文件 函数1,函数2,...`）。它通过内核内存页权限拦截执行，不改代码段一个字节，最多支持同时挂 64 个函数。
5. **Q：`jnirun` 跑出了签名字符串也没报错，为什么发给服务端还是提示签名错误？**  
   **A**：很可能触发了样本的“假签名”分支。改跑一遍 `jnisolve <方法名> "<参数>"`，它会自动检查有没有隐藏的参数校验并反推出真参数。
6. **Q：打开一个删光了符号表（stripped）的大文件，看不到函数名怎么办？**  
   **A**：先执行 `unwind` 和 `scale index`，系统会从异常展开表里自动找回所有函数的起止位置（生成 `sub_0x...`），之后就可以正常看伪 C（`pdc`）或提取代码（`slice`）了。
7. **Q：系统和架构图里提到的 `.rpl` 文件是什么？**  
   **A**：`.rpl` 是 **`Ring-0 Relocatable Plugin`（内核态可重定位插件）**，底层是包含 `.nexus_plugin`（`"NEXP"` 魔数）节区的标准 `ELF64 ET_REL` 目标文件。只需包含单头文件 `sdk/nexus_plugin.h` 用 `make plugin FILE=xxx.cpp` 即可编译，由内核动态重定位器加载进 `0x03000000` 插件内存池并注入 `nexus_api_t` 接口表，支持通过 `COM2` 串口免重启热加载（`plug hotload`）与卸载。
