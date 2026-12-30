# NEXUS-RE OS 用户操作手册

![NEXUS-RE OS 跨架构 JNI 系统调用与假签名反推流程](images/nexus_anti_unidbg_architecture.svg)

**一句话说明**：`NEXUS-RE OS` 是一个跑在 QEMU 里的轻量级逆向专用系统（镜像 `7.1 MB`，约 1 秒启动），主要用来处理 **Frida 一挂就崩、Unidbg 补环境繁琐、反编译伪代码没法直接编译** 这三类难题。

## 目录

1. [安装、启动与本地文件导入导出](#第一章安装启动与本地文件导入导出)
2. [什么情况该用哪个工具](#第二章什么情况该用哪个工具)
3. [解决 Frida 一挂就崩与动态自修改代码](#第三章解决-frida-一挂就崩与动态自修改代码)
4. [解决 Android .so 补环境报错与“假签名”](#第四章解决-android-so-补环境报错与假签名)
5. [把二进制函数提取成可编译 C 代码并打包](#第五章把二进制函数提取成可编译-c-代码并打包)
6. [接入自动化脚本（MCP）与编写自定义插件](#第六章接入自动化脚本mcp与编写自定义插件)
7. [常用命令速查表与常见问题（FAQ）](#第七章常用命令速查表与常见问题faq)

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

不是所有场景都需要上本系统——普通样本用 Frida / Unidbg 更快，碰到下面第 3–10 类卡点时再用对应命令：

| 序号 | 你遇到的现象 | 为什么会卡住 | 推荐做法 |
| :-: | :--- | :--- | :--- |
| 1 | 普通 App，想边点界面边看高层接口参数 | 没有底层反调试自检 | 直接用 Frida (`frida -U -f pkg -l hook.js`) |
| 2 | 普通 Android `.so`，只调常规系统库 | 没有底层内联系统调用或假分支 | 用 Unidbg，或用本系统 `jnirun` 省去写 Java 桩代码 |
| 3 | **Frida 一挂钩就闪退**，或要同时无痕监控 >4 个函数 | 改代码挂钩触发了代码段 CRC 自检 | 4 个以内用 `frida run`；超过 4 个用 `./nxre hook`（最多 64 点零修改） |
| 4 | **一开指令追踪就卡死超时**、跳进错误分支 | 程序读取两次 CPU 计时器发现变慢了 | x86 开启 `vclock on; vclock step 16`；ARM64 用 `jnitrace` |
| 5 | **代码边跑边在原地址反复解密覆盖**（SMC） | 跑完再 Dump 只能拿到最后一层，前面全丢了 | `smc arm; smc run; smc waves` 自动保存每一层代码 |
| 6 | **进程禁止 ptrace 附加**，但密钥在运行期堆内存里 | 挂不上调试器，纯静态看又缺动态堆数据 | 离线转储 core dump 后执行 `minidump load` + `angr solve` |
| 7 | **Unidbg 报未处理系统调用**，或 `/proc/self/maps` 校验失败 | 样本绕过 `libc` 直接发 `SVC #0` 核对包名和基址 | 用 `jnivfs` + `jnitrace`，自动生成包名与基址一致的虚拟 `/proc` |
| 8 | **模拟没报错、也拿到了签名，但发给服务器总被拒** | 缺少隐藏参数时样本偷偷走了“假签名”分支 | 用 `jnisolve <方法> "<入参>"` 自动反推隐藏参数拿到真签名 |
| 9 | **IDA 打不开 `.so` 报节表损坏**，代码段全是乱码 | 壳删掉了节头表，靠加载期初始化函数自解密 | 用 `sofix dump disk/clean.so` 自动跑完解密并补齐标准节表 |
| 10 | **想把二进制里的算法直接转成 C 代码编译上线** | 反编译伪代码编不过，手工改写容易算错位宽 | 用 `./nxre slice <文件> <函数> --verify 1000` 导出 C99 并做千次对拍 |

---

## 第三章：解决 Frida 一挂就崩与动态自修改代码

![无痕 Hook、虚拟时钟与离线内存快照流程](images/nexus_hyperion_antifrida.svg)

### 3.1 代码段有 CRC 自检：零字节修改跑 Frida 脚本 / 64 点无痕 Hook

- **问题**：传统 Hook 会改写目标函数开头的机器码，程序一算代码段校验和就崩。
- **解法 A（4 个以内函数，复用 Frida JS 语法）**：用 CPU 硬件断点触发，代码段 0 字节改动。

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
#   frida load <脚本路径> : 解析 JS 钩子脚本并把目标函数绑定到 DR0-DR3 硬件断点
#   frida run [启动参数]  : 启动程序并在命中断点时自动执行 onEnter / onLeave
```

- **解法 B（需要同时监控 5 到 64 个函数）**：使用内核页表拦截 `pghook`（同样 0 字节修改代码）。

```bash
# 参数说明：第 1 参数为目标 .so；第 2 参数为逗号分隔的多个函数名（也支持写 wild_verify:ret=1 强改返回值）
./nxre hook build/initrd_root/samples/wild_simd_tls_cipher.so wild_sbox_stream,wild_seal_simd,wild_stage_0,wild_stage_1,wild_stage_2
```

### 3.2 绕过 CPU 计时反调试（`vclock`）

- **问题**：程序在关键代码前后读两次 `RDTSC` 计时，发现单步调试耗时过长就退出。
- **解法**：开启虚拟时钟并指定固定步长。

```text
nexus> vclock on ; vclock step 16 ; run
# 参数说明：
#   vclock on      : 接管用户态程序的 RDTSC / RDTSCP 计时指令
#   vclock step 16 : 设定程序每次读时钟只固定增加 16 个周期（远小于常见的 128 周期反调试阈值）
```

### 3.3 逐层抓出“边跑边改写”的自修改代码（`smc`）

- **问题**：程序在同一块内存先解密跑第 1 层代码，跑完又原地覆盖成第 2 层代码。
- **解法**：`smc arm` 会在每一层代码刚写完、准备执行的一瞬间自动拍照存档。

```text
nexus> open samples/anti_frida_smc_lab
nexus> vclock on ; smc arm ; frida load docs/demo_frida_zero_hook.js ; frida run
nexus> smc waves                         # 列出捕获到的所有层（自动命名为 smc_wave_1、smc_wave_2...）
nexus> pdc smc_wave_2                    # pdc <函数名>: 把第 2 层动态代码直接反编译成伪 C
nexus> smc dump 2 disk/smc_wave2.bin     # 2: 第 2 层编号；disk/smc_wave2.bin: 保存到持久化盘的路径
```

### 3.4 加载离线进程快照反推堆密钥（`minidump`）

- **问题**：程序不让挂调试器，但校验函数依赖运行后放在堆内存（如 `0x04802000`）里的动态密钥。
- **解法**：加载离线转储的 Linux `ET_CORE` 快照，直接利用堆里的现成密钥反推输入参数。

```text
nexus> minidump load samples/live_heap_session.core      # 加载 core dump 文件，恢复堆、栈与寄存器现场
nexus> cont                                              # 从快照位置继续执行，验证快照状态正常
nexus> angr solve 0x04001051 --ret 0x054ebb8ea8102d1c
# 参数说明：
#   0x04001051              : 目标校验函数的起始内存地址（有符号表时也可直接填函数名）
#   --ret 0x054ebb8ea8102d1c: 期望函数算出的返回值 -> 求解器结合堆密钥反推出输入 0x5150cafe
```

---

## 第四章：解决 Android `.so` 补环境报错与“假签名”

### 4.1 自动对齐 `/proc/self/maps` 与处理底层 `SVC #0`

- **问题**：加固 `.so` 绕过 `libc` 直接发 `SVC #0` 汇编系统调用读 `/proc/self/maps` 和 `cmdline`，比对包名和加载基址。手动挂静态假文件很容易因为地址对不上而失败。
- **解法**：系统内置虚拟 `/proc`（`jnivfs`），自动生成与当前包名、加载基址（`04000000-`）完全一致的文件内容，无需手写任何 Java 补环境代码。

```text
nexus> open samples/arm64_anti_unidbg_demo.so
nexus> jnivfs status                             # 查看当前自动对齐的包名、PID 与虚拟文件状态
nexus> jnivfs cat /proc/self/maps                # 查看动态生成的虚拟内存映射表内容
nexus> jnitrace signWithGuard "pay=999"          # signWithGuard: JNI 方法名；"pay=999": 传入的明文业务字符串
```

### 4.2 自动识破“假签名”分支并反推隐藏参数（`jnisolve`）

- **问题**：很多加固 `.so` 发现辅助校验参数不对时**不会报错**，而是悄悄走入假分支，返回一段格式很逼真的假签名（如 `HONEYPOT-FAKE-0000DEAD`），让人误以为跑通了。
- **解法**：用 `jnisolve` 自动收集参数上的算术条件并求逆，找出真正的隐藏参数。

```text
nexus> open samples/arm64_anti_unidbg_demo.so

# 1. 普通模拟运行：第 1 参数 signWithGuard 是 JNI 方法名，第 2 参数 "pay=999" 是业务入参
#    （未传隐藏整数参数时默认填 0，结果掉进假分支）：
nexus> jnirun signWithGuard "pay=999"
# 输出: "HONEYPOT-FAKE-0000DEAD"

# 2. 保持相同的方法名和业务入参，改用 jnisolve 自动反推隐藏校验参数：
nexus> jnisolve signWithGuard "pay=999"
# 输出:
#   反推出隐藏第 2 参数 auth_factor = 0x41504558 ("APEX")
#   重跑真分支拿到真实签名 -> "NXAPEX-REAL-9C576F0BFE295662"
```

### 4.3 修复 IDA 打不开的损坏 `.so` 与分析 Windows `.dll`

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

## 第五章：把二进制函数提取成可编译 C 代码并打包

### 5.1 提取复杂函数为独立 C99 + 1,000 次随机输入验算（`slice`）

常规 `-O2` 编译出来的函数常带有多层循环、只读查表（如 256 字节 S-Box）、栈保护（`fs:[0x28]`）和 SSE2 向量指令（`xmm0..xmm15`），反编译器的伪代码没法直接拿去编译。

用 `./nxre slice` 可以把目标函数连同它用到的只读常量表一起提取成**无外部依赖的标准 C99 文件**，自动用宿主机 `gcc` 编译成新 `.so`，并用 **1,000 组随机输入**对比原二进制运行结果：

```bash
# 参数拆解：
#   samples/wild_simd_tls_cipher.so : 待提取的源二进制文件（支持 Linux/Android .so、ELF 与 Win64 .dll）
#   wild_seal_simd                  : 要提取的目标函数名（也可填函数起始地址如 0x040012c0）
#   -o build/sliced_out             : 导出 C 源码与新编译 .so 的存放目录
#   --verify 1000                   : 自动生成 1000 组随机输入做“原二进制 vs 新 C 代码”对比验算
./nxre slice build/initrd_root/samples/wild_simd_tls_cipher.so wild_seal_simd -o build/sliced_out --verify 1000
```

生成在 `build/sliced_out/` 下的 3 个文件：
- `wild_seal_simd_sliced.c`：独立可编译的纯 C99 源码（已自动内联 256 字节 S-Box 与向量运算）；
- `libwild_seal_simd_sliced.so`：可直接被 C / Python `ctypes` 调用的原生动态库；
- `wild_seal_simd_harness`：包含 1,000 组硬件实测输入输出的独立验算程序。

**在 OS 交互终端内的分步命令参数：**
- `slice info <函数>`：查看该函数包含多少个基本块、循环、查表区域和向量指令；
- `slice c <函数> disk/out.c`：导出独立 C99 源码到指定路径；
- `slice verify <函数> 1000`：在沙箱内跑 1,000 组随机输入做差分等价验证。

### 5.2 打包完整工程（`bundle pack`）并在宿主机调用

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

## 第六章：接入自动化脚本（MCP）与编写自定义插件

### 6.1 运行内置 6 组 Demo 与导出 14 个标准工具定义

```bash
# 1. 导出 14 个 Function-Calling / MCP JSON 工具定义（仅打印 JSON，不启动虚拟机）
python3 targets/tools/ai_re_agent.py --dump-tools

# 2. 运行自动化 Demo 流水线（make demo 等价于 --case all）
python3 targets/tools/ai_re_agent.py --case wild
```

**`ai_re_agent.py --case` 各可选值的含义：**
- `all`（默认）：一口气跑完下面全部 6 组案例，产物输出到 `build/demo_deliverables/`；
- `sofix`：案例 1 —— 修复无节表加壳 `.so`、热注入插件并反推输入 `0x1337c0de`；
- `jni`：案例 2 —— 免补环境运行 ARM64 JNI `.so`，自动回填 3 项 Android 属性算出签名；
- `dll`：案例 3 —— 分析 Windows x64 `.dll`，提取为 Linux 原生可编译 C99 动态库并打包微镜像；
- `hyperion`：案例 4 —— 加载 `ET_CORE` 堆快照求逆 + 零字节 Frida 钩子 + 捕获双层自修改代码；
- `antiunidbg`：案例 5 —— 处理 ARM64 内联 `SVC #0` 与虚拟 `/proc`，识破假签名反推出 `"APEX"`；
- `wild`：案例 6 —— 运行真实 `-O2` SSE2+TLS 动态库、9 函数同时无痕 Hook、提取 C99 并做 1,000 组随机对拍。

### 6.2 写几十行 C++，不重启系统热加载新命令

只需引入单头文件 `sdk/nexus_plugin.h`，就能给系统增加新命令。新建 `my_scan.cpp`：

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

编译并推入正在运行的系统：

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
