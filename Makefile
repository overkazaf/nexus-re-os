# ==============================================================================
# NEXUS-RE OS v4.0 OMEGA // 4-Core SMP Bare-Metal Reverse Engineering OS
# ==============================================================================

CC       := gcc
CXX      := g++
AS       := nasm
LD       := ld
OBJCOPY  := objcopy

BUILD    := build
ISO_DIR  := $(BUILD)/isodir
INITRD   := $(BUILD)/initrd_root

COMMON_WARN := -Wall -Wextra -Wno-unused-parameter -Wno-sign-compare
KERNEL_FLAGS := -m64 -ffreestanding -fno-stack-protector -fno-pic -fno-pie \
                -mno-red-zone -mno-mmx -mno-sse -mno-sse2 -mcmodel=kernel \
                -O2 $(COMMON_WARN) -Iinclude -Isdk

CFLAGS   := $(KERNEL_FLAGS) -std=gnu11
CXXFLAGS := $(KERNEL_FLAGS) -std=gnu++20 -fno-exceptions -fno-rtti -fno-use-cxa-atexit
ASFLAGS  := -f elf64
LDFLAGS  := -m elf_x86_64 -nostdlib -z max-page-size=0x1000 -z noexecstack -T linker.ld

# Plugin compiler flags: produces ELF64 relocatable .rpl objects!
PLUGIN_CXXFLAGS := -m64 -ffreestanding -fno-stack-protector -fno-pic -fno-pie \
                   -mno-red-zone -mno-mmx -mno-sse -mno-sse2 -mcmodel=kernel \
                   -fno-exceptions -fno-rtti -fno-use-cxa-atexit -std=gnu++20 \
                   -O2 $(COMMON_WARN) -Isdk

# Target sample binaries flags: freestanding ELF64 executables @ 0x04000000
TARGET_CFLAGS := -m64 -ffreestanding -fno-stack-protector -fno-pic -fno-pie \
                 -mno-red-zone -mno-sse -O1 -g -Wall -std=gnu11
TARGET_LDFLAGS := -m elf_x86_64 -nostdlib -z max-page-size=0x1000 -T targets/target.ld

KERNEL_ASM_SRCS := kernel/arch/boot.asm
KERNEL_CPP_SRCS := \
    kernel/arch/idt_gdt.cpp \
    kernel/arch/hw_debug.cpp \
    kernel/arch/paging_ring3.cpp \
    kernel/arch/smp.cpp \
    kernel/core/klibc.cpp \
    kernel/core/memory.cpp \
    kernel/core/multiboot2.cpp \
    kernel/core/tarfs.cpp \
    kernel/core/sandbox.cpp \
    kernel/debug/gdb_stub.cpp \
    kernel/debug/timetravel.cpp \
    kernel/debug/coverage.cpp \
    kernel/debug/fuzzer.cpp \
    kernel/debug/vclock_smc.cpp \
    kernel/debug/host_io_stealth.cpp \
    kernel/drivers/serial.cpp \
    kernel/drivers/keyboard.cpp \
    kernel/drivers/fb_bga.cpp \
    kernel/drivers/ata_disk.cpp \
    kernel/main.cpp \
    re_core/elf_analyzer.cpp \
    re_core/pe_loader.cpp \
    re_core/cross_arch.cpp \
    re_core/project_db.cpp \
    re_core/bindiff.cpp \
    re_core/callgraph_report.cpp \
    re_core/ssa_ir.cpp \
    re_core/vuln_audit.cpp \
    re_core/typelib_sig.cpp \
    re_core/cpp_rtti_vtable.cpp \
    re_core/scale_index.cpp \
    re_core/unwind_plt.cpp \
    re_core/so_rebuilder.cpp \
    re_core/exec_trace.cpp \
    re_core/angr_engine.cpp \
    re_core/artifact_bundler.cpp \
    re_core/func_slicer.cpp \
    re_core/minidump_loader.cpp \
    re_core/frida_dsl.cpp \
    re_core/disasm_x86_64.cpp \
    re_core/cfg_xref.cpp \
    re_core/scanner_patcher.cpp \
    re_core/decompiler.cpp \
    plugin_sys/plugin_mgr.cpp \
    ui/font8x16.cpp \
    ui/workbench_hud.cpp \
    ui/shell.cpp

KERNEL_OBJS := \
    $(patsubst %.asm,$(BUILD)/%.o,$(KERNEL_ASM_SRCS)) \
    $(patsubst %.cpp,$(BUILD)/%.o,$(KERNEL_CPP_SRCS))

PLUGIN_SRCS := $(wildcard plugin_sys/plugins/*.cpp)
PLUGIN_RPLS := $(patsubst plugin_sys/plugins/%.cpp,$(INITRD)/plugins/%.rpl,$(PLUGIN_SRCS))

TARGET_SRCS := $(wildcard targets/*.c)
TARGET_ELFS := $(patsubst targets/%.c,$(INITRD)/samples/%,$(TARGET_SRCS))

CPP_TARGET_ELF := $(if $(wildcard targets/cpp/cpp_ollvm_lab.cpp),$(INITRD)/samples/cpp_ollvm_lab,)

WIN64_CC    := x86_64-w64-mingw32-gcc
WIN64_SRCS  := $(wildcard targets/win64/*.c)
WIN64_EXES  := $(patsubst targets/win64/%.c,$(INITRD)/samples/%.exe,$(WIN64_SRCS))

CROSS_ARM64_ELF := $(if $(wildcard targets/cross/arm64_iot_vault.s),$(INITRD)/samples/arm64_iot_vault.elf,)
CROSS_RV64_ELF  := $(if $(wildcard targets/cross/riscv64_boot_auth.s),$(INITRD)/samples/riscv64_boot_auth.elf,)

# v8.x, v9.0 HYPERION & v10.0 APEX Enterprise / Zero-Mock / Anti-Frida / Anti-Unidbg Targets
ENT_COMMERCIAL_ELF := $(INITRD)/samples/commercial_stripped_app.elf
ENT_CORRUPTED_SO   := $(INITRD)/samples/corrupted_packed_demo.so
ENT_ARM64_JNI_SO   := $(INITRD)/samples/arm64_jni_sign_demo.so
ENT_WIN64_DLL      := $(INITRD)/samples/win64_crypto_sdk.dll
ENT_ANTIFRIDA_ELF  := $(INITRD)/samples/anti_frida_smc_lab
ENT_LIVEHEAP_ELF   := $(INITRD)/samples/live_heap_target
ENT_LIVEHEAP_NXMD  := $(INITRD)/samples/live_heap_session.nxmd
ENT_LIVEHEAP_CORE  := $(INITRD)/samples/live_heap_session.core
ENT_ANTI_UNIDBG_SO := $(INITRD)/samples/arm64_anti_unidbg_demo.so
ENT_WILD_SIMD_SO   := $(INITRD)/samples/wild_simd_tls_cipher.so

KERNEL_ELF  := $(BUILD)/nexus-kernel.elf
INITRD_TAR  := $(BUILD)/initrd.tar
ISO_IMG     := $(BUILD)/nexus-re.iso
MINI_ISO    := $(BUILD)/nexus-mini.iso
PERSIST_IMG := $(BUILD)/persist.img

.PHONY: all dirs plugins targets initrd disk iso mini-iso artifacts demo run run-headless test clean plugin

all: iso disk

dirs:
	@mkdir -p $(BUILD)/kernel/arch $(BUILD)/kernel/core $(BUILD)/kernel/debug $(BUILD)/kernel/drivers
	@mkdir -p $(BUILD)/re_core $(BUILD)/plugin_sys $(BUILD)/ui
	@mkdir -p $(INITRD)/plugins $(INITRD)/samples $(INITRD)/docs
	@mkdir -p $(ISO_DIR)/boot/grub

$(BUILD)/%.o: %.asm | dirs
	$(AS) $(ASFLAGS) $< -o $@

$(BUILD)/%.o: %.cpp | dirs
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(KERNEL_ELF): $(KERNEL_OBJS) linker.ld
	$(LD) $(LDFLAGS) -o $@ $(KERNEL_OBJS)

# Build dynamic ELF64 ET_REL plugins (.rpl)
$(INITRD)/plugins/%.rpl: plugin_sys/plugins/%.cpp sdk/nexus_plugin.h | dirs
	$(CXX) $(PLUGIN_CXXFLAGS) -c $< -o $@

plugins: $(PLUGIN_RPLS)

# Build single external plugin: make plugin FILE=path/to/my_plugin.cpp
plugin:
	@test -n "$(FILE)" || (echo "Usage: make plugin FILE=path/to/my_plugin.cpp" && exit 1)
	@mkdir -p $(BUILD)/ext_plugins
	$(CXX) $(PLUGIN_CXXFLAGS) -c $(FILE) -o $(BUILD)/ext_plugins/$$(basename $(FILE) .cpp).rpl
	@echo "[+] Built NEXUS-RE plugin: $(BUILD)/ext_plugins/$$(basename $(FILE) .cpp).rpl"

# Build freestanding ELF64 reverse-engineering challenge targets
$(INITRD)/samples/%: targets/%.c targets/target.ld | dirs
	$(CC) $(TARGET_CFLAGS) -c $< -o $(BUILD)/target_$*.o
	$(LD) $(TARGET_LDFLAGS) -o $@ $(BUILD)/target_$*.o

# Build freestanding C++20 polymorphic RTTI/VTable + OLLVM benchmark target
$(INITRD)/samples/cpp_ollvm_lab: targets/cpp/cpp_ollvm_lab.cpp targets/target.ld | dirs
	$(CXX) -m64 -ffreestanding -fno-stack-protector -fno-pic -fno-pie -mno-red-zone -mno-sse \
		-fno-exceptions -frtti -fno-use-cxa-atexit -O1 -g -Wall -std=gnu++20 \
		-c $< -o $(BUILD)/target_cpp_ollvm_lab.o
	$(LD) $(TARGET_LDFLAGS) -o $@ $(BUILD)/target_cpp_ollvm_lab.o

# Build Windows x64 PE32+ (.exe) reverse-engineering targets via MinGW-w64
$(INITRD)/samples/%.exe: targets/win64/%.c | dirs
	$(WIN64_CC) -O1 -mno-sse -fno-stack-protector -nostdlib \
		-Wl,--entry,WinMainCRTStartup -Wl,--image-base,0x140000000 \
		$< -lkernel32 -luser32 -o $@

# Build Cross-Architecture ARM64 (AArch64) & RISC-V 64 (RV64IMAC) ELF64 targets
$(INITRD)/samples/arm64_iot_vault.elf: targets/cross/arm64_iot_vault.s | dirs
	aarch64-linux-gnu-as $< -o $(BUILD)/arm64_iot_vault.o
	aarch64-linux-gnu-ld -nostdlib -z max-page-size=0x1000 -Ttext=0x04001000 $(BUILD)/arm64_iot_vault.o -o $@

$(INITRD)/samples/riscv64_boot_auth.elf: targets/cross/riscv64_boot_auth.s | dirs
	riscv64-linux-gnu-as -march=rv64imac $< -o $(BUILD)/riscv64_boot_auth.o
	riscv64-linux-gnu-ld -nostdlib -z max-page-size=0x1000 -Ttext=0x04001000 $(BUILD)/riscv64_boot_auth.o -o $@

# v8.0 Target 1: 1,062-function stripped frameless (-O2 -fomit-frame-pointer) Commercial ELF64
$(ENT_COMMERCIAL_ELF): targets/enterprise/gen_commercial_app.py | dirs
	python3 targets/enterprise/gen_commercial_app.py $(BUILD)/commercial_stripped_app.c
	$(CC) -m64 -ffreestanding -fno-stack-protector -fPIE -mno-red-zone -mno-sse \
		-O2 -fomit-frame-pointer -fasynchronous-unwind-tables -std=gnu11 \
		-c $(BUILD)/commercial_stripped_app.c -o $(BUILD)/commercial_stripped_app.o
	$(CC) -m64 -nostdlib -pie -Wl,-z,max-page-size=0x1000 -Wl,-z,lazy -Wl,--unresolved-symbols=ignore-in-object-files \
		-Wl,-e,_start $(BUILD)/commercial_stripped_app.o -o $(BUILD)/commercial_unstripped.elf
	strip --strip-all $(BUILD)/commercial_unstripped.elf -o $@

# v8.0 Target 2: Corrupted Section-Header + DT_INIT_ARRAY Self-Unpacking ELF64 .so
$(ENT_CORRUPTED_SO): targets/enterprise/corrupted_packed_demo.c targets/enterprise/pack_corrupt_so.py | dirs
	$(CC) -m64 -ffreestanding -fno-stack-protector -fPIC -mno-red-zone -mno-sse \
		-O1 -fasynchronous-unwind-tables -std=gnu11 \
		-c targets/enterprise/corrupted_packed_demo.c -o $(BUILD)/corrupted_packed_demo.o
	$(CC) -m64 -nostdlib -shared -Wl,-z,max-page-size=0x1000 -Wl,-soname,libvault_corrupted.so \
		$(BUILD)/corrupted_packed_demo.o -o $(BUILD)/corrupted_clean.so
	python3 targets/enterprise/pack_corrupt_so.py $(BUILD)/corrupted_clean.so $@

# v8.0 Target 3: ARM64 Android JNI Shared Object (.so) with RegisterNatives + 3 Env Guards
$(ENT_ARM64_JNI_SO): targets/cross/arm64_jni_sign_demo.s | dirs
	aarch64-linux-gnu-as $< -o $(BUILD)/arm64_jni_sign_demo.o
	aarch64-linux-gnu-ld -shared -nostdlib -z max-page-size=0x1000 -soname libnexus_sign_a64.so \
		--unresolved-symbols=ignore-all $(BUILD)/arm64_jni_sign_demo.o -o $@

# v8.1 Target 4: Windows x64 PE32+ Commercial Shared Library (.dll)
$(ENT_WIN64_DLL): targets/enterprise/win64_crypto_sdk.c | dirs
	$(WIN64_CC) -shared -O1 -mno-sse -fno-stack-protector -nostdlib \
		-Wl,--entry,DllMain -Wl,--image-base,0x180000000 \
		$< -lkernel32 -o $@

# v9.0 Target 5: Anti-Frida (.text CRC32 + Dual-RDTSC + 2-Wave W^X SMC) Benchmark ELF64
$(ENT_ANTIFRIDA_ELF): targets/enterprise/anti_frida_smc_lab.c targets/target.ld | dirs
	$(CC) $(TARGET_CFLAGS) -c $< -o $(BUILD)/anti_frida_smc_lab.o
	$(LD) $(TARGET_LDFLAGS) -o $@ $(BUILD)/anti_frida_smc_lab.o

# v9.0 Target 6: Live-Heap Session Target + Zero-Injection NXMD & Linux ELF64 ET_CORE Snapshots
$(ENT_LIVEHEAP_ELF): targets/enterprise/live_heap_target.c targets/target.ld | dirs
	$(CC) $(TARGET_CFLAGS) -c $< -o $(BUILD)/live_heap_target.o
	$(LD) $(TARGET_LDFLAGS) -o $@ $(BUILD)/live_heap_target.o

$(ENT_LIVEHEAP_NXMD) $(ENT_LIVEHEAP_CORE) &: $(ENT_LIVEHEAP_ELF) targets/tools/nxminidump.py | dirs
	python3 targets/tools/nxminidump.py --demo-fixture \
		--elf $(ENT_LIVEHEAP_ELF) \
		--nxmd-out $(ENT_LIVEHEAP_NXMD) \
		--core-out $(ENT_LIVEHEAP_CORE)

# v10.0 Target 7: Anti-Unidbg 4D ARM64 JNI .so (Raw SVC #0 + Coherent ProcFS + CNTVCT_EL0/SMC + Honeypot Guard)
$(ENT_ANTI_UNIDBG_SO): targets/cross/arm64_anti_unidbg_demo.s | dirs
	aarch64-linux-gnu-as $< -o $(BUILD)/arm64_anti_unidbg_demo.o
	aarch64-linux-gnu-ld -shared -nostdlib -z max-page-size=0x1000 -soname libnexus_anti_unidbg.so \
		--unresolved-symbols=ignore-all $(BUILD)/arm64_anti_unidbg_demo.o -o $@

# v11.0 Target 8: Unmodified Compiler Flags (-O2 -fPIC -fstack-protector-strong -msse2) Wild Shared Object
$(ENT_WILD_SIMD_SO): targets/enterprise/wild_simd_tls_cipher.c | dirs
	$(CC) -m64 -O2 -fPIC -fstack-protector-strong -msse2 -mno-red-zone \
		-nostdlib -shared -Wl,-z,max-page-size=0x1000 -Wl,-soname,libwild_simd_tls.so \
		-Wl,-e,_start $< -o $@

targets: $(TARGET_ELFS) $(CPP_TARGET_ELF) $(WIN64_EXES) $(CROSS_ARM64_ELF) $(CROSS_RV64_ELF) \
         $(ENT_COMMERCIAL_ELF) $(ENT_CORRUPTED_SO) $(ENT_ARM64_JNI_SO) $(ENT_WIN64_DLL) \
         $(ENT_ANTIFRIDA_ELF) $(ENT_LIVEHEAP_ELF) $(ENT_LIVEHEAP_NXMD) $(ENT_LIVEHEAP_CORE) \
         $(ENT_ANTI_UNIDBG_SO) $(ENT_WILD_SIMD_SO)

$(INITRD_TAR): plugins targets | dirs
	@printf "NEXUS-RE OS v11.0 // Bare-Metal 4-Core SMP, Ring-3 SIMD/TLS, Multi-Block C99 Slicer, COM2 NXIO & Anti-Frida/Unidbg OS\n" > $(INITRD)/docs/README.txt
	@printf "open samples/corrupted_packed_demo.so\nsofix status\nsofix dump disk/repaired_vault.so\npdc compute_vault_token\ntrace func compute_vault_token 0x1337c0de\nangr solve compute_vault_token --ret 0x1df8cfc551541af9\nbundle pack disk/vault_bundle.tar compute_vault_token\n" > $(INITRD)/docs/demo_sofix.nx
	@printf "open samples/arm64_jni_sign_demo.so\nexports\nmodgraph\njnitrace signRequest \"order_id=9527&amt=100\"\nbundle pack disk/jni_sign_bundle.tar\n" > $(INITRD)/docs/demo_unidbg_jni.nx
	@printf "open samples/win64_crypto_sdk.dll\nexports\nwstrings\nmodgraph\ndeobf\npdc ComputeLicenseMac\ntrace func ComputeLicenseMac 0xcafebabe\nbundle pack disk/win64_dll_bundle.tar ComputeLicenseMac\n" > $(INITRD)/docs/demo_win64_dll.nx
	@printf "Interceptor.attach(Module.findExportByName(null, \"check_auth_pin\"), {\n  onEnter(args) {\n    console.log(\"[Frida-R0] enter check_auth_pin pin=\" + args[0]);\n  },\n  onLeave(retval) {\n    console.log(\"[Frida-R0] leave check_auth_pin orig=\" + retval);\n    retval.replace(1);\n  }\n});\n" > $(INITRD)/docs/demo_frida_zero_hook.js
	@printf "minidump load samples/live_heap_session.nxmd\nminidump status\npdc compute_heap_mac\nangr solve compute_heap_mac --ret 0x054ebb8ea8102d1c\nopen samples/anti_frida_smc_lab\nvclock on\nsmc arm\nfrida load docs/demo_frida_zero_hook.js\nfrida run\nsmc waves\npdc smc_wave_2\n" > $(INITRD)/docs/demo_hyperion_antifrida.nx
	@printf "open samples/arm64_anti_unidbg_demo.so\njnivfs status\njnirun signWithGuard \"pay=999\"\njnisolve signWithGuard \"pay=999\"\nbundle pack disk/anti_unidbg_bundle.tar\n" > $(INITRD)/docs/demo_anti_unidbg.nx
	@printf "open samples/wild_simd_tls_cipher.so\nrun\nslice c wild_seal_simd disk/wild_seal_simd_sliced.c\nslice verify wild_seal_simd 64\n" > $(INITRD)/docs/demo_wild_slice.nx
	tar --format=ustar -cf $(INITRD_TAR) -C $(INITRD) plugins samples docs

disk: | dirs
	@test -f $(PERSIST_IMG) || dd if=/dev/zero of=$(PERSIST_IMG) bs=1M count=16 status=none

iso: $(KERNEL_ELF) $(INITRD_TAR) grub/grub.cfg disk
	cp $(KERNEL_ELF) $(ISO_DIR)/boot/nexus-kernel.elf
	cp $(INITRD_TAR) $(ISO_DIR)/boot/initrd.tar
	cp grub/grub.cfg $(ISO_DIR)/boot/grub/grub.cfg
	grub-mkrescue -o $(ISO_IMG) $(ISO_DIR) 2>/dev/null
	@echo "[+] Bootable ISO ready: $(ISO_IMG) (Persistent Disk: $(PERSIST_IMG))"

run: iso disk
	qemu-system-x86_64 -smp 4 -cdrom $(ISO_IMG) -drive file=$(PERSIST_IMG),format=raw,if=ide,index=0 \
		-m 512M -vga std -serial stdio \
		-serial unix:/tmp/nexus_com2.sock,server,nowait -no-reboot

run-headless: iso disk
	qemu-system-x86_64 -smp 4 -cdrom $(ISO_IMG) -drive file=$(PERSIST_IMG),format=raw,if=ide,index=0 \
		-m 512M -display none -serial stdio \
		-serial unix:/tmp/nexus_com2.sock,server,nowait -no-reboot

artifacts:
	python3 targets/tools/nxartifact.py pull $(PERSIST_IMG) -o $(BUILD)/exported_artifacts

mini-iso: $(KERNEL_ELF) plugins grub/grub.cfg
	python3 targets/tools/nxartifact.py mini-iso --from-nxfs $(PERSIST_IMG) -o $(MINI_ISO)

demo: iso disk
	python3 targets/tools/ai_re_agent.py

test: iso disk
	python3 tests/run_regression.py

clean:
	rm -rf $(BUILD)
