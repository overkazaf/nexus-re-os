#include "angr_engine.h"
#include "arch_x86_64.h"
#include "artifact_bundler.h"
#include "ata_disk.h"
#include "boot_info.h"
#include "coverage.h"
#include "cpp_rtti_vtable.h"
#include "drivers.h"
#include "exec_trace.h"
#include "frida_dsl.h"
#include "func_slicer.h"
#include "fuzzer.h"
#include "host_io_stealth.h"
#include "klibc.h"
#include "memory.h"
#include "minidump_loader.h"
#include "paging_ring3.h"
#include "plugin_mgr.h"
#include "project_db.h"
#include "re_core.h"
#include "sandbox.h"
#include "scale_index.h"
#include "smp.h"
#include "tarfs.h"
#include "timetravel.h"
#include "typelib_sig.h"
#include "ui_shell.h"
#include "vclock_smc.h"

extern "C" {
typedef void (*init_ctor_fn)(void);
extern init_ctor_fn __init_array_start[];
extern init_ctor_fn __init_array_end[];
}

namespace {

void run_global_constructors() {
    for (init_ctor_fn *fn = __init_array_start; fn < __init_array_end; ++fn) {
        if (*fn) {
            (*fn)();
        }
    }
}

void autoload_persisted_disk_plugins() {
    const int count = tarfs_count();
    for (int i = 0; i < count; ++i) {
        const tarfs_entry_t *ent = tarfs_get_by_index(i);
        if (!ent || !ent->data || ent->size == 0) {
            continue;
        }
        if (kstrncmp(ent->name, "disk/", 5) != 0) {
            continue;
        }
        const size_t len = kstrlen(ent->name);
        if (len <= 9 || kstrcmp(ent->name + len - 4, ".rpl") != 0) {
            continue;
        }
        plugin_load_from_tarfs(ent->name);
    }
}

void print_boot_banner() {
    kprintf_color(COLOR_NEON_CYAN, "\x1b[96m",
                  "\n"
                  "  _   _ _______  ___   _ ____        ____  _____    ___  ____  \n"
                  " | \\ | | ____\\ \\/ / | | / ___|      |  _ \\| ____|  / _ \\/ ___| \n"
                  " |  \\| |  _|  \\  /| | | \\___ \\ _____| |_) |  _|   | | | \\___ \\ \n"
                  " | |\\  | |___ /  \\| |_| |___) |_____|  _ <| |___  | |_| |___) |\n"
                  " |_| \\_|_____/_/\\_\\\\___/|____/      |_| \\_\\_____|  \\___/|____/ \n");
    kprintf_color(COLOR_NEON_MAGENTA, "\x1b[95m",
                  " :: NEXUS-RE OS v11.0 | 4-Core SMP APIC | Ring-3 SIMD/TLS + Multi-Block C99 Slicer + COM2 NXIO | 16 .rpl Plugins ::\n");

    if (g_fb.available) {
        kprintf_color(COLOR_NEON_GREEN, "\x1b[92m",
                      "[BOOT] NEXUS-RE OS v11.0 | 4-Core SMP APIC | Ring-3 SIMD/TLS + C99 Slicer + Page-Guard Hooks + Anti-Frida/Unidbg | Display: %ux%ux32bpp @ 0x%llx\n",
                      g_fb.width, g_fb.height, (unsigned long long)(uintptr_t)g_fb.hw_fb);
    } else {
        kprintf_color(COLOR_NEON_AMBER, "\x1b[93m",
                      "[BOOT] NEXUS-RE OS v11.0 | 4-Core SMP APIC | Ring-3 SIMD/TLS + C99 Slicer + Page-Guard Hooks + Anti-Frida/Unidbg | Display: Headless ANSI Serial COM1\n");
    }

    kprintf_color(COLOR_NEON_GREEN, "\x1b[92m",
                  "[BOOT] SMP APIC Pool: %u / %u x86_64 vCPU cores active | Ring-3 CPL=3 W^X FXSAVE64/TLS | Page-Guard + VClock + Raw-SVC/jnisolve + SoFixer + angr\n",
                  (unsigned)smp_online_count(),
                  (unsigned)smp_cpu_count());

    kprintf_color(COLOR_FG_PRIMARY, "\x1b[37m",
                  "[BOOT] RAM: %llu MiB | Heap: %u+%u MiB | Plugin Arena: %u MiB | Sandbox: %u MiB | TarFS: %d files\n",
                  (unsigned long long)(g_boot_info.total_ram_kb / 1024ULL),
                  (unsigned)(NEXUS_HEAP_SIZE >> 20),
                  (unsigned)(NEXUS_ENTERPRISE_HEAP_SIZE >> 20),
                  (unsigned)(NEXUS_PLUGIN_SIZE >> 20),
                  (unsigned)((NEXUS_SANDBOX_EXT_LIMIT - NEXUS_SANDBOX_BASE) >> 20),
                  tarfs_count());

    if (ata_disk_is_present()) {
        kprintf_color(COLOR_NEON_CYAN, "\x1b[96m",
                      "[BOOT] ATA PIO Disk: %s (%u MiB, %u sectors) | NXFS v4.0: %d persisted file(s)\n",
                      ata_disk_model(),
                      (unsigned)(ata_disk_total_sectors() / 2048U),
                      (unsigned)ata_disk_total_sectors(),
                      nxfs_file_count());
    } else {
        kprintf_color(COLOR_FG_DIM, "\x1b[90m",
                      "[BOOT] ATA PIO Disk: Not attached (RAM-only TarFS mode)\n");
    }
}

} // namespace

extern "C" void kmain(uint32_t magic, uint64_t mb2_addr) {
    run_global_constructors();

    serial_init();
    multiboot2_parse(magic, mb2_addr);
    memory_init();
    arch_gdt_idt_init();
    paging_ring3_init();
    smp_init();
    kprintf_color(COLOR_NEON_GREEN, "\x1b[92m",
                  "[SMP] Multi-Core APIC Pool Online: %u / %u x86_64 vCPU cores active\n",
                  (unsigned)smp_online_count(),
                  (unsigned)smp_cpu_count());
    keyboard_init();

    if (g_boot_info.has_initrd && g_boot_info.initrd_end > g_boot_info.initrd_start) {
        tarfs_init((const void *)(uintptr_t)g_boot_info.initrd_start,
                   (size_t)(g_boot_info.initrd_end - g_boot_info.initrd_start));
    } else {
        tarfs_init(nullptr, 0);
    }

    ata_disk_init();

    fb_init(1280, 800);
    ui_init();
    re_core_init();
    scale_index_init();
    trace_engine_init();
    angr_engine_init();
    bundler_init();
    func_slicer_init();
    minidump_init();
    frida_dsl_init();
    vclock_smc_init();
    proj_db_init();
    til_init();
    sandbox_init();
    host_io_stealth_init();
    ttd_init();
    cov_init();
    fuzz_init();
    plugin_mgr_init();

    print_boot_banner();

    plugin_autoload_all();
    autoload_persisted_disk_plugins();

    if (tarfs_find("samples/crackme_01_xor") != nullptr) {
        if (re_load_target("samples/crackme_01_xor")) {
            til_apply_auto(false);
            re_cpp_analyze_rtti_vtables(true);
            if (g_sandbox.regs.rip == 0) {
                sandbox_reset_target("");
            }
        }
    }

    shell_init();
    ui_render_hud("");
    shell_run_loop();
}
