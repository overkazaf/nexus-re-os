#include "boot_info.h"
#include "klibc.h"

boot_info_t g_boot_info;

namespace {

constexpr uint32_t kMultiboot2BootloaderMagic = 0x36D76289U;

struct PACKED mb2_tag_t {
    uint32_t type;
    uint32_t size;
};

struct PACKED mb2_tag_string_t {
    uint32_t type;
    uint32_t size;
    char     string[1];
};

struct PACKED mb2_tag_module_t {
    uint32_t type;
    uint32_t size;
    uint32_t mod_start;
    uint32_t mod_end;
    char     cmdline[1];
};

struct PACKED mb2_tag_basic_meminfo_t {
    uint32_t type;
    uint32_t size;
    uint32_t mem_lower;
    uint32_t mem_upper;
};

struct PACKED mb2_mmap_entry_t {
    uint64_t addr;
    uint64_t len;
    uint32_t type;
    uint32_t zero;
};

struct PACKED mb2_tag_mmap_t {
    uint32_t type;
    uint32_t size;
    uint32_t entry_size;
    uint32_t entry_version;
};

struct PACKED mb2_tag_framebuffer_t {
    uint32_t type;
    uint32_t size;
    uint64_t framebuffer_addr;
    uint32_t framebuffer_pitch;
    uint32_t framebuffer_width;
    uint32_t framebuffer_height;
    uint8_t  framebuffer_bpp;
    uint8_t  framebuffer_type; // 1 = RGB direct graphics, 2 = EGA text mode
    uint16_t reserved;
};

} // namespace

extern "C" void multiboot2_parse(uint32_t magic, uint64_t mb2_phys_addr) {
    kmemset(&g_boot_info, 0, sizeof(g_boot_info));

    if (magic != kMultiboot2BootloaderMagic || mb2_phys_addr == 0) {
        return;
    }

    const uint8_t *base       = (const uint8_t *)(uintptr_t)mb2_phys_addr;
    const uint32_t total_size = *(const uint32_t *)base;
    if (total_size < 16 || total_size > (16U * 1024U * 1024U)) {
        return;
    }

    uint64_t mmap_ram_kb = 0;
    uint32_t offset      = 8;

    while (offset + sizeof(mb2_tag_t) <= total_size) {
        const mb2_tag_t *tag = (const mb2_tag_t *)(base + offset);
        if (tag->type == 0 || tag->size < 8) {
            break;
        }

        switch (tag->type) {
            case 1: { // Boot command line
                const mb2_tag_string_t *st = (const mb2_tag_string_t *)tag;
                const size_t avail = (tag->size > 8) ? (tag->size - 8) : 0;
                const size_t copy_n = (avail < sizeof(g_boot_info.cmdline) - 1)
                                          ? avail
                                          : (sizeof(g_boot_info.cmdline) - 1);
                kstrncpy(g_boot_info.cmdline, st->string, copy_n);
                g_boot_info.cmdline[copy_n] = '\0';
                break;
            }
            case 3: { // Boot module (InitRD USTAR archive)
                if (!g_boot_info.has_initrd && tag->size >= 16) {
                    const mb2_tag_module_t *mod = (const mb2_tag_module_t *)tag;
                    if (mod->mod_end > mod->mod_start) {
                        g_boot_info.has_initrd   = true;
                        g_boot_info.initrd_start = (uint64_t)mod->mod_start;
                        g_boot_info.initrd_end   = (uint64_t)mod->mod_end;
                    }
                }
                break;
            }
            case 4: { // Basic memory info
                if (tag->size >= sizeof(mb2_tag_basic_meminfo_t)) {
                    const mb2_tag_basic_meminfo_t *mem = (const mb2_tag_basic_meminfo_t *)tag;
                    g_boot_info.total_ram_kb = (uint64_t)mem->mem_lower + (uint64_t)mem->mem_upper + 1024ULL;
                }
                break;
            }
            case 6: { // Memory map fallback
                if (tag->size >= sizeof(mb2_tag_mmap_t)) {
                    const mb2_tag_mmap_t *mm = (const mb2_tag_mmap_t *)tag;
                    if (mm->entry_size >= sizeof(mb2_mmap_entry_t)) {
                        uint32_t eoff = sizeof(mb2_tag_mmap_t);
                        while (eoff + mm->entry_size <= tag->size) {
                            const mb2_mmap_entry_t *ent = (const mb2_mmap_entry_t *)((const uint8_t *)tag + eoff);
                            if (ent->type == 1) {
                                mmap_ram_kb += (ent->len >> 10);
                            }
                            eoff += mm->entry_size;
                        }
                    }
                }
                break;
            }
            case 8: { // Framebuffer info
                if (tag->size >= sizeof(mb2_tag_framebuffer_t)) {
                    const mb2_tag_framebuffer_t *fb = (const mb2_tag_framebuffer_t *)tag;
                    // Only mark graphical direct-RGB framebuffers (type == 1), NOT EGA text mode (type == 2)
                    if (fb->framebuffer_type == 1 && fb->framebuffer_addr != 0) {
                        g_boot_info.has_fb    = true;
                        g_boot_info.fb_addr   = fb->framebuffer_addr;
                        g_boot_info.fb_pitch  = fb->framebuffer_pitch;
                        g_boot_info.fb_width  = fb->framebuffer_width;
                        g_boot_info.fb_height = fb->framebuffer_height;
                        g_boot_info.fb_bpp    = fb->framebuffer_bpp;
                    }
                }
                break;
            }
            default:
                break;
        }

        offset = (offset + tag->size + 7U) & ~7U;
    }

    if (g_boot_info.total_ram_kb == 0 && mmap_ram_kb > 0) {
        g_boot_info.total_ram_kb = mmap_ram_kb;
    }
}
