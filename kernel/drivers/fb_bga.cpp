#include "drivers.h"
#include "arch_x86_64.h"
#include "boot_info.h"
#include "klibc.h"
#include "memory.h"

framebuffer_t g_fb;

namespace {

constexpr uint16_t kBgaPortIndex = 0x01CE;
constexpr uint16_t kBgaPortData  = 0x01CF;

constexpr uint16_t kBgaIdxId         = 0;
constexpr uint16_t kBgaIdxXRes       = 1;
constexpr uint16_t kBgaIdxYRes       = 2;
constexpr uint16_t kBgaIdxBpp        = 3;
constexpr uint16_t kBgaIdxEnable     = 4;
constexpr uint16_t kBgaIdxVirtWidth  = 6;
constexpr uint16_t kBgaIdxVirtHeight = 7;
constexpr uint16_t kBgaIdxXOffset    = 8;
constexpr uint16_t kBgaIdxYOffset    = 9;

constexpr uint16_t kBgaDisabled   = 0x00;
constexpr uint16_t kBgaEnabledLfb = 0x41; // VBE_DISPI_ENABLED (0x01) | VBE_DISPI_LFB_ENABLED (0x40)

uint16_t bga_read(uint16_t index) {
    outw(kBgaPortIndex, index);
    return inw(kBgaPortData);
}

void bga_write(uint16_t index, uint16_t value) {
    outw(kBgaPortIndex, index);
    outw(kBgaPortData, value);
}

uint32_t pci_cfg_read32(uint8_t bus, uint8_t slot, uint8_t func, uint8_t offset) {
    const uint32_t addr = (1U << 31) |
                          ((uint32_t)bus << 16) |
                          ((uint32_t)slot << 11) |
                          ((uint32_t)func << 8) |
                          ((uint32_t)offset & 0xFCU);
    outl(0xCF8, addr);
    return inl(0xCFC);
}

void pci_cfg_write32(uint8_t bus, uint8_t slot, uint8_t func, uint8_t offset, uint32_t val) {
    const uint32_t addr = (1U << 31) |
                          ((uint32_t)bus << 16) |
                          ((uint32_t)slot << 11) |
                          ((uint32_t)func << 8) |
                          ((uint32_t)offset & 0xFCU);
    outl(0xCF8, addr);
    outl(0xCFC, val);
}

bool find_qemu_bga_pci_bar0(uint64_t *out_lfb_phys) {
    for (uint8_t slot = 0; slot < 32; ++slot) {
        for (uint8_t func = 0; func < 8; ++func) {
            const uint32_t id = pci_cfg_read32(0, slot, func, 0x00);
            if (id == 0xFFFFFFFFU) {
                if (func == 0) {
                    break;
                }
                continue;
            }

            const uint16_t vendor = (uint16_t)(id & 0xFFFFU);
            const uint16_t device = (uint16_t)((id >> 16) & 0xFFFFU);

            // QEMU stdvga (1234:1111) or VirtualBox/Bochs VBE (80EE:BEEF)
            if ((vendor == 0x1234U && device == 0x1111U) ||
                (vendor == 0x80EEU && device == 0xBEEFU)) {
                // Ensure PCI Memory Space access is enabled in Command register
                const uint32_t cmd = pci_cfg_read32(0, slot, func, 0x04);
                pci_cfg_write32(0, slot, func, 0x04, cmd | 0x03U);

                const uint32_t bar0 = pci_cfg_read32(0, slot, func, 0x10);
                uint64_t       phys = (uint64_t)(bar0 & ~0xFULL);
                if (phys == 0) {
                    phys = 0xFD000000ULL;
                }
                *out_lfb_phys = phys;
                return true;
            }

            if (func == 0) {
                const uint32_t hdr = pci_cfg_read32(0, slot, 0, 0x0C);
                if (((hdr >> 16) & 0x80U) == 0) {
                    break;
                }
            }
        }
    }
    return false;
}

} // namespace

extern "C" bool fb_init(uint32_t desired_w, uint32_t desired_h) {
    kmemset(&g_fb, 0, sizeof(g_fb));

    // 1. Check Multiboot2 32-bpp direct RGB framebuffer if bootloader already configured it
    if (g_boot_info.has_fb &&
        g_boot_info.fb_bpp == 32 &&
        g_boot_info.fb_addr != 0 &&
        g_boot_info.fb_addr < 0x100000000ULL &&
        g_boot_info.fb_width > 0 &&
        g_boot_info.fb_height > 0) {
        g_fb.width        = g_boot_info.fb_width;
        g_fb.height       = g_boot_info.fb_height;
        g_fb.pitch_pixels = g_boot_info.fb_pitch / 4U;
        if (g_fb.pitch_pixels < g_fb.width) {
            g_fb.pitch_pixels = g_fb.width;
        }
        g_fb.hw_fb = (uint32_t *)(uintptr_t)g_boot_info.fb_addr;
    } else {
        // 2. Program Bochs Graphics Adapter (BGA) if PCI device & BGA ports exist
        uint64_t pci_lfb_phys = 0;
        if (!find_qemu_bga_pci_bar0(&pci_lfb_phys) || pci_lfb_phys >= 0x100000000ULL) {
            g_fb.available = false;
            return false;
        }

        const uint16_t bga_id = bga_read(kBgaIdxId);
        if (bga_id < 0xB0C0U || bga_id > 0xB0C5U) {
            g_fb.available = false;
            return false;
        }

        bga_write(kBgaIdxEnable, kBgaDisabled);
        bga_write(kBgaIdxXRes, (uint16_t)desired_w);
        bga_write(kBgaIdxYRes, (uint16_t)desired_h);
        bga_write(kBgaIdxBpp, 32);
        bga_write(kBgaIdxVirtWidth, (uint16_t)desired_w);
        bga_write(kBgaIdxVirtHeight, (uint16_t)desired_h);
        bga_write(kBgaIdxXOffset, 0);
        bga_write(kBgaIdxYOffset, 0);
        bga_write(kBgaIdxEnable, kBgaEnabledLfb);

        g_fb.width        = desired_w;
        g_fb.height       = desired_h;
        g_fb.pitch_pixels = desired_w;
        g_fb.hw_fb        = (uint32_t *)(uintptr_t)pci_lfb_phys;
    }

    const size_t backbuf_bytes = (size_t)g_fb.width * (size_t)g_fb.height * sizeof(uint32_t);
    g_fb.backbuf               = (uint32_t *)kmalloc_aligned(backbuf_bytes, 4096);
    if (!g_fb.backbuf) {
        g_fb.available = false;
        return false;
    }

    g_fb.available = true;
    fb_clear(COLOR_BG_DARK);
    fb_present();
    return true;
}

extern "C" void fb_clear(uint32_t argb) {
    if (!g_fb.available || !g_fb.backbuf) {
        return;
    }
    const size_t count = (size_t)g_fb.width * (size_t)g_fb.height;
    uint32_t    *dst   = g_fb.backbuf;
    const uint64_t pair = ((uint64_t)argb << 32) | (uint64_t)argb;
    size_t i = 0;
    for (; i + 1 < count; i += 2) {
        *(uint64_t *)(dst + i) = pair;
    }
    if (i < count) {
        dst[i] = argb;
    }
}

extern "C" void fb_put_pixel(int x, int y, uint32_t argb) {
    if (!g_fb.available || !g_fb.backbuf) {
        return;
    }
    if (x < 0 || y < 0 || (uint32_t)x >= g_fb.width || (uint32_t)y >= g_fb.height) {
        return;
    }
    g_fb.backbuf[(size_t)y * g_fb.width + (size_t)x] = argb;
}

extern "C" void fb_fill_rect(int x, int y, int w, int h, uint32_t argb) {
    if (!g_fb.available || !g_fb.backbuf || w <= 0 || h <= 0) {
        return;
    }

    int x0 = x;
    int y0 = y;
    int x1 = x + w;
    int y1 = y + h;

    if (x0 < 0) x0 = 0;
    if (y0 < 0) y0 = 0;
    if (x1 > (int)g_fb.width)  x1 = (int)g_fb.width;
    if (y1 > (int)g_fb.height) y1 = (int)g_fb.height;
    if (x0 >= x1 || y0 >= y1) {
        return;
    }

    const int      span = x1 - x0;
    const uint64_t pair = ((uint64_t)argb << 32) | (uint64_t)argb;

    for (int row = y0; row < y1; ++row) {
        uint32_t *dst = g_fb.backbuf + (size_t)row * g_fb.width + (size_t)x0;
        int       col = 0;
        if (((uintptr_t)dst & 7ULL) != 0 && col < span) {
            dst[col++] = argb;
        }
        for (; col + 1 < span; col += 2) {
            *(uint64_t *)(dst + col) = pair;
        }
        if (col < span) {
            dst[col] = argb;
        }
    }
}

extern "C" void fb_draw_hline(int x, int y, int w, uint32_t argb) {
    fb_fill_rect(x, y, w, 1, argb);
}

extern "C" void fb_draw_vline(int x, int y, int h, uint32_t argb) {
    fb_fill_rect(x, y, 1, h, argb);
}

extern "C" void fb_draw_rect(int x, int y, int w, int h, uint32_t argb) {
    if (w <= 0 || h <= 0) {
        return;
    }
    fb_draw_hline(x, y, w, argb);
    fb_draw_hline(x, y + h - 1, w, argb);
    fb_draw_vline(x, y, h, argb);
    fb_draw_vline(x + w - 1, y, h, argb);
}

extern "C" void fb_draw_char(int x, int y, uint8_t ch, uint32_t fg, uint32_t bg) {
    if (!g_fb.available || !g_fb.backbuf) {
        return;
    }
    if (x + 8 <= 0 || y + 16 <= 0 || x >= (int)g_fb.width || y >= (int)g_fb.height) {
        return;
    }

    const uint8_t *glyph     = g_font8x16[ch];
    const bool     opaque_bg = (bg & 0xFF000000U) != 0;

    for (int row = 0; row < 16; ++row) {
        const int py = y + row;
        if (py < 0 || py >= (int)g_fb.height) {
            continue;
        }
        const uint8_t bits = glyph[row];
        uint32_t     *line = g_fb.backbuf + (size_t)py * g_fb.width;

        for (int col = 0; col < 8; ++col) {
            const int px = x + col;
            if (px < 0 || px >= (int)g_fb.width) {
                continue;
            }
            if ((bits & (uint8_t)(0x80U >> col)) != 0) {
                line[px] = fg;
            } else if (opaque_bg) {
                line[px] = bg;
            }
        }
    }
}

extern "C" void fb_draw_text(int x, int y, const char *str, uint32_t fg, uint32_t bg) {
    if (!str || !g_fb.available || !g_fb.backbuf) {
        return;
    }
    int cx = x;
    int cy = y;
    for (const char *p = str; *p != '\0'; ++p) {
        if (*p == '\n') {
            cx = x;
            cy += 16;
            continue;
        }
        fb_draw_char(cx, cy, (uint8_t)*p, fg, bg);
        cx += 8;
    }
}

extern "C" void fb_draw_text_clipped(int x, int y, int max_chars, const char *str, uint32_t fg, uint32_t bg) {
    if (!str || max_chars <= 0 || !g_fb.available || !g_fb.backbuf) {
        return;
    }
    int cx = x;
    for (int i = 0; i < max_chars && str[i] != '\0'; ++i) {
        if (str[i] == '\n') {
            break;
        }
        fb_draw_char(cx, y, (uint8_t)str[i], fg, bg);
        cx += 8;
    }
}

extern "C" void fb_present(void) {
    if (!g_fb.available || !g_fb.hw_fb || !g_fb.backbuf) {
        return;
    }

    if (g_fb.pitch_pixels == g_fb.width) {
        kmemcpy(g_fb.hw_fb,
                g_fb.backbuf,
                (size_t)g_fb.width * (size_t)g_fb.height * sizeof(uint32_t));
    } else {
        const size_t row_bytes = (size_t)g_fb.width * sizeof(uint32_t);
        for (uint32_t y = 0; y < g_fb.height; ++y) {
            kmemcpy(g_fb.hw_fb + (size_t)y * g_fb.pitch_pixels,
                    g_fb.backbuf + (size_t)y * g_fb.width,
                    row_bytes);
        }
    }
}
