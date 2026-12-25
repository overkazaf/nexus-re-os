#pragma once

#include "types.h"

EXTERN_C_BEGIN

typedef struct {
    bool     has_fb;
    uint64_t fb_addr;
    uint32_t fb_pitch;
    uint32_t fb_width;
    uint32_t fb_height;
    uint8_t  fb_bpp;

    bool     has_initrd;
    uint64_t initrd_start;
    uint64_t initrd_end;
    uint64_t total_ram_kb;
    char     cmdline[128];
} boot_info_t;

extern boot_info_t g_boot_info;

void multiboot2_parse(uint32_t magic, uint64_t mb2_phys_addr);

EXTERN_C_END
