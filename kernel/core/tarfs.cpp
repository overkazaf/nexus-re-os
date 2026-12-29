#include "tarfs.h"
#include "klibc.h"
#include "memory.h"

namespace {

struct PACKED ustar_header_t {
    char name[100];
    char mode[8];
    char uid[8];
    char gid[8];
    char size[12];
    char mtime[12];
    char chksum[8];
    char typeflag;
    char linkname[100];
    char magic[6];
    char version[2];
    char uname[32];
    char gname[32];
    char devmajor[8];
    char devminor[8];
    char prefix[155];
    char pad[12];
};

static_assert(sizeof(ustar_header_t) == 512, "ustar_header_t must be 512 bytes");

tarfs_entry_t g_entries[TARFS_MAX_FILES];
int           g_entry_count = 0;

bool is_zero_block(const uint8_t *blk) {
    for (size_t i = 0; i < 512; ++i) {
        if (blk[i] != 0) {
            return false;
        }
    }
    return true;
}

size_t parse_octal(const char *str, size_t max_len) {
    size_t i = 0;
    while (i < max_len && (str[i] == ' ' || str[i] == '\0')) {
        if (str[i] == '\0') {
            return 0;
        }
        ++i;
    }
    size_t val = 0;
    for (; i < max_len && str[i] >= '0' && str[i] <= '7'; ++i) {
        val = (val << 3) + (size_t)(str[i] - '0');
    }
    return val;
}

void normalize_tar_path(const char *raw, char *out, size_t out_cap) {
    if (!out || out_cap == 0) {
        return;
    }
    out[0] = '\0';
    if (!raw) {
        return;
    }

    const char *p = raw;
    for (;;) {
        if (p[0] == '/') {
            ++p;
        } else if (p[0] == '.' && p[1] == '/') {
            p += 2;
        } else {
            break;
        }
    }

    size_t len = 0;
    while (p[len] != '\0' && len + 1 < out_cap) {
        out[len] = p[len];
        ++len;
    }
    // Strip trailing slash if any
    while (len > 0 && out[len - 1] == '/') {
        --len;
    }
    out[len] = '\0';
}

} // namespace

extern "C" void tarfs_init(const void *tar_addr, size_t tar_size) {
    kmemset(g_entries, 0, sizeof(g_entries));
    g_entry_count = 0;

    if (!tar_addr || tar_size < sizeof(ustar_header_t)) {
        return;
    }

    const uint8_t *base   = (const uint8_t *)tar_addr;
    size_t         offset = 0;

    while (offset + sizeof(ustar_header_t) <= tar_size && g_entry_count < TARFS_MAX_FILES) {
        const uint8_t *blk = base + offset;
        if (is_zero_block(blk)) {
            break;
        }

        const ustar_header_t *hdr       = (const ustar_header_t *)blk;
        const size_t          file_size = parse_octal(hdr->size, sizeof(hdr->size));
        const size_t          data_off  = offset + sizeof(ustar_header_t);

        if (data_off + file_size > tar_size) {
            break;
        }

        char combined[260];
        combined[0] = '\0';
        if (hdr->prefix[0] != '\0') {
            kstrncpy(combined, hdr->prefix, 155);
            combined[155] = '\0';
            kstrcat(combined, "/");
            kstrncat(combined, hdr->name, 100);
        } else {
            kstrncpy(combined, hdr->name, 100);
            combined[100] = '\0';
        }

        char norm[96];
        normalize_tar_path(combined, norm, sizeof(norm));

        const char tf = hdr->typeflag;
        if ((tf == '0' || tf == '\0') && norm[0] != '\0') {
            tarfs_entry_t *ent = &g_entries[g_entry_count++];
            kstrcpy(ent->name, norm);
            ent->data          = (uint8_t *)(base + data_off);
            ent->size          = file_size;
            ent->is_dynamic    = false;
            ent->is_enterprise = false;
        }

        const size_t aligned_data = (file_size + 511ULL) & ~511ULL;
        offset                    = data_off + aligned_data;
    }
}

extern "C" int tarfs_count(void) {
    return g_entry_count;
}

extern "C" const tarfs_entry_t *tarfs_get_by_index(int idx) {
    if (idx < 0 || idx >= g_entry_count) {
        return nullptr;
    }
    return &g_entries[idx];
}

extern "C" const tarfs_entry_t *tarfs_find(const char *path) {
    char norm[96];
    normalize_tar_path(path, norm, sizeof(norm));
    if (norm[0] == '\0') {
        return nullptr;
    }

    for (int i = 0; i < g_entry_count; ++i) {
        if (kstrcmp(g_entries[i].name, norm) == 0) {
            return &g_entries[i];
        }
    }
    return nullptr;
}

extern "C" bool tarfs_write_file(const char *path, const void *data, size_t size) {
    char norm[96];
    normalize_tar_path(path, norm, sizeof(norm));
    if (norm[0] == '\0' || (!data && size > 0)) {
        return false;
    }

    const size_t alloc_sz = (size > 0U) ? size : 1U;
    bool         use_ent  = false;
    uint8_t     *copy     = nullptr;

    if (size >= (256U * 1024U)) {
        copy = (uint8_t *)enterprise_alloc(alloc_sz);
        if (copy != nullptr) {
            use_ent = true;
        } else {
            copy    = (uint8_t *)kmalloc(alloc_sz);
            use_ent = false;
        }
    } else {
        copy = (uint8_t *)kmalloc(alloc_sz);
        if (copy != nullptr) {
            use_ent = false;
        } else {
            copy = (uint8_t *)enterprise_alloc(alloc_sz);
            if (copy != nullptr) {
                use_ent = true;
            }
        }
    }

    if (!copy) {
        return false;
    }

    const uintptr_t copy_addr = (uintptr_t)copy;
    if (copy_addr >= (uintptr_t)NEXUS_ENTERPRISE_HEAP_BASE &&
        copy_addr < (uintptr_t)(NEXUS_ENTERPRISE_HEAP_BASE + NEXUS_ENTERPRISE_HEAP_SIZE)) {
        use_ent = true;
    } else if (copy_addr >= (uintptr_t)NEXUS_HEAP_BASE &&
               copy_addr < (uintptr_t)(NEXUS_HEAP_BASE + NEXUS_HEAP_SIZE)) {
        use_ent = false;
    }

    if (size > 0) {
        kmemcpy(copy, data, size);
    } else {
        copy[0] = 0;
    }

    // Update existing entry if present
    for (int i = 0; i < g_entry_count; ++i) {
        if (kstrcmp(g_entries[i].name, norm) == 0) {
            if (g_entries[i].is_dynamic && g_entries[i].data) {
                if (g_entries[i].is_enterprise) {
                    enterprise_free(g_entries[i].data);
                } else {
                    kfree(g_entries[i].data);
                }
            }
            g_entries[i].data          = copy;
            g_entries[i].size          = size;
            g_entries[i].is_dynamic    = true;
            g_entries[i].is_enterprise = use_ent;
            return true;
        }
    }

    if (g_entry_count >= TARFS_MAX_FILES) {
        if (use_ent) {
            enterprise_free(copy);
        } else {
            kfree(copy);
        }
        return false;
    }

    tarfs_entry_t *ent = &g_entries[g_entry_count++];
    kstrcpy(ent->name, norm);
    ent->data          = copy;
    ent->size          = size;
    ent->is_dynamic    = true;
    ent->is_enterprise = use_ent;
    return true;
}
