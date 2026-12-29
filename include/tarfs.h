#pragma once

#include "types.h"

EXTERN_C_BEGIN

#define TARFS_MAX_FILES 256

typedef struct {
    char           name[96];      // normalized path without leading "./", e.g. "plugins/crypto_find.rpl" or "samples/crackme_01_xor"
    uint8_t       *data;
    size_t         size;
    bool           is_dynamic;    // true if created/modified at runtime (hotloaded plugin or saved patched ELF)
    bool           is_enterprise; // true if backing buffer resides in the 128-MiB Enterprise Arena
} tarfs_entry_t;

void                 tarfs_init(const void *tar_addr, size_t tar_size);
int                  tarfs_count(void);
const tarfs_entry_t *tarfs_get_by_index(int idx);
const tarfs_entry_t *tarfs_find(const char *path);
bool                 tarfs_write_file(const char *path, const void *data, size_t size);

EXTERN_C_END
