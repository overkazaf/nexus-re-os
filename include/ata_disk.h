#pragma once

#include "types.h"

EXTERN_C_BEGIN

#define NXFS_MAGIC       0x33534658U  // "XFS3"
#define NXFS_MAX_FILES   32

typedef struct PACKED {
    uint8_t  used;
    uint8_t  reserved[3];
    char     name[52];       // e.g. "patched_crackme.elf", "verify_license.c", "plugins/custom.rpl"
    uint32_t start_lba;
    uint32_t sector_count;
    uint32_t size_bytes;
    uint32_t crc32;
} nxfs_dirent_t;

// Probe ATA PIO controllers (Primary Master/Slave 0x1F0, Secondary Slave 0x170),
// auto-initialize/mount NXFS superblock, sync persisted files into TarFS ("disk/<name>"),
// and autoload any persisted "disk/plugins/*.rpl" plugins!
bool        ata_disk_init(void);
bool        ata_disk_is_present(void);
const char *ata_disk_model(void);
uint32_t    ata_disk_total_sectors(void);

// NXFS Persistent Volume Operations
bool                 nxfs_format(void);
int                  nxfs_file_count(void);
const nxfs_dirent_t *nxfs_get_entry(int idx);
bool                 nxfs_write_file(const char *name, const void *data, size_t size);
bool                 nxfs_read_file(const char *name, uint8_t **out_kmalloc_buf, size_t *out_size);
bool                 nxfs_delete_file(const char *name);

EXTERN_C_END
