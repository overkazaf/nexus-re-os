#include "ata_disk.h"
#include "arch_x86_64.h"
#include "klibc.h"
#include "memory.h"
#include "tarfs.h"

namespace {

// ============================================================================
// Bare-Metal 28-bit LBA ATA PIO Register & Command Definitions
// ============================================================================

constexpr uint16_t ATA_REG_DATA       = 0x00U;
constexpr uint16_t ATA_REG_FEATURES   = 0x01U;
constexpr uint16_t ATA_REG_SECCOUNT0  = 0x02U;
constexpr uint16_t ATA_REG_LBA0       = 0x03U;
constexpr uint16_t ATA_REG_LBA1       = 0x04U;
constexpr uint16_t ATA_REG_LBA2       = 0x05U;
constexpr uint16_t ATA_REG_HDDEVSEL   = 0x06U;
constexpr uint16_t ATA_REG_COMMAND    = 0x07U;
constexpr uint16_t ATA_REG_STATUS     = 0x07U;

// ATA Status Register bitmasks
constexpr uint8_t ATA_SR_ERR  = 0x01U;
constexpr uint8_t ATA_SR_DRQ  = 0x08U;
constexpr uint8_t ATA_SR_DF   = 0x20U;
constexpr uint8_t ATA_SR_BSY  = 0x80U;

// ATA PIO Commands
constexpr uint8_t ATA_CMD_READ_PIO    = 0x20U;
constexpr uint8_t ATA_CMD_WRITE_PIO   = 0x30U;
constexpr uint8_t ATA_CMD_CACHE_FLUSH = 0xE7U;
constexpr uint8_t ATA_CMD_IDENTIFY    = 0xECU;

// Bounded polling spin limits (zero infinite hangs if drive absent/unresponsive)
constexpr uint32_t ATA_IDENTIFY_TIMEOUT = 200000U;
constexpr uint32_t ATA_IO_TIMEOUT       = 400000U;

// ============================================================================
// On-Disk NXFS v3.0 Layout Constants & Structures
// ============================================================================
// LBA 0     : Superblock (512 B)
// LBA 1..8  : 32-entry Directory Table (32 * 72 = 2304 B, 8 sectors = 4096 B reserved)
// LBA 16..N : Contiguous File Data Blocks

constexpr uint32_t NXFS_VERSION        = 3U;
constexpr uint32_t NXFS_SUPER_LBA      = 0U;
constexpr uint32_t NXFS_DIR_START_LBA  = 1U;
constexpr uint32_t NXFS_DIR_SECTORS    = 8U;
constexpr uint32_t NXFS_DATA_START_LBA = 16U;
constexpr size_t   NXFS_SECTOR_SIZE    = 512U;
constexpr size_t   NXFS_MAX_FILE_BYTES = 16U * 1024U * 1024U;

struct PACKED nxfs_superblock_t {
    uint32_t magic;          // NXFS_MAGIC (0x33534658U = "XFS3")
    uint32_t version;        // 3
    uint32_t total_sectors;  // Total 512-byte sectors on ATA volume
    uint32_t next_free_lba;  // Next free LBA in data region (>= 16)
    uint32_t file_count;     // Active directory entry count (0..32)
    uint32_t super_crc32;    // CRC32 over first 20 bytes of superblock
    uint8_t  pad[512 - 24];
};

static_assert(sizeof(nxfs_superblock_t) == 512, "nxfs_superblock_t must be exactly 512 bytes");
static_assert(sizeof(nxfs_dirent_t) == 72, "nxfs_dirent_t must be 72 bytes");
static_assert(sizeof(nxfs_dirent_t) * NXFS_MAX_FILES <= NXFS_DIR_SECTORS * NXFS_SECTOR_SIZE,
              "NXFS directory table must fit within reserved sectors LBA 1..8");

union nxfs_dir_table_t {
    nxfs_dirent_t entries[NXFS_MAX_FILES];
    uint8_t       raw_sectors[NXFS_DIR_SECTORS * NXFS_SECTOR_SIZE];
};

struct ata_candidate_t {
    uint16_t    base;
    uint16_t    ctrl;
    uint8_t     slave;
    const char *label;
};

// ============================================================================
// Driver & Volume State (.bss)
// ============================================================================

bool              g_ata_present       = false;
bool              g_nxfs_mounted      = false;
uint16_t          g_ata_base          = 0;
uint16_t          g_ata_ctrl          = 0;
uint8_t           g_ata_slave         = 0;
uint32_t          g_ata_total_sectors = 0;
char              g_ata_model[44]     = "NONE";

nxfs_superblock_t g_super;
nxfs_dir_table_t  g_dir;
uint8_t           g_sector_scratch[NXFS_SECTOR_SIZE];

// ============================================================================
// Low-Level ATA PIO Helpers
// ============================================================================

inline void ata_delay_400ns(uint16_t ctrl_port) {
    (void)inb(ctrl_port);
    (void)inb(ctrl_port);
    (void)inb(ctrl_port);
    (void)inb(ctrl_port);
}

bool ata_wait_not_bsy(uint16_t base_port, uint32_t max_spins) {
    for (uint32_t spin = 0; spin < max_spins; ++spin) {
        const uint8_t st = inb(base_port + ATA_REG_STATUS);
        if (st == 0xFFU) {
            return false;
        }
        if ((st & ATA_SR_BSY) == 0) {
            return true;
        }
        __asm__ volatile("pause");
    }
    return false;
}

bool ata_wait_drq_ready(uint16_t base_port, uint16_t ctrl_port, uint32_t max_spins) {
    ata_delay_400ns(ctrl_port);
    for (uint32_t spin = 0; spin < max_spins; ++spin) {
        const uint8_t st = inb(base_port + ATA_REG_STATUS);
        if (st == 0xFFU) {
            return false;
        }
        if ((st & ATA_SR_BSY) != 0) {
            __asm__ volatile("pause");
            continue;
        }
        if ((st & (ATA_SR_ERR | ATA_SR_DF)) != 0) {
            return false;
        }
        if ((st & ATA_SR_DRQ) != 0) {
            return true;
        }
        __asm__ volatile("pause");
    }
    return false;
}

bool ata_probe_candidate(const ata_candidate_t &cand) {
    // 1. Check floating bus
    if (inb(cand.base + ATA_REG_STATUS) == 0xFFU) {
        return false;
    }

    // 2. Select candidate drive (0xA0 | (slave << 4)) and wait 400ns
    outb(cand.base + ATA_REG_HDDEVSEL, (uint8_t)(0xA0U | ((cand.slave & 1U) << 4)));
    ata_delay_400ns(cand.ctrl);

    if (inb(cand.base + ATA_REG_STATUS) == 0xFFU) {
        return false;
    }

    // Disable ATA controller IRQ assertion (pure lock-free PIO polling)
    outb(cand.ctrl, 0x02U);
    ata_delay_400ns(cand.ctrl);

    // 3. Zero sector count & LBA registers, then issue IDENTIFY (0xEC)
    outb(cand.base + ATA_REG_SECCOUNT0, 0U);
    outb(cand.base + ATA_REG_LBA0, 0U);
    outb(cand.base + ATA_REG_LBA1, 0U);
    outb(cand.base + ATA_REG_LBA2, 0U);
    outb(cand.base + ATA_REG_COMMAND, ATA_CMD_IDENTIFY);
    ata_delay_400ns(cand.ctrl);

    uint8_t status = inb(cand.base + ATA_REG_STATUS);
    if (status == 0U || status == 0xFFU) {
        return false;
    }

    // 4. Poll until BSY (0x80) clears with bounded timeout
    uint32_t spins = 0;
    while ((status & ATA_SR_BSY) != 0) {
        if (++spins > ATA_IDENTIFY_TIMEOUT) {
            return false;
        }
        __asm__ volatile("pause");
        status = inb(cand.base + ATA_REG_STATUS);
        if (status == 0xFFU) {
            return false;
        }
    }

    // 5. Reject ATAPI CD-ROM (0x14/0xEB) or SATAPI devices so we NEVER touch the boot ISO!
    const uint8_t lba_mid = inb(cand.base + ATA_REG_LBA1);
    const uint8_t lba_hi  = inb(cand.base + ATA_REG_LBA2);
    if (lba_mid != 0U || lba_hi != 0U) {
        return false;
    }

    // 6. Wait for DRQ (0x08) or ERR/DF (0x01/0x20)
    spins = 0;
    while ((status & (ATA_SR_DRQ | ATA_SR_ERR | ATA_SR_DF)) == 0) {
        if (++spins > ATA_IDENTIFY_TIMEOUT) {
            return false;
        }
        __asm__ volatile("pause");
        status = inb(cand.base + ATA_REG_STATUS);
    }

    if ((status & (ATA_SR_ERR | ATA_SR_DF)) != 0 || (status & ATA_SR_DRQ) == 0) {
        return false;
    }

    // 7. Read 256 x 16-bit IDENTIFY data words
    uint16_t words[256];
    for (int i = 0; i < 256; ++i) {
        words[i] = inw(cand.base + ATA_REG_DATA);
    }

    // Bit 15 of word 0 is 1 for non-ATA (ATAPI) devices
    if ((words[0] & 0x8000U) != 0) {
        return false;
    }

    uint32_t sectors28 = (uint32_t)words[60] | ((uint32_t)words[61] << 16);
    if (sectors28 <= NXFS_DATA_START_LBA) {
        return false;
    }
    if (sectors28 > 0x0FFFFFFFU) {
        sectors28 = 0x0FFFFFFFU;
    }

    // Byte-swap 40-char ATA ASCII model string (words[27..46]) and trim spaces
    char raw_model[41];
    for (int i = 0; i < 20; ++i) {
        const uint16_t w = words[27 + i];
        raw_model[i * 2]     = (char)((w >> 8) & 0xFFU);
        raw_model[i * 2 + 1] = (char)(w & 0xFFU);
    }
    raw_model[40] = '\0';

    int end = 39;
    while (end >= 0 && (raw_model[end] == ' ' || !kisprint(raw_model[end]))) {
        raw_model[end] = '\0';
        --end;
    }
    const char *start = raw_model;
    while (*start == ' ') {
        ++start;
    }

    g_ata_base          = cand.base;
    g_ata_ctrl          = cand.ctrl;
    g_ata_slave         = cand.slave;
    g_ata_total_sectors = sectors28;
    g_ata_present       = true;
    kstrcpy(g_ata_model, (*start != '\0') ? start : "ATA HARDDISK");

    kprintf_color(COLOR_NEON_GREEN, "\x1b[92m",
                  "[ATA] %s (0x%03x/%u): '%s' (%u sectors, %u KiB)\n",
                  cand.label,
                  (unsigned)cand.base,
                  (unsigned)cand.slave,
                  g_ata_model,
                  (unsigned)g_ata_total_sectors,
                  (unsigned)(g_ata_total_sectors / 2U));
    return true;
}

void ata_flush_cache_pio() {
    if (!g_ata_present) {
        return;
    }
    if (!ata_wait_not_bsy(g_ata_base, ATA_IO_TIMEOUT)) {
        return;
    }
    outb(g_ata_base + ATA_REG_HDDEVSEL, (uint8_t)(0xE0U | ((g_ata_slave & 1U) << 4)));
    ata_delay_400ns(g_ata_ctrl);
    if (!ata_wait_not_bsy(g_ata_base, ATA_IO_TIMEOUT)) {
        return;
    }
    outb(g_ata_base + ATA_REG_COMMAND, ATA_CMD_CACHE_FLUSH);
    ata_delay_400ns(g_ata_ctrl);
    (void)ata_wait_not_bsy(g_ata_base, ATA_IO_TIMEOUT);
}

bool ata_read_one_sector(uint32_t lba, uint8_t *dst512) {
    if (!ata_wait_not_bsy(g_ata_base, ATA_IO_TIMEOUT)) {
        return false;
    }

    outb(g_ata_base + ATA_REG_HDDEVSEL,
         (uint8_t)(0xE0U | ((g_ata_slave & 1U) << 4) | ((lba >> 24) & 0x0FU)));
    ata_delay_400ns(g_ata_ctrl);

    if (!ata_wait_not_bsy(g_ata_base, ATA_IO_TIMEOUT)) {
        return false;
    }

    outb(g_ata_base + ATA_REG_FEATURES, 0x00U);
    outb(g_ata_base + ATA_REG_SECCOUNT0, 1U);
    outb(g_ata_base + ATA_REG_LBA0, (uint8_t)(lba & 0xFFU));
    outb(g_ata_base + ATA_REG_LBA1, (uint8_t)((lba >> 8) & 0xFFU));
    outb(g_ata_base + ATA_REG_LBA2, (uint8_t)((lba >> 16) & 0xFFU));
    outb(g_ata_base + ATA_REG_COMMAND, ATA_CMD_READ_PIO);

    if (!ata_wait_drq_ready(g_ata_base, g_ata_ctrl, ATA_IO_TIMEOUT)) {
        return false;
    }

    for (int w = 0; w < 256; ++w) {
        const uint16_t word = inw(g_ata_base + ATA_REG_DATA);
        dst512[w * 2]       = (uint8_t)(word & 0xFFU);
        dst512[w * 2 + 1]   = (uint8_t)(word >> 8);
    }

    ata_delay_400ns(g_ata_ctrl);
    return true;
}

bool ata_write_one_sector(uint32_t lba, const uint8_t *src512) {
    if (!ata_wait_not_bsy(g_ata_base, ATA_IO_TIMEOUT)) {
        return false;
    }

    outb(g_ata_base + ATA_REG_HDDEVSEL,
         (uint8_t)(0xE0U | ((g_ata_slave & 1U) << 4) | ((lba >> 24) & 0x0FU)));
    ata_delay_400ns(g_ata_ctrl);

    if (!ata_wait_not_bsy(g_ata_base, ATA_IO_TIMEOUT)) {
        return false;
    }

    outb(g_ata_base + ATA_REG_FEATURES, 0x00U);
    outb(g_ata_base + ATA_REG_SECCOUNT0, 1U);
    outb(g_ata_base + ATA_REG_LBA0, (uint8_t)(lba & 0xFFU));
    outb(g_ata_base + ATA_REG_LBA1, (uint8_t)((lba >> 8) & 0xFFU));
    outb(g_ata_base + ATA_REG_LBA2, (uint8_t)((lba >> 16) & 0xFFU));
    outb(g_ata_base + ATA_REG_COMMAND, ATA_CMD_WRITE_PIO);

    if (!ata_wait_drq_ready(g_ata_base, g_ata_ctrl, ATA_IO_TIMEOUT)) {
        return false;
    }

    for (int w = 0; w < 256; ++w) {
        const uint16_t word = (uint16_t)src512[w * 2] | ((uint16_t)src512[w * 2 + 1] << 8);
        outw(g_ata_base + ATA_REG_DATA, word);
    }

    ata_delay_400ns(g_ata_ctrl);
    if (!ata_wait_not_bsy(g_ata_base, ATA_IO_TIMEOUT)) {
        return false;
    }
    const uint8_t st = inb(g_ata_base + ATA_REG_STATUS);
    return (st & (ATA_SR_ERR | ATA_SR_DF)) == 0;
}

bool ata_read_sectors(uint32_t start_lba, uint32_t sector_count, void *dst_buf) {
    if (!g_ata_present) {
        return false;
    }
    if (sector_count == 0U) {
        return true;
    }
    if (!dst_buf) {
        return false;
    }
    if (start_lba >= g_ata_total_sectors || sector_count > g_ata_total_sectors - start_lba) {
        return false;
    }

    uint8_t *out = static_cast<uint8_t *>(dst_buf);
    for (uint32_t s = 0; s < sector_count; ++s) {
        if (!ata_read_one_sector(start_lba + s, out + (size_t)s * NXFS_SECTOR_SIZE)) {
            return false;
        }
    }
    return true;
}

bool ata_write_sectors(uint32_t start_lba, uint32_t sector_count, const void *src_buf) {
    if (!g_ata_present) {
        return false;
    }
    if (sector_count == 0U) {
        return true;
    }
    if (!src_buf) {
        return false;
    }
    if (start_lba >= g_ata_total_sectors || sector_count > g_ata_total_sectors - start_lba) {
        return false;
    }

    const uint8_t *in = static_cast<const uint8_t *>(src_buf);
    for (uint32_t s = 0; s < sector_count; ++s) {
        if (!ata_write_one_sector(start_lba + s, in + (size_t)s * NXFS_SECTOR_SIZE)) {
            return false;
        }
    }

    // Immediately flush QEMU IDE write cache to persist.img on host disk
    ata_flush_cache_pio();
    return true;
}

// ============================================================================
// NXFS v3.0 Metadata & Path Normalization Helpers
// ============================================================================

uint32_t compute_super_crc32(const nxfs_superblock_t &sb) {
    return kcrc32(&sb, 20U);
}

bool nxfs_normalize_name(const char *raw, char *out, size_t out_cap) {
    if (!raw || !out || out_cap == 0) {
        return false;
    }
    out[0] = '\0';

    const char *p = raw;
    for (;;) {
        if (p[0] == '/') {
            ++p;
        } else if (p[0] == '.' && p[1] == '/') {
            p += 2;
        } else if (kstrncmp(p, "disk/", 5) == 0) {
            p += 5;
        } else {
            break;
        }
    }

    if (p[0] == '\0' || kstrcmp(p, "disk") == 0) {
        return false;
    }

    size_t len = 0;
    while (p[len] != '\0') {
        if (len + 1 >= out_cap) {
            return false;
        }
        out[len] = p[len];
        ++len;
    }

    while (len > 0 && out[len - 1] == '/') {
        --len;
    }
    out[len] = '\0';
    return len > 0;
}

bool nxfs_sync_metadata() {
    if (!g_ata_present) {
        return false;
    }

    uint32_t active_files = 0;
    uint32_t high_lba     = NXFS_DATA_START_LBA;

    for (int i = 0; i < NXFS_MAX_FILES; ++i) {
        if (g_dir.entries[i].used) {
            ++active_files;
            const uint32_t end_lba = g_dir.entries[i].start_lba + g_dir.entries[i].sector_count;
            if (end_lba > high_lba && end_lba <= g_ata_total_sectors) {
                high_lba = end_lba;
            }
        }
    }

    g_super.magic         = NXFS_MAGIC;
    g_super.version       = NXFS_VERSION;
    g_super.total_sectors = g_ata_total_sectors;
    g_super.next_free_lba = high_lba;
    g_super.file_count    = active_files;
    g_super.super_crc32   = compute_super_crc32(g_super);

    if (!ata_write_sectors(NXFS_DIR_START_LBA, NXFS_DIR_SECTORS, g_dir.raw_sectors)) {
        return false;
    }
    if (!ata_write_sectors(NXFS_SUPER_LBA, 1U, &g_super)) {
        return false;
    }
    return true;
}

} // namespace

// ============================================================================
// Public ATA PIO & NXFS v3.0 Kernel API
// ============================================================================

extern "C" bool ata_disk_init(void) {
    g_ata_present       = false;
    g_nxfs_mounted      = false;
    g_ata_base          = 0;
    g_ata_ctrl          = 0;
    g_ata_slave         = 0;
    g_ata_total_sectors = 0;
    kstrcpy(g_ata_model, "NONE");
    kmemset(&g_super, 0, sizeof(g_super));
    kmemset(&g_dir, 0, sizeof(g_dir));

    const ata_candidate_t candidates[4] = {
        { 0x1F0U, 0x3F6U, 0U, "Primary Master"   },
        { 0x1F0U, 0x3F6U, 1U, "Primary Slave"    },
        { 0x170U, 0x376U, 1U, "Secondary Slave"  },
        { 0x170U, 0x376U, 0U, "Secondary Master" }
    };

    bool found = false;
    for (int i = 0; i < 4; ++i) {
        if (ata_probe_candidate(candidates[i])) {
            found = true;
            break;
        }
    }

    if (!found) {
        g_ata_present = false;
        kprintf_color(COLOR_NEON_AMBER, "\x1b[93m",
                      "[ATA] No ATA hard disk attached; persistent /disk disabled\n");
        return false;
    }

    // Read LBA 0 Superblock
    if (!ata_read_sectors(NXFS_SUPER_LBA, 1U, &g_super)) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m", "[NXFS] Failed to read LBA 0 superblock\n");
        g_ata_present = false;
        return false;
    }

    const bool super_valid =
        (g_super.magic == NXFS_MAGIC) &&
        (g_super.version == NXFS_VERSION) &&
        (g_super.next_free_lba >= NXFS_DATA_START_LBA) &&
        (g_super.next_free_lba <= g_ata_total_sectors) &&
        (g_super.file_count <= NXFS_MAX_FILES) &&
        (g_super.super_crc32 == 0U || g_super.super_crc32 == compute_super_crc32(g_super));

    if (!super_valid) {
        kprintf_color(COLOR_NEON_CYAN, "\x1b[96m",
                      "[NXFS] Virgin volume detected; auto-formatting NXFS v3.0 (%u sectors)...\n",
                      (unsigned)g_ata_total_sectors);
        return nxfs_format();
    }

    // Read Directory Table (LBA 1..8)
    if (!ata_read_sectors(NXFS_DIR_START_LBA, NXFS_DIR_SECTORS, g_dir.raw_sectors)) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m", "[NXFS] Failed to read directory table (LBA 1..8)\n");
        return false;
    }

    // Compact any sparse directory slots defensively so active files always occupy [0..count-1]
    int write_idx = 0;
    for (int i = 0; i < NXFS_MAX_FILES; ++i) {
        if (g_dir.entries[i].used) {
            g_dir.entries[i].name[sizeof(g_dir.entries[i].name) - 1] = '\0';
            if (g_dir.entries[i].name[0] == '\0') {
                kmemset(&g_dir.entries[i], 0, sizeof(nxfs_dirent_t));
                continue;
            }
            if (write_idx != i) {
                kmemcpy(&g_dir.entries[write_idx], &g_dir.entries[i], sizeof(nxfs_dirent_t));
                kmemset(&g_dir.entries[i], 0, sizeof(nxfs_dirent_t));
            }
            ++write_idx;
        }
    }

    g_nxfs_mounted = true;

    // Sync persisted files into in-memory TarFS under "disk/<entry.name>"
    int mounted_files = 0;
    for (int i = 0; i < write_idx; ++i) {
        const nxfs_dirent_t &ent = g_dir.entries[i];
        char tar_path[96];
        ksnprintf(tar_path, sizeof(tar_path), "disk/%s", ent.name);

        if (ent.size_bytes == 0U) {
            if (kcrc32("", 0) == ent.crc32) {
                if (tarfs_write_file(tar_path, "", 0)) {
                    ++mounted_files;
                }
            }
            continue;
        }

        if (ent.size_bytes > NXFS_MAX_FILE_BYTES) {
            kprintf_color(COLOR_NEON_AMBER, "\x1b[93m",
                          "[NXFS] Skipping '%s' (oversized %u B)\n",
                          ent.name, (unsigned)ent.size_bytes);
            continue;
        }

        const uint32_t needed_sectors = (ent.size_bytes + 511U) / 512U;
        if (ent.start_lba < NXFS_DATA_START_LBA ||
            needed_sectors > g_ata_total_sectors ||
            ent.start_lba > g_ata_total_sectors - needed_sectors) {
            kprintf_color(COLOR_NEON_AMBER, "\x1b[93m",
                          "[NXFS] Skipping '%s' (invalid LBA range %u+%u)\n",
                          ent.name, (unsigned)ent.start_lba, (unsigned)needed_sectors);
            continue;
        }

        uint8_t *buf = static_cast<uint8_t *>(kmalloc((size_t)needed_sectors * NXFS_SECTOR_SIZE));
        if (!buf) {
            kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                          "[NXFS] Out of heap mounting '%s' (%u B)\n",
                          ent.name, (unsigned)ent.size_bytes);
            continue;
        }

        if (ata_read_sectors(ent.start_lba, needed_sectors, buf)) {
            const uint32_t actual_crc = kcrc32(buf, ent.size_bytes);
            if (actual_crc == ent.crc32) {
                if (tarfs_write_file(tar_path, buf, ent.size_bytes)) {
                    ++mounted_files;
                }
            } else {
                kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                              "[NXFS] CRC32 mismatch on '%s' (got 0x%08x, expected 0x%08x)\n",
                              ent.name, (unsigned)actual_crc, (unsigned)ent.crc32);
            }
        }
        kfree(buf);
    }

    kprintf_color(COLOR_NEON_GREEN, "\x1b[92m",
                  "[NXFS] Mounted NXFS v3.0 volume (%d persisted file(s) synced to /disk)\n",
                  mounted_files);
    return true;
}

extern "C" bool ata_disk_is_present(void) {
    return g_ata_present && g_nxfs_mounted;
}

extern "C" const char *ata_disk_model(void) {
    return g_ata_present ? g_ata_model : "NONE";
}

extern "C" uint32_t ata_disk_total_sectors(void) {
    return g_ata_present ? g_ata_total_sectors : 0U;
}

extern "C" bool nxfs_format(void) {
    if (!g_ata_present) {
        return false;
    }

    kmemset(&g_dir, 0, sizeof(g_dir));
    kmemset(&g_super, 0, sizeof(g_super));

    g_super.magic         = NXFS_MAGIC;
    g_super.version       = NXFS_VERSION;
    g_super.total_sectors = g_ata_total_sectors;
    g_super.next_free_lba = NXFS_DATA_START_LBA;
    g_super.file_count    = 0U;
    g_super.super_crc32   = compute_super_crc32(g_super);

    if (!ata_write_sectors(NXFS_DIR_START_LBA, NXFS_DIR_SECTORS, g_dir.raw_sectors)) {
        return false;
    }
    if (!ata_write_sectors(NXFS_SUPER_LBA, 1U, &g_super)) {
        return false;
    }

    g_nxfs_mounted = true;
    kprintf_color(COLOR_NEON_GREEN, "\x1b[92m",
                  "[NXFS] Formatted NXFS v3.0 volume (%u sectors, data @ LBA %u)\n",
                  (unsigned)g_ata_total_sectors, (unsigned)NXFS_DATA_START_LBA);
    return true;
}

extern "C" int nxfs_file_count(void) {
    if (!g_ata_present || !g_nxfs_mounted) {
        return 0;
    }
    int count = 0;
    for (int i = 0; i < NXFS_MAX_FILES; ++i) {
        if (g_dir.entries[i].used) {
            ++count;
        }
    }
    return count;
}

extern "C" const nxfs_dirent_t *nxfs_get_entry(int idx) {
    if (!g_ata_present || !g_nxfs_mounted || idx < 0 || idx >= NXFS_MAX_FILES) {
        return nullptr;
    }
    return &g_dir.entries[idx];
}

extern "C" bool nxfs_write_file(const char *name, const void *data, size_t size) {
    if (!g_ata_present || !g_nxfs_mounted) {
        return false;
    }
    if ((!data && size > 0) || size > NXFS_MAX_FILE_BYTES) {
        return false;
    }

    char clean_name[sizeof(g_dir.entries[0].name)];
    if (!nxfs_normalize_name(name, clean_name, sizeof(clean_name))) {
        return false;
    }

    const uint32_t needed_sectors = (size > 0) ? (uint32_t)((size + 511ULL) / 512ULL) : 0U;
    if (needed_sectors > g_ata_total_sectors) {
        return false;
    }

    // Check if updating an existing file
    int existing_slot = -1;
    for (int i = 0; i < NXFS_MAX_FILES; ++i) {
        if (g_dir.entries[i].used && kstrcmp(g_dir.entries[i].name, clean_name) == 0) {
            existing_slot = i;
            break;
        }
    }

    int      target_slot    = existing_slot;
    uint32_t target_lba     = NXFS_DATA_START_LBA;
    uint32_t allocated_secs = needed_sectors;

    if (existing_slot >= 0) {
        const nxfs_dirent_t &old = g_dir.entries[existing_slot];
        if (needed_sectors <= old.sector_count &&
            (needed_sectors == 0U || old.start_lba >= NXFS_DATA_START_LBA)) {
            // Overwrite in-place at old.start_lba
            target_lba     = (old.start_lba >= NXFS_DATA_START_LBA) ? old.start_lba : NXFS_DATA_START_LBA;
            allocated_secs = needed_sectors;
        } else {
            if (g_super.next_free_lba > g_ata_total_sectors - needed_sectors) {
                kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                              "[NXFS] Disk full writing '%s' (%u sectors needed)\n",
                              clean_name, (unsigned)needed_sectors);
                return false;
            }
            target_lba = g_super.next_free_lba;
        }
    } else {
        for (int i = 0; i < NXFS_MAX_FILES; ++i) {
            if (!g_dir.entries[i].used) {
                target_slot = i;
                break;
            }
        }
        if (target_slot < 0) {
            kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                          "[NXFS] Directory table full (%d files max)\n",
                          NXFS_MAX_FILES);
            return false;
        }
        if (needed_sectors > 0U) {
            if (g_super.next_free_lba > g_ata_total_sectors - needed_sectors) {
                kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                              "[NXFS] Disk full writing '%s' (%u sectors needed)\n",
                              clean_name, (unsigned)needed_sectors);
                return false;
            }
            target_lba = g_super.next_free_lba;
        } else {
            target_lba = g_super.next_free_lba;
        }
    }

    // Write file data sectors to ATA disk
    if (needed_sectors > 0U) {
        const uint8_t *bytes        = static_cast<const uint8_t *>(data);
        const uint32_t full_sectors = (uint32_t)(size / NXFS_SECTOR_SIZE);
        const size_t   rem_bytes    = size % NXFS_SECTOR_SIZE;

        if (full_sectors > 0U) {
            if (!ata_write_sectors(target_lba, full_sectors, bytes)) {
                return false;
            }
        }
        if (rem_bytes > 0U) {
            kmemset(g_sector_scratch, 0, NXFS_SECTOR_SIZE);
            kmemcpy(g_sector_scratch, bytes + (size_t)full_sectors * NXFS_SECTOR_SIZE, rem_bytes);
            if (!ata_write_sectors(target_lba + full_sectors, 1U, g_sector_scratch)) {
                return false;
            }
        }
    }

    // Update directory entry and commit directory + superblock + ATA cache flush
    nxfs_dirent_t &ent = g_dir.entries[target_slot];
    kmemset(&ent, 0, sizeof(nxfs_dirent_t));
    ent.used         = 1U;
    kstrcpy(ent.name, clean_name);
    ent.start_lba    = target_lba;
    ent.sector_count = allocated_secs;
    ent.size_bytes   = (uint32_t)size;
    ent.crc32        = (size > 0U) ? kcrc32(data, size) : kcrc32("", 0);

    if (!nxfs_sync_metadata()) {
        return false;
    }

    // Mirror persisted file into in-memory TarFS under "disk/<name>"
    char tar_path[96];
    ksnprintf(tar_path, sizeof(tar_path), "disk/%s", clean_name);
    (void)tarfs_write_file(tar_path, (size > 0U) ? data : "", size);
    return true;
}

extern "C" bool nxfs_read_file(const char *name, uint8_t **out_kmalloc_buf, size_t *out_size) {
    if (out_kmalloc_buf) {
        *out_kmalloc_buf = nullptr;
    }
    if (out_size) {
        *out_size = 0;
    }
    if (!g_ata_present || !g_nxfs_mounted || !out_kmalloc_buf) {
        return false;
    }

    char clean_name[sizeof(g_dir.entries[0].name)];
    if (!nxfs_normalize_name(name, clean_name, sizeof(clean_name))) {
        return false;
    }

    const nxfs_dirent_t *found = nullptr;
    for (int i = 0; i < NXFS_MAX_FILES; ++i) {
        if (g_dir.entries[i].used && kstrcmp(g_dir.entries[i].name, clean_name) == 0) {
            found = &g_dir.entries[i];
            break;
        }
    }
    if (!found) {
        return false;
    }

    if (found->size_bytes == 0U) {
        if (kcrc32("", 0) != found->crc32) {
            return false;
        }
        uint8_t *empty_buf = static_cast<uint8_t *>(kzalloc(1));
        if (!empty_buf) {
            return false;
        }
        *out_kmalloc_buf = empty_buf;
        if (out_size) {
            *out_size = 0;
        }
        return true;
    }

    if (found->size_bytes > NXFS_MAX_FILE_BYTES) {
        return false;
    }

    const uint32_t needed_sectors = (found->size_bytes + 511U) / 512U;
    if (found->start_lba < NXFS_DATA_START_LBA ||
        needed_sectors > g_ata_total_sectors ||
        found->start_lba > g_ata_total_sectors - needed_sectors) {
        return false;
    }

    uint8_t *buf = static_cast<uint8_t *>(kmalloc((size_t)needed_sectors * NXFS_SECTOR_SIZE + 1ULL));
    if (!buf) {
        return false;
    }

    if (!ata_read_sectors(found->start_lba, needed_sectors, buf)) {
        kfree(buf);
        return false;
    }

    if (kcrc32(buf, found->size_bytes) != found->crc32) {
        kfree(buf);
        return false;
    }

    buf[found->size_bytes] = '\0';
    *out_kmalloc_buf       = buf;
    if (out_size) {
        *out_size = (size_t)found->size_bytes;
    }
    return true;
}

extern "C" bool nxfs_delete_file(const char *name) {
    if (!g_ata_present || !g_nxfs_mounted) {
        return false;
    }

    char clean_name[sizeof(g_dir.entries[0].name)];
    if (!nxfs_normalize_name(name, clean_name, sizeof(clean_name))) {
        return false;
    }

    int found_idx = -1;
    for (int i = 0; i < NXFS_MAX_FILES; ++i) {
        if (g_dir.entries[i].used && kstrcmp(g_dir.entries[i].name, clean_name) == 0) {
            found_idx = i;
            break;
        }
    }
    if (found_idx < 0) {
        return false;
    }

    // Compact directory array so active entries remain contiguous at [0 .. file_count - 1]
    for (int i = found_idx; i + 1 < NXFS_MAX_FILES; ++i) {
        kmemcpy(&g_dir.entries[i], &g_dir.entries[i + 1], sizeof(nxfs_dirent_t));
    }
    kmemset(&g_dir.entries[NXFS_MAX_FILES - 1], 0, sizeof(nxfs_dirent_t));

    return nxfs_sync_metadata();
}
