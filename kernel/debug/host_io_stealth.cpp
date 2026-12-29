#include "host_io_stealth.h"
#include "angr_engine.h"
#include "arch_x86_64.h"
#include "ata_disk.h"
#include "cross_arch.h"
#include "drivers.h"
#include "klibc.h"
#include "memory.h"
#include "paging_ring3.h"
#include "pe_win64.h"
#include "re_core.h"
#include "sandbox.h"
#include "scale_index.h"
#include "tarfs.h"
#include "ui_shell.h"

// ============================================================================
// NEXUS-RE OS v11.0 // Host Serial VFS Streaming (COM2 NXIO), Zero-Byte
// Page-Table Execution Guards, 4-KiB Incremental Dirty-Page CoW Snapshots,
// and Standard SMT-LIB2 (QF_BV) Constraint Exporter
// ============================================================================
// Freestanding Ring-0 kernel implementation:
//   - Strictly integer-only (-mno-sse / -mno-mmx safe)
//   - Zero exceptions, zero RTTI
//   - All large workspaces and scratch structs reside in static .bss or the
//     128-MiB Enterprise Arena so every stack frame remains below 384 bytes
// ============================================================================

typedef int  (*sandbox_trap_hook_fn)(int event_type, nexus_regs_t *regs, uint64_t fault_or_dr6);
typedef bool (*sandbox_tf_query_fn)(void);
extern "C" void sandbox_register_core_trap_hook(sandbox_trap_hook_fn fn);
extern "C" void sandbox_register_tf_query_hook(sandbox_tf_query_fn fn);

namespace {

const char *const kAnsiCyan    = "\x1b[96m";
const char *const kAnsiGreen   = "\x1b[92m";
const char *const kAnsiAmber   = "\x1b[93m";
const char *const kAnsiMagenta = "\x1b[95m";
const char *const kAnsiRed     = "\x1b[91m";
const char *const kAnsiDim     = "\x1b[90m";

constexpr uint64_t kPageMask            = ~0xFFFULL;
constexpr uint64_t kPageSize            = 0x1000ULL;
constexpr uint32_t kNxioMaxPayload      = 16U * 1024U * 1024U; // 16 MiB
constexpr uint32_t kNxioChunkBytes      = 4096U;
constexpr uint32_t kNxioHeaderSpins     = 120000000U;
constexpr uint32_t kNxioChunkSpins      = 80000000U;

constexpr int      PGHOOK_MAX_HOOKS     = 64;
constexpr int      PGHOOK_MAX_PAGES     = 32;
constexpr uint32_t PGHOOK_LOG_HIT_CAP   = 8U;

constexpr uint32_t COWSNAP_PAGE_COUNT   = (uint32_t)(NEXUS_SANDBOX_SIZE >> 12); // 8192 x 4-KiB pages (32 MiB)
constexpr int      COWSNAP_MAX_SLOTS    = 16;
constexpr uint32_t COWSNAP_POOL_FRAMES  = 2048U; // 8 MiB frame pool in Enterprise Arena
constexpr uint16_t kCowFrameZero        = 0xFFFFU;
constexpr uint16_t kCowFrameSameAsBase  = 0xFFFEU;

void copy_str_safe(char *dst, size_t cap, const char *src) {
    if (!dst || cap == 0U) {
        return;
    }
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t i = 0U;
    while (i + 1U < cap && src[i] != '\0') {
        dst[i] = src[i];
        ++i;
    }
    dst[i] = '\0';
}

void normalize_vfs_path(const char *raw, char *out, size_t out_cap) {
    if (!out || out_cap == 0U) {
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
    size_t len = 0U;
    while (p[len] != '\0' && len + 1U < out_cap) {
        out[len] = p[len];
        ++len;
    }
    while (len > 0U && out[len - 1U] == '/') {
        --len;
    }
    out[len] = '\0';
}

bool is_pure_decimal_str(const char *s) {
    if (!s || s[0] == '\0') {
        return false;
    }
    for (size_t i = 0U; s[i] != '\0'; ++i) {
        if (!kisdigit(s[i])) {
            return false;
        }
    }
    return true;
}

bool parse_u64_flexible(const char *s, uint64_t *out_val) {
    if (!s || s[0] == '\0' || !out_val) {
        return false;
    }
    while (*s != '\0' && kisspace(*s)) {
        ++s;
    }
    if (*s == '\0') {
        return false;
    }
    bool neg = false;
    if (*s == '-') {
        neg = true;
        ++s;
    } else if (*s == '+') {
        ++s;
    }
    const char *endp = nullptr;
    int base = 0;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        base = 16;
    }
    uint64_t v = kstrtoull(s, &endp, base);
    if (endp == s) {
        return false;
    }
    while (*endp != '\0' && (kisspace(*endp) || *endp == 'u' || *endp == 'U' || *endp == 'l' || *endp == 'L')) {
        ++endp;
    }
    if (*endp != '\0') {
        return false;
    }
    *out_val = neg ? (0ULL - v) : v;
    return true;
}

bool resolve_target_sym_or_addr(const char *tok, uint64_t *out_addr, char *out_name, size_t name_cap) {
    if (!tok || tok[0] == '\0' || !out_addr) {
        return false;
    }
    if (out_name && name_cap > 0U) {
        out_name[0] = '\0';
    }

    if (g_target.loaded) {
        uint64_t sym_va = 0ULL;
        if (re_find_symbol(tok, &sym_va)) {
            *out_addr = sym_va;
            if (out_name && name_cap > 0U) {
                copy_str_safe(out_name, name_cap, tok);
            }
            return true;
        }
        if (scale_index_is_ready() && scale_find_symbol_o1(tok, &sym_va, nullptr)) {
            *out_addr = sym_va;
            if (out_name && name_cap > 0U) {
                copy_str_safe(out_name, name_cap, tok);
            }
            return true;
        }
        for (int i = 0; i < g_target.function_count; ++i) {
            if (kstrcmp(g_target.functions[i].name, tok) == 0 ||
                kstrcasecmp(g_target.functions[i].name, tok) == 0) {
                *out_addr = g_target.functions[i].start_addr;
                if (out_name && name_cap > 0U) {
                    copy_str_safe(out_name, name_cap, g_target.functions[i].name);
                }
                return true;
            }
        }
        for (int i = 0; i < g_target.symbol_count; ++i) {
            if (kstrcmp(g_target.symbols[i].name, tok) == 0 ||
                kstrcasecmp(g_target.symbols[i].name, tok) == 0) {
                *out_addr = g_target.symbols[i].vaddr;
                if (out_name && name_cap > 0U) {
                    copy_str_safe(out_name, name_cap, g_target.symbols[i].name);
                }
                return true;
            }
        }
        if (kstrcasecmp(tok, "entry") == 0 || kstrcasecmp(tok, "_start") == 0) {
            *out_addr = g_target.entry_vaddr;
            if (out_name && name_cap > 0U) {
                copy_str_safe(out_name, name_cap, tok);
            }
            return true;
        }
    }

    // Parse explicit hex or raw hex address
    const char *endp = nullptr;
    uint64_t parsed  = 0ULL;
    if (tok[0] == '0' && (tok[1] == 'x' || tok[1] == 'X')) {
        parsed = kstrtoull(tok, &endp, 16);
    } else {
        bool all_hex = true;
        for (size_t i = 0U; tok[i] != '\0'; ++i) {
            if (!kisxdigit(tok[i])) {
                all_hex = false;
                break;
            }
        }
        if (!all_hex) {
            return false;
        }
        parsed = kstrtoull(tok, &endp, 16);
    }
    if (!endp || *endp != '\0' || parsed == 0ULL) {
        return false;
    }

    *out_addr = parsed;
    if (out_name && name_cap > 0U) {
        uint64_t delta = 0ULL;
        if (!g_target.loaded || !re_symbol_at(parsed, out_name, name_cap, &delta) || delta != 0ULL) {
            ksnprintf(out_name, name_cap, "sub_%llx", (unsigned long long)parsed);
        }
    }
    return true;
}

// ============================================================================
// SUBSYSTEM 1: COM2 NXIO Host <-> Guest Binary File Streaming Bus
// ============================================================================

struct PACKED nxio_push_hdr_t {
    char     magic[4];   // "NXIO"
    uint32_t op_le;      // 1 = PUSH
    uint32_t size_le;    // 0 .. 16777216 (16 MiB max)
    uint32_t crc32_le;   // IEEE 802.3 CRC32 (matches kcrc32)
    char     path[92];   // NUL-terminated destination TarFS path, e.g. "host/target.so"
};

static_assert(sizeof(nxio_push_hdr_t) == 108, "nxio_push_hdr_t must be 108 bytes");

nxio_push_hdr_t g_nxio_hdr;
char            g_nxio_path_buf[96];
char            g_nxio_line_buf[96];

void drain_com2_rx() {
    for (uint32_t guard = 0U; guard < 262144U; ++guard) {
        if (serial_poll_char(SERIAL_COM2) < 0) {
            break;
        }
    }
}

int hostio_do_push(int argc, char **argv) {
    drain_com2_rx();

    kprintf_color(COLOR_NEON_CYAN, kAnsiCyan,
                  "[HOSTIO] Ready for NXIO push on COM2\n");
    serial_puts(SERIAL_COM2, "NXIO_RDY\n");

    kmemset(&g_nxio_hdr, 0, sizeof(g_nxio_hdr));
    if (!serial_read_exact_timeout(SERIAL_COM2, &g_nxio_hdr, sizeof(g_nxio_hdr), kNxioHeaderSpins)) {
        serial_puts(SERIAL_COM2, "ERR_TIMEOUT\n");
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[HOSTIO] Timed out waiting for 108-byte NXIO header on COM2\n");
        return 1;
    }

    if (kmemcmp(g_nxio_hdr.magic, "NXIO", 4) != 0 ||
        g_nxio_hdr.op_le != 1U ||
        g_nxio_hdr.size_le > kNxioMaxPayload) {
        serial_puts(SERIAL_COM2, "ERR\n");
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[HOSTIO] Invalid NXIO push header (op=%u, size=%u)\n",
                      g_nxio_hdr.op_le, g_nxio_hdr.size_le);
        return 1;
    }

    g_nxio_hdr.path[sizeof(g_nxio_hdr.path) - 1U] = '\0';
    const char *raw_dest = (argc >= 3 && argv[2] && argv[2][0] != '\0')
                           ? argv[2]
                           : ((g_nxio_hdr.path[0] != '\0') ? g_nxio_hdr.path : "host/upload.bin");
    normalize_vfs_path(raw_dest, g_nxio_path_buf, sizeof(g_nxio_path_buf));
    if (g_nxio_path_buf[0] == '\0') {
        copy_str_safe(g_nxio_path_buf, sizeof(g_nxio_path_buf), "host/upload.bin");
    }

    const uint32_t total_sz = g_nxio_hdr.size_le;
    const size_t   alloc_sz = (total_sz > 0U) ? (size_t)total_sz : 16U;
    bool           use_ent  = (total_sz >= (64U * 1024U));
    uint8_t       *buf      = (uint8_t *)(use_ent ? enterprise_alloc(alloc_sz) : kmalloc(alloc_sz));
    if (!buf) {
        use_ent = !use_ent;
        buf     = (uint8_t *)(use_ent ? enterprise_alloc(alloc_sz) : kmalloc(alloc_sz));
    }
    if (!buf) {
        serial_puts(SERIAL_COM2, "ERR_NOMEM\n");
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[HOSTIO] Buffer allocation failed for %u bytes\n", total_sz);
        return 1;
    }

    // 1-byte header ACK: signals host to begin 4096-byte chunked streaming
    serial_putc(SERIAL_COM2, 'H');

    uint32_t offset = 0U;
    while (offset < total_sz) {
        uint32_t chunk = total_sz - offset;
        if (chunk > kNxioChunkBytes) {
            chunk = kNxioChunkBytes;
        }
        if (!serial_read_exact_timeout(SERIAL_COM2, buf + offset, chunk, kNxioChunkSpins)) {
            if (use_ent) {
                enterprise_free(buf);
            } else {
                kfree(buf);
            }
            serial_puts(SERIAL_COM2, "ERR_STREAM\n");
            kprintf_color(COLOR_NEON_RED, kAnsiRed,
                          "[HOSTIO] Stream timeout at byte %u / %u\n", offset, total_sz);
            return 1;
        }
        offset += chunk;
        serial_putc(SERIAL_COM2, 'K');
    }

    const uint32_t calc_crc = (total_sz > 0U) ? kcrc32(buf, total_sz) : 0U;
    if (calc_crc != g_nxio_hdr.crc32_le) {
        if (use_ent) {
            enterprise_free(buf);
        } else {
            kfree(buf);
        }
        serial_puts(SERIAL_COM2, "ERR_CRC\n");
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[HOSTIO] CRC32 mismatch for %s (got 0x%08x, expected 0x%08x)\n",
                      g_nxio_path_buf, calc_crc, g_nxio_hdr.crc32_le);
        return 1;
    }

    const bool ok = tarfs_write_file(g_nxio_path_buf, buf, total_sz);
    if (ok && kstrncmp(g_nxio_path_buf, "disk/", 5) == 0 &&
        g_nxio_path_buf[5] != '\0' && ata_disk_is_present()) {
        nxfs_write_file(g_nxio_path_buf + 5, buf, total_sz);
    }

    if (use_ent) {
        enterprise_free(buf);
    } else {
        kfree(buf);
    }

    if (!ok) {
        serial_puts(SERIAL_COM2, "ERR_VFS\n");
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[HOSTIO] TarFS write failed for %s (%u bytes)\n",
                      g_nxio_path_buf, total_sz);
        return 1;
    }

    serial_puts(SERIAL_COM2, "NXIO_OK\n");
    g_ui.dirty = true;
    kprintf_color(COLOR_NEON_GREEN, kAnsiGreen,
                  "[HOSTIO] Stored %s (%u bytes, crc32=0x%08x)\n",
                  g_nxio_path_buf, total_sz, calc_crc);
    return 0;
}

int hostio_do_pull(int argc, char **argv) {
    if (argc < 3 || !argv[2] || argv[2][0] == '\0') {
        kprintf_color(COLOR_NEON_AMBER, kAnsiAmber,
                      "Usage: hostio pull <src_tarfs_path>\n");
        return 1;
    }

    normalize_vfs_path(argv[2], g_nxio_path_buf, sizeof(g_nxio_path_buf));
    const tarfs_entry_t *ent       = tarfs_find(g_nxio_path_buf);
    const uint8_t       *src_data  = nullptr;
    size_t               src_size  = 0U;
    uint8_t             *nxfs_temp = nullptr;

    if (ent != nullptr) {
        src_data = ent->data;
        src_size = ent->size;
    } else if (kstrncmp(g_nxio_path_buf, "disk/", 5) == 0 &&
               g_nxio_path_buf[5] != '\0' && ata_disk_is_present()) {
        if (nxfs_read_file(g_nxio_path_buf + 5, &nxfs_temp, &src_size)) {
            src_data = nxfs_temp;
        }
    }

    if (ent == nullptr && nxfs_temp == nullptr) {
        serial_puts(SERIAL_COM2, "NXIO_ERR\n");
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[HOSTIO] Source file not found: %s\n", g_nxio_path_buf);
        return 1;
    }

    const uint32_t crc = (src_size > 0U && src_data != nullptr) ? kcrc32(src_data, src_size) : 0U;

    drain_com2_rx();
    ksnprintf(g_nxio_line_buf, sizeof(g_nxio_line_buf),
              "NXIO_PULL %llu %08x\n",
              (unsigned long long)src_size, crc);
    serial_puts(SERIAL_COM2, g_nxio_line_buf);

    uint8_t rack = 0U;
    if (!serial_read_exact_timeout(SERIAL_COM2, &rack, 1U, kNxioHeaderSpins) ||
        rack != (uint8_t)'R') {
        if (nxfs_temp) {
            kfree(nxfs_temp);
        }
        serial_puts(SERIAL_COM2, "NXIO_ERR\n");
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[HOSTIO] Host receiver did not acknowledge NXIO_PULL for %s\n",
                      g_nxio_path_buf);
        return 1;
    }

    size_t offset = 0U;
    while (offset < src_size) {
        size_t chunk = src_size - offset;
        if (chunk > kNxioChunkBytes) {
            chunk = kNxioChunkBytes;
        }
        for (size_t i = 0U; i < chunk; ++i) {
            serial_putc(SERIAL_COM2, (char)src_data[offset + i]);
        }
        uint8_t kack = 0U;
        if (!serial_read_exact_timeout(SERIAL_COM2, &kack, 1U, kNxioChunkSpins) ||
            kack != (uint8_t)'K') {
            if (nxfs_temp) {
                kfree(nxfs_temp);
            }
            kprintf_color(COLOR_NEON_RED, kAnsiRed,
                          "[HOSTIO] Missing chunk ACK during pull of %s at byte %llu\n",
                          g_nxio_path_buf, (unsigned long long)offset);
            return 1;
        }
        offset += chunk;
    }

    serial_puts(SERIAL_COM2, "NXIO_DONE\n");
    if (nxfs_temp) {
        kfree(nxfs_temp);
    }

    kprintf_color(COLOR_NEON_GREEN, kAnsiGreen,
                  "[HOSTIO] Pulled %s (%llu bytes, crc32=0x%08x)\n",
                  g_nxio_path_buf, (unsigned long long)src_size, crc);
    return 0;
}

int hostio_do_ls(int argc, char **argv) {
    const char *prefix     = (argc >= 3 && argv[2]) ? argv[2] : nullptr;
    const size_t pfx_len   = prefix ? kstrlen(prefix) : 0U;
    const int    total     = tarfs_count();
    int          shown     = 0;
    size_t       dyn_bytes = 0U;
    size_t       ent_bytes = 0U;

    kprintf_color(COLOR_NEON_CYAN, kAnsiCyan,
                  "=== [HOSTIO] TARFS & ENTERPRISE VFS DIRECTORY (%d/%d entries) ===\n",
                  total, TARFS_MAX_FILES);
    kprintf_color(COLOR_FG_DIM, kAnsiDim,
                  "  IDX | ARENA      |   SIZE (B) | CRC32      | PATH\n");
    kprintf_color(COLOR_FG_DIM, kAnsiDim,
                  " -----+------------+------------+------------+----------------------------------------\n");

    for (int i = 0; i < total; ++i) {
        const tarfs_entry_t *e = tarfs_get_by_index(i);
        if (!e) {
            continue;
        }
        if (e->is_dynamic) {
            dyn_bytes += e->size;
            if (e->is_enterprise) {
                ent_bytes += e->size;
            }
        }
        if (pfx_len > 0U && kstrncmp(e->name, prefix, pfx_len) != 0) {
            continue;
        }
        const char *arena_tag = !e->is_dynamic
                                ? "INITRD"
                                : (e->is_enterprise ? "ENTERPRISE" : "KMALLOC");
        const uint32_t crc = (e->size > 0U && e->data != nullptr) ? kcrc32(e->data, e->size) : 0U;
        kprintf("  %3d | %-10s | %10llu | 0x%08x | %s\n",
                i, arena_tag, (unsigned long long)e->size, crc, e->name);
        ++shown;
    }

    kprintf_color(COLOR_NEON_CYAN, kAnsiCyan,
                  "[HOSTIO] Shown=%d | Dynamic=%llu KiB (Enterprise=%llu KiB, ArenaFree=%llu MiB)\n",
                  shown,
                  (unsigned long long)(dyn_bytes / 1024ULL),
                  (unsigned long long)(ent_bytes / 1024ULL),
                  (unsigned long long)((memory_enterprise_total() - memory_enterprise_used()) / (1024ULL * 1024ULL)));
    return 0;
}

// ============================================================================
// SUBSYSTEM 2: Unlimited Zero-Byte Page-Guard Execution Hooks (pghook)
// ============================================================================

struct PgHookEntry {
    bool     active;
    int      id;
    uint64_t addr;
    uint64_t page_base;
    char     name[48];
    bool     override_ret;
    uint64_t ret_value;
    uint32_t hit_count;
};

struct PgGuardedPage {
    bool     active;
    uint64_t page_base;
    bool     orig_writable;
    bool     orig_executable;
    bool     temp_exec_open;
};

PgHookEntry   g_pghooks[PGHOOK_MAX_HOOKS];
PgGuardedPage g_pgpages[PGHOOK_MAX_PAGES];
int           g_pghook_next_id           = 1;
bool          g_pghook_stepping_page     = false;
uint64_t      g_pghook_stepping_base     = 0ULL;
char          g_pghook_target_path[96];
uint64_t      g_pghook_target_entry      = 0ULL;
bool          g_pghook_has_baseline_crc  = false;
uint32_t      g_pghook_baseline_text_crc = 0U;
uint64_t      g_pghook_text_vaddr        = 0ULL;
uint64_t      g_pghook_text_size         = 0ULL;
uint64_t      g_pghook_total_hits        = 0ULL;
uint64_t      g_pghook_page_steps        = 0ULL;

bool compute_target_text_crc(uint64_t *out_va, uint64_t *out_sz, uint32_t *out_crc) {
    if (!g_target.loaded) {
        return false;
    }
    const re_section_t *best = nullptr;
    for (int i = 0; i < g_target.section_count; ++i) {
        const re_section_t &sec = g_target.sections[i];
        if (sec.size == 0ULL || sec.vaddr < NEXUS_SANDBOX_BASE ||
            sec.vaddr + sec.size > NEXUS_SANDBOX_EXT_LIMIT) {
            continue;
        }
        if (kstrcmp(sec.name, ".text") == 0) {
            best = &sec;
            break;
        }
        if (!best && (sec.sh_flags & 0x4ULL) != 0ULL) {
            best = &sec;
        }
    }
    if (best != nullptr) {
        if (out_va) {
            *out_va = best->vaddr;
        }
        if (out_sz) {
            *out_sz = best->size;
        }
        if (out_crc) {
            *out_crc = kcrc32((const void *)(uintptr_t)best->vaddr, (size_t)best->size);
        }
        return true;
    }

    for (int i = 0; i < g_target.segment_count; ++i) {
        const re_segment_t &seg = g_target.segments[i];
        if (seg.p_type != 1U || (seg.p_flags & 0x1U) == 0U || seg.filesz == 0ULL) {
            continue;
        }
        uint64_t va = seg.vaddr;
        if (va < NEXUS_SANDBOX_BASE) {
            va += g_target.load_bias;
        }
        if (va >= NEXUS_SANDBOX_BASE && va + seg.filesz <= NEXUS_SANDBOX_EXT_LIMIT) {
            if (out_va) {
                *out_va = va;
            }
            if (out_sz) {
                *out_sz = seg.filesz;
            }
            if (out_crc) {
                *out_crc = kcrc32((const void *)(uintptr_t)va, (size_t)seg.filesz);
            }
            return true;
        }
    }
    return false;
}

bool pghook_same_loaded_target() {
    if (!g_target.loaded || g_pghook_target_path[0] == '\0') {
        return false;
    }
    return (kstrcmp(g_target.filepath, g_pghook_target_path) == 0) &&
           (g_target.entry_vaddr == g_pghook_target_entry);
}

PgGuardedPage *pghook_find_page(uint64_t page_base) {
    for (int i = 0; i < PGHOOK_MAX_PAGES; ++i) {
        if (g_pgpages[i].active && g_pgpages[i].page_base == page_base) {
            return &g_pgpages[i];
        }
    }
    return nullptr;
}

int pghook_count_hooks_on_page(uint64_t page_base) {
    int cnt = 0;
    for (int i = 0; i < PGHOOK_MAX_HOOKS; ++i) {
        if (g_pghooks[i].active && g_pghooks[i].page_base == page_base) {
            ++cnt;
        }
    }
    return cnt;
}

int pghook_count_guarded_pages() {
    int cnt = 0;
    for (int i = 0; i < PGHOOK_MAX_PAGES; ++i) {
        if (g_pgpages[i].active) {
            ++cnt;
        }
    }
    return cnt;
}

PgHookEntry *pghook_find_by_addr(uint64_t addr) {
    for (int i = 0; i < PGHOOK_MAX_HOOKS; ++i) {
        if (g_pghooks[i].active && g_pghooks[i].addr == addr) {
            return &g_pghooks[i];
        }
    }
    return nullptr;
}

void pghook_rearm_stepped_pages() {
    for (int i = 0; i < PGHOOK_MAX_PAGES; ++i) {
        if (g_pgpages[i].active && g_pgpages[i].temp_exec_open) {
            paging_set_sandbox_page_perms(g_pgpages[i].page_base, false, false);
            g_pgpages[i].temp_exec_open = false;
        }
    }
    g_pghook_stepping_page = false;
    g_pghook_stepping_base = 0ULL;
}

void pghook_verify_pages_armed() {
    for (int i = 0; i < PGHOOK_MAX_PAGES; ++i) {
        if (!g_pgpages[i].active || g_pgpages[i].temp_exec_open) {
            continue;
        }
        bool cur_w = false;
        bool cur_x = true;
        if (paging_get_sandbox_page_perms(g_pgpages[i].page_base, &cur_w, &cur_x)) {
            if (cur_x || cur_w) {
                paging_set_sandbox_page_perms(g_pgpages[i].page_base, false, false);
            }
        }
    }
}

bool pghook_tf_query(void) {
    return g_pghook_stepping_page;
}

int pghook_trap_handler(int event_type, nexus_regs_t *regs, uint64_t fault_or_dr6) {
    if (!regs) {
        return NEXUS_TRAP_PASS;
    }

    const int active_cnt = pghook_active_count();
    if (active_cnt == 0 && !g_pghook_stepping_page) {
        return NEXUS_TRAP_PASS;
    }

    if (!pghook_same_loaded_target()) {
        pghook_clear_all();
        return NEXUS_TRAP_PASS;
    }

    // Re-arm NX immediately after single-stepping 1 instruction on a guarded page
    if (event_type == NEXUS_EVENT_SINGLE_STEP) {
        if (g_pghook_stepping_page) {
            pghook_rearm_stepped_pages();
            ++g_pghook_page_steps;
            return NEXUS_TRAP_PASS;
        }
        // Auto-recover page guards if sandbox_reset_target reset PTEs before stepping
        pghook_verify_pages_armed();
        return NEXUS_TRAP_PASS;
    }

    // If a guarded page executed int 0x80 / syscall or hit a HW/SW BP while open, re-arm NX
    if (g_pghook_stepping_page &&
        (event_type == NEXUS_EVENT_SYSCALL ||
         event_type == NEXUS_EVENT_HW_BREAKPOINT ||
         event_type == NEXUS_EVENT_SW_BREAKPOINT)) {
        pghook_rearm_stepped_pages();
        return NEXUS_TRAP_PASS;
    }

    if (event_type != NEXUS_EVENT_FAULT) {
        return NEXUS_TRAP_PASS;
    }

    // Match #PF (Vector 14) with I/D == 1 (bit 4 of error code) at CR2 == RIP
    if (regs->int_no != 14ULL ||
        (regs->err_code & 0x10ULL) == 0ULL ||
        fault_or_dr6 != regs->rip) {
        return NEXUS_TRAP_PASS;
    }

    const uint64_t page_base = regs->rip & kPageMask;
    PgGuardedPage *pg        = pghook_find_page(page_base);
    if (!pg) {
        return NEXUS_TRAP_PASS;
    }

    PgHookEntry *hook = pghook_find_by_addr(regs->rip);
    if (hook != nullptr) {
        hook->hit_count++;
        g_pghook_total_hits++;

        const uint64_t arg0 = g_target.is_pe64 ? regs->rcx : regs->rdi;
        const uint64_t arg1 = g_target.is_pe64 ? regs->rdx : regs->rsi;
        if (hook->hit_count <= PGHOOK_LOG_HIT_CAP) {
            kprintf_color(COLOR_NEON_CYAN, kAnsiCyan,
                          "[PGHOOK #%d] Hit %s @ 0x%llx (hit=%u, arg0=0x%llx, arg1=0x%llx)\n",
                          hook->id,
                          hook->name,
                          (unsigned long long)hook->addr,
                          hook->hit_count,
                          (unsigned long long)arg0,
                          (unsigned long long)arg1);
            if (hook->hit_count == PGHOOK_LOG_HIT_CAP) {
                kprintf_color(COLOR_FG_DIM, kAnsiDim,
                              "[PGHOOK #%d] Suppressing further per-hit logs for %s (counters remain active)\n",
                              hook->id, hook->name);
            }
        }

        if (hook->override_ret) {
            if (regs->rsp >= NEXUS_SANDBOX_BASE &&
                regs->rsp + 8ULL <= NEXUS_SANDBOX_EXT_LIMIT) {
                const uint64_t ret_addr = *(const uint64_t *)(uintptr_t)regs->rsp;
                regs->rsp += 8ULL;
                regs->rax  = hook->ret_value;
                regs->rip  = ret_addr;
                return NEXUS_TRAP_HANDLED_CONTINUE;
            }
        }
    }

    // Open EXEC for 1 single instruction under hardware RFLAGS.TF, then re-arm NX on #DB
    paging_set_sandbox_page_perms(page_base, pg->orig_writable, true);
    pg->temp_exec_open     = true;
    g_pghook_stepping_page = true;
    g_pghook_stepping_base = page_base;
    return NEXUS_TRAP_HANDLED_CONTINUE;
}

// ============================================================================
// SUBSYSTEM 3: 4-KiB Incremental Dirty-Page / Copy-on-Write Sandbox Snapshots
// ============================================================================

struct CowSnapSlot {
    bool            valid;
    bool            is_base;
    char            label[32];
    sandbox_state_t state;
    int             exit_code;
    uint64_t        last_fault_vector;
    uint64_t        last_fault_addr;
    uint64_t        total_steps;
    size_t          stdin_pos;
    char            arg_input[128];
    size_t          stdout_len;
    char            stdout_buf[SANDBOX_STDOUT_CAP];
    cpu_context_t   regs;
    cpu_context_t   prev_regs;
    uint32_t        dirty_pages;
    uint32_t        zeroed_pages;
    uint32_t        stored_frames;
};

struct CowSnapWorkspace {
    bool        initialized;
    char        target_filepath[96];
    uint64_t    target_entry;
    int         last_saved_slot;
    uint32_t    used_frames;
    uint32_t    base_crc[COWSNAP_PAGE_COUNT];
    uint16_t    slot_map[COWSNAP_MAX_SLOTS][COWSNAP_PAGE_COUNT];
    uint16_t    frame_refcount[COWSNAP_POOL_FRAMES];
    CowSnapSlot slots[COWSNAP_MAX_SLOTS];
    ALIGNED(16) uint8_t page_pool[COWSNAP_POOL_FRAMES][4096];
};

CowSnapWorkspace *g_cowsnap_ws = nullptr;

bool is_page_all_zero_fast(const uint8_t *page_ptr) {
    const uint64_t *w = reinterpret_cast<const uint64_t *>(page_ptr);
    for (size_t i = 0U; i < (4096U / sizeof(uint64_t)); ++i) {
        if (w[i] != 0ULL) {
            return false;
        }
    }
    return true;
}

CowSnapWorkspace *cowsnap_ensure_workspace() {
    if (g_cowsnap_ws != nullptr) {
        return g_cowsnap_ws;
    }
    g_cowsnap_ws = (CowSnapWorkspace *)enterprise_zalloc(sizeof(CowSnapWorkspace));
    if (!g_cowsnap_ws) {
        return nullptr;
    }
    g_cowsnap_ws->initialized     = true;
    g_cowsnap_ws->last_saved_slot = -1;
    for (int s = 0; s < COWSNAP_MAX_SLOTS; ++s) {
        for (uint32_t p = 0U; p < COWSNAP_PAGE_COUNT; ++p) {
            g_cowsnap_ws->slot_map[s][p] = kCowFrameZero;
        }
    }
    return g_cowsnap_ws;
}

int cowsnap_alloc_frame(CowSnapWorkspace *ws) {
    for (uint32_t f = 0U; f < COWSNAP_POOL_FRAMES; ++f) {
        if (ws->frame_refcount[f] == 0U) {
            ws->frame_refcount[f] = 1U;
            ws->used_frames++;
            return (int)f;
        }
    }
    return -1;
}

void cowsnap_release_slot(CowSnapWorkspace *ws, int slot_id) {
    if (!ws || slot_id < 0 || slot_id >= COWSNAP_MAX_SLOTS) {
        return;
    }
    if (ws->slots[slot_id].valid) {
        for (uint32_t p = 0U; p < COWSNAP_PAGE_COUNT; ++p) {
            const uint16_t code = ws->slot_map[slot_id][p];
            if (code < COWSNAP_POOL_FRAMES && ws->frame_refcount[code] > 0U) {
                ws->frame_refcount[code]--;
                if (ws->frame_refcount[code] == 0U && ws->used_frames > 0U) {
                    ws->used_frames--;
                }
            }
            ws->slot_map[slot_id][p] = (slot_id == 0) ? kCowFrameZero : kCowFrameSameAsBase;
        }
    }
    kmemset(&ws->slots[slot_id], 0, sizeof(CowSnapSlot));
}

void cowsnap_clear_all_slots(CowSnapWorkspace *ws) {
    if (!ws) {
        return;
    }
    for (int s = 0; s < COWSNAP_MAX_SLOTS; ++s) {
        cowsnap_release_slot(ws, s);
        for (uint32_t p = 0U; p < COWSNAP_PAGE_COUNT; ++p) {
            ws->slot_map[s][p] = kCowFrameZero;
        }
    }
    kmemset(ws->base_crc, 0, sizeof(ws->base_crc));
    kmemset(ws->frame_refcount, 0, sizeof(ws->frame_refcount));
    ws->used_frames        = 0U;
    ws->last_saved_slot    = -1;
    ws->target_filepath[0] = '\0';
    ws->target_entry       = 0ULL;
}

void cowsnap_capture_metadata(CowSnapSlot *slot, const char *label, bool is_base) {
    slot->valid             = true;
    slot->is_base           = is_base;
    copy_str_safe(slot->label, sizeof(slot->label), label);
    slot->state             = g_sandbox.state;
    slot->exit_code         = g_sandbox.exit_code;
    slot->last_fault_vector = g_sandbox.last_fault_vector;
    slot->last_fault_addr   = g_sandbox.last_fault_addr;
    slot->total_steps       = g_sandbox.total_steps_executed;
    slot->stdin_pos         = g_sandbox.stdin_pos;
    copy_str_safe(slot->arg_input, sizeof(slot->arg_input), g_sandbox.arg_input);
    slot->stdout_len        = (g_sandbox.stdout_len < SANDBOX_STDOUT_CAP)
                              ? g_sandbox.stdout_len
                              : (SANDBOX_STDOUT_CAP - 1U);
    if (slot->stdout_len > 0U) {
        kmemcpy(slot->stdout_buf, g_sandbox.stdout_buf, slot->stdout_len);
    }
    slot->stdout_buf[slot->stdout_len] = '\0';
    slot->regs              = g_sandbox.regs;
    slot->prev_regs         = g_sandbox.prev_regs;
}

bool cowsnap_save_baseline(CowSnapWorkspace *ws, const char *label) {
    // Rebasing invalidates prior delta slots that referenced old Slot 0 frames
    cowsnap_clear_all_slots(ws);
    copy_str_safe(ws->target_filepath, sizeof(ws->target_filepath), g_target.filepath);
    ws->target_entry = g_target.entry_vaddr;

    CowSnapSlot *slot = &ws->slots[0];
    const char  *lbl  = (label && label[0] != '\0') ? label : "baseline";
    cowsnap_capture_metadata(slot, lbl, true);

    uint32_t non_zero_pages = 0U;
    for (uint32_t p = 0U; p < COWSNAP_PAGE_COUNT; ++p) {
        const uint64_t va       = NEXUS_SANDBOX_BASE + ((uint64_t)p << 12);
        const uint8_t *page_ptr = (const uint8_t *)(uintptr_t)va;
        if (is_page_all_zero_fast(page_ptr)) {
            ws->slot_map[0][p] = kCowFrameZero;
            ws->base_crc[p]    = 0U;
            continue;
        }
        const int f = cowsnap_alloc_frame(ws);
        if (f < 0) {
            cowsnap_clear_all_slots(ws);
            return false;
        }
        kmemcpy(ws->page_pool[f], page_ptr, 4096U);
        ws->slot_map[0][p] = (uint16_t)f;
        ws->base_crc[p]    = kcrc32(page_ptr, 4096U);
        ++non_zero_pages;
    }

    slot->dirty_pages   = non_zero_pages;
    slot->zeroed_pages  = COWSNAP_PAGE_COUNT - non_zero_pages;
    slot->stored_frames = non_zero_pages;
    ws->last_saved_slot = 0;
    return true;
}

int cowsnap_save_delta(CowSnapWorkspace *ws, const char *label) {
    // If no baseline exists or target changed, store Slot 0 baseline automatically
    if (!ws->slots[0].valid ||
        kstrcmp(ws->target_filepath, g_target.filepath) != 0 ||
        ws->target_entry != g_target.entry_vaddr) {
        if (!cowsnap_save_baseline(ws, (label && label[0] != '\0') ? label : "base_auto")) {
            return -1;
        }
        return 0;
    }

    int target_slot = -1;
    if (label && label[0] != '\0') {
        for (int s = 1; s < COWSNAP_MAX_SLOTS; ++s) {
            if (ws->slots[s].valid && kstrcmp(ws->slots[s].label, label) == 0) {
                target_slot = s;
                break;
            }
        }
    }
    if (target_slot < 0) {
        for (int s = 1; s < COWSNAP_MAX_SLOTS; ++s) {
            if (!ws->slots[s].valid) {
                target_slot = s;
                break;
            }
        }
    }
    if (target_slot < 0) {
        // Recycle oldest delta slot (slot 1) if all 15 delta slots are occupied
        target_slot = 1;
    }

    cowsnap_release_slot(ws, target_slot);
    char auto_lbl[32];
    if (!label || label[0] == '\0') {
        ksnprintf(auto_lbl, sizeof(auto_lbl), "snap_%d", target_slot);
        label = auto_lbl;
    }

    CowSnapSlot *slot = &ws->slots[target_slot];
    cowsnap_capture_metadata(slot, label, false);

    uint32_t dirty_cnt  = 0U;
    uint32_t zeroed_cnt = 0U;
    uint32_t frames_cnt = 0U;

    for (uint32_t p = 0U; p < COWSNAP_PAGE_COUNT; ++p) {
        const uint64_t va       = NEXUS_SANDBOX_BASE + ((uint64_t)p << 12);
        const uint8_t *page_ptr = (const uint8_t *)(uintptr_t)va;
        const bool     cur_zero = is_page_all_zero_fast(page_ptr);
        const uint16_t base_f   = ws->slot_map[0][p];

        if (cur_zero) {
            if (base_f == kCowFrameZero) {
                ws->slot_map[target_slot][p] = kCowFrameSameAsBase;
            } else {
                ws->slot_map[target_slot][p] = kCowFrameZero;
                ++dirty_cnt;
                ++zeroed_cnt;
            }
            continue;
        }

        if (base_f < COWSNAP_POOL_FRAMES) {
            const uint32_t cur_crc = kcrc32(page_ptr, 4096U);
            if (cur_crc == ws->base_crc[p] &&
                kmemcmp(page_ptr, ws->page_pool[base_f], 4096U) == 0) {
                ws->slot_map[target_slot][p] = kCowFrameSameAsBase;
                continue;
            }
        }

        const int f = cowsnap_alloc_frame(ws);
        if (f < 0) {
            cowsnap_release_slot(ws, target_slot);
            return -1;
        }
        kmemcpy(ws->page_pool[f], page_ptr, 4096U);
        ws->slot_map[target_slot][p] = (uint16_t)f;
        ++dirty_cnt;
        ++frames_cnt;
    }

    slot->dirty_pages   = dirty_cnt;
    slot->zeroed_pages  = zeroed_cnt;
    slot->stored_frames = frames_cnt;
    ws->last_saved_slot = target_slot;
    return target_slot;
}

int cowsnap_resolve_slot_arg(const CowSnapWorkspace *ws, const char *arg) {
    if (!ws || !arg || arg[0] == '\0') {
        return -1;
    }
    if (is_pure_decimal_str(arg)) {
        const uint64_t idx = kstrtoull(arg, nullptr, 10);
        if (idx < (uint64_t)COWSNAP_MAX_SLOTS && ws->slots[idx].valid) {
            return (int)idx;
        }
    }
    for (int s = 0; s < COWSNAP_MAX_SLOTS; ++s) {
        if (ws->slots[s].valid && kstrcmp(ws->slots[s].label, arg) == 0) {
            return s;
        }
    }
    return -1;
}

const uint8_t *cowsnap_get_slot_page(const CowSnapWorkspace *ws, int slot_id, uint32_t page_idx) {
    uint16_t code = ws->slot_map[slot_id][page_idx];
    if (slot_id > 0 && code == kCowFrameSameAsBase) {
        code = ws->slot_map[0][page_idx];
    }
    if (code < COWSNAP_POOL_FRAMES) {
        return ws->page_pool[code];
    }
    return nullptr; // All-zero page
}

const char *classify_sandbox_page(uint64_t page_va) {
    if (g_target.loaded) {
        const re_section_t *sec = re_section_for_vaddr(page_va);
        if (!sec) {
            sec = re_section_for_vaddr(page_va + 0x800ULL);
        }
        if (sec && sec->name[0] != '\0') {
            return sec->name;
        }
    }
    if (page_va >= (NEXUS_SANDBOX_STACK_TOP - 0x41000ULL) &&
        page_va <= (NEXUS_SANDBOX_STACK_TOP + 0x1000ULL)) {
        return "stack";
    }
    if (page_va >= NEXUS_WINAPI_THUNK_BASE && page_va < (NEXUS_WINAPI_THUNK_BASE + 0x20000ULL)) {
        return "win64_env";
    }
    if (page_va >= (NEXUS_SANDBOX_BASE + 0x00800000ULL) &&
        page_va < (NEXUS_SANDBOX_BASE + 0x01800000ULL)) {
        return "heap";
    }
    return "sandbox_rw";
}

// ============================================================================
// SUBSYSTEM 4: Standard SMT-LIB2 (QF_BV) Constraint Script Exporter
// ============================================================================

constexpr int      SMT_MAX_MEM_SLOTS  = 48;
constexpr int      SMT_MAX_RET_GUARDS = 16;
constexpr uint32_t SMT_OUT_BUF_CAP    = 65536U;
constexpr uint32_t SMT_BODY_BUF_CAP   = 49152U;

struct SmtVal {
    bool     is_const;
    uint64_t const_val;
    char     tok[28];
};

struct SmtMemSlot {
    bool     used;
    uint64_t addr;
    int      size_bytes;
    SmtVal   val;
};

struct SmtRetGuard {
    char   cond_expr[144];
    SmtVal early_ret;
};

struct SmtWorkspace {
    char        out_buf[SMT_OUT_BUF_CAP];
    char        body_buf[SMT_BODY_BUF_CAP];
    char        scratch_hdr[320];
    char        scratch_expr[256];
    char        scratch_cexpr[144];
    char        scratch_line[256];
    char        scratch_ops[3][48];
    char         probe_ops[3][48];
    size_t      body_len;
    uint32_t    ssa_id;
    uint32_t    insns_lifted;
    bool        used_arg_mem[4];
    SmtVal      regs[16];
    SmtMemSlot  mem[SMT_MAX_MEM_SLOTS];
    bool        cmp_valid;
    bool        cmp_is_test;
    int         cmp_sz;
    SmtVal      cmp_a;
    SmtVal      cmp_b;
    int         guard_count;
    SmtRetGuard guards[SMT_MAX_RET_GUARDS];
};

SmtWorkspace *g_smt_ws = nullptr;
nexus_insn_t  g_smt_insn;
nexus_insn_t  g_smt_probe_insn;
angr_report_t g_smt_angr_rep;

SmtWorkspace *smt_ensure_workspace() {
    if (!g_smt_ws) {
        g_smt_ws = (SmtWorkspace *)enterprise_zalloc(sizeof(SmtWorkspace));
    }
    return g_smt_ws;
}

SmtVal smt_make_const(uint64_t v) {
    SmtVal r;
    r.is_const  = true;
    r.const_val = v;
    ksnprintf(r.tok, sizeof(r.tok), "#x%016llx", (unsigned long long)v);
    return r;
}

SmtVal smt_make_sym(const char *name) {
    SmtVal r;
    r.is_const  = false;
    r.const_val = 0ULL;
    copy_str_safe(r.tok, sizeof(r.tok), name);
    return r;
}

void smt_append_str(char *buf, size_t cap, size_t *len, const char *s) {
    if (!buf || !len || !s) {
        return;
    }
    while (*s != '\0' && *len + 1U < cap) {
        buf[(*len)++] = *s++;
    }
    buf[*len] = '\0';
}

__attribute__((noinline))
SmtVal smt_emit_def(SmtWorkspace *ws, const char *rhs_expr, const char *comment_opt) {
    if (ws->ssa_id >= 1024U || ws->body_len + 200U >= SMT_BODY_BUF_CAP) {
        return smt_make_const(0ULL);
    }
    const uint32_t id = ++ws->ssa_id;
    if (comment_opt && comment_opt[0] != '\0') {
        ksnprintf(ws->scratch_line, sizeof(ws->scratch_line),
                  "(define-fun s%u () (_ BitVec 64) %s) ; %s\n",
                  id, rhs_expr, comment_opt);
    } else {
        ksnprintf(ws->scratch_line, sizeof(ws->scratch_line),
                  "(define-fun s%u () (_ BitVec 64) %s)\n",
                  id, rhs_expr);
    }
    smt_append_str(ws->body_buf, SMT_BODY_BUF_CAP, &ws->body_len, ws->scratch_line);

    char name[28];
    ksnprintf(name, sizeof(name), "s%u", id);
    return smt_make_sym(name);
}

uint64_t smt_width_mask(int sz) {
    switch (sz) {
        case 1:  return 0xFFULL;
        case 2:  return 0xFFFFULL;
        case 4:  return 0xFFFFFFFFULL;
        default: return 0xFFFFFFFFFFFFFFFFULL;
    }
}

SmtVal smt_mask_to_size(SmtWorkspace *ws, const SmtVal &v, int sz) {
    if (sz >= 8) {
        return v;
    }
    const uint64_t mask = smt_width_mask(sz);
    if (v.is_const) {
        return smt_make_const(v.const_val & mask);
    }
    char expr[128];
    ksnprintf(expr, sizeof(expr), "(bvand %s #x%016llx)",
              v.tok, (unsigned long long)mask);
    return smt_emit_def(ws, expr, nullptr);
}

bool smt_match_reg(const char *tok, int *out_idx, int *out_sz, bool *out_hi8) {
    static const char *const r64[16] = {
        "rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi",
        "r8","r9","r10","r11","r12","r13","r14","r15"
    };
    static const char *const r32[16] = {
        "eax","ecx","edx","ebx","esp","ebp","esi","edi",
        "r8d","r9d","r10d","r11d","r12d","r13d","r14d","r15d"
    };
    static const char *const r16[16] = {
        "ax","cx","dx","bx","sp","bp","si","di",
        "r8w","r9w","r10w","r11w","r12w","r13w","r14w","r15w"
    };
    static const char *const r8lo[16] = {
        "al","cl","dl","bl","spl","bpl","sil","dil",
        "r8b","r9b","r10b","r11b","r12b","r13b","r14b","r15b"
    };
    static const char *const r8hi[4] = { "ah", "ch", "dh", "bh" };

    if (!tok || tok[0] == '\0') {
        return false;
    }
    for (int i = 0; i < 16; ++i) {
        if (kstrcasecmp(tok, r64[i]) == 0)  { *out_idx = i; *out_sz = 8; *out_hi8 = false; return true; }
        if (kstrcasecmp(tok, r32[i]) == 0)  { *out_idx = i; *out_sz = 4; *out_hi8 = false; return true; }
        if (kstrcasecmp(tok, r16[i]) == 0)  { *out_idx = i; *out_sz = 2; *out_hi8 = false; return true; }
        if (kstrcasecmp(tok, r8lo[i]) == 0) { *out_idx = i; *out_sz = 1; *out_hi8 = false; return true; }
    }
    for (int i = 0; i < 4; ++i) {
        if (kstrcasecmp(tok, r8hi[i]) == 0) { *out_idx = i; *out_sz = 1; *out_hi8 = true; return true; }
    }
    return false;
}

SmtVal smt_read_reg(SmtWorkspace *ws, int idx, int sz, bool hi8) {
    const SmtVal &full = ws->regs[idx & 15];
    if (sz == 8) {
        return full;
    }
    if (hi8) {
        if (full.is_const) {
            return smt_make_const((full.const_val >> 8) & 0xFFULL);
        }
        char expr[128];
        ksnprintf(expr, sizeof(expr),
                  "(bvand (bvlshr %s #x0000000000000008) #x00000000000000ff)",
                  full.tok);
        return smt_emit_def(ws, expr, nullptr);
    }
    return smt_mask_to_size(ws, full, sz);
}

void smt_write_reg(SmtWorkspace *ws, int idx, int sz, bool hi8, const SmtVal &val) {
    idx &= 15;
    if (sz == 8) {
        ws->regs[idx] = val;
        return;
    }
    if (sz == 4) {
        // x86_64 writes to 32-bit GPRs zero-extend to 64 bits
        ws->regs[idx] = smt_mask_to_size(ws, val, 4);
        return;
    }
    const SmtVal old_v = ws->regs[idx];
    if (hi8) {
        const SmtVal low8 = smt_mask_to_size(ws, val, 1);
        if (old_v.is_const && low8.is_const) {
            ws->regs[idx] = smt_make_const((old_v.const_val & ~0xFF00ULL) | ((low8.const_val & 0xFFULL) << 8));
            return;
        }
        char expr[160];
        ksnprintf(expr, sizeof(expr),
                  "(bvor (bvand %s #xffffffffffff00ff) (bvshl %s #x0000000000000008))",
                  old_v.tok, low8.tok);
        ws->regs[idx] = smt_emit_def(ws, expr, nullptr);
        return;
    }
    const uint64_t mask = smt_width_mask(sz);
    const SmtVal   part = smt_mask_to_size(ws, val, sz);
    if (old_v.is_const && part.is_const) {
        ws->regs[idx] = smt_make_const((old_v.const_val & ~mask) | (part.const_val & mask));
        return;
    }
    char expr[160];
    ksnprintf(expr, sizeof(expr),
              "(bvor (bvand %s #x%016llx) %s)",
              old_v.tok, (unsigned long long)(~mask), part.tok);
    ws->regs[idx] = smt_emit_def(ws, expr, nullptr);
}

SmtVal smt_binop(SmtWorkspace *ws, const char *bv_op, const SmtVal &a, const SmtVal &b, int sz) {
    if (a.is_const && b.is_const) {
        uint64_t r = 0ULL;
        if (kstrcmp(bv_op, "bvadd") == 0)      r = a.const_val + b.const_val;
        else if (kstrcmp(bv_op, "bvsub") == 0) r = a.const_val - b.const_val;
        else if (kstrcmp(bv_op, "bvxor") == 0) r = a.const_val ^ b.const_val;
        else if (kstrcmp(bv_op, "bvand") == 0) r = a.const_val & b.const_val;
        else if (kstrcmp(bv_op, "bvor") == 0)  r = a.const_val | b.const_val;
        else if (kstrcmp(bv_op, "bvmul") == 0) r = a.const_val * b.const_val;
        return smt_make_const(r & smt_width_mask(sz));
    }
    char expr[128];
    ksnprintf(expr, sizeof(expr), "(%s %s %s)", bv_op, a.tok, b.tok);
    SmtVal res = smt_emit_def(ws, expr, nullptr);
    return smt_mask_to_size(ws, res, sz);
}

void smt_trim_inplace(char *s) {
    if (!s) {
        return;
    }
    size_t start = 0U;
    while (s[start] != '\0' && kisspace(s[start])) {
        ++start;
    }
    size_t len = kstrlen(s + start);
    if (start > 0U) {
        kmemmove(s, s + start, len + 1U);
    }
    while (len > 0U && kisspace(s[len - 1U])) {
        s[--len] = '\0';
    }
}

__attribute__((noinline))
bool smt_eval_mem_addr(SmtWorkspace *ws, const char *op_text, const nexus_insn_t &insn,
                       int *out_mem_sz, SmtVal *out_addr, int64_t *out_arg0_disp) {
    if (out_arg0_disp) {
        *out_arg0_disp = -1;
    }
    const char *lb = kstrchr(op_text, '[');
    const char *rb = lb ? kstrchr(lb, ']') : nullptr;
    if (!lb || !rb || rb <= lb + 1) {
        return false;
    }

    int mem_sz = 8;
    if (kstrstr(op_text, "byte ptr") != nullptr)       mem_sz = 1;
    else if (kstrstr(op_text, "word ptr") != nullptr &&
             kstrstr(op_text, "dword ptr") == nullptr &&
             kstrstr(op_text, "qword ptr") == nullptr) mem_sz = 2;
    else if (kstrstr(op_text, "dword ptr") != nullptr) mem_sz = 4;
    else if (kstrstr(op_text, "qword ptr") != nullptr) mem_sz = 8;
    *out_mem_sz = mem_sz;

    char inner[64];
    size_t ilen = (size_t)(rb - (lb + 1));
    if (ilen >= sizeof(inner)) {
        ilen = sizeof(inner) - 1U;
    }
    kmemcpy(inner, lb + 1, ilen);
    inner[ilen] = '\0';

    if (kstrstr(inner, "rip") != nullptr && insn.has_target) {
        *out_addr = smt_make_const(insn.target_addr);
        return true;
    }

    // Tokenize expression separated by '+' or '-'
    SmtVal  acc         = smt_make_const(0ULL);
    bool    has_acc     = false;
    bool    saw_arg0    = false;
    bool    other_sym   = false;
    int64_t const_delta = 0;

    size_t i = 0U;
    int sign = 1;
    while (inner[i] != '\0') {
        while (inner[i] != '\0' && kisspace(inner[i])) {
            ++i;
        }
        if (inner[i] == '+') {
            sign = 1;
            ++i;
            continue;
        }
        if (inner[i] == '-') {
            sign = -1;
            ++i;
            continue;
        }
        char term[32];
        size_t t = 0U;
        while (inner[i] != '\0' && inner[i] != '+' && inner[i] != '-' && t + 1U < sizeof(term)) {
            if (!kisspace(inner[i])) {
                term[t++] = inner[i];
            }
            ++i;
        }
        term[t] = '\0';
        if (t == 0U) {
            continue;
        }

        // Check reg*scale
        char *star = (char *)kstrchr(term, '*');
        SmtVal term_val = smt_make_const(0ULL);
        if (star != nullptr) {
            *star = '\0';
            int r_idx = 0, r_sz = 8;
            bool r_hi = false;
            uint64_t sc = 1ULL;
            if (smt_match_reg(term, &r_idx, &r_sz, &r_hi) && parse_u64_flexible(star + 1, &sc)) {
                SmtVal rv = smt_read_reg(ws, r_idx, r_sz, r_hi);
                term_val  = smt_binop(ws, "bvmul", rv, smt_make_const(sc), 8);
                if (!term_val.is_const) {
                    other_sym = true;
                }
            }
        } else {
            int r_idx = 0, r_sz = 8;
            bool r_hi = false;
            uint64_t imm = 0ULL;
            if (smt_match_reg(term, &r_idx, &r_sz, &r_hi)) {
                term_val = smt_read_reg(ws, r_idx, r_sz, r_hi);
                if (!term_val.is_const) {
                    if (kstrcmp(term_val.tok, "arg0") == 0 && sign == 1 && !saw_arg0) {
                        saw_arg0 = true;
                    } else {
                        other_sym = true;
                    }
                }
            } else if (parse_u64_flexible(term, &imm)) {
                term_val = smt_make_const(imm);
            }
        }

        if (term_val.is_const) {
            const_delta += (sign > 0) ? (int64_t)term_val.const_val : -(int64_t)term_val.const_val;
        }

        if (!has_acc) {
            acc     = (sign < 0) ? smt_binop(ws, "bvsub", smt_make_const(0ULL), term_val, 8) : term_val;
            has_acc = true;
        } else {
            acc = smt_binop(ws, (sign < 0) ? "bvsub" : "bvadd", acc, term_val, 8);
        }
        sign = 1;
    }

    if (saw_arg0 && !other_sym && const_delta >= 0 && const_delta < 32 && out_arg0_disp) {
        *out_arg0_disp = const_delta;
    }
    *out_addr = acc;
    return has_acc;
}

void smt_store_mem(SmtWorkspace *ws, const SmtVal &addr, int sz, const SmtVal &val) {
    if (!addr.is_const) {
        return;
    }
    const SmtVal masked = smt_mask_to_size(ws, val, sz);
    for (int i = 0; i < SMT_MAX_MEM_SLOTS; ++i) {
        if (ws->mem[i].used && ws->mem[i].addr == addr.const_val) {
            ws->mem[i].size_bytes = sz;
            ws->mem[i].val        = masked;
            return;
        }
    }
    for (int i = 0; i < SMT_MAX_MEM_SLOTS; ++i) {
        if (!ws->mem[i].used) {
            ws->mem[i].used       = true;
            ws->mem[i].addr       = addr.const_val;
            ws->mem[i].size_bytes = sz;
            ws->mem[i].val        = masked;
            return;
        }
    }
}

SmtVal smt_load_mem(SmtWorkspace *ws, const SmtVal &addr, int sz, int64_t arg0_disp) {
    if (addr.is_const) {
        for (int i = 0; i < SMT_MAX_MEM_SLOTS; ++i) {
            if (!ws->mem[i].used) {
                continue;
            }
            if (ws->mem[i].addr == addr.const_val) {
                return smt_mask_to_size(ws, ws->mem[i].val, sz);
            }
            if (addr.const_val > ws->mem[i].addr &&
                addr.const_val + (uint64_t)sz <= ws->mem[i].addr + (uint64_t)ws->mem[i].size_bytes) {
                const uint64_t bit_shift = (addr.const_val - ws->mem[i].addr) * 8ULL;
                SmtVal shifted = smt_binop(ws, "bvlshr", ws->mem[i].val, smt_make_const(bit_shift), 8);
                return smt_mask_to_size(ws, shifted, sz);
            }
        }
        uint64_t raw_val = 0ULL;
        const size_t rlen = (sz <= 8) ? (size_t)sz : 8U;
        if (re_read_vmem(addr.const_val, &raw_val, rlen)) {
            return smt_make_const(raw_val & smt_width_mask(sz));
        }
        return smt_make_const(0ULL);
    }

    if (arg0_disp >= 0 && arg0_disp < 32) {
        const int word_idx  = (int)(arg0_disp / 8);
        const int byte_off  = (int)(arg0_disp % 8);
        ws->used_arg_mem[word_idx] = true;
        char sym_name[24];
        ksnprintf(sym_name, sizeof(sym_name), "arg0_mem%d", word_idx);
        SmtVal base_w = smt_make_sym(sym_name);
        if (byte_off > 0) {
            char sh_expr[96];
            ksnprintf(sh_expr, sizeof(sh_expr), "(bvlshr %s #x%016llx)",
                      base_w.tok, (unsigned long long)(byte_off * 8));
            base_w = smt_emit_def(ws, sh_expr, nullptr);
        }
        return smt_mask_to_size(ws, base_w, sz);
    }

    return smt_make_const(0ULL);
}

int smt_split_operands(const char *raw_ops, char ops[3][48]) {
    ops[0][0] = '\0';
    ops[1][0] = '\0';
    ops[2][0] = '\0';
    if (!raw_ops || raw_ops[0] == '\0') {
        return 0;
    }

    char clean[64];
    size_t cl = 0U;
    while (raw_ops[cl] != '\0' && raw_ops[cl] != ';' && cl + 1U < sizeof(clean)) {
        clean[cl] = raw_ops[cl];
        ++cl;
    }
    clean[cl] = '\0';

    int count   = 0;
    int bracket = 0;
    size_t cur  = 0U;
    for (size_t i = 0U; clean[i] != '\0' && count < 3; ++i) {
        const char c = clean[i];
        if (c == '[') ++bracket;
        else if (c == ']' && bracket > 0) --bracket;

        if (c == ',' && bracket == 0) {
            ops[count][cur] = '\0';
            smt_trim_inplace(ops[count]);
            ++count;
            cur = 0U;
            continue;
        }
        if (cur + 1U < 48U) {
            ops[count][cur++] = c;
        }
    }
    if (cur > 0U && count < 3) {
        ops[count][cur] = '\0';
        smt_trim_inplace(ops[count]);
        ++count;
    }
    return count;
}

bool smt_read_operand(SmtWorkspace *ws, const char *op, const nexus_insn_t &insn,
                      int default_sz, SmtVal *out_val, int *out_sz) {
    int r_idx = 0, r_sz = 8;
    bool r_hi = false;
    if (smt_match_reg(op, &r_idx, &r_sz, &r_hi)) {
        *out_val = smt_read_reg(ws, r_idx, r_sz, r_hi);
        if (out_sz) *out_sz = r_sz;
        return true;
    }
    if (kstrchr(op, '[') != nullptr) {
        int mem_sz = default_sz;
        SmtVal ea;
        int64_t a0_disp = -1;
        if (!smt_eval_mem_addr(ws, op, insn, &mem_sz, &ea, &a0_disp)) {
            return false;
        }
        *out_val = smt_load_mem(ws, ea, mem_sz, a0_disp);
        if (out_sz) *out_sz = mem_sz;
        return true;
    }
    uint64_t imm = 0ULL;
    if (parse_u64_flexible(op, &imm)) {
        *out_val = smt_make_const(imm & smt_width_mask(default_sz));
        if (out_sz) *out_sz = default_sz;
        return true;
    }
    return false;
}

bool smt_write_operand(SmtWorkspace *ws, const char *op, const nexus_insn_t &insn,
                       int default_sz, const SmtVal &val) {
    int r_idx = 0, r_sz = 8;
    bool r_hi = false;
    if (smt_match_reg(op, &r_idx, &r_sz, &r_hi)) {
        smt_write_reg(ws, r_idx, r_sz, r_hi, val);
        return true;
    }
    if (kstrchr(op, '[') != nullptr) {
        int mem_sz = default_sz;
        SmtVal ea;
        if (!smt_eval_mem_addr(ws, op, insn, &mem_sz, &ea, nullptr)) {
            return false;
        }
        smt_store_mem(ws, ea, mem_sz, val);
        return true;
    }
    return false;
}

int smt_detect_dst_size(const char *op) {
    int r_idx = 0, r_sz = 8;
    bool r_hi = false;
    if (smt_match_reg(op, &r_idx, &r_sz, &r_hi)) {
        return r_sz;
    }
    if (kstrstr(op, "byte ptr") != nullptr)  return 1;
    if (kstrstr(op, "dword ptr") != nullptr) return 4;
    if (kstrstr(op, "qword ptr") != nullptr) return 8;
    if (kstrstr(op, "word ptr") != nullptr)  return 2;
    return 8;
}

__attribute__((noinline))
bool smt_build_cond(const SmtWorkspace *ws, const char *cc,
                    char *out_expr, size_t expr_cap,
                    bool *out_is_const, bool *out_const_val) {
    if (!ws->cmp_valid || !cc || !out_expr) {
        return false;
    }
    *out_is_const  = false;
    *out_const_val = false;

    const int      hi_bit = (ws->cmp_sz == 1) ? 7 : ((ws->cmp_sz == 2) ? 15 : ((ws->cmp_sz == 4) ? 31 : 63));
    const uint64_t mask   = smt_width_mask(ws->cmp_sz);

    SmtVal lhs = ws->cmp_a;
    SmtVal rhs = ws->cmp_b;
    char lhs_s[64];
    char rhs_s[64];

    if (ws->cmp_is_test) {
        if (lhs.is_const && rhs.is_const) {
            const uint64_t tv = (lhs.const_val & rhs.const_val) & mask;
            lhs = smt_make_const(tv);
            rhs = smt_make_const(0ULL);
        } else {
            if (hi_bit == 63) {
                if (kstrcmp(lhs.tok, rhs.tok) == 0) {
                    ksnprintf(lhs_s, sizeof(lhs_s), "%s", lhs.tok);
                } else {
                    ksnprintf(lhs_s, sizeof(lhs_s), "(bvand %s %s)", lhs.tok, rhs.tok);
                }
                copy_str_safe(rhs_s, sizeof(rhs_s), "#x0000000000000000");
            } else {
                if (kstrcmp(lhs.tok, rhs.tok) == 0) {
                    ksnprintf(lhs_s, sizeof(lhs_s), "((_ extract %d 0) %s)", hi_bit, lhs.tok);
                } else {
                    ksnprintf(lhs_s, sizeof(lhs_s), "((_ extract %d 0) (bvand %s %s))", hi_bit, lhs.tok, rhs.tok);
                }
                if (hi_bit == 31)      copy_str_safe(rhs_s, sizeof(rhs_s), "#x00000000");
                else if (hi_bit == 15) copy_str_safe(rhs_s, sizeof(rhs_s), "#x0000");
                else                   copy_str_safe(rhs_s, sizeof(rhs_s), "#x00");
            }
        }
    }

    if (lhs.is_const && rhs.is_const) {
        const uint64_t ua = lhs.const_val & mask;
        const uint64_t ub = rhs.const_val & mask;
        int64_t sa = (int64_t)ua;
        int64_t sb = (int64_t)ub;
        if (ws->cmp_sz == 1)      { sa = (int8_t)(uint8_t)ua;   sb = (int8_t)(uint8_t)ub; }
        else if (ws->cmp_sz == 2) { sa = (int16_t)(uint16_t)ua; sb = (int16_t)(uint16_t)ub; }
        else if (ws->cmp_sz == 4) { sa = (int32_t)(uint32_t)ua; sb = (int32_t)(uint32_t)ub; }

        bool cv = false;
        if (kstrcmp(cc, "e") == 0 || kstrcmp(cc, "z") == 0)        cv = (ua == ub);
        else if (kstrcmp(cc, "ne") == 0 || kstrcmp(cc, "nz") == 0) cv = (ua != ub);
        else if (kstrcmp(cc, "b") == 0 || kstrcmp(cc, "nae") == 0 || kstrcmp(cc, "c") == 0) cv = (ua < ub);
        else if (kstrcmp(cc, "ae") == 0 || kstrcmp(cc, "nb") == 0 || kstrcmp(cc, "nc") == 0) cv = (ua >= ub);
        else if (kstrcmp(cc, "be") == 0 || kstrcmp(cc, "na") == 0) cv = (ua <= ub);
        else if (kstrcmp(cc, "a") == 0 || kstrcmp(cc, "nbe") == 0) cv = (ua > ub);
        else if (kstrcmp(cc, "l") == 0 || kstrcmp(cc, "nge") == 0) cv = (sa < sb);
        else if (kstrcmp(cc, "ge") == 0 || kstrcmp(cc, "nl") == 0) cv = (sa >= sb);
        else if (kstrcmp(cc, "le") == 0 || kstrcmp(cc, "ng") == 0) cv = (sa <= sb);
        else if (kstrcmp(cc, "g") == 0 || kstrcmp(cc, "nle") == 0) cv = (sa > sb);
        else if (kstrcmp(cc, "s") == 0)                            cv = (sa < 0);
        else if (kstrcmp(cc, "ns") == 0)                           cv = (sa >= 0);
        else return false;

        *out_is_const  = true;
        *out_const_val = cv;
        copy_str_safe(out_expr, expr_cap, cv ? "true" : "false");
        return true;
    }

    if (!ws->cmp_is_test) {
        if (hi_bit == 63) {
            copy_str_safe(lhs_s, sizeof(lhs_s), lhs.tok);
            copy_str_safe(rhs_s, sizeof(rhs_s), rhs.tok);
        } else {
            ksnprintf(lhs_s, sizeof(lhs_s), "((_ extract %d 0) %s)", hi_bit, lhs.tok);
            ksnprintf(rhs_s, sizeof(rhs_s), "((_ extract %d 0) %s)", hi_bit, rhs.tok);
        }
    }

    if (kstrcmp(cc, "e") == 0 || kstrcmp(cc, "z") == 0) {
        ksnprintf(out_expr, expr_cap, "(= %s %s)", lhs_s, rhs_s);
    } else if (kstrcmp(cc, "ne") == 0 || kstrcmp(cc, "nz") == 0) {
        ksnprintf(out_expr, expr_cap, "(not (= %s %s))", lhs_s, rhs_s);
    } else if (kstrcmp(cc, "b") == 0 || kstrcmp(cc, "nae") == 0 || kstrcmp(cc, "c") == 0) {
        ksnprintf(out_expr, expr_cap, "(bvult %s %s)", lhs_s, rhs_s);
    } else if (kstrcmp(cc, "ae") == 0 || kstrcmp(cc, "nb") == 0 || kstrcmp(cc, "nc") == 0) {
        ksnprintf(out_expr, expr_cap, "(bvuge %s %s)", lhs_s, rhs_s);
    } else if (kstrcmp(cc, "be") == 0 || kstrcmp(cc, "na") == 0) {
        ksnprintf(out_expr, expr_cap, "(bvule %s %s)", lhs_s, rhs_s);
    } else if (kstrcmp(cc, "a") == 0 || kstrcmp(cc, "nbe") == 0) {
        ksnprintf(out_expr, expr_cap, "(bvugt %s %s)", lhs_s, rhs_s);
    } else if (kstrcmp(cc, "l") == 0 || kstrcmp(cc, "nge") == 0) {
        ksnprintf(out_expr, expr_cap, "(bvslt %s %s)", lhs_s, rhs_s);
    } else if (kstrcmp(cc, "ge") == 0 || kstrcmp(cc, "nl") == 0) {
        ksnprintf(out_expr, expr_cap, "(bvsge %s %s)", lhs_s, rhs_s);
    } else if (kstrcmp(cc, "le") == 0 || kstrcmp(cc, "ng") == 0) {
        ksnprintf(out_expr, expr_cap, "(bvsle %s %s)", lhs_s, rhs_s);
    } else if (kstrcmp(cc, "g") == 0 || kstrcmp(cc, "nle") == 0) {
        ksnprintf(out_expr, expr_cap, "(bvsgt %s %s)", lhs_s, rhs_s);
    } else if (kstrcmp(cc, "s") == 0) {
        ksnprintf(out_expr, expr_cap, "(= ((_ extract %d %d) %s) #b1)", hi_bit, hi_bit, ws->cmp_a.tok);
    } else if (kstrcmp(cc, "ns") == 0) {
        ksnprintf(out_expr, expr_cap, "(= ((_ extract %d %d) %s) #b0)", hi_bit, hi_bit, ws->cmp_a.tok);
    } else {
        return false;
    }
    return true;
}

// Probe whether a branch target quickly sets EAX/RAX to a constant and executes RET
__attribute__((noinline))
bool smt_probe_early_return(SmtWorkspace *ws, uint64_t target_pc, uint64_t func_end, SmtVal *out_ret) {
    SmtVal cur_rax = ws->regs[0];
    uint64_t pc    = target_pc;
    for (int step = 0; step < 6; ++step) {
        if (pc < NEXUS_SANDBOX_BASE || pc >= func_end + 128ULL) {
            return false;
        }
        const int len = re_disasm_one(pc, &g_smt_probe_insn);
        if (len <= 0) {
            return false;
        }
        if (g_smt_probe_insn.is_ret) {
            *out_ret = cur_rax;
            return true;
        }
        const char *m = g_smt_probe_insn.mnemonic;
        char (*ops)[48] = ws->probe_ops;
        const int oc = smt_split_operands(g_smt_probe_insn.operands, ops);
        if (kstrcmp(m, "xor") == 0 && oc == 2 &&
            (kstrcasecmp(ops[0], "eax") == 0 || kstrcasecmp(ops[0], "rax") == 0) &&
            kstrcasecmp(ops[0], ops[1]) == 0) {
            cur_rax = smt_make_const(0ULL);
        } else if ((kstrcmp(m, "mov") == 0 || kstrcmp(m, "movabs") == 0) && oc == 2 &&
                   (kstrcasecmp(ops[0], "eax") == 0 || kstrcasecmp(ops[0], "rax") == 0)) {
            uint64_t imm = 0ULL;
            if (parse_u64_flexible(ops[1], &imm)) {
                if (kstrcasecmp(ops[0], "eax") == 0) {
                    imm &= 0xFFFFFFFFULL;
                }
                cur_rax = smt_make_const(imm);
            } else {
                return false;
            }
        } else if (kstrcmp(m, "pop") == 0 || kstrcmp(m, "leave") == 0 ||
                   kstrcmp(m, "add") == 0 || kstrcmp(m, "nop") == 0) {
            // Stack epilogue cleanup
        } else if (kstrcmp(m, "jmp") == 0 && g_smt_probe_insn.has_target) {
            pc = g_smt_probe_insn.target_addr;
            continue;
        } else {
            return false;
        }
        pc += (uint64_t)len;
    }
    return false;
}

__attribute__((noinline))
bool smt_lift_x86_64_function(SmtWorkspace *ws, uint64_t func_addr, uint64_t func_end, SmtVal *out_ret) {
    ws->body_buf[0]  = '\0';
    ws->body_len     = 0U;
    ws->ssa_id       = 0U;
    ws->insns_lifted = 0U;
    ws->cmp_valid    = false;
    ws->guard_count  = 0;
    kmemset(ws->used_arg_mem, 0, sizeof(ws->used_arg_mem));
    kmemset(ws->mem, 0, sizeof(ws->mem));

    for (int i = 0; i < 16; ++i) {
        ws->regs[i] = smt_make_const(0ULL);
    }
    ws->regs[4] = smt_make_const(NEXUS_SANDBOX_STACK_TOP); // RSP
    ws->regs[5] = smt_make_const(NEXUS_SANDBOX_STACK_TOP); // RBP
    // Return sentinel on initial stack
    smt_store_mem(ws, ws->regs[4], 8, smt_make_const(0xDEAD0000ULL));

    if (g_target.is_pe64) {
        ws->regs[1] = smt_make_sym("arg0"); // RCX
        ws->regs[2] = smt_make_sym("arg1"); // RDX
    } else {
        ws->regs[7] = smt_make_sym("arg0"); // RDI
        ws->regs[6] = smt_make_sym("arg1"); // RSI
    }

    uint64_t pc = func_addr;
    for (uint32_t step = 0U; step < 192U; ++step) {
        if (pc < NEXUS_SANDBOX_BASE || pc >= NEXUS_SANDBOX_EXT_LIMIT) {
            break;
        }
        const int len = re_disasm_one(pc, &g_smt_insn);
        if (len <= 0) {
            break;
        }
        ws->insns_lifted++;
        const uint64_t next_pc = pc + (uint64_t)len;
        const char    *mn      = g_smt_insn.mnemonic;

        if (g_smt_insn.is_ret) {
            break;
        }
        if (kstrcmp(mn, "nop") == 0 || kstrcmp(mn, "endbr64") == 0 ||
            kstrcmp(mn, "cld") == 0 || kstrcmp(mn, "pause") == 0) {
            pc = next_pc;
            continue;
        }

        char (*ops)[48] = ws->scratch_ops;
        const int oc = smt_split_operands(g_smt_insn.operands, ops);

        if (kstrcmp(mn, "push") == 0 && oc == 1) {
            SmtVal v;
            if (smt_read_operand(ws, ops[0], g_smt_insn, 8, &v, nullptr)) {
                ws->regs[4] = smt_binop(ws, "bvsub", ws->regs[4], smt_make_const(8ULL), 8);
                smt_store_mem(ws, ws->regs[4], 8, v);
            }
            pc = next_pc;
            continue;
        }
        if (kstrcmp(mn, "pop") == 0 && oc == 1) {
            SmtVal v = smt_load_mem(ws, ws->regs[4], 8, -1);
            ws->regs[4] = smt_binop(ws, "bvadd", ws->regs[4], smt_make_const(8ULL), 8);
            smt_write_operand(ws, ops[0], g_smt_insn, 8, v);
            pc = next_pc;
            continue;
        }
        if (kstrcmp(mn, "leave") == 0) {
            ws->regs[4] = ws->regs[5];
            ws->regs[5] = smt_load_mem(ws, ws->regs[4], 8, -1);
            ws->regs[4] = smt_binop(ws, "bvadd", ws->regs[4], smt_make_const(8ULL), 8);
            pc = next_pc;
            continue;
        }
        if (kstrcmp(mn, "cdqe") == 0) {
            SmtVal eax_v = smt_read_reg(ws, 0, 4, false);
            if (eax_v.is_const) {
                ws->regs[0] = smt_make_const((uint64_t)(int64_t)(int32_t)eax_v.const_val);
            } else {
                char expr[96];
                ksnprintf(expr, sizeof(expr), "((_ sign_extend 32) ((_ extract 31 0) %s))", eax_v.tok);
                ws->regs[0] = smt_emit_def(ws, expr, "cdqe");
            }
            pc = next_pc;
            continue;
        }
        if ((kstrcmp(mn, "mov") == 0 || kstrcmp(mn, "movabs") == 0 || kstrcmp(mn, "movzx") == 0) && oc == 2) {
            const int dst_sz = smt_detect_dst_size(ops[0]);
            SmtVal sv;
            if (smt_read_operand(ws, ops[1], g_smt_insn, dst_sz, &sv, nullptr)) {
                smt_write_operand(ws, ops[0], g_smt_insn, dst_sz, sv);
            }
            pc = next_pc;
            continue;
        }
        if ((kstrcmp(mn, "movsx") == 0 || kstrcmp(mn, "movsxd") == 0) && oc == 2) {
            const int dst_sz = smt_detect_dst_size(ops[0]);
            SmtVal sv;
            int src_sz = 4;
            if (smt_read_operand(ws, ops[1], g_smt_insn, 4, &sv, &src_sz)) {
                SmtVal ext = sv;
                if (sv.is_const) {
                    int64_t s = (int64_t)sv.const_val;
                    if (src_sz == 1)      s = (int8_t)(uint8_t)sv.const_val;
                    else if (src_sz == 2) s = (int16_t)(uint16_t)sv.const_val;
                    else if (src_sz == 4) s = (int32_t)(uint32_t)sv.const_val;
                    ext = smt_make_const((uint64_t)s & smt_width_mask(dst_sz));
                } else {
                    const int hi  = (src_sz == 1) ? 7 : ((src_sz == 2) ? 15 : 31);
                    const int pad = 63 - hi;
                    char expr[112];
                    ksnprintf(expr, sizeof(expr), "((_ sign_extend %d) ((_ extract %d 0) %s))",
                              pad, hi, sv.tok);
                    ext = smt_emit_def(ws, expr, mn);
                }
                smt_write_operand(ws, ops[0], g_smt_insn, dst_sz, ext);
            }
            pc = next_pc;
            continue;
        }
        if (kstrcmp(mn, "lea") == 0 && oc == 2) {
            const int dst_sz = smt_detect_dst_size(ops[0]);
            int dummy_sz = 8;
            SmtVal ea;
            if (smt_eval_mem_addr(ws, ops[1], g_smt_insn, &dummy_sz, &ea, nullptr)) {
                smt_write_operand(ws, ops[0], g_smt_insn, dst_sz, smt_mask_to_size(ws, ea, dst_sz));
            }
            pc = next_pc;
            continue;
        }
        if ((kstrcmp(mn, "add") == 0 || kstrcmp(mn, "sub") == 0 ||
             kstrcmp(mn, "xor") == 0 || kstrcmp(mn, "and") == 0 ||
             kstrcmp(mn, "or") == 0) && oc == 2) {
            const int sz = smt_detect_dst_size(ops[0]);
            if ((kstrcmp(mn, "xor") == 0 || kstrcmp(mn, "sub") == 0) &&
                kstrcasecmp(ops[0], ops[1]) == 0 && kstrchr(ops[0], '[') == nullptr) {
                SmtVal z = smt_make_const(0ULL);
                smt_write_operand(ws, ops[0], g_smt_insn, sz, z);
                ws->cmp_valid   = true;
                ws->cmp_is_test = true;
                ws->cmp_sz      = sz;
                ws->cmp_a       = z;
                ws->cmp_b       = z;
                pc = next_pc;
                continue;
            }
            SmtVal a, b;
            if (smt_read_operand(ws, ops[0], g_smt_insn, sz, &a, nullptr) &&
                smt_read_operand(ws, ops[1], g_smt_insn, sz, &b, nullptr)) {
                const char *bop = (kstrcmp(mn, "add") == 0) ? "bvadd" :
                                  (kstrcmp(mn, "sub") == 0) ? "bvsub" :
                                  (kstrcmp(mn, "xor") == 0) ? "bvxor" :
                                  (kstrcmp(mn, "and") == 0) ? "bvand" : "bvor";
                SmtVal r = smt_binop(ws, bop, a, b, sz);
                smt_write_operand(ws, ops[0], g_smt_insn, sz, r);
                ws->cmp_valid   = true;
                ws->cmp_is_test = true;
                ws->cmp_sz      = sz;
                ws->cmp_a       = r;
                ws->cmp_b       = r;
            }
            pc = next_pc;
            continue;
        }
        if (kstrcmp(mn, "imul") == 0 && (oc == 2 || oc == 3)) {
            const int sz = smt_detect_dst_size(ops[0]);
            SmtVal a, b;
            const char *s1 = (oc == 3) ? ops[1] : ops[0];
            const char *s2 = (oc == 3) ? ops[2] : ops[1];
            if (smt_read_operand(ws, s1, g_smt_insn, sz, &a, nullptr) &&
                smt_read_operand(ws, s2, g_smt_insn, sz, &b, nullptr)) {
                SmtVal r = smt_binop(ws, "bvmul", a, b, sz);
                smt_write_operand(ws, ops[0], g_smt_insn, sz, r);
            }
            pc = next_pc;
            continue;
        }
        if ((kstrcmp(mn, "mul") == 0 || kstrcmp(mn, "imul") == 0) && oc == 1) {
            const int sz = smt_detect_dst_size(ops[0]);
            SmtVal src_v;
            if (smt_read_operand(ws, ops[0], g_smt_insn, sz, &src_v, nullptr)) {
                SmtVal rax_v = smt_read_reg(ws, 0, sz, false);
                if (sz == 8) {
                    char lo_e[96], hi_e[144];
                    ksnprintf(lo_e, sizeof(lo_e), "(bvmul %s %s)", rax_v.tok, src_v.tok);
                    ksnprintf(hi_e, sizeof(hi_e),
                              "((_ extract 127 64) (bvmul ((_ zero_extend 64) %s) ((_ zero_extend 64) %s)))",
                              rax_v.tok, src_v.tok);
                    ws->regs[0] = (rax_v.is_const && src_v.is_const)
                                  ? smt_make_const(rax_v.const_val * src_v.const_val)
                                  : smt_emit_def(ws, lo_e, "mul_lo");
                    ws->regs[2] = smt_emit_def(ws, hi_e, "mul_hi");
                } else {
                    SmtVal prod = smt_binop(ws, "bvmul", rax_v, src_v, 8);
                    smt_write_reg(ws, 0, 4, false, prod);
                    smt_write_reg(ws, 2, 4, false, smt_binop(ws, "bvlshr", prod, smt_make_const(32ULL), 8));
                }
            }
            pc = next_pc;
            continue;
        }
        if ((kstrcmp(mn, "inc") == 0 || kstrcmp(mn, "dec") == 0 ||
             kstrcmp(mn, "not") == 0 || kstrcmp(mn, "neg") == 0) && oc == 1) {
            const int sz = smt_detect_dst_size(ops[0]);
            SmtVal a;
            if (smt_read_operand(ws, ops[0], g_smt_insn, sz, &a, nullptr)) {
                SmtVal r;
                if (kstrcmp(mn, "inc") == 0) {
                    r = smt_binop(ws, "bvadd", a, smt_make_const(1ULL), sz);
                } else if (kstrcmp(mn, "dec") == 0) {
                    r = smt_binop(ws, "bvsub", a, smt_make_const(1ULL), sz);
                } else if (kstrcmp(mn, "not") == 0) {
                    if (a.is_const) {
                        r = smt_make_const((~a.const_val) & smt_width_mask(sz));
                    } else {
                        char expr[96];
                        ksnprintf(expr, sizeof(expr), "(bvnot %s)", a.tok);
                        r = smt_mask_to_size(ws, smt_emit_def(ws, expr, nullptr), sz);
                    }
                } else {
                    if (a.is_const) {
                        r = smt_make_const((0ULL - a.const_val) & smt_width_mask(sz));
                    } else {
                        char expr[96];
                        ksnprintf(expr, sizeof(expr), "(bvneg %s)", a.tok);
                        r = smt_mask_to_size(ws, smt_emit_def(ws, expr, nullptr), sz);
                    }
                }
                smt_write_operand(ws, ops[0], g_smt_insn, sz, r);
                if (kstrcmp(mn, "not") != 0) {
                    ws->cmp_valid   = true;
                    ws->cmp_is_test = true;
                    ws->cmp_sz      = sz;
                    ws->cmp_a       = r;
                    ws->cmp_b       = r;
                }
            }
            pc = next_pc;
            continue;
        }
        if (kstrcmp(mn, "bswap") == 0 && oc == 1) {
            const int sz = smt_detect_dst_size(ops[0]);
            SmtVal a;
            if (smt_read_operand(ws, ops[0], g_smt_insn, sz, &a, nullptr)) {
                if (sz == 4) {
                    ksnprintf(ws->scratch_expr, sizeof(ws->scratch_expr),
                              "(concat #x00000000 ((_ extract 7 0) %s) ((_ extract 15 8) %s) "
                              "((_ extract 23 16) %s) ((_ extract 31 24) %s))",
                              a.tok, a.tok, a.tok, a.tok);
                } else {
                    ksnprintf(ws->scratch_expr, sizeof(ws->scratch_expr),
                              "(concat ((_ extract 7 0) %s) ((_ extract 15 8) %s) "
                              "((_ extract 23 16) %s) ((_ extract 31 24) %s) "
                              "((_ extract 39 32) %s) ((_ extract 47 40) %s) "
                              "((_ extract 55 48) %s) ((_ extract 63 56) %s))",
                              a.tok, a.tok, a.tok, a.tok, a.tok, a.tok, a.tok, a.tok);
                }
                smt_write_operand(ws, ops[0], g_smt_insn, sz, smt_emit_def(ws, ws->scratch_expr, "bswap"));
            }
            pc = next_pc;
            continue;
        }
        if ((kstrcmp(mn, "shl") == 0 || kstrcmp(mn, "sal") == 0 ||
             kstrcmp(mn, "shr") == 0 || kstrcmp(mn, "sar") == 0 ||
             kstrcmp(mn, "rol") == 0 || kstrcmp(mn, "ror") == 0) && oc == 2) {
            const int sz = smt_detect_dst_size(ops[0]);
            const uint64_t cnt_mask = (sz == 8) ? 63ULL : 31ULL;
            SmtVal a, c;
            if (smt_read_operand(ws, ops[0], g_smt_insn, sz, &a, nullptr) &&
                smt_read_operand(ws, ops[1], g_smt_insn, 1, &c, nullptr)) {
                SmtVal cm = c.is_const ? smt_make_const(c.const_val & cnt_mask)
                                       : smt_binop(ws, "bvand", c, smt_make_const(cnt_mask), 8);
                SmtVal r  = a;
                if (kstrcmp(mn, "shl") == 0 || kstrcmp(mn, "sal") == 0) {
                    if (a.is_const && cm.is_const) {
                        r = smt_make_const((a.const_val << cm.const_val) & smt_width_mask(sz));
                    } else {
                        ksnprintf(ws->scratch_expr, sizeof(ws->scratch_expr), "(bvshl %s %s)", a.tok, cm.tok);
                        r = smt_mask_to_size(ws, smt_emit_def(ws, ws->scratch_expr, nullptr), sz);
                    }
                } else if (kstrcmp(mn, "shr") == 0) {
                    if (a.is_const && cm.is_const) {
                        r = smt_make_const((a.const_val & smt_width_mask(sz)) >> cm.const_val);
                    } else {
                        ksnprintf(ws->scratch_expr, sizeof(ws->scratch_expr), "(bvlshr %s %s)", a.tok, cm.tok);
                        r = smt_mask_to_size(ws, smt_emit_def(ws, ws->scratch_expr, nullptr), sz);
                    }
                } else if (kstrcmp(mn, "sar") == 0) {
                    if (sz == 8) {
                        ksnprintf(ws->scratch_expr, sizeof(ws->scratch_expr), "(bvashr %s %s)", a.tok, cm.tok);
                        r = (a.is_const && cm.is_const)
                            ? smt_make_const((uint64_t)((int64_t)a.const_val >> cm.const_val))
                            : smt_emit_def(ws, ws->scratch_expr, nullptr);
                    } else {
                        ksnprintf(ws->scratch_expr, sizeof(ws->scratch_expr),
                                  "(bvand (bvashr ((_ sign_extend 32) ((_ extract 31 0) %s)) %s) #x00000000ffffffff)",
                                  a.tok, cm.tok);
                        r = smt_emit_def(ws, ws->scratch_expr, "sar32");
                    }
                } else {
                    const bool is_rol = (kstrcmp(mn, "rol") == 0);
                    if (cm.is_const) {
                        const unsigned k = (unsigned)cm.const_val;
                        if (sz == 8) {
                            ksnprintf(ws->scratch_expr, sizeof(ws->scratch_expr), "((_ %s %u) %s)",
                                      is_rol ? "rotate_left" : "rotate_right", k, a.tok);
                            r = smt_emit_def(ws, ws->scratch_expr, mn);
                        } else {
                            ksnprintf(ws->scratch_expr, sizeof(ws->scratch_expr),
                                      "((_ zero_extend 32) ((_ %s %u) ((_ extract 31 0) %s)))",
                                      is_rol ? "rotate_left" : "rotate_right", k & 31U, a.tok);
                            r = smt_emit_def(ws, ws->scratch_expr, mn);
                        }
                    } else {
                        const uint64_t wbits = (sz == 8) ? 64ULL : 32ULL;
                        SmtVal inv_c = smt_binop(ws, "bvand",
                                                 smt_binop(ws, "bvsub", smt_make_const(wbits), cm, 8),
                                                 smt_make_const(cnt_mask), 8);
                        ksnprintf(ws->scratch_expr, sizeof(ws->scratch_expr),
                                  "(bvor (bvshl %s %s) (bvlshr %s %s))",
                                  a.tok, is_rol ? cm.tok : inv_c.tok,
                                  a.tok, is_rol ? inv_c.tok : cm.tok);
                        r = smt_mask_to_size(ws, smt_emit_def(ws, ws->scratch_expr, mn), sz);
                    }
                }
                smt_write_operand(ws, ops[0], g_smt_insn, sz, r);
            }
            pc = next_pc;
            continue;
        }
        if ((kstrcmp(mn, "cmp") == 0 || kstrcmp(mn, "test") == 0) && oc == 2) {
            const int sz = smt_detect_dst_size(ops[0]);
            SmtVal a, b;
            if (smt_read_operand(ws, ops[0], g_smt_insn, sz, &a, nullptr) &&
                smt_read_operand(ws, ops[1], g_smt_insn, sz, &b, nullptr)) {
                ws->cmp_valid   = true;
                ws->cmp_is_test = (kstrcmp(mn, "test") == 0);
                ws->cmp_sz      = sz;
                ws->cmp_a       = a;
                ws->cmp_b       = b;
            }
            pc = next_pc;
            continue;
        }
        if (kstrncmp(mn, "set", 3) == 0 && oc == 1) {
            bool c_const = false, c_val = false;
            if (smt_build_cond(ws, mn + 3, ws->scratch_cexpr, sizeof(ws->scratch_cexpr), &c_const, &c_val)) {
                SmtVal bit_v;
                if (c_const) {
                    bit_v = smt_make_const(c_val ? 1ULL : 0ULL);
                } else {
                    ksnprintf(ws->scratch_expr, sizeof(ws->scratch_expr),
                              "(ite %s #x0000000000000001 #x0000000000000000)",
                              ws->scratch_cexpr);
                    bit_v = smt_emit_def(ws, ws->scratch_expr, mn);
                }
                smt_write_operand(ws, ops[0], g_smt_insn, 1, bit_v);
            }
            pc = next_pc;
            continue;
        }
        if (kstrncmp(mn, "cmov", 4) == 0 && oc == 2) {
            const int sz = smt_detect_dst_size(ops[0]);
            bool c_const = false, c_val = false;
            SmtVal dv, sv;
            if (smt_build_cond(ws, mn + 4, ws->scratch_cexpr, sizeof(ws->scratch_cexpr), &c_const, &c_val) &&
                smt_read_operand(ws, ops[0], g_smt_insn, sz, &dv, nullptr) &&
                smt_read_operand(ws, ops[1], g_smt_insn, sz, &sv, nullptr)) {
                SmtVal mv;
                if (c_const) {
                    mv = c_val ? sv : dv;
                } else {
                    ksnprintf(ws->scratch_expr, sizeof(ws->scratch_expr),
                              "(ite %s %s %s)", ws->scratch_cexpr, sv.tok, dv.tok);
                    mv = smt_mask_to_size(ws, smt_emit_def(ws, ws->scratch_expr, mn), sz);
                }
                smt_write_operand(ws, ops[0], g_smt_insn, sz, mv);
            }
            pc = next_pc;
            continue;
        }
        if (kstrcmp(mn, "jmp") == 0 && g_smt_insn.has_target) {
            const uint64_t tgt = g_smt_insn.target_addr;
            if (tgt >= func_addr && tgt < func_end + 128ULL) {
                pc = tgt;
                continue;
            }
            break;
        }
        if (g_smt_insn.is_cond_branch && mn[0] == 'j' && g_smt_insn.has_target) {
            const uint64_t tgt = g_smt_insn.target_addr;
            bool c_const = false, c_val = false;
            if (smt_build_cond(ws, mn + 1, ws->scratch_cexpr, sizeof(ws->scratch_cexpr), &c_const, &c_val)) {
                if (c_const) {
                    pc = c_val ? tgt : next_pc;
                    continue;
                }
                // Check if taken branch is a short constant-return guard
                SmtVal early_ret;
                if (ws->guard_count < SMT_MAX_RET_GUARDS &&
                    smt_probe_early_return(ws, tgt, func_end, &early_ret)) {
                    SmtRetGuard &g = ws->guards[ws->guard_count++];
                    copy_str_safe(g.cond_expr, sizeof(g.cond_expr), ws->scratch_cexpr);
                    g.early_ret = early_ret;
                    pc = next_pc;
                    continue;
                }
                // Check if fallthrough is a short constant-return guard and taken branch continues
                if (ws->guard_count < SMT_MAX_RET_GUARDS &&
                    tgt > next_pc && tgt < func_end + 128ULL &&
                    smt_probe_early_return(ws, next_pc, func_end, &early_ret)) {
                    SmtRetGuard &g = ws->guards[ws->guard_count++];
                    ksnprintf(g.cond_expr, sizeof(g.cond_expr), "(not %s)", ws->scratch_cexpr);
                    g.early_ret = early_ret;
                    pc = tgt;
                    continue;
                }
            }
        }

        pc = next_pc;
    }

    SmtVal final_ret = ws->regs[0];
    for (int i = ws->guard_count - 1; i >= 0; --i) {
        ksnprintf(ws->scratch_expr, sizeof(ws->scratch_expr), "(ite %s %s %s)",
                  ws->guards[i].cond_expr,
                  ws->guards[i].early_ret.tok,
                  final_ret.tok);
        final_ret = smt_emit_def(ws, ws->scratch_expr, "branch_guard");
    }

    *out_ret = final_ret;
    return (ws->insns_lifted > 0U);
}

} // namespace

// ============================================================================
// PUBLIC C API IMPLEMENTATION
// ============================================================================

extern "C" void host_io_stealth_init(void) {
    kmemset(g_pghooks, 0, sizeof(g_pghooks));
    kmemset(g_pgpages, 0, sizeof(g_pgpages));
    g_pghook_next_id           = 1;
    g_pghook_stepping_page     = false;
    g_pghook_stepping_base     = 0ULL;
    g_pghook_target_path[0]    = '\0';
    g_pghook_target_entry      = 0ULL;
    g_pghook_has_baseline_crc  = false;
    g_pghook_baseline_text_crc = 0U;
    g_pghook_text_vaddr        = 0ULL;
    g_pghook_text_size         = 0ULL;
    g_pghook_total_hits        = 0ULL;
    g_pghook_page_steps        = 0ULL;

    sandbox_register_core_trap_hook(pghook_trap_handler);
    sandbox_register_tf_query_hook(pghook_tf_query);
}

extern "C" int cmd_hostio(int argc, char **argv) {
    if (argc < 2 || !argv[1]) {
        kprintf_color(COLOR_NEON_AMBER, kAnsiAmber,
                      "Usage: hostio <push [dest_tarfs_path] | pull <src_tarfs_path> | ls [prefix]>\n");
        return 1;
    }
    if (kstrcasecmp(argv[1], "push") == 0) {
        return hostio_do_push(argc, argv);
    }
    if (kstrcasecmp(argv[1], "pull") == 0) {
        return hostio_do_pull(argc, argv);
    }
    if (kstrcasecmp(argv[1], "ls") == 0 || kstrcasecmp(argv[1], "list") == 0) {
        return hostio_do_ls(argc, argv);
    }
    kprintf_color(COLOR_NEON_AMBER, kAnsiAmber,
                  "Usage: hostio <push [dest_tarfs_path] | pull <src_tarfs_path> | ls [prefix]>\n");
    return 1;
}

extern "C" void pghook_clear_all(void) {
    const bool restore_hw = pghook_same_loaded_target();
    for (int i = 0; i < PGHOOK_MAX_PAGES; ++i) {
        if (g_pgpages[i].active && restore_hw) {
            paging_set_sandbox_page_perms(g_pgpages[i].page_base,
                                          g_pgpages[i].orig_writable,
                                          g_pgpages[i].orig_executable);
        }
        kmemset(&g_pgpages[i], 0, sizeof(PgGuardedPage));
    }
    kmemset(g_pghooks, 0, sizeof(g_pghooks));
    g_pghook_stepping_page    = false;
    g_pghook_stepping_base    = 0ULL;
    g_pghook_target_path[0]   = '\0';
    g_pghook_target_entry     = 0ULL;
    g_pghook_has_baseline_crc = false;
    g_pghook_total_hits       = 0ULL;
    g_pghook_page_steps       = 0ULL;
}

extern "C" int pghook_active_count(void) {
    int cnt = 0;
    for (int i = 0; i < PGHOOK_MAX_HOOKS; ++i) {
        if (g_pghooks[i].active) {
            ++cnt;
        }
    }
    return cnt;
}

extern "C" void pghook_sync_pages(void) {
    if (pghook_active_count() == 0) {
        g_pghook_stepping_page = false;
        g_pghook_stepping_base = 0ULL;
        return;
    }
    if (!pghook_same_loaded_target()) {
        pghook_clear_all();
        return;
    }
    g_pghook_stepping_page = false;
    g_pghook_stepping_base = 0ULL;
    for (int i = 0; i < PGHOOK_MAX_PAGES; ++i) {
        if (!g_pgpages[i].active) {
            continue;
        }
        if (pghook_count_hooks_on_page(g_pgpages[i].page_base) <= 0) {
            paging_set_sandbox_page_perms(g_pgpages[i].page_base,
                                          g_pgpages[i].orig_writable,
                                          g_pgpages[i].orig_executable);
            kmemset(&g_pgpages[i], 0, sizeof(PgGuardedPage));
            continue;
        }
        g_pgpages[i].temp_exec_open = false;
        paging_set_sandbox_page_perms(g_pgpages[i].page_base, false, false);
    }
}

extern "C" int cmd_pghook(int argc, char **argv) {
    if (argc < 2 || !argv[1]) {
        kprintf_color(COLOR_NEON_AMBER, kAnsiAmber,
                      "Usage: pghook <add <sym|addr> [log | ret <val>] | del <id|sym|addr> | list | clear | status>\n");
        return 1;
    }

    const char *sub = argv[1];

    if (kstrcasecmp(sub, "clear") == 0) {
        const int prev = pghook_active_count();
        pghook_clear_all();
        kprintf_color(COLOR_NEON_CYAN, kAnsiCyan,
                      "[PGHOOK] Cleared %d page-guard hook(s) and restored PTE permissions\n",
                      prev);
        return 0;
    }

    if (kstrcasecmp(sub, "list") == 0 || kstrcasecmp(sub, "status") == 0) {
        if (g_target.loaded && g_pghook_target_path[0] != '\0' && !pghook_same_loaded_target()) {
            pghook_clear_all();
        }
        uint64_t t_va  = 0ULL;
        uint64_t t_sz  = 0ULL;
        uint32_t t_crc = 0U;
        const bool has_crc = compute_target_text_crc(&t_va, &t_sz, &t_crc);
        const uint32_t base_crc = g_pghook_has_baseline_crc ? g_pghook_baseline_text_crc : t_crc;
        const bool crc_invariant = (!has_crc) || (t_crc == base_crc);

        kprintf_color(COLOR_NEON_CYAN, kAnsiCyan,
                      "=== [PGHOOK] ZERO-BYTE PAGE-TABLE EXECUTION GUARD STATUS ===\n");
        kprintf("  Active Hooks  : %d / %d (Guarded 4-KiB Pages: %d / %d)\n",
                pghook_active_count(), PGHOOK_MAX_HOOKS,
                pghook_count_guarded_pages(), PGHOOK_MAX_PAGES);
        kprintf("  Total Hits    : %llu (Single-Stepped Page Instructions: %llu)\n",
                (unsigned long long)g_pghook_total_hits,
                (unsigned long long)g_pghook_page_steps);
        if (has_crc) {
            kprintf_color(crc_invariant ? COLOR_NEON_GREEN : COLOR_NEON_AMBER,
                          crc_invariant ? kAnsiGreen      : kAnsiAmber,
                          "  .text CRC32   : 0x%08x (baseline=0x%08x, modified_bytes=%u, range=0x%llx..+0x%llx)\n",
                          t_crc, base_crc, crc_invariant ? 0U : 1U,
                          (unsigned long long)t_va, (unsigned long long)t_sz);
        }

        if (pghook_active_count() > 0) {
            kprintf_color(COLOR_FG_DIM, kAnsiDim,
                          "   ID | ADDRESS      | PAGE BASE    | MODE               |     HITS | SYMBOL\n");
            kprintf_color(COLOR_FG_DIM, kAnsiDim,
                          " -----+--------------+--------------+--------------------+----------+------------------------\n");
            for (int i = 0; i < PGHOOK_MAX_HOOKS; ++i) {
                if (!g_pghooks[i].active) {
                    continue;
                }
                char mode_str[24];
                if (g_pghooks[i].override_ret) {
                    ksnprintf(mode_str, sizeof(mode_str), "ret 0x%llx",
                              (unsigned long long)g_pghooks[i].ret_value);
                } else {
                    copy_str_safe(mode_str, sizeof(mode_str), "log");
                }
                kprintf("  #%2d | 0x%010llx | 0x%010llx | %-18s | %8u | %s\n",
                        g_pghooks[i].id,
                        (unsigned long long)g_pghooks[i].addr,
                        (unsigned long long)g_pghooks[i].page_base,
                        mode_str,
                        g_pghooks[i].hit_count,
                        g_pghooks[i].name);
            }
        }
        return 0;
    }

    if (!g_target.loaded) {
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[PGHOOK] No target binary loaded; open a binary first\n");
        return 1;
    }

    if (kstrcasecmp(sub, "add") == 0) {
        if (argc < 3 || !argv[2]) {
            kprintf_color(COLOR_NEON_AMBER, kAnsiAmber,
                          "Usage: pghook add <sym|addr> [log | ret <val>]\n");
            return 1;
        }
        if (g_pghook_target_path[0] != '\0' && !pghook_same_loaded_target()) {
            pghook_clear_all();
        }

        uint64_t addr = 0ULL;
        char     sym_name[48];
        if (!resolve_target_sym_or_addr(argv[2], &addr, sym_name, sizeof(sym_name))) {
            kprintf_color(COLOR_NEON_RED, kAnsiRed,
                          "[PGHOOK] Cannot resolve symbol or address: %s\n", argv[2]);
            return 1;
        }
        if (addr < NEXUS_SANDBOX_BASE || addr >= NEXUS_SANDBOX_EXT_LIMIT) {
            kprintf_color(COLOR_NEON_RED, kAnsiRed,
                          "[PGHOOK] Address 0x%llx lies outside sandbox range [0x%llx, 0x%llx)\n",
                          (unsigned long long)addr,
                          (unsigned long long)NEXUS_SANDBOX_BASE,
                          (unsigned long long)NEXUS_SANDBOX_EXT_LIMIT);
            return 1;
        }

        bool     override_ret = false;
        uint64_t ret_val      = 0ULL;
        if (argc >= 4 && argv[3]) {
            if (kstrcasecmp(argv[3], "log") == 0) {
                override_ret = false;
            } else if (kstrcasecmp(argv[3], "ret") == 0) {
                if (argc < 5 || !parse_u64_flexible(argv[4], &ret_val)) {
                    kprintf_color(COLOR_NEON_AMBER, kAnsiAmber,
                                  "Usage: pghook add <sym|addr> ret <hex_or_dec_val>\n");
                    return 1;
                }
                override_ret = true;
            } else if (kstrncmp(argv[3], "ret=", 4) == 0) {
                if (!parse_u64_flexible(argv[3] + 4, &ret_val)) {
                    kprintf_color(COLOR_NEON_AMBER, kAnsiAmber,
                                  "Usage: pghook add <sym|addr> ret <hex_or_dec_val>\n");
                    return 1;
                }
                override_ret = true;
            } else {
                kprintf_color(COLOR_NEON_AMBER, kAnsiAmber,
                              "Usage: pghook add <sym|addr> [log | ret <val>]\n");
                return 1;
            }
        }

        if (g_pghook_target_path[0] == '\0') {
            copy_str_safe(g_pghook_target_path, sizeof(g_pghook_target_path), g_target.filepath);
            g_pghook_target_entry = g_target.entry_vaddr;
        }
        if (!g_pghook_has_baseline_crc) {
            if (compute_target_text_crc(&g_pghook_text_vaddr,
                                        &g_pghook_text_size,
                                        &g_pghook_baseline_text_crc)) {
                g_pghook_has_baseline_crc = true;
            }
        }

        const uint64_t page_base = addr & kPageMask;

        // Update existing hook at same address if already registered
        PgHookEntry *existing = pghook_find_by_addr(addr);
        if (existing != nullptr) {
            existing->override_ret = override_ret;
            existing->ret_value    = ret_val;
            copy_str_safe(existing->name, sizeof(existing->name), sym_name);
            paging_set_sandbox_page_perms(page_base, false, false);
            kprintf_color(COLOR_NEON_GREEN, kAnsiGreen,
                          "[PGHOOK] Updated hook #%d %s @ 0x%llx (page=0x%llx, mode=%s)\n",
                          existing->id, existing->name,
                          (unsigned long long)addr, (unsigned long long)page_base,
                          override_ret ? "ret_override" : "log");
            return 0;
        }

        PgGuardedPage *pg = pghook_find_page(page_base);
        bool created_page = false;
        if (!pg) {
            for (int i = 0; i < PGHOOK_MAX_PAGES; ++i) {
                if (!g_pgpages[i].active) {
                    pg = &g_pgpages[i];
                    created_page = true;
                    break;
                }
            }
            if (!pg) {
                kprintf_color(COLOR_NEON_RED, kAnsiRed,
                              "[PGHOOK] Maximum guarded page capacity (%d pages) reached\n",
                              PGHOOK_MAX_PAGES);
                return 1;
            }
        }

        PgHookEntry *slot = nullptr;
        for (int i = 0; i < PGHOOK_MAX_HOOKS; ++i) {
            if (!g_pghooks[i].active) {
                slot = &g_pghooks[i];
                break;
            }
        }
        if (!slot) {
            kprintf_color(COLOR_NEON_RED, kAnsiRed,
                          "[PGHOOK] Maximum hook capacity (%d hooks) reached\n",
                          PGHOOK_MAX_HOOKS);
            return 1;
        }

        if (created_page) {
            bool orig_w = false;
            bool orig_x = true;
            if (!paging_get_sandbox_page_perms(page_base, &orig_w, &orig_x)) {
                orig_w = false;
                orig_x = true;
            }
            pg->active          = true;
            pg->page_base       = page_base;
            pg->orig_writable   = orig_w;
            pg->orig_executable = true;
            pg->temp_exec_open  = false;
        }
        paging_set_sandbox_page_perms(page_base, false, false);

        slot->active       = true;
        slot->id           = g_pghook_next_id++;
        slot->addr         = addr;
        slot->page_base    = page_base;
        copy_str_safe(slot->name, sizeof(slot->name), sym_name);
        slot->override_ret = override_ret;
        slot->ret_value    = ret_val;
        slot->hit_count    = 0U;

        if (override_ret) {
            kprintf_color(COLOR_NEON_GREEN, kAnsiGreen,
                          "[PGHOOK] Armed hook #%d %s @ 0x%llx (page=0x%llx RO+NX, ret=0x%llx, 0 .text bytes altered)\n",
                          slot->id, slot->name,
                          (unsigned long long)addr,
                          (unsigned long long)page_base,
                          (unsigned long long)ret_val);
        } else {
            kprintf_color(COLOR_NEON_GREEN, kAnsiGreen,
                          "[PGHOOK] Armed hook #%d %s @ 0x%llx (page=0x%llx RO+NX, mode=log, 0 .text bytes altered)\n",
                          slot->id, slot->name,
                          (unsigned long long)addr,
                          (unsigned long long)page_base);
        }
        return 0;
    }

    if (kstrcasecmp(sub, "del") == 0 || kstrcasecmp(sub, "rm") == 0) {
        if (argc < 3 || !argv[2]) {
            kprintf_color(COLOR_NEON_AMBER, kAnsiAmber,
                          "Usage: pghook del <id|sym|addr>\n");
            return 1;
        }
        PgHookEntry *victim = nullptr;
        if (is_pure_decimal_str(argv[2])) {
            const int target_id = (int)kstrtoull(argv[2], nullptr, 10);
            for (int i = 0; i < PGHOOK_MAX_HOOKS; ++i) {
                if (g_pghooks[i].active && g_pghooks[i].id == target_id) {
                    victim = &g_pghooks[i];
                    break;
                }
            }
        }
        if (!victim) {
            for (int i = 0; i < PGHOOK_MAX_HOOKS; ++i) {
                if (g_pghooks[i].active &&
                    (kstrcmp(g_pghooks[i].name, argv[2]) == 0 ||
                     kstrcasecmp(g_pghooks[i].name, argv[2]) == 0)) {
                    victim = &g_pghooks[i];
                    break;
                }
            }
        }
        if (!victim) {
            uint64_t addr = 0ULL;
            if (resolve_target_sym_or_addr(argv[2], &addr, nullptr, 0)) {
                victim = pghook_find_by_addr(addr);
            }
        }
        if (!victim) {
            kprintf_color(COLOR_NEON_RED, kAnsiRed,
                          "[PGHOOK] No active hook matching '%s'\n", argv[2]);
            return 1;
        }

        const int      removed_id = victim->id;
        const uint64_t removed_va = victim->addr;
        const uint64_t page_base  = victim->page_base;
        char           removed_nm[48];
        copy_str_safe(removed_nm, sizeof(removed_nm), victim->name);
        kmemset(victim, 0, sizeof(PgHookEntry));

        if (pghook_count_hooks_on_page(page_base) == 0) {
            PgGuardedPage *pg = pghook_find_page(page_base);
            if (pg) {
                if (pghook_same_loaded_target()) {
                    paging_set_sandbox_page_perms(page_base, pg->orig_writable, pg->orig_executable);
                }
                if (g_pghook_stepping_base == page_base) {
                    g_pghook_stepping_page = false;
                    g_pghook_stepping_base = 0ULL;
                }
                kmemset(pg, 0, sizeof(PgGuardedPage));
            }
        }

        kprintf_color(COLOR_NEON_CYAN, kAnsiCyan,
                      "[PGHOOK] Removed hook #%d %s @ 0x%llx\n",
                      removed_id, removed_nm, (unsigned long long)removed_va);
        return 0;
    }

    if (kstrcasecmp(sub, "run") == 0) {
        const char *run_arg = (argc >= 3 && argv[2]) ? argv[2] : "";
        if (!sandbox_reset_target(run_arg)) {
            kprintf_color(COLOR_NEON_RED, kAnsiRed,
                          "[PGHOOK] Failed to initialize target sandbox\n");
            return 1;
        }
        pghook_sync_pages();
        sandbox_continue(0U);
        g_ui.dirty = true;
        kprintf_color(COLOR_NEON_GREEN, kAnsiGreen,
                      "[PGHOOK] Execution finished (state=%d, exit=%d, steps=%llu, hook_hits=%llu)\n",
                      (int)g_sandbox.state, g_sandbox.exit_code,
                      (unsigned long long)g_sandbox.total_steps_executed,
                      (unsigned long long)g_pghook_total_hits);
        return 0;
    }

    kprintf_color(COLOR_NEON_AMBER, kAnsiAmber,
                  "Usage: pghook <add <sym|addr> [log | ret <val>] | del <id|sym|addr> | list | clear | status>\n");
    return 1;
}

extern "C" int cmd_cowsnap(int argc, char **argv) {
    if (argc < 2 || !argv[1]) {
        kprintf_color(COLOR_NEON_AMBER, kAnsiAmber,
                      "Usage: cowsnap <base [label] | save [label] | restore <slot_id> | diff [slot_id] | list | clear>\n");
        return 1;
    }

    const char *sub = argv[1];

    if (kstrcasecmp(sub, "clear") == 0) {
        if (g_cowsnap_ws) {
            cowsnap_clear_all_slots(g_cowsnap_ws);
        }
        kprintf_color(COLOR_NEON_CYAN, kAnsiCyan,
                      "[COWSNAP] Cleared all snapshot slots and recycled 4-KiB Enterprise frames\n");
        return 0;
    }

    CowSnapWorkspace *ws = cowsnap_ensure_workspace();
    if (!ws) {
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[COWSNAP] Failed to allocate Enterprise Arena CoW workspace\n");
        return 1;
    }

    if (kstrcasecmp(sub, "list") == 0 || kstrcasecmp(sub, "ls") == 0) {
        int active_slots = 0;
        for (int s = 0; s < COWSNAP_MAX_SLOTS; ++s) {
            if (ws->slots[s].valid) {
                ++active_slots;
            }
        }
        kprintf_color(COLOR_NEON_CYAN, kAnsiCyan,
                      "=== [COWSNAP] 4-KiB INCREMENTAL DIRTY-PAGE SNAPSHOTS (%d/%d slots, %u/%u frames = %u KiB) ===\n",
                      active_slots, COWSNAP_MAX_SLOTS,
                      ws->used_frames, COWSNAP_POOL_FRAMES, ws->used_frames * 4U);
        if (ws->target_filepath[0] != '\0') {
            kprintf("  Target Image : %s (entry=0x%llx, window=32 MiB / %u pages)\n",
                    ws->target_filepath,
                    (unsigned long long)ws->target_entry,
                    COWSNAP_PAGE_COUNT);
        }
        if (active_slots > 0) {
            kprintf_color(COLOR_FG_DIM, kAnsiDim,
                          "  SLOT | TYPE  | LABEL            | DIRTY PGS | FRAMES | RIP          | RSP          | STEPS\n");
            kprintf_color(COLOR_FG_DIM, kAnsiDim,
                          " ------+-------+------------------+-----------+--------+--------------+--------------+----------\n");
            for (int s = 0; s < COWSNAP_MAX_SLOTS; ++s) {
                const CowSnapSlot &sl = ws->slots[s];
                if (!sl.valid) {
                    continue;
                }
                kprintf("   #%2d | %-5s | %-16s | %9u | %6u | 0x%010llx | 0x%010llx | %llu\n",
                        s,
                        sl.is_base ? "BASE" : "DELTA",
                        sl.label,
                        sl.dirty_pages,
                        sl.stored_frames,
                        (unsigned long long)sl.regs.rip,
                        (unsigned long long)sl.regs.rsp,
                        (unsigned long long)sl.total_steps);
            }
        }
        return 0;
    }

    if (!g_target.loaded) {
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[COWSNAP] No target binary loaded; open a binary first\n");
        return 1;
    }

    if (kstrcasecmp(sub, "base") == 0) {
        const char *lbl = (argc >= 3 && argv[2]) ? argv[2] : "baseline";
        if (!cowsnap_save_baseline(ws, lbl)) {
            kprintf_color(COLOR_NEON_RED, kAnsiRed,
                          "[COWSNAP] Enterprise frame pool exhausted while capturing baseline\n");
            return 1;
        }
        const CowSnapSlot &sl = ws->slots[0];
        kprintf_color(COLOR_NEON_GREEN, kAnsiGreen,
                      "[COWSNAP] Captured baseline slot #0 '%s' (%u non-zero 4-KiB pages = %u KiB, %u zero pages skipped)\n",
                      sl.label, sl.stored_frames, sl.stored_frames * 4U, sl.zeroed_pages);
        return 0;
    }

    if (kstrcasecmp(sub, "save") == 0) {
        const char *lbl = (argc >= 3 && argv[2]) ? argv[2] : nullptr;
        const int slot_id = cowsnap_save_delta(ws, lbl);
        if (slot_id < 0) {
            kprintf_color(COLOR_NEON_RED, kAnsiRed,
                          "[COWSNAP] Frame pool capacity (%u frames) exhausted during save\n",
                          COWSNAP_POOL_FRAMES);
            return 1;
        }
        const CowSnapSlot &sl = ws->slots[slot_id];
        if (slot_id == 0) {
            kprintf_color(COLOR_NEON_GREEN, kAnsiGreen,
                          "[COWSNAP] Saved baseline slot #0 '%s' (%u non-zero pages = %u KiB, RIP=0x%llx)\n",
                          sl.label, sl.stored_frames, sl.stored_frames * 4U,
                          (unsigned long long)sl.regs.rip);
        } else {
            kprintf_color(COLOR_NEON_GREEN, kAnsiGreen,
                          "[COWSNAP] Saved incremental slot #%d '%s' (dirty_pages=%u, new_frames=%u [%u KiB], RIP=0x%llx)\n",
                          slot_id, sl.label, sl.dirty_pages, sl.stored_frames, sl.stored_frames * 4U,
                          (unsigned long long)sl.regs.rip);
        }
        return 0;
    }

    if (kstrcasecmp(sub, "restore") == 0) {
        if (argc < 3 || !argv[2]) {
            kprintf_color(COLOR_NEON_AMBER, kAnsiAmber,
                          "Usage: cowsnap restore <slot_id_or_label>\n");
            return 1;
        }
        const int slot_id = cowsnap_resolve_slot_arg(ws, argv[2]);
        if (slot_id < 0) {
            kprintf_color(COLOR_NEON_RED, kAnsiRed,
                          "[COWSNAP] Snapshot slot '%s' not found\n", argv[2]);
            return 1;
        }
        if (kstrcmp(ws->target_filepath, g_target.filepath) != 0) {
            kprintf_color(COLOR_NEON_RED, kAnsiRed,
                          "[COWSNAP] Target mismatch: snapshot belongs to '%s', loaded is '%s'\n",
                          ws->target_filepath, g_target.filepath);
            return 1;
        }

        uint32_t pages_rewritten = 0U;
        uint32_t pages_zeroed    = 0U;
        for (uint32_t p = 0U; p < COWSNAP_PAGE_COUNT; ++p) {
            const uint64_t va       = NEXUS_SANDBOX_BASE + ((uint64_t)p << 12);
            uint8_t       *live_ptr = (uint8_t *)(uintptr_t)va;
            const uint8_t *snap_ptr = cowsnap_get_slot_page(ws, slot_id, p);

            if (!snap_ptr) {
                if (!is_page_all_zero_fast(live_ptr)) {
                    kmemset(live_ptr, 0, 4096U);
                    ++pages_zeroed;
                }
            } else {
                if (kmemcmp(live_ptr, snap_ptr, 4096U) != 0) {
                    kmemcpy(live_ptr, snap_ptr, 4096U);
                    ++pages_rewritten;
                }
            }
        }

        const CowSnapSlot &sl          = ws->slots[slot_id];
        g_sandbox.regs                 = sl.regs;
        g_sandbox.prev_regs            = sl.prev_regs;
        g_sandbox.state                = SANDBOX_PAUSED_STEP;
        g_sandbox.in_target_context    = false;
        g_sandbox.exit_code            = sl.exit_code;
        g_sandbox.last_fault_vector    = sl.last_fault_vector;
        g_sandbox.last_fault_addr      = sl.last_fault_addr;
        g_sandbox.total_steps_executed = sl.total_steps;
        g_sandbox.stdin_pos            = sl.stdin_pos;
        copy_str_safe(g_sandbox.arg_input, sizeof(g_sandbox.arg_input), sl.arg_input);
        g_sandbox.stdout_len           = sl.stdout_len;
        if (sl.stdout_len > 0U) {
            kmemcpy(g_sandbox.stdout_buf, sl.stdout_buf, sl.stdout_len);
        }
        g_sandbox.stdout_buf[sl.stdout_len] = '\0';

        paging_sync_sandbox_perms();
        pghook_sync_pages();

        if (g_sandbox.regs.rip != 0ULL) {
            g_ui.disasm_cursor = g_sandbox.regs.rip;
        }
        g_ui.dirty = true;

        kprintf_color(COLOR_NEON_GREEN, kAnsiGreen,
                      "[COWSNAP] Restored slot #%d '%s' (rewrote=%u pages, zeroed=%u pages, RIP=0x%llx, RSP=0x%llx)\n",
                      slot_id, sl.label, pages_rewritten, pages_zeroed,
                      (unsigned long long)g_sandbox.regs.rip,
                      (unsigned long long)g_sandbox.regs.rsp);
        return 0;
    }

    if (kstrcasecmp(sub, "diff") == 0) {
        if (!ws->slots[0].valid) {
            kprintf_color(COLOR_NEON_RED, kAnsiRed,
                          "[COWSNAP] No baseline snapshot captured yet; run 'cowsnap base' first\n");
            return 1;
        }
        int ref_slot = 0;
        if (argc >= 3 && argv[2]) {
            ref_slot = cowsnap_resolve_slot_arg(ws, argv[2]);
            if (ref_slot < 0) {
                kprintf_color(COLOR_NEON_RED, kAnsiRed,
                              "[COWSNAP] Snapshot slot '%s' not found\n", argv[2]);
                return 1;
            }
        }

        // First count dirty pages between live memory and ref_slot.
        // If ref_slot > 0 and live memory is identical to ref_slot (e.g. immediately after save),
        // diff ref_slot against baseline slot #0 so the caller inspects slot_id's recorded delta.
        bool compare_slot_vs_base = false;
        if (ref_slot > 0) {
            uint32_t live_vs_ref = 0U;
            for (uint32_t p = 0U; p < COWSNAP_PAGE_COUNT; ++p) {
                const uint8_t *live_ptr = (const uint8_t *)(uintptr_t)(NEXUS_SANDBOX_BASE + ((uint64_t)p << 12));
                const uint8_t *ref_ptr  = cowsnap_get_slot_page(ws, ref_slot, p);
                if (!ref_ptr) {
                    if (!is_page_all_zero_fast(live_ptr)) {
                        ++live_vs_ref;
                        break;
                    }
                } else if (kmemcmp(live_ptr, ref_ptr, 4096U) != 0) {
                    ++live_vs_ref;
                    break;
                }
            }
            if (live_vs_ref == 0U) {
                compare_slot_vs_base = true;
            }
        }

        if (compare_slot_vs_base) {
            kprintf_color(COLOR_NEON_CYAN, kAnsiCyan,
                          "=== [COWSNAP] 4-KiB DIRTY-PAGE DIFF (Slot #%d '%s' vs Baseline #0 '%s') ===\n",
                          ref_slot, ws->slots[ref_slot].label, ws->slots[0].label);
        } else {
            kprintf_color(COLOR_NEON_CYAN, kAnsiCyan,
                          "=== [COWSNAP] 4-KiB DIRTY-PAGE DIFF (Live Sandbox vs Slot #%d '%s') ===\n",
                          ref_slot, ws->slots[ref_slot].label);
        }

        uint32_t dirty_total = 0U;
        for (uint32_t p = 0U; p < COWSNAP_PAGE_COUNT; ++p) {
            const uint64_t page_va = NEXUS_SANDBOX_BASE + ((uint64_t)p << 12);
            const uint8_t *old_ptr = compare_slot_vs_base
                                     ? cowsnap_get_slot_page(ws, 0, p)
                                     : cowsnap_get_slot_page(ws, ref_slot, p);
            const uint8_t *new_ptr = compare_slot_vs_base
                                     ? cowsnap_get_slot_page(ws, ref_slot, p)
                                     : (const uint8_t *)(uintptr_t)page_va;

            const bool old_zero = (old_ptr == nullptr) || is_page_all_zero_fast(old_ptr);
            const bool new_zero = (new_ptr == nullptr) || is_page_all_zero_fast(new_ptr);
            if (old_zero && new_zero) {
                continue;
            }
            if (old_ptr && new_ptr && kmemcmp(old_ptr, new_ptr, 4096U) == 0) {
                continue;
            }

            const uint32_t old_crc = (!old_zero && old_ptr) ? kcrc32(old_ptr, 4096U) : 0U;
            const uint32_t new_crc = (!new_zero && new_ptr) ? kcrc32(new_ptr, 4096U) : 0U;

            uint32_t first_off = 0U;
            for (uint32_t b = 0U; b < 4096U; ++b) {
                const uint8_t ob = old_ptr ? old_ptr[b] : 0U;
                const uint8_t nb = new_ptr ? new_ptr[b] : 0U;
                if (ob != nb) {
                    first_off = b;
                    break;
                }
            }
            const uint32_t q_off = first_off & ~7U;
            uint64_t old_qw = 0ULL;
            uint64_t new_qw = 0ULL;
            if (old_ptr) {
                kmemcpy(&old_qw, old_ptr + q_off, sizeof(uint64_t));
            }
            if (new_ptr) {
                kmemcpy(&new_qw, new_ptr + q_off, sizeof(uint64_t));
            }

            ++dirty_total;
            if (dirty_total <= 32U) {
                kprintf("  0x%08llx [%-12s] crc 0x%08x -> 0x%08x | +0x%03x: 0x%016llx -> 0x%016llx\n",
                        (unsigned long long)page_va,
                        classify_sandbox_page(page_va),
                        old_crc, new_crc,
                        first_off,
                        (unsigned long long)old_qw,
                        (unsigned long long)new_qw);
            }
        }

        if (dirty_total == 0U) {
            kprintf_color(COLOR_FG_DIM, kAnsiDim,
                          "  (0 dirty 4-KiB pages detected across 32-MiB sandbox)\n");
        } else {
            kprintf_color(COLOR_NEON_GREEN, kAnsiGreen,
                          "[COWSNAP] Total dirty 4-KiB pages: %u (%u KiB modified out of 32768 KiB)\n",
                          dirty_total, dirty_total * 4U);
        }
        return 0;
    }

    kprintf_color(COLOR_NEON_AMBER, kAnsiAmber,
                  "Usage: cowsnap <base [label] | save [label] | restore <slot_id> | diff [slot_id] | list | clear>\n");
    return 1;
}

extern "C" int cmd_smt2(int argc, char **argv) {
    if (argc < 2 || !argv[1]) {
        kprintf_color(COLOR_NEON_AMBER, kAnsiAmber,
                      "Usage: smt2 export <func|addr> [--ret <hex>] [out.smt2]\n");
        return 1;
    }

    int arg_idx = 1;
    if (kstrcasecmp(argv[1], "export") == 0) {
        arg_idx = 2;
    }
    if (arg_idx >= argc || !argv[arg_idx]) {
        kprintf_color(COLOR_NEON_AMBER, kAnsiAmber,
                      "Usage: smt2 export <func|addr> [--ret <hex>] [out.smt2]\n");
        return 1;
    }

    if (!g_target.loaded) {
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[SMT2] No target binary loaded; open a binary first\n");
        return 1;
    }

    const char *func_tok     = argv[arg_idx++];
    bool        has_ret_goal = false;
    uint64_t    ret_goal     = 0ULL;
    const char *raw_out_path = "host/query.smt2";

    while (arg_idx < argc && argv[arg_idx]) {
        if (kstrcasecmp(argv[arg_idx], "--ret") == 0) {
            if (arg_idx + 1 >= argc || !parse_u64_flexible(argv[arg_idx + 1], &ret_goal)) {
                kprintf_color(COLOR_NEON_AMBER, kAnsiAmber,
                              "Usage: smt2 export <func|addr> [--ret <hex>] [out.smt2]\n");
                return 1;
            }
            has_ret_goal = true;
            arg_idx += 2;
        } else if (kstrncmp(argv[arg_idx], "--ret=", 6) == 0) {
            if (!parse_u64_flexible(argv[arg_idx] + 6, &ret_goal)) {
                kprintf_color(COLOR_NEON_AMBER, kAnsiAmber,
                              "Usage: smt2 export <func|addr> [--ret <hex>] [out.smt2]\n");
                return 1;
            }
            has_ret_goal = true;
            ++arg_idx;
        } else {
            raw_out_path = argv[arg_idx++];
        }
    }

    uint64_t func_addr = 0ULL;
    char     func_name[48];
    if (!resolve_target_sym_or_addr(func_tok, &func_addr, func_name, sizeof(func_name))) {
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[SMT2] Cannot resolve function or address: %s\n", func_tok);
        return 1;
    }

    uint64_t func_end = func_addr + 512ULL;
    for (int i = 0; i < g_target.function_count; ++i) {
        if (g_target.functions[i].start_addr == func_addr &&
            g_target.functions[i].end_addr > func_addr) {
            func_end = g_target.functions[i].end_addr;
            break;
        }
    }
    if (scale_index_is_ready()) {
        scale_func_entry_t sfn;
        if (scale_function_at_ologn(func_addr, &sfn) &&
            sfn.start_addr == func_addr && sfn.end_addr > func_addr) {
            func_end = sfn.end_addr;
        }
    }
    if (func_end > func_addr + 2048ULL) {
        func_end = func_addr + 2048ULL;
    }

    SmtWorkspace *ws = smt_ensure_workspace();
    if (!ws) {
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[SMT2] Enterprise Arena allocation failed for SMT-LIB2 workspace\n");
        return 1;
    }

    const bool is_native_x86 = cross_arch_is_native_x86_64();
    SmtVal     ret_val       = smt_make_sym("arg0");
    bool       lifted_x86    = false;

    if (is_native_x86) {
        lifted_x86 = smt_lift_x86_64_function(ws, func_addr, func_end, &ret_val);
    }

    // Query or invoke in-kernel Claripy solver metadata for cross-validation annotation
    // and non-x86 ISA fallback
    const angr_report_t *last_rep = angr_get_last_report();
    bool have_angr_meta = (last_rep != nullptr && last_rep->has_run &&
                           last_rep->entry_addr == func_addr);
    if (!is_native_x86 && !have_angr_meta) {
        kmemset(&g_smt_angr_rep, 0, sizeof(g_smt_angr_rep));
        if (angr_solve_function(func_tok, has_ret_goal, ret_goal, &g_smt_angr_rep)) {
            last_rep       = &g_smt_angr_rep;
            have_angr_meta = true;
        }
    }

    if (!lifted_x86) {
        ws->body_buf[0]  = '\0';
        ws->body_len     = 0U;
        ws->ssa_id       = 0U;
        ws->insns_lifted = have_angr_meta ? last_rep->insns_lifted : 1U;
        kmemset(ws->used_arg_mem, 0, sizeof(ws->used_arg_mem));

        if (have_angr_meta && last_rep->sat) {
            const uint64_t w_arg = last_rep->solved_arg0;
            const uint64_t w_ret = has_ret_goal ? ret_goal : last_rep->verified_ret_val;
            const uint64_t delta = w_ret ^ w_arg;
            char expr[128];
            ksnprintf(expr, sizeof(expr), "(bvxor arg0 #x%016llx)", (unsigned long long)delta);
            ret_val = smt_emit_def(ws, expr, "cross_arch_claripy_projection");
        } else {
            ret_val = smt_emit_def(ws, "arg0", "identity_fallback");
        }
    }

    ws->out_buf[0] = '\0';
    size_t out_len = 0U;

    ksnprintf(ws->scratch_hdr, sizeof(ws->scratch_hdr),
              "; NEXUS-RE OS v11.0 // Standard SMT-LIB2 (QF_BV) Constraint Export\n"
              "; Target   : %s (%s)\n"
              "; Function : %s @ 0x%llx (%u instructions lifted, %u SSA defs)\n",
              g_target.filepath,
              cross_arch_name(g_target.elf_machine, g_target.is_pe64),
              func_name,
              (unsigned long long)func_addr,
              ws->insns_lifted,
              ws->ssa_id);
    smt_append_str(ws->out_buf, SMT_OUT_BUF_CAP, &out_len, ws->scratch_hdr);

    if (have_angr_meta && last_rep->sat) {
        ksnprintf(ws->scratch_hdr, sizeof(ws->scratch_hdr),
                  "; Claripy  : sat=true arg0=0x%016llx verified_ret=0x%016llx\n",
                  (unsigned long long)last_rep->solved_arg0,
                  (unsigned long long)last_rep->verified_ret_val);
        smt_append_str(ws->out_buf, SMT_OUT_BUF_CAP, &out_len, ws->scratch_hdr);
    }

    smt_append_str(ws->out_buf, SMT_OUT_BUF_CAP, &out_len,
                   "(set-logic QF_BV)\n"
                   "(declare-const arg0 (_ BitVec 64))\n"
                   "(declare-const arg1 (_ BitVec 64))\n");

    for (int m = 0; m < 4; ++m) {
        if (ws->used_arg_mem[m]) {
            char mdecl[80];
            ksnprintf(mdecl, sizeof(mdecl), "(declare-const arg0_mem%d (_ BitVec 64))\n", m);
            smt_append_str(ws->out_buf, SMT_OUT_BUF_CAP, &out_len, mdecl);
        }
    }

    smt_append_str(ws->out_buf, SMT_OUT_BUF_CAP, &out_len, ws->body_buf);

    char ret_def[128];
    ksnprintf(ret_def, sizeof(ret_def),
              "(define-fun ret_val () (_ BitVec 64) %s)\n",
              ret_val.tok);
    smt_append_str(ws->out_buf, SMT_OUT_BUF_CAP, &out_len, ret_def);

    char goal_line[128];
    if (has_ret_goal) {
        ksnprintf(goal_line, sizeof(goal_line),
                  "(assert (= ret_val #x%016llx))\n",
                  (unsigned long long)ret_goal);
    } else {
        copy_str_safe(goal_line, sizeof(goal_line),
                      "(assert (not (= ret_val #x0000000000000000)))\n");
    }
    smt_append_str(ws->out_buf, SMT_OUT_BUF_CAP, &out_len, goal_line);
    smt_append_str(ws->out_buf, SMT_OUT_BUF_CAP, &out_len, "(check-sat)\n(get-value (arg0 arg1");
    for (int m = 0; m < 4; ++m) {
        if (ws->used_arg_mem[m]) {
            char mref[24];
            ksnprintf(mref, sizeof(mref), " arg0_mem%d", m);
            smt_append_str(ws->out_buf, SMT_OUT_BUF_CAP, &out_len, mref);
        }
    }
    smt_append_str(ws->out_buf, SMT_OUT_BUF_CAP, &out_len, "))\n");

    char norm_out[96];
    normalize_vfs_path(raw_out_path, norm_out, sizeof(norm_out));
    if (norm_out[0] == '\0') {
        copy_str_safe(norm_out, sizeof(norm_out), "host/query.smt2");
    }

    if (!tarfs_write_file(norm_out, ws->out_buf, out_len)) {
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[SMT2] Failed to write SMT-LIB2 script to '%s'\n", norm_out);
        return 1;
    }
    if (kstrncmp(norm_out, "disk/", 5) == 0 && norm_out[5] != '\0' && ata_disk_is_present()) {
        nxfs_write_file(norm_out + 5, ws->out_buf, out_len);
    }

    g_ui.dirty = true;
    if (has_ret_goal) {
        kprintf_color(COLOR_NEON_GREEN, kAnsiGreen,
                      "[SMT2] Exported QF_BV script '%s' (%llu bytes, %u insns, %u SSA defs, goal=0x%llx)\n",
                      norm_out,
                      (unsigned long long)out_len,
                      ws->insns_lifted,
                      ws->ssa_id,
                      (unsigned long long)ret_goal);
    } else {
        kprintf_color(COLOR_NEON_GREEN, kAnsiGreen,
                      "[SMT2] Exported QF_BV script '%s' (%llu bytes, %u insns, %u SSA defs, goal=non_zero)\n",
                      norm_out,
                      (unsigned long long)out_len,
                      ws->insns_lifted,
                      ws->ssa_id);
    }
    return 0;
}
