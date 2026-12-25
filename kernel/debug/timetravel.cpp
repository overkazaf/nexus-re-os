#include "timetravel.h"
#include "klibc.h"
#include "memory.h"
#include "pe_win64.h"
#include "re_core.h"
#include "sandbox.h"

namespace {

constexpr uint64_t kSnapStackLow        = NEXUS_SANDBOX_STACK_TOP - 0x7000ULL;
constexpr uint64_t kSnapStackHigh       = NEXUS_SANDBOX_STACK_TOP + 0x1000ULL;
constexpr size_t   kSnapStackSize       = (size_t)(kSnapStackHigh - kSnapStackLow); // 32 KiB
constexpr uint64_t kSnapDataLimitVaddr  = NEXUS_WINAPI_THUNK_BASE;                  // 0x05F00000
constexpr int      kSnapMaxDataRegions  = 4;
constexpr size_t   kSnapMaxDataBytes    = 0x10000UL;                                // 64 KiB
constexpr int      kSnapDiffMaxChunks   = 24;

constexpr uint32_t kElfPtLoad           = 1U;
constexpr uint32_t kElfPfX              = 0x1U;
constexpr uint32_t kElfPfW              = 0x2U;
constexpr uint64_t kElfShfWrite         = 0x1ULL;
constexpr uint64_t kElfShfExecInstr     = 0x4ULL;

struct snap_data_region_t {
    uint64_t vaddr;
    size_t   size;
    size_t   buf_offset;
};

struct vm_snapshot_t {
    bool               valid;
    char               tag[32];
    char               filepath[96];

    sandbox_state_t    state;
    int                exit_code;
    uint64_t           last_fault_vector;
    uint64_t           last_fault_addr;
    uint64_t           total_steps;
    size_t             stdin_pos;
    size_t             stdout_len;
    char               stdout_tail[512];

    cpu_context_t      regs;
    cpu_context_t      prev_regs;

    uint8_t           *stack_buf;
    size_t             stack_size;
    size_t             stack_alloc_cap;

    int                region_count;
    snap_data_region_t regions[kSnapMaxDataRegions];
    uint8_t           *data_buf;
    size_t             data_total_size;
    size_t             data_alloc_cap;
};

vm_snapshot_t g_ttd_ring[TTD_RING_CAPACITY];
int           g_ttd_write_idx   = 0;
int           g_ttd_count       = 0;
bool          g_ttd_auto_record = true;

vm_snapshot_t g_named_snaps[SNAP_MAX_NAMED];
char          g_last_target_path[96];

void copy_trunc(char *dst, size_t cap, const char *src) {
    if (dst == nullptr || cap == 0) {
        return;
    }
    if (src == nullptr) {
        dst[0] = '\0';
        return;
    }
    size_t i = 0;
    while (i + 1 < cap && src[i] != '\0') {
        dst[i] = src[i];
        ++i;
    }
    dst[i] = '\0';
}

void release_snapshot_slot(vm_snapshot_t *snap) {
    if (snap == nullptr) {
        return;
    }
    if (snap->stack_buf != nullptr) {
        kfree(snap->stack_buf);
        snap->stack_buf = nullptr;
    }
    if (snap->data_buf != nullptr) {
        kfree(snap->data_buf);
        snap->data_buf = nullptr;
    }
    kmemset(snap, 0, sizeof(vm_snapshot_t));
}

void append_clamped_region(snap_data_region_t *regions,
                           int                *io_count,
                           size_t             *io_total_bytes,
                           uint64_t            raw_vaddr,
                           uint64_t            raw_size) {
    if (raw_size == 0 || *io_total_bytes >= kSnapMaxDataBytes) {
        return;
    }

    uint64_t start = raw_vaddr;
    if (start < NEXUS_SANDBOX_BASE) {
        start += g_target.load_bias;
    }
    uint64_t end = start + raw_size;
    if (end < start) {
        return;
    }

    if (end <= NEXUS_SANDBOX_BASE || start >= kSnapDataLimitVaddr) {
        return;
    }
    if (start < NEXUS_SANDBOX_BASE) {
        start = NEXUS_SANDBOX_BASE;
    }
    if (end > kSnapDataLimitVaddr) {
        end = kSnapDataLimitVaddr;
    }

    // Align to 8-byte boundaries for clean 8-byte chunk memory diffing
    start &= ~0x7ULL;
    if (start < NEXUS_SANDBOX_BASE) {
        start = NEXUS_SANDBOX_BASE;
    }
    end = (end + 7ULL) & ~0x7ULL;
    if (end > kSnapDataLimitVaddr) {
        end = kSnapDataLimitVaddr;
    }
    if (end <= start) {
        return;
    }

    // Merge if overlapping or nearly contiguous (within 64 bytes) with an existing region
    for (int i = 0; i < *io_count; ++i) {
        const uint64_t r_start = regions[i].vaddr;
        const uint64_t r_end   = regions[i].vaddr + regions[i].size;
        if (start <= (r_end + 64ULL) && (end + 64ULL) >= r_start) {
            uint64_t merged_start = (start < r_start) ? start : r_start;
            uint64_t merged_end   = (end > r_end) ? end : r_end;
            const size_t old_sz   = regions[i].size;
            const size_t avail    = (kSnapMaxDataBytes - *io_total_bytes) + old_sz;
            size_t new_sz         = (size_t)(merged_end - merged_start);
            if (new_sz > avail) {
                new_sz = avail & ~((size_t)7UL);
            }
            if (new_sz > old_sz) {
                regions[i].vaddr = merged_start;
                regions[i].size  = new_sz;
                *io_total_bytes  = (*io_total_bytes - old_sz) + new_sz;
            }
            return;
        }
    }

    if (*io_count >= kSnapMaxDataRegions) {
        return;
    }

    const size_t room = kSnapMaxDataBytes - *io_total_bytes;
    size_t       sz   = (size_t)(end - start);
    if (sz > room) {
        sz = room & ~((size_t)7UL);
    }
    if (sz == 0) {
        return;
    }

    regions[*io_count].vaddr      = start;
    regions[*io_count].size       = sz;
    regions[*io_count].buf_offset = 0;
    (*io_count)++;
    *io_total_bytes += sz;
}

int discover_writable_target_regions(snap_data_region_t *out_regions, size_t *out_total_bytes) {
    int    count       = 0;
    size_t total_bytes = 0;

    if (!g_target.loaded) {
        *out_total_bytes = 0;
        return 0;
    }

    // 1. Prefer dedicated non-executable writable data/BSS sections & segments
    for (int i = 0; i < g_target.section_count; ++i) {
        const re_section_t &sec = g_target.sections[i];
        if ((sec.sh_flags & kElfShfWrite) != 0 &&
            (sec.sh_flags & kElfShfExecInstr) == 0 &&
            sec.size > 0) {
            append_clamped_region(out_regions, &count, &total_bytes, sec.vaddr, sec.size);
        }
    }

    for (int i = 0; i < g_target.segment_count; ++i) {
        const re_segment_t &seg = g_target.segments[i];
        if (seg.p_type == kElfPtLoad &&
            (seg.p_flags & kElfPfW) != 0 &&
            (seg.p_flags & kElfPfX) == 0 &&
            seg.memsz > 0) {
            append_clamped_region(out_regions, &count, &total_bytes, seg.vaddr, seg.memsz);
        }
    }

    // 2. Fallback for stripped single-segment RWX binaries or self-modifying RWX targets
    if (count == 0) {
        for (int i = 0; i < g_target.segment_count; ++i) {
            const re_segment_t &seg = g_target.segments[i];
            if (seg.p_type == kElfPtLoad && (seg.p_flags & kElfPfW) != 0 && seg.memsz > 0) {
                append_clamped_region(out_regions, &count, &total_bytes, seg.vaddr, seg.memsz);
            }
        }
    }
    if (count == 0) {
        for (int i = 0; i < g_target.section_count; ++i) {
            const re_section_t &sec = g_target.sections[i];
            if ((sec.sh_flags & kElfShfWrite) != 0 && sec.size > 0) {
                append_clamped_region(out_regions, &count, &total_bytes, sec.vaddr, sec.size);
            }
        }
    }

    // Sort regions by ascending virtual address and assign packed buffer offsets
    for (int i = 0; i < count; ++i) {
        for (int j = i + 1; j < count; ++j) {
            if (out_regions[j].vaddr < out_regions[i].vaddr) {
                const snap_data_region_t tmp = out_regions[i];
                out_regions[i]               = out_regions[j];
                out_regions[j]               = tmp;
            }
        }
    }

    size_t offset = 0;
    for (int i = 0; i < count; ++i) {
        out_regions[i].buf_offset = offset;
        offset += out_regions[i].size;
    }

    *out_total_bytes = offset;
    return count;
}

bool capture_vm_snapshot(vm_snapshot_t *snap, const char *tag_name) {
    if (snap == nullptr || !g_target.loaded) {
        return false;
    }

    snap_data_region_t regions[kSnapMaxDataRegions];
    kmemset(regions, 0, sizeof(regions));
    size_t data_needed = 0;
    const int reg_cnt  = discover_writable_target_regions(regions, &data_needed);

    // Allocate or reuse 32-KiB stack buffer in-place (zero fragmentation during stepping!)
    if (snap->stack_buf == nullptr || snap->stack_alloc_cap < kSnapStackSize) {
        uint8_t *new_stack = (uint8_t *)kmalloc(kSnapStackSize);
        if (new_stack == nullptr) {
            return false;
        }
        if (snap->stack_buf != nullptr) {
            kfree(snap->stack_buf);
        }
        snap->stack_buf       = new_stack;
        snap->stack_alloc_cap = kSnapStackSize;
    }

    // Allocate or reuse packed writable data buffer in-place
    if (data_needed > 0) {
        if (snap->data_buf == nullptr || snap->data_alloc_cap < data_needed) {
            uint8_t *new_data = (uint8_t *)kmalloc(data_needed);
            if (new_data == nullptr) {
                return false;
            }
            if (snap->data_buf != nullptr) {
                kfree(snap->data_buf);
            }
            snap->data_buf       = new_data;
            snap->data_alloc_cap = data_needed;
        }
    }

    copy_trunc(snap->tag, sizeof(snap->tag), tag_name ? tag_name : "snap");
    copy_trunc(snap->filepath, sizeof(snap->filepath), g_target.filepath);

    snap->state             = g_sandbox.state;
    snap->exit_code         = g_sandbox.exit_code;
    snap->last_fault_vector = g_sandbox.last_fault_vector;
    snap->last_fault_addr   = g_sandbox.last_fault_addr;
    snap->total_steps       = g_sandbox.total_steps_executed;
    snap->stdin_pos         = g_sandbox.stdin_pos;

    size_t out_len = g_sandbox.stdout_len;
    if (out_len >= SANDBOX_STDOUT_CAP) {
        out_len = SANDBOX_STDOUT_CAP - 1;
    }
    snap->stdout_len = out_len;
    kmemset(snap->stdout_tail, 0, sizeof(snap->stdout_tail));
    if (out_len > 0) {
        if (out_len <= sizeof(snap->stdout_tail)) {
            kmemcpy(snap->stdout_tail, g_sandbox.stdout_buf, out_len);
        } else {
            const size_t tail_off = out_len - sizeof(snap->stdout_tail);
            kmemcpy(snap->stdout_tail, g_sandbox.stdout_buf + tail_off, sizeof(snap->stdout_tail));
        }
    }

    snap->regs      = g_sandbox.regs;
    snap->prev_regs = g_sandbox.prev_regs;

    snap->stack_size = kSnapStackSize;
    kmemcpy(snap->stack_buf, (const void *)(uintptr_t)kSnapStackLow, kSnapStackSize);

    snap->region_count    = reg_cnt;
    snap->data_total_size = data_needed;
    for (int i = 0; i < kSnapMaxDataRegions; ++i) {
        snap->regions[i] = regions[i];
    }
    for (int i = 0; i < reg_cnt; ++i) {
        kmemcpy(snap->data_buf + regions[i].buf_offset,
                (const void *)(uintptr_t)regions[i].vaddr,
                regions[i].size);
    }

    snap->valid = true;
    return true;
}

bool restore_vm_snapshot(const vm_snapshot_t *snap, bool force_paused_step) {
    if (snap == nullptr || !snap->valid || !g_target.loaded) {
        return false;
    }
    if (snap->stack_buf == nullptr || snap->stack_size != kSnapStackSize) {
        return false;
    }

    // Ring-0 operates with CR0.WP = 0 so writing directly to [0x04000000, 0x06000000) always succeeds
    kmemcpy((void *)(uintptr_t)kSnapStackLow, snap->stack_buf, snap->stack_size);

    if (snap->data_total_size > 0 && snap->data_buf != nullptr) {
        for (int i = 0; i < snap->region_count; ++i) {
            const snap_data_region_t &r = snap->regions[i];
            if (r.size > 0 &&
                r.vaddr >= NEXUS_SANDBOX_BASE &&
                (r.vaddr + r.size) <= (NEXUS_SANDBOX_BASE + NEXUS_SANDBOX_SIZE) &&
                (r.buf_offset + r.size) <= snap->data_total_size) {
                kmemcpy((void *)(uintptr_t)r.vaddr, snap->data_buf + r.buf_offset, r.size);
            }
        }
    }

    // Keep disarmed software breakpoint saved_byte synchronized with restored memory
    for (int i = 0; i < SANDBOX_MAX_SW_BPS; ++i) {
        if (g_sandbox.sw_bps[i].active) {
            const uint64_t bp_addr = g_sandbox.sw_bps[i].addr;
            if (bp_addr >= NEXUS_SANDBOX_BASE &&
                bp_addr < (NEXUS_SANDBOX_BASE + NEXUS_SANDBOX_SIZE)) {
                g_sandbox.sw_bps[i].saved_byte = *(const uint8_t *)(uintptr_t)bp_addr;
            }
        }
    }

    g_sandbox.regs                 = snap->regs;
    g_sandbox.prev_regs            = snap->prev_regs;
    g_sandbox.exit_code            = snap->exit_code;
    g_sandbox.last_fault_vector    = snap->last_fault_vector;
    g_sandbox.last_fault_addr      = snap->last_fault_addr;
    g_sandbox.total_steps_executed = snap->total_steps;
    g_sandbox.stdin_pos            = snap->stdin_pos;

    size_t out_len = snap->stdout_len;
    if (out_len >= SANDBOX_STDOUT_CAP) {
        out_len = SANDBOX_STDOUT_CAP - 1;
    }
    g_sandbox.stdout_len = out_len;
    if (out_len == 0) {
        kmemset(g_sandbox.stdout_buf, 0, sizeof(g_sandbox.stdout_buf));
    } else if (out_len <= sizeof(snap->stdout_tail)) {
        kmemcpy(g_sandbox.stdout_buf, snap->stdout_tail, out_len);
        kmemset(g_sandbox.stdout_buf + out_len, 0, SANDBOX_STDOUT_CAP - out_len);
    } else {
        const size_t tail_off = out_len - sizeof(snap->stdout_tail);
        kmemcpy(g_sandbox.stdout_buf + tail_off, snap->stdout_tail, sizeof(snap->stdout_tail));
        kmemset(g_sandbox.stdout_buf + out_len, 0, SANDBOX_STDOUT_CAP - out_len);
    }

    if (force_paused_step) {
        g_sandbox.state = SANDBOX_PAUSED_STEP;
    } else {
        g_sandbox.state = (snap->state == SANDBOX_RUNNING) ? SANDBOX_PAUSED_STEP : snap->state;
    }
    g_sandbox.in_target_context = false;
    return true;
}

const vm_snapshot_t *find_named_snapshot(const char *tag) {
    if (tag == nullptr || tag[0] == '\0') {
        return nullptr;
    }
    for (int i = 0; i < SNAP_MAX_NAMED; ++i) {
        if (g_named_snaps[i].valid && kstrcmp(g_named_snaps[i].tag, tag) == 0) {
            return &g_named_snaps[i];
        }
    }
    return nullptr;
}

void format_hex_8(const uint8_t *bytes, size_t len, char *out_hex, size_t hex_cap, char *out_ascii) {
    static const char kHexDigits[] = "0123456789abcdef";
    size_t pos = 0;
    for (size_t i = 0; i < 8; ++i) {
        if (i < len) {
            const uint8_t b = bytes[i];
            if (pos + 3 < hex_cap) {
                out_hex[pos++] = kHexDigits[(b >> 4) & 0xFU];
                out_hex[pos++] = kHexDigits[b & 0xFU];
                if (i < 7) {
                    out_hex[pos++] = ' ';
                }
            }
            out_ascii[i] = kisprint((char)b) ? (char)b : '.';
        } else {
            if (pos + 3 < hex_cap) {
                out_hex[pos++] = ' ';
                out_hex[pos++] = ' ';
                if (i < 7) {
                    out_hex[pos++] = ' ';
                }
            }
            out_ascii[i] = ' ';
        }
    }
    out_hex[pos] = '\0';
    out_ascii[8] = '\0';
}

void diff_memory_chunk(uint64_t       vaddr,
                       const char    *region_label,
                       const uint8_t *old_bytes,
                       const uint8_t *new_bytes,
                       size_t         chunk_len,
                       int           *io_printed_chunks,
                       int           *io_total_chunks,
                       size_t        *io_modified_bytes) {
    bool changed = false;
    for (size_t b = 0; b < chunk_len; ++b) {
        if (old_bytes[b] != new_bytes[b]) {
            (*io_modified_bytes)++;
            changed = true;
        }
    }
    if (!changed) {
        return;
    }

    (*io_total_chunks)++;
    if (*io_printed_chunks >= kSnapDiffMaxChunks) {
        return;
    }
    (*io_printed_chunks)++;

    char old_hex[32];
    char new_hex[32];
    char old_asc[12];
    char new_asc[12];
    format_hex_8(old_bytes, chunk_len, old_hex, sizeof(old_hex), old_asc);
    format_hex_8(new_bytes, chunk_len, new_hex, sizeof(new_hex), new_asc);

    kprintf_color(COLOR_FG_PRIMARY, "\x1b[37m",
                  "  0x%08llx | %-10.10s | %s -> %s | %s\n",
                  (unsigned long long)vaddr,
                  region_label,
                  old_hex,
                  new_hex,
                  new_asc);
}

} // namespace

extern "C" void ttd_init(void) {
    for (int i = 0; i < TTD_RING_CAPACITY; ++i) {
        release_snapshot_slot(&g_ttd_ring[i]);
    }
    for (int i = 0; i < SNAP_MAX_NAMED; ++i) {
        release_snapshot_slot(&g_named_snaps[i]);
    }
    g_ttd_write_idx       = 0;
    g_ttd_count           = 0;
    g_ttd_auto_record     = true;
    g_last_target_path[0] = '\0';
}

extern "C" void ttd_clear_history(void) {
    for (int i = 0; i < TTD_RING_CAPACITY; ++i) {
        release_snapshot_slot(&g_ttd_ring[i]);
    }
    g_ttd_write_idx = 0;
    g_ttd_count     = 0;

    // Preserve named snapshots across `reset` on the same target binary for cross-input diffing,
    // while freeing stale named snapshots automatically when a different binary is loaded!
    if (g_target.loaded) {
        if (g_last_target_path[0] != '\0' &&
            kstrcmp(g_last_target_path, g_target.filepath) != 0) {
            for (int i = 0; i < SNAP_MAX_NAMED; ++i) {
                release_snapshot_slot(&g_named_snaps[i]);
            }
        }
        copy_trunc(g_last_target_path, sizeof(g_last_target_path), g_target.filepath);
    }
}

extern "C" void ttd_set_auto_record(bool enable) {
    g_ttd_auto_record = enable;
}

extern "C" bool ttd_get_auto_record(void) {
    return g_ttd_auto_record;
}

extern "C" void ttd_record_step_checkpoint(void) {
    if (!g_target.loaded || !g_ttd_auto_record || g_sandbox.regs.rip == 0) {
        return;
    }

    vm_snapshot_t *slot = &g_ttd_ring[g_ttd_write_idx];
    if (!capture_vm_snapshot(slot, "ttd")) {
        return;
    }

    g_ttd_write_idx = (g_ttd_write_idx + 1) % TTD_RING_CAPACITY;
    if (g_ttd_count < TTD_RING_CAPACITY) {
        g_ttd_count++;
    }
}

extern "C" bool ttd_reverse_step(uint32_t back_steps) {
    if (!g_target.loaded || g_ttd_count <= 0 || back_steps == 0) {
        return false;
    }

    const uint32_t pop_n = (back_steps > (uint32_t)g_ttd_count)
                               ? (uint32_t)g_ttd_count
                               : back_steps;
    const int target_idx = (g_ttd_write_idx - (int)pop_n + TTD_RING_CAPACITY) % TTD_RING_CAPACITY;

    const vm_snapshot_t *snap = &g_ttd_ring[target_idx];
    if (!restore_vm_snapshot(snap, true)) {
        return false;
    }

    // Invalidate popped slots while retaining their heap buffers for zero-alloc forward reuse
    for (uint32_t k = 1; k <= pop_n; ++k) {
        const int idx          = (g_ttd_write_idx - (int)k + TTD_RING_CAPACITY) % TTD_RING_CAPACITY;
        g_ttd_ring[idx].valid  = false;
    }
    g_ttd_write_idx = target_idx;
    g_ttd_count    -= (int)pop_n;

    if (g_sandbox.trace_count > 0) {
        if ((uint32_t)g_sandbox.trace_count > pop_n) {
            g_sandbox.trace_count -= (int)pop_n;
        } else {
            g_sandbox.trace_count = 0;
        }
    }

    return true;
}

extern "C" int ttd_history_depth(void) {
    return g_ttd_count;
}

extern "C" bool snap_save_named(const char *tag) {
    if (!g_target.loaded || tag == nullptr || tag[0] == '\0') {
        return false;
    }

    if (g_sandbox.regs.rip == 0) {
        if (!sandbox_reset_target("")) {
            return false;
        }
    }

    char clean_tag[32];
    copy_trunc(clean_tag, sizeof(clean_tag), tag);

    int slot_idx = -1;
    for (int i = 0; i < SNAP_MAX_NAMED; ++i) {
        if (g_named_snaps[i].valid && kstrcmp(g_named_snaps[i].tag, clean_tag) == 0) {
            slot_idx = i;
            break;
        }
    }
    if (slot_idx < 0) {
        for (int i = 0; i < SNAP_MAX_NAMED; ++i) {
            if (!g_named_snaps[i].valid) {
                slot_idx = i;
                break;
            }
        }
    }
    if (slot_idx < 0) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[SNAP] All %d named snapshot slots are full (overwrite an existing tag)\n",
                      SNAP_MAX_NAMED);
        return false;
    }

    copy_trunc(g_last_target_path, sizeof(g_last_target_path), g_target.filepath);
    return capture_vm_snapshot(&g_named_snaps[slot_idx], clean_tag);
}

extern "C" bool snap_restore_named(const char *tag) {
    if (!g_target.loaded || tag == nullptr || tag[0] == '\0') {
        return false;
    }

    char clean_tag[32];
    copy_trunc(clean_tag, sizeof(clean_tag), tag);

    const vm_snapshot_t *snap = find_named_snapshot(clean_tag);
    if (snap == nullptr) {
        return false;
    }
    if (snap->filepath[0] != '\0' && kstrcmp(snap->filepath, g_target.filepath) != 0) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[SNAP] Snapshot '%s' belongs to '%s' (current target: '%s')\n",
                      snap->tag, snap->filepath, g_target.filepath);
        return false;
    }

    return restore_vm_snapshot(snap, false);
}

extern "C" int snap_named_count(void) {
    int n = 0;
    for (int i = 0; i < SNAP_MAX_NAMED; ++i) {
        if (g_named_snaps[i].valid) {
            ++n;
        }
    }
    return n;
}

extern "C" void snap_list_all(void) {
    const int named_cnt = snap_named_count();
    kprintf_color(COLOR_NEON_CYAN, "\x1b[96m",
                  "=== TIME-TRAVEL & VM SNAPSHOTS | TTD History: %d / %d (auto_record=%s) | Named: %d / %d ===\n",
                  g_ttd_count,
                  TTD_RING_CAPACITY,
                  g_ttd_auto_record ? "ON" : "OFF",
                  named_cnt,
                  SNAP_MAX_NAMED);

    if (named_cnt == 0) {
        kprintf_color(COLOR_FG_DIM, "\x1b[90m",
                      "  (no named snapshots saved — use 'snap save <tag>')\n");
        return;
    }

    kprintf_color(COLOR_NEON_AMBER, "\x1b[93m",
                  "  %-16s | %-18s | %-18s | %-10s | %s\n",
                  "TAG", "RIP", "RSP", "STEPS", "MEM_KB");

    for (int i = 0; i < SNAP_MAX_NAMED; ++i) {
        const vm_snapshot_t &s = g_named_snaps[i];
        if (!s.valid) {
            continue;
        }
        const size_t mem_kb = (s.stack_size + s.data_total_size + 1023UL) / 1024UL;
        kprintf_color(COLOR_NEON_GREEN, "\x1b[92m",
                      "  %-16s | 0x%016llx | 0x%016llx | %-10llu | %llu KB\n",
                      s.tag,
                      (unsigned long long)s.regs.rip,
                      (unsigned long long)s.regs.rsp,
                      (unsigned long long)s.total_steps,
                      (unsigned long long)mem_kb);
    }
}

extern "C" void snap_diff_against_current(const char *tag) {
    if (!g_target.loaded) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m", "[SNAP DIFF] No target binary loaded.\n");
        return;
    }
    if (tag == nullptr || tag[0] == '\0') {
        kprintf_color(COLOR_NEON_AMBER, "\x1b[93m", "Usage: snap diff <tag>\n");
        return;
    }

    char clean_tag[32];
    copy_trunc(clean_tag, sizeof(clean_tag), tag);

    const vm_snapshot_t *snap = find_named_snapshot(clean_tag);
    if (snap == nullptr && kstrcasecmp(clean_tag, "ttd") == 0 && g_ttd_count > 0) {
        const int latest = (g_ttd_write_idx - 1 + TTD_RING_CAPACITY) % TTD_RING_CAPACITY;
        if (g_ttd_ring[latest].valid) {
            snap = &g_ttd_ring[latest];
        }
    }
    if (snap == nullptr) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[SNAP DIFF] Snapshot '%s' not found.\n", clean_tag);
        return;
    }

    kprintf_color(COLOR_NEON_CYAN, "\x1b[96m",
                  "=== VM SNAPSHOT DIFF: '%s' (step %llu) -> CURRENT (step %llu) ===\n",
                  snap->tag,
                  (unsigned long long)snap->total_steps,
                  (unsigned long long)g_sandbox.total_steps_executed);

    // 1. Compare all 16 GPRs + RIP + RFLAGS
    struct reg_pair_t {
        const char *name;
        uint64_t    old_val;
        uint64_t    new_val;
    };

    const uint64_t flag_mask = ~(RFLAGS_TF | RFLAGS_RF);
    const reg_pair_t reg_table[18] = {
        { "RIP",    snap->regs.rip,                 g_sandbox.regs.rip                 },
        { "RSP",    snap->regs.rsp,                 g_sandbox.regs.rsp                 },
        { "RBP",    snap->regs.rbp,                 g_sandbox.regs.rbp                 },
        { "RAX",    snap->regs.rax,                 g_sandbox.regs.rax                 },
        { "RBX",    snap->regs.rbx,                 g_sandbox.regs.rbx                 },
        { "RCX",    snap->regs.rcx,                 g_sandbox.regs.rcx                 },
        { "RDX",    snap->regs.rdx,                 g_sandbox.regs.rdx                 },
        { "RSI",    snap->regs.rsi,                 g_sandbox.regs.rsi                 },
        { "RDI",    snap->regs.rdi,                 g_sandbox.regs.rdi                 },
        { "R8",     snap->regs.r8,                  g_sandbox.regs.r8                  },
        { "R9",     snap->regs.r9,                  g_sandbox.regs.r9                  },
        { "R10",    snap->regs.r10,                 g_sandbox.regs.r10                 },
        { "R11",    snap->regs.r11,                 g_sandbox.regs.r11                 },
        { "R12",    snap->regs.r12,                 g_sandbox.regs.r12                 },
        { "R13",    snap->regs.r13,                 g_sandbox.regs.r13                 },
        { "R14",    snap->regs.r14,                 g_sandbox.regs.r14                 },
        { "R15",    snap->regs.r15,                 g_sandbox.regs.r15                 },
        { "RFLAGS", snap->regs.rflags & flag_mask,  g_sandbox.regs.rflags & flag_mask  }
    };

    int changed_regs = 0;
    for (int i = 0; i < 18; ++i) {
        if (reg_table[i].old_val != reg_table[i].new_val) {
            ++changed_regs;
            kprintf_color(COLOR_NEON_YELLOW, "\x1b[93m",
                          "  [REG] %-6s : 0x%016llx -> 0x%016llx\n",
                          reg_table[i].name,
                          (unsigned long long)reg_table[i].old_val,
                          (unsigned long long)reg_table[i].new_val);
        }
    }
    if (changed_regs == 0) {
        kprintf_color(COLOR_FG_DIM, "\x1b[90m",
                      "  [REG] All 16 GPRs + RIP + RFLAGS identical.\n");
    }

    // 2. Scan captured writable target data segments & active stack [min_rsp, STACK_TOP)
    int    printed_chunks = 0;
    int    total_chunks   = 0;
    size_t modified_bytes = 0;

    kprintf_color(COLOR_NEON_AMBER, "\x1b[93m",
                  "  %-10s | %-10s | %-23s -> %-23s | %s\n",
                  "VADDR", "REGION", "OLD HEX", "NEW HEX", "NEW ASCII");

    if (snap->data_total_size > 0 && snap->data_buf != nullptr) {
        for (int r_idx = 0; r_idx < snap->region_count; ++r_idx) {
            const snap_data_region_t &r = snap->regions[r_idx];
            if (r.size == 0 || (r.buf_offset + r.size) > snap->data_total_size) {
                continue;
            }
            const uint8_t *old_base = snap->data_buf + r.buf_offset;
            const uint8_t *new_base = (const uint8_t *)(uintptr_t)r.vaddr;

            for (size_t off = 0; off < r.size; off += 8UL) {
                const size_t   chunk_len   = (r.size - off >= 8UL) ? 8UL : (r.size - off);
                const uint64_t chunk_vaddr = r.vaddr + off;
                const re_section_t *sec    = re_section_for_vaddr(chunk_vaddr);
                const char *label = (sec != nullptr && sec->name[0] != '\0') ? sec->name : "DATA";

                diff_memory_chunk(chunk_vaddr,
                                  label,
                                  old_base + off,
                                  new_base + off,
                                  chunk_len,
                                  &printed_chunks,
                                  &total_chunks,
                                  &modified_bytes);
            }
        }
    }

    if (snap->stack_buf != nullptr && snap->stack_size == kSnapStackSize) {
        uint64_t min_rsp = NEXUS_SANDBOX_STACK_TOP;
        if (snap->regs.rsp >= kSnapStackLow &&
            snap->regs.rsp < NEXUS_SANDBOX_STACK_TOP &&
            snap->regs.rsp < min_rsp) {
            min_rsp = snap->regs.rsp;
        }
        if (g_sandbox.regs.rsp >= kSnapStackLow &&
            g_sandbox.regs.rsp < NEXUS_SANDBOX_STACK_TOP &&
            g_sandbox.regs.rsp < min_rsp) {
            min_rsp = g_sandbox.regs.rsp;
        }

        min_rsp &= ~0x7ULL;
        if (min_rsp < kSnapStackLow) {
            min_rsp = kSnapStackLow;
        }

        for (uint64_t vaddr = min_rsp; vaddr < NEXUS_SANDBOX_STACK_TOP; vaddr += 8ULL) {
            const size_t   stack_off = (size_t)(vaddr - kSnapStackLow);
            const uint8_t *old_ptr   = snap->stack_buf + stack_off;
            const uint8_t *new_ptr   = (const uint8_t *)(uintptr_t)vaddr;
            diff_memory_chunk(vaddr,
                              "STACK",
                              old_ptr,
                              new_ptr,
                              8UL,
                              &printed_chunks,
                              &total_chunks,
                              &modified_bytes);
        }
    }

    if (total_chunks == 0) {
        kprintf_color(COLOR_FG_DIM, "\x1b[90m",
                      "  (0 bytes modified across writable data segments & active stack)\n");
    } else if (total_chunks > printed_chunks) {
        kprintf_color(COLOR_FG_DIM, "\x1b[90m",
                      "  ... (%d additional changed 8-byte chunks omitted)\n",
                      total_chunks - printed_chunks);
    }

    kprintf_color(COLOR_NEON_GREEN, "\x1b[92m",
                  "[DIFF SUMMARY] Changed Regs: %d | Modified Memory: %llu bytes across %d chunks\n",
                  changed_regs,
                  (unsigned long long)modified_bytes,
                  total_chunks);
}
