#pragma once

#include "types.h"

EXTERN_C_BEGIN

typedef struct {
    uint32_t funcs_a;
    uint32_t funcs_b;
    uint32_t identical_funcs;
    uint32_t modified_funcs;
    uint32_t unmatched_a;
    uint32_t unmatched_b;
    uint32_t total_changed_bytes;
    uint32_t similarity_permille; // 0..1000 (e.g. 984 = 98.4%)
} bindiff_summary_t;

// Compare two ELF64 / PE32+ binaries in VFS or persistent /disk (e.g.
// `bindiff samples/crackme_01_xor disk/cracked_vault.elf`), or pass
// `path_b = "LIVE"` (or NULL) to diff the currently loaded in-memory patched
// target against its pristine on-disk VFS image `path_a`!
// Prints structural CFG similarity matrix, section deltas, and side-by-side
// instruction-level diffs (`- old` vs `+ new`), and bookmarks modified sites.
bool re_bindiff_run(const char *path_a, const char *path_b, bindiff_summary_t *out_summary);

EXTERN_C_END
