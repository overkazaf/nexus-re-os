#include "fuzzer.h"
#include "coverage.h"
#include "cross_arch.h"
#include "klibc.h"
#include "memory.h"
#include "re_core.h"
#include "sandbox.h"
#include "ui_shell.h"

// ============================================================================
// NEXUS-RE OS v7.0 SINGULARITY // In-Kernel Coverage-Guided Greybox Fuzzer
// Fast Ring-3 Snapshot Reset + Lighthouse 1-Byte Instruction Bitmap Feedback
// Two-Tier Mutation Scheduler: Stage-1 Deterministic Byte-Walk + Stage-2 Havoc
// Zero FPU/SSE instructions (-mno-sse -mno-mmx -ffreestanding -mcmodel=kernel)
// ============================================================================

#define ANSI_DIM     "\x1b[90m"
#define ANSI_RED     "\x1b[91m"
#define ANSI_GREEN   "\x1b[92m"
#define ANSI_AMBER   "\x1b[93m"
#define ANSI_MAGENTA "\x1b[95m"
#define ANSI_CYAN    "\x1b[96m"
#define ANSI_WHITE   "\x1b[97m"

namespace {

constexpr size_t   kFuzzBitmapBytes     = (size_t)(COV_WINDOW_SIZE / 8ULL); // 8192 B (65536 bits)
constexpr uint32_t kFuzzDefaultIters    = 400U;
constexpr uint32_t kFuzzMinIters        = 16U;
constexpr uint32_t kFuzzMaxIters        = 2000U;
constexpr uint32_t kFuzzExecStepBudget  = 50000U;
constexpr uint32_t kStage1MaxPositions  = 8U;
constexpr uint32_t kPrintableProbeCount = 95U;

// Heap-allocated campaign workspace so Ring-0 stack frames stay tiny (< 256 B)
struct fuzz_workspace_t {
    uint8_t seen_bitmap[kFuzzBitmapBytes]; // Cumulative 65536-bit coverage bitmap [0x04000000, 0x04010000)
    uint8_t base_bitmap[kFuzzBitmapBytes]; // Baseline seed coverage snapshot (iter 0)
    uint8_t best_bitmap[kFuzzBitmapBytes]; // Best/winning execution coverage snapshot
    uint8_t cur_bitmap[kFuzzBitmapBytes];  // Scratch per-iteration bitmap
    uint8_t tried_byte[kStage1MaxPositions][256]; // Stage-1 byte-walk tracker (2048 B)
    sw_bp_t saved_bps[SANDBOX_MAX_SW_BPS];        // Preserved user SW breakpoints
    uint8_t probe_order[kPrintableProbeCount];    // Deterministic 95-byte ASCII schedule
    char    seed_buf[FUZZ_MAX_INPUT];
    char    candidate[FUZZ_MAX_INPUT];
    char    best_input[FUZZ_MAX_INPUT];
};

struct exec_outcome_t {
    bool            launched;
    sandbox_state_t state;
    int             exit_code;
    uint32_t        unique_insns;
    uint32_t        new_cov_bits;
    uint64_t        first_new_vaddr;
    uint64_t        fault_rip;
    uint64_t        fault_vec;
};

// Persistent corpus & last campaign telemetry in .bss
fuzz_corpus_entry_t g_corpus[FUZZ_MAX_CORPUS];
uint32_t            g_corpus_new_bits[FUZZ_MAX_CORPUS];
uint64_t            g_corpus_first_pc[FUZZ_MAX_CORPUS];
int                 g_corpus_exit_code[FUZZ_MAX_CORPUS];
uint32_t            g_corpus_parent[FUZZ_MAX_CORPUS];
uint32_t            g_corpus_count      = 0U;

fuzz_stats_t        g_last_stats;
bool                g_has_campaign      = false;
char                g_last_target[96];
uint32_t            g_last_base_cov     = 0U;
int                 g_last_base_exit    = 0;
int                 g_last_win_exit     = 0;
uint64_t            g_last_win_vaddr    = 0ULL;
uint64_t            g_last_fault_rip    = 0ULL;
uint64_t            g_last_fault_vec    = 0ULL;
char                g_chain_buf[768];

inline void copy_cstr_clean(char *dst, size_t cap, const char *src) {
    if (!dst || cap == 0U) {
        return;
    }
    size_t i = 0U;
    if (src) {
        while (i + 1U < cap && src[i] != '\0' && src[i] != '\r' && src[i] != '\n') {
            dst[i] = src[i];
            ++i;
        }
    }
    dst[i] = '\0';
}

inline uint64_t xorshift64star(uint64_t *state) {
    uint64_t x = *state;
    if (x == 0ULL) {
        x = 0x9E3779B97F4A7C15ULL;
    }
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *state = x;
    return x * 0x2545F4914F6CDD1DULL;
}

// Build deterministic 95-byte printable ASCII probe order (0x20..0x7E without duplicates):
//   1. 'A'..'Z' (26 bytes: uppercase alpha)
//   2. '!'..'@' (32 bytes: '!'..'/', '0'..'9', ':'..'@')
//   3. 'a'..'z' (26 bytes: lowercase alpha)
//   4. '['..'`', '{'..'~', ' ' (11 bytes: remaining brackets/symbols/space)
void init_printable_probe_table(uint8_t *tbl) {
    uint32_t idx = 0U;
    for (uint8_t c = (uint8_t)'A'; c <= (uint8_t)'Z'; ++c) {
        tbl[idx++] = c;
    }
    for (uint8_t c = (uint8_t)'!'; c <= (uint8_t)'@'; ++c) {
        tbl[idx++] = c;
    }
    for (uint8_t c = (uint8_t)'a'; c <= (uint8_t)'z'; ++c) {
        tbl[idx++] = c;
    }
    for (uint8_t c = (uint8_t)'['; c <= (uint8_t)'`'; ++c) {
        tbl[idx++] = c;
    }
    for (uint8_t c = (uint8_t)'{'; c <= (uint8_t)'~'; ++c) {
        tbl[idx++] = c;
    }
    tbl[idx++] = (uint8_t)' ';
}

void format_escaped_str(const char *src, uint16_t len, char *out, size_t cap) {
    if (!out || cap == 0U) {
        return;
    }
    size_t w = 0U;
    for (uint16_t i = 0U; i < len && src[i] != '\0'; ++i) {
        const uint8_t b = (uint8_t)src[i];
        if (b >= 0x20U && b <= 0x7EU && b != (uint8_t)'"' && b != (uint8_t)'\\') {
            if (w + 1U >= cap) {
                break;
            }
            out[w++] = (char)b;
        } else if (b == (uint8_t)'"' || b == (uint8_t)'\\') {
            if (w + 2U >= cap) {
                break;
            }
            out[w++] = '\\';
            out[w++] = (char)b;
        } else {
            static const char kHex[] = "0123456789ABCDEF";
            if (w + 4U >= cap) {
                break;
            }
            out[w++] = '\\';
            out[w++] = 'x';
            out[w++] = kHex[(b >> 4) & 0xFU];
            out[w++] = kHex[b & 0xFU];
        }
    }
    out[w] = '\0';
}

void format_hex_preview(const char *src, uint16_t len, char *out, size_t cap) {
    if (!out || cap == 0U) {
        return;
    }
    static const char kHex[] = "0123456789ABCDEF";
    size_t w = 0U;
    if (len == 0U) {
        copy_cstr_clean(out, cap, "<empty>");
        return;
    }
    for (uint16_t i = 0U; i < len; ++i) {
        const uint8_t b = (uint8_t)src[i];
        if (i > 0U) {
            if (w + 5U >= cap) {
                if (w + 4U < cap) {
                    out[w++] = ' ';
                    out[w++] = '.';
                    out[w++] = '.';
                    out[w++] = '.';
                }
                break;
            }
            out[w++] = ' ';
        } else if (w + 3U >= cap) {
            break;
        }
        out[w++] = kHex[(b >> 4) & 0xFU];
        out[w++] = kHex[b & 0xFU];
    }
    out[w] = '\0';
}

void format_sym_location(uint64_t vaddr, char *out, size_t cap) {
    if (!out || cap == 0U) {
        return;
    }
    if (vaddr == 0ULL) {
        copy_cstr_clean(out, cap, "<entry>");
        return;
    }
    if (g_target.loaded) {
        char     sname[48];
        uint64_t delta = 0ULL;
        if (re_symbol_at(vaddr, sname, sizeof(sname), &delta) && sname[0] != '\0' && delta == 0ULL) {
            ksnprintf(out, cap, "<%s>", sname);
            return;
        }
        for (int i = 0; i < g_target.function_count; ++i) {
            const re_function_t &fn = g_target.functions[i];
            if (vaddr >= fn.start_addr && vaddr < fn.end_addr) {
                if (vaddr == fn.start_addr) {
                    ksnprintf(out, cap, "<%s>", fn.name);
                } else {
                    ksnprintf(out, cap, "<%s+0x%llx>",
                              fn.name, (unsigned long long)(vaddr - fn.start_addr));
                }
                return;
            }
        }
        if (re_symbol_at(vaddr, sname, sizeof(sname), &delta) && sname[0] != '\0' && delta < 0x4000ULL) {
            ksnprintf(out, cap, "<%s+0x%llx>", sname, (unsigned long long)delta);
            return;
        }
    }
    ksnprintf(out, cap, "<sub_%llx>", (unsigned long long)vaddr);
}

bool corpus_contains_input(const char *candidate) {
    for (uint32_t i = 0U; i < g_corpus_count; ++i) {
        if (g_corpus[i].used && kstrcmp(g_corpus[i].input, candidate) == 0) {
            return true;
        }
    }
    return false;
}

uint32_t record_corpus_entry(const char *input_str,
                             uint32_t cov_insns,
                             uint32_t iter_found,
                             bool unlocked_exit0,
                             bool triggered_fault,
                             uint32_t new_bits,
                             uint64_t first_new_vaddr,
                             int exit_code,
                             uint32_t parent_idx) {
    uint32_t slot = 0U;
    if (g_corpus_count < (uint32_t)FUZZ_MAX_CORPUS) {
        slot = g_corpus_count++;
    } else {
        // Preserve terminal winning/crashing milestone in final slot if table is saturated
        slot = (uint32_t)(FUZZ_MAX_CORPUS - 1);
    }

    fuzz_corpus_entry_t &ent = g_corpus[slot];
    kmemset(&ent, 0, sizeof(ent));
    ent.used = true;
    kstrncpy(ent.input, input_str ? input_str : "", FUZZ_MAX_INPUT - 1);
    ent.input[FUZZ_MAX_INPUT - 1] = '\0';
    ent.len                       = (uint16_t)kstrlen(ent.input);
    ent.cov_insns                 = cov_insns;
    ent.iter_found                = iter_found;
    ent.unlocked_exit0            = unlocked_exit0;
    ent.triggered_fault           = triggered_fault;

    g_corpus_new_bits[slot]  = new_bits;
    g_corpus_first_pc[slot]  = first_new_vaddr;
    g_corpus_exit_code[slot] = exit_code;
    g_corpus_parent[slot]    = parent_idx;
    return slot;
}

void reset_stage1_for_parent(fuzz_workspace_t *ws,
                             const fuzz_corpus_entry_t &parent,
                             uint32_t next_start_pos,
                             uint32_t *out_start_pos) {
    kmemset(ws->tried_byte, 0, sizeof(ws->tried_byte));
    const uint32_t limit = (parent.len < (uint16_t)kStage1MaxPositions)
                               ? (uint32_t)parent.len
                               : kStage1MaxPositions;
    for (uint32_t p = 0U; p < limit; ++p) {
        ws->tried_byte[p][(uint8_t)parent.input[p]] = 1U;
    }
    if (limit > 0U) {
        *out_start_pos = (next_start_pos < limit) ? next_start_pos : 0U;
    } else {
        *out_start_pos = 0U;
    }
}

// Pick next Stage-1 deterministic mutation; returns true if an untried byte was generated
bool next_stage1_mutation(fuzz_workspace_t *ws,
                          const fuzz_corpus_entry_t &parent,
                          uint32_t stage1_start_pos,
                          uint32_t *out_mutated_pos,
                          bool *out_was_extension) {
    const uint32_t limit = (parent.len < (uint16_t)kStage1MaxPositions)
                               ? (uint32_t)parent.len
                               : kStage1MaxPositions;

    // 1) In-place deterministic byte-walk across positions [0 .. min(parent.len, 8) - 1]
    for (uint32_t off = 0U; off < limit; ++off) {
        const uint32_t pos = (stage1_start_pos + off) % limit;
        for (uint32_t bi = 0U; bi < kPrintableProbeCount; ++bi) {
            const uint8_t b = ws->probe_order[bi];
            if (ws->tried_byte[pos][b] == 0U) {
                ws->tried_byte[pos][b] = 1U;
                kmemcpy(ws->candidate, parent.input, FUZZ_MAX_INPUT);
                ws->candidate[FUZZ_MAX_INPUT - 1] = '\0';
                ws->candidate[pos]                = (char)b;
                *out_mutated_pos                  = pos;
                *out_was_extension                = false;
                return true;
            }
        }
    }

    // 2) If short seed (< 8 bytes) exhausted all in-place positions, probe +1 byte extension
    if ((uint32_t)parent.len < kStage1MaxPositions &&
        (uint32_t)parent.len + 1U < (uint32_t)FUZZ_MAX_INPUT) {
        const uint32_t ext_pos = (uint32_t)parent.len;
        for (uint32_t bi = 0U; bi < kPrintableProbeCount; ++bi) {
            const uint8_t b = ws->probe_order[bi];
            if (ws->tried_byte[ext_pos][b] == 0U) {
                ws->tried_byte[ext_pos][b] = 1U;
                kmemcpy(ws->candidate, parent.input, FUZZ_MAX_INPUT);
                ws->candidate[ext_pos]      = (char)b;
                ws->candidate[ext_pos + 1U] = '\0';
                *out_mutated_pos            = ext_pos;
                *out_was_extension          = true;
                return true;
            }
        }
    }

    return false;
}

uint8_t sanitize_non_nul_byte(uint8_t b) {
    if (b == 0x00U) {
        return 0x01U;
    }
    if (b == (uint8_t)'\n' || b == (uint8_t)'\r') {
        return (uint8_t)'_';
    }
    return b;
}

// Stage-2 AFL-style Havoc mutator using xorshift64* PRNG
void generate_havoc_mutation(fuzz_workspace_t *ws,
                             uint32_t active_idx,
                             uint64_t *rng_state) {
    static const uint8_t kMagicBytes[12] = {
        0x00U, 0x01U, 0x1FU, 0x20U, 0x21U, 0x7EU,
        0x7FU, 0x80U, 0xAAU, 0xEFU, 0xFEU, 0xFFU
    };

    // Bias 75% toward active highest-coverage corpus entry, 25% across entire corpus
    uint32_t base_idx = active_idx;
    if (g_corpus_count > 1U && (xorshift64star(rng_state) & 3ULL) == 0ULL) {
        base_idx = (uint32_t)(xorshift64star(rng_state) % (uint64_t)g_corpus_count);
    }

    kmemcpy(ws->candidate, g_corpus[base_idx].input, FUZZ_MAX_INPUT);
    ws->candidate[FUZZ_MAX_INPUT - 1] = '\0';
    uint32_t cur_len = (uint32_t)kstrlen(ws->candidate);
    if (cur_len == 0U) {
        ws->candidate[0] = 'A';
        ws->candidate[1] = '\0';
        cur_len          = 1U;
    }

    const uint32_t stack_ops = 1U + (uint32_t)(xorshift64star(rng_state) % 4ULL);
    for (uint32_t s = 0U; s < stack_ops; ++s) {
        const uint64_t r  = xorshift64star(rng_state);
        const uint32_t op = (uint32_t)(r % 5ULL);

        if (op == 0U && cur_len > 0U) {
            // Random bit-flip
            const uint32_t pos = (uint32_t)((r >> 8) % (uint64_t)cur_len);
            const uint8_t  bit = (uint8_t)(1U << ((r >> 16) & 7ULL));
            const uint8_t  nb  = sanitize_non_nul_byte((uint8_t)ws->candidate[pos] ^ bit);
            ws->candidate[pos] = (char)nb;
        } else if (op == 1U && cur_len > 0U) {
            // Byte arithmetic +/- 1..16
            const uint32_t pos   = (uint32_t)((r >> 8) % (uint64_t)cur_len);
            const int32_t  delta = (int32_t)(((r >> 16) % 16ULL) + 1ULL);
            const uint8_t  orig  = (uint8_t)ws->candidate[pos];
            const uint8_t  raw   = ((r & 0x80ULL) != 0ULL)
                                       ? (uint8_t)(orig + (uint8_t)delta)
                                       : (uint8_t)(orig - (uint8_t)delta);
            ws->candidate[pos]   = (char)sanitize_non_nul_byte(raw);
        } else if (op == 2U && cur_len > 0U) {
            // Magic boundary byte injection (0x00 truncates when pos > 0; 0x7F/0x80/0xFF test sign boundaries)
            const uint32_t pos = (uint32_t)((r >> 8) % (uint64_t)cur_len);
            const uint8_t  mb  = kMagicBytes[(r >> 16) % 12ULL];
            if (mb == 0x00U) {
                if (pos > 0U) {
                    ws->candidate[pos] = '\0';
                    cur_len            = pos;
                } else {
                    ws->candidate[0] = (char)0xFFU;
                }
            } else {
                ws->candidate[pos] = (char)sanitize_non_nul_byte(mb);
            }
        } else if (op == 3U && cur_len + 1U < (uint32_t)FUZZ_MAX_INPUT) {
            // Length extension (+1..4 bytes)
            uint32_t add_n = 1U + (uint32_t)((r >> 8) % 4ULL);
            if (cur_len + add_n >= (uint32_t)FUZZ_MAX_INPUT) {
                add_n = (uint32_t)(FUZZ_MAX_INPUT - 1) - cur_len;
            }
            for (uint32_t k = 0U; k < add_n; ++k) {
                const uint64_t er = xorshift64star(rng_state);
                uint8_t        eb = 0U;
                if ((er & 3ULL) == 0ULL) {
                    eb = sanitize_non_nul_byte(kMagicBytes[(er >> 8) % 12ULL]);
                } else {
                    eb = ws->probe_order[(er >> 8) % kPrintableProbeCount];
                }
                ws->candidate[cur_len++] = (char)eb;
            }
            ws->candidate[cur_len] = '\0';
        } else if (cur_len >= 2U) {
            // Byte transpose / printable overwrite
            const uint32_t p1 = (uint32_t)((r >> 8) % (uint64_t)cur_len);
            const uint32_t p2 = (uint32_t)((r >> 16) % (uint64_t)cur_len);
            if (p1 != p2) {
                const char tmp    = ws->candidate[p1];
                ws->candidate[p1] = ws->candidate[p2];
                ws->candidate[p2] = tmp;
            } else {
                ws->candidate[p1] = (char)ws->probe_order[(r >> 24) % kPrintableProbeCount];
            }
        }
    }
    ws->candidate[cur_len] = '\0';
}

// Execute candidate once in Ring-3 snapshot sandbox and harvest 1-byte Lighthouse coverage
void execute_and_harvest(fuzz_workspace_t *ws,
                         const char *input_str,
                         bool update_seen_bitmap,
                         exec_outcome_t *out) {
    kmemset(out, 0, sizeof(*out));
    cov_reset_live();
    if (!sandbox_reset_target(input_str)) {
        out->launched = false;
        return;
    }

    const uint64_t entry_rip = g_sandbox.regs.rip;
    out->launched            = sandbox_continue(kFuzzExecStepBudget);

    if (entry_rip != 0ULL && cov_get_hit_count(entry_rip) == 0U) {
        cov_record_pc(entry_rip);
    }

    out->state     = g_sandbox.state;
    out->exit_code = g_sandbox.exit_code;
    if (out->state == SANDBOX_FAULTED) {
        out->fault_rip = (g_sandbox.regs.rip != 0ULL) ? g_sandbox.regs.rip : g_sandbox.last_fault_addr;
        out->fault_vec = g_sandbox.last_fault_vector;
    }

    kmemset(ws->cur_bitmap, 0, sizeof(ws->cur_bitmap));
    uint32_t uniq         = 0U;
    uint32_t newly_seen   = 0U;
    uint64_t first_new_pc = 0ULL;

    for (uint32_t off = 0U; off < (uint32_t)COV_WINDOW_SIZE; ++off) {
        if (cov_get_hit_count(COV_WINDOW_BASE + (uint64_t)off) > 0U) {
            ++uniq;
            const uint32_t byte_idx = off >> 3;
            const uint8_t  bit_mask = (uint8_t)(1U << (off & 7U));
            ws->cur_bitmap[byte_idx] |= bit_mask;
            if ((ws->seen_bitmap[byte_idx] & bit_mask) == 0U) {
                ++newly_seen;
                if (first_new_pc == 0ULL) {
                    first_new_pc = COV_WINDOW_BASE + (uint64_t)off;
                }
                if (update_seen_bitmap) {
                    ws->seen_bitmap[byte_idx] |= bit_mask;
                }
            }
        }
    }

    out->unique_insns    = uniq;
    out->new_cov_bits    = newly_seen;
    out->first_new_vaddr = first_new_pc;
}

uint64_t find_first_diff_vaddr(const uint8_t *base_bm, const uint8_t *best_bm) {
    for (uint32_t byte_idx = 0U; byte_idx < (uint32_t)kFuzzBitmapBytes; ++byte_idx) {
        const uint8_t diff = (uint8_t)(best_bm[byte_idx] & (uint8_t)(~base_bm[byte_idx]));
        if (diff != 0U) {
            for (uint32_t bit = 0U; bit < 8U; ++bit) {
                if ((diff & (uint8_t)(1U << bit)) != 0U) {
                    return COV_WINDOW_BASE + (uint64_t)((byte_idx << 3) + bit);
                }
            }
        }
    }
    return 0ULL;
}

uint32_t count_total_seen_bits(const uint8_t *seen_bm) {
    uint32_t total = 0U;
    for (uint32_t byte_idx = 0U; byte_idx < (uint32_t)kFuzzBitmapBytes; ++byte_idx) {
        uint8_t v = seen_bm[byte_idx];
        while (v != 0U) {
            v &= (uint8_t)(v - 1U);
            ++total;
        }
    }
    return total;
}

void build_corpus_chain_line(char *out_buf, size_t cap) {
    if (!out_buf || cap == 0U) {
        return;
    }
    out_buf[0] = '\0';
    size_t pos = 0U;

    for (uint32_t i = 0U; i < g_corpus_count; ++i) {
        if (!g_corpus[i].used) {
            continue;
        }
        char esc[64];
        format_escaped_str(g_corpus[i].input, g_corpus[i].len, esc, sizeof(esc));

        const char *tag = "";
        if (g_corpus[i].unlocked_exit0) {
            tag = " [EXIT=0 SOLUTION]";
        } else if (g_corpus[i].triggered_fault) {
            tag = " [FAULT/CRASH]";
        }

        char seg[112];
        ksnprintf(seg, sizeof(seg), "%s#%02u \"%s\"%s",
                  (i > 0U) ? " -> " : "",
                  i,
                  esc,
                  tag);

        const size_t slen = kstrlen(seg);
        if (pos + slen + 1U >= cap) {
            if (pos + 4U < cap) {
                kstrcpy(out_buf + pos, "...");
            }
            break;
        }
        kmemcpy(out_buf + pos, seg, slen + 1U);
        pos += slen;
    }
}

void print_corpus_rows(void) {
    for (uint32_t i = 0U; i < g_corpus_count; ++i) {
        const fuzz_corpus_entry_t &ent = g_corpus[i];
        if (!ent.used) {
            continue;
        }

        char esc[64];
        char hex[80];
        format_escaped_str(ent.input, ent.len, esc, sizeof(esc));
        format_hex_preview(ent.input, ent.len, hex, sizeof(hex));

        uint32_t    fg   = COLOR_FG_PRIMARY;
        const char *ansi = ANSI_WHITE;
        const char *badge = "";

        if (ent.unlocked_exit0) {
            fg    = COLOR_NEON_GREEN;
            ansi  = ANSI_GREEN;
            badge = " [EXIT=0 SOLUTION]";
        } else if (ent.triggered_fault) {
            fg    = COLOR_NEON_RED;
            ansi  = ANSI_RED;
            badge = " [FAULT/CRASH]";
        } else if (i == 0U) {
            fg    = COLOR_NEON_CYAN;
            ansi  = ANSI_CYAN;
            badge = " [SEED]";
        } else {
            fg    = COLOR_NEON_AMBER;
            ansi  = ANSI_AMBER;
        }

        if (i == 0U) {
            kprintf_color(fg, ansi,
                          "    [#%02u] iter=%04u | len=%2u | cov=%4u insns | exit=%d | \"%s\" [%s]%s\n",
                          i,
                          ent.iter_found,
                          (unsigned)ent.len,
                          ent.cov_insns,
                          g_corpus_exit_code[i],
                          esc,
                          hex,
                          badge);
        } else if (g_corpus_first_pc[i] != 0ULL) {
            char sym_loc[64];
            format_sym_location(g_corpus_first_pc[i], sym_loc, sizeof(sym_loc));
            kprintf_color(fg, ansi,
                          "    [#%02u] iter=%04u | len=%2u | cov=%4u insns (+%u new @ 0x%08llx %s) | \"%s\" [%s]%s\n",
                          i,
                          ent.iter_found,
                          (unsigned)ent.len,
                          ent.cov_insns,
                          g_corpus_new_bits[i],
                          (unsigned long long)g_corpus_first_pc[i],
                          sym_loc,
                          esc,
                          hex,
                          badge);
        } else {
            kprintf_color(fg, ansi,
                          "    [#%02u] iter=%04u | len=%2u | cov=%4u insns | exit=%d | \"%s\" [%s]%s\n",
                          i,
                          ent.iter_found,
                          (unsigned)ent.len,
                          ent.cov_insns,
                          g_corpus_exit_code[i],
                          esc,
                          hex,
                          badge);
        }
    }
}

} // namespace

EXTERN_C_BEGIN

void fuzz_reset(void) {
    kmemset(g_corpus, 0, sizeof(g_corpus));
    kmemset(g_corpus_new_bits, 0, sizeof(g_corpus_new_bits));
    kmemset(g_corpus_first_pc, 0, sizeof(g_corpus_first_pc));
    kmemset(g_corpus_exit_code, 0, sizeof(g_corpus_exit_code));
    kmemset(g_corpus_parent, 0, sizeof(g_corpus_parent));
    g_corpus_count   = 0U;

    kmemset(&g_last_stats, 0, sizeof(g_last_stats));
    kmemset(g_last_target, 0, sizeof(g_last_target));
    kmemset(g_chain_buf, 0, sizeof(g_chain_buf));
    g_has_campaign   = false;
    g_last_base_cov  = 0U;
    g_last_base_exit = 0;
    g_last_win_exit  = 0;
    g_last_win_vaddr = 0ULL;
    g_last_fault_rip = 0ULL;
    g_last_fault_vec = 0ULL;
}

void fuzz_init(void) {
    fuzz_reset();
}

bool fuzz_run_campaign(uint32_t max_iters, const char *initial_seed, fuzz_stats_t *out_stats) {
    if (out_stats != nullptr) {
        kmemset(out_stats, 0, sizeof(*out_stats));
    }

    if (!g_target.loaded) {
        kprintf_color(COLOR_NEON_RED, ANSI_RED,
                      "[FUZZ] No target binary loaded. Use 'open samples/<name>' first.\n");
        return false;
    }

    if (!cross_arch_is_native_x86_64()) {
        kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                      "[FUZZ] Target architecture is %s (non-x86_64); Ring-3 snapshot fuzzer requires native x86_64.\n",
                      cross_arch_name(g_target.elf_machine, g_target.is_pe64));
        return false;
    }

    uint32_t budget_iters = (max_iters == 0U) ? kFuzzDefaultIters : max_iters;
    if (budget_iters < kFuzzMinIters) {
        budget_iters = kFuzzMinIters;
    } else if (budget_iters > kFuzzMaxIters) {
        budget_iters = kFuzzMaxIters;
    }

    fuzz_workspace_t *ws = (fuzz_workspace_t *)kzalloc(sizeof(fuzz_workspace_t));
    if (ws == nullptr) {
        kprintf_color(COLOR_NEON_RED, ANSI_RED,
                      "[FUZZ] Out of kernel heap allocating greybox fuzzer bitmap workspace!\n");
        return false;
    }

    if (initial_seed != nullptr && initial_seed[0] != '\0') {
        copy_cstr_clean(ws->seed_buf, sizeof(ws->seed_buf), initial_seed);
    }
    if (ws->seed_buf[0] == '\0') {
        copy_cstr_clean(ws->seed_buf, sizeof(ws->seed_buf), "AAAA");
    }

    fuzz_reset();
    copy_cstr_clean(g_last_target, sizeof(g_last_target), g_target.filepath);
    init_printable_probe_table(ws->probe_order);

    // Temporarily suspend user SW breakpoints & instruction disasm trace logging during fast fuzz loop
    const bool saved_trace_rec = g_sandbox.trace_recording;
    kmemcpy(ws->saved_bps, g_sandbox.sw_bps, sizeof(ws->saved_bps));
    sandbox_clear_all_sw_bps();
    g_sandbox.trace_recording = false;

    char seed_esc[64];
    format_escaped_str(ws->seed_buf, (uint16_t)kstrlen(ws->seed_buf), seed_esc, sizeof(seed_esc));
    kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                  "[FUZZ] NEXUS v7.0 Greybox Snapshot Fuzzer | target='%s' | seed=\"%s\" | max_iters=%u\n",
                  g_target.filepath,
                  seed_esc,
                  budget_iters);

    // -------------------------------------------------------------------------
    // Iteration 0: Baseline Seed Execution & Coverage Snapshot
    // -------------------------------------------------------------------------
    exec_outcome_t base_res;
    execute_and_harvest(ws, ws->seed_buf, true, &base_res);
    if (!base_res.launched && g_sandbox.regs.rip == 0ULL) {
        g_sandbox.trace_recording = saved_trace_rec;
        kmemcpy(g_sandbox.sw_bps, ws->saved_bps, sizeof(ws->saved_bps));
        kfree(ws);
        kprintf_color(COLOR_NEON_RED, ANSI_RED,
                      "[FUZZ] Failed to initialize Ring-3 target snapshot for baseline seed.\n");
        return false;
    }

    kmemcpy(ws->base_bitmap, ws->cur_bitmap, kFuzzBitmapBytes);
    kmemcpy(ws->best_bitmap, ws->cur_bitmap, kFuzzBitmapBytes);
    kmemcpy(ws->best_input, ws->seed_buf, FUZZ_MAX_INPUT);

    const int baseline_exit_code = base_res.exit_code;
    const bool seed_faulted      = (base_res.state == SANDBOX_FAULTED);

    g_last_base_cov  = base_res.unique_insns;
    g_last_base_exit = baseline_exit_code;
    g_last_win_exit  = baseline_exit_code;

    fuzz_stats_t stats;
    kmemset(&stats, 0, sizeof(stats));
    stats.total_execs    = 1U;
    stats.best_cov_insns = base_res.unique_insns;
    kmemcpy(stats.winning_input, ws->seed_buf, FUZZ_MAX_INPUT);

    uint32_t active_idx = record_corpus_entry(ws->seed_buf,
                                              base_res.unique_insns,
                                              0U,
                                              false,
                                              seed_faulted,
                                              base_res.new_cov_bits,
                                              0ULL,
                                              baseline_exit_code,
                                              0U);
    stats.corpus_count = g_corpus_count;

    bool last_exec_is_best = true;
    if (seed_faulted) {
        stats.faults_found = 1U;
        g_last_fault_rip   = base_res.fault_rip;
        g_last_fault_vec   = base_res.fault_vec;
    }

    // Seed deterministic xorshift64* state for Stage-2 Havoc
    uint64_t rng_state = 0x9E3779B97F4A7C15ULL ^
                         ((uint64_t)kcrc32(ws->seed_buf, kstrlen(ws->seed_buf)) << 1) ^
                         g_target.entry_vaddr;
    if (rng_state == 0ULL) {
        rng_state = 0xCAFEBABE1337BEEFULL;
    }

    uint32_t stage1_start_pos = 0U;
    reset_stage1_for_parent(ws, g_corpus[active_idx], 0U, &stage1_start_pos);

    // -------------------------------------------------------------------------
    // Iterations 1 .. budget_iters: Stage-1 Deterministic Byte-Walk + Stage-2 Havoc
    // -------------------------------------------------------------------------
    if (!seed_faulted) {
        for (uint32_t iter = 1U; iter <= budget_iters; ++iter) {
            uint32_t mutated_pos   = 0U;
            bool     was_extension = false;
            const bool used_stage1 = next_stage1_mutation(ws,
                                                          g_corpus[active_idx],
                                                          stage1_start_pos,
                                                          &mutated_pos,
                                                          &was_extension);
            if (!used_stage1) {
                generate_havoc_mutation(ws, active_idx, &rng_state);
            }

            exec_outcome_t cur_res;
            execute_and_harvest(ws, ws->candidate, true, &cur_res);
            stats.total_execs++;
            last_exec_is_best = false;

            const bool unlocked_exit0 = (baseline_exit_code != 0 &&
                                         cur_res.state == SANDBOX_EXITED &&
                                         cur_res.exit_code == 0);
            const bool triggered_fault = (cur_res.state == SANDBOX_FAULTED);
            const bool has_new_cov     = (cur_res.new_cov_bits > 0U);

            if (cur_res.unique_insns > stats.best_cov_insns) {
                stats.best_cov_insns = cur_res.unique_insns;
            }

            if (has_new_cov || unlocked_exit0 || triggered_fault) {
                uint32_t new_slot = active_idx;
                if (!corpus_contains_input(ws->candidate) || unlocked_exit0 || triggered_fault) {
                    new_slot = record_corpus_entry(ws->candidate,
                                                   cur_res.unique_insns,
                                                   iter,
                                                   unlocked_exit0,
                                                   triggered_fault,
                                                   cur_res.new_cov_bits,
                                                   cur_res.first_new_vaddr,
                                                   cur_res.exit_code,
                                                   active_idx);
                    stats.corpus_count = g_corpus_count;
                }

                // Promote newly discovered coverage state as active Stage-1 parent
                active_idx = new_slot;
                kmemcpy(ws->best_input, ws->candidate, FUZZ_MAX_INPUT);
                kmemcpy(ws->best_bitmap, ws->cur_bitmap, kFuzzBitmapBytes);
                kmemcpy(stats.winning_input, ws->candidate, FUZZ_MAX_INPUT);
                g_last_win_exit   = cur_res.exit_code;
                last_exec_is_best = true;

                if (cur_res.first_new_vaddr != 0ULL) {
                    g_last_win_vaddr = cur_res.first_new_vaddr;
                }

                if (unlocked_exit0) {
                    stats.exit0_solutions++;
                    break; // Immediate victory early-exit!
                }

                if (triggered_fault) {
                    stats.faults_found++;
                    g_last_fault_rip = cur_res.fault_rip;
                    g_last_fault_vec = cur_res.fault_vec;
                    break; // Immediate crash discovery early-exit!
                }

                if (used_stage1) {
                    const uint32_t next_pos = mutated_pos + 1U;
                    reset_stage1_for_parent(ws, g_corpus[active_idx], next_pos, &stage1_start_pos);
                    if (was_extension) {
                        // Lock prefix bytes on pure +1 length extension so progressive append stays O(N)
                        for (uint32_t p = 0U; p <= mutated_pos && p < kStage1MaxPositions; ++p) {
                            kmemset(ws->tried_byte[p], 1, 256);
                        }
                    }
                } else {
                    reset_stage1_for_parent(ws, g_corpus[active_idx], 0U, &stage1_start_pos);
                }
            }
        }
    }

    // -------------------------------------------------------------------------
    // Restore Best/Winning Execution Path to Live Lighthouse HUD Gutter
    // -------------------------------------------------------------------------
    if (!last_exec_is_best) {
        exec_outcome_t replay_res;
        execute_and_harvest(ws, ws->best_input, false, &replay_res);
    }

    const uint32_t cumulative_cov = count_total_seen_bits(ws->seen_bitmap);

    // Restore user SW breakpoints & trace flag after sandbox runs finish
    g_sandbox.trace_recording = saved_trace_rec;
    kmemcpy(g_sandbox.sw_bps, ws->saved_bps, sizeof(ws->saved_bps));

    // Auto-bookmark winning unlocked block or crash RIP & light up 1280x800 HUD coverage gutter
    g_ui.show_cov_gutter = true;
    g_ui.dirty           = true;

    const char *applied_bookmark = nullptr;
    uint64_t    bookmark_vaddr   = 0ULL;

    if (stats.exit0_solutions > 0U) {
        if (g_last_win_vaddr == 0ULL) {
            g_last_win_vaddr = find_first_diff_vaddr(ws->base_bitmap, ws->best_bitmap);
        }
        if (g_last_win_vaddr == 0ULL) {
            g_last_win_vaddr = g_target.entry_vaddr;
        }
        bookmark_vaddr   = g_last_win_vaddr;
        applied_bookmark = "FUZZ_WIN";
        re_add_bookmark(bookmark_vaddr, applied_bookmark);
    } else if (stats.faults_found > 0U) {
        if (g_last_fault_rip == 0ULL) {
            g_last_fault_rip = (g_sandbox.regs.rip != 0ULL) ? g_sandbox.regs.rip : g_target.entry_vaddr;
        }
        bookmark_vaddr   = g_last_fault_rip;
        applied_bookmark = "FUZZ_CRASH";
        re_add_bookmark(bookmark_vaddr, applied_bookmark);
    }

    g_last_stats   = stats;
    g_has_campaign = true;
    if (out_stats != nullptr) {
        *out_stats = stats;
    }

    // -------------------------------------------------------------------------
    // Render Commercial NEXUS v7.0 Greybox Snapshot Fuzzer Report
    // -------------------------------------------------------------------------
    char win_esc[64];
    char win_hex[96];
    const uint16_t win_len = (uint16_t)kstrlen(stats.winning_input);
    format_escaped_str(stats.winning_input, win_len, win_esc, sizeof(win_esc));
    format_hex_preview(stats.winning_input, win_len, win_hex, sizeof(win_hex));
    build_corpus_chain_line(g_chain_buf, sizeof(g_chain_buf));

    kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                  "\n=== [NEXUS v7.0 GREYBOX SNAPSHOT FUZZER REPORT] ===\n");
    kprintf_color(COLOR_FG_PRIMARY, ANSI_WHITE,
                  "  Target Binary    : %s (entry=0x%08llx)\n",
                  g_target.filepath,
                  (unsigned long long)g_target.entry_vaddr);

    if (stats.exit0_solutions > 0U) {
        kprintf_color(COLOR_NEON_GREEN, ANSI_GREEN,
                      "  Campaign Verdict : [+] EXIT=0 SOLUTION UNLOCKED (baseline exit=%d -> exit=0)\n",
                      g_last_base_exit);
    } else if (stats.faults_found > 0U) {
        kprintf_color(COLOR_NEON_RED, ANSI_RED,
                      "  Campaign Verdict : [!] MEMORY/PRIVILEGE FAULT TRIGGERED (Vec #%llu @ RIP=0x%08llx)\n",
                      (unsigned long long)g_last_fault_vec,
                      (unsigned long long)g_last_fault_rip);
    } else {
        kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                      "  Campaign Verdict : [*] COVERAGE CAMPAIGN COMPLETE (%u/%u budget execs)\n",
                      stats.total_execs,
                      budget_iters + 1U);
    }

    const uint32_t unlocked_delta = (cumulative_cov > g_last_base_cov)
                                        ? (cumulative_cov - g_last_base_cov)
                                        : 0U;
    kprintf_color(COLOR_FG_PRIMARY, ANSI_WHITE,
                  "  Telemetry        : %u execs | %u corpus entries | Peak Run: %u insns | Cumulative: %u insns (+%u unlocked)\n"
                  "  Findings         : %u exit-0 solution(s) | %u crash fault(s) | HUD Gutter: ON\n",
                  stats.total_execs,
                  stats.corpus_count,
                  stats.best_cov_insns,
                  cumulative_cov,
                  unlocked_delta,
                  stats.exit0_solutions,
                  stats.faults_found);

    kprintf_color(COLOR_NEON_MAGENTA, ANSI_MAGENTA,
                  "  Corpus Chain     : %s\n",
                  g_chain_buf);

    kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                  "  Corpus Evolution (%u/%u slots):\n",
                  g_corpus_count,
                  (unsigned)FUZZ_MAX_CORPUS);
    print_corpus_rows();

    if (applied_bookmark != nullptr) {
        char bm_sym[64];
        format_sym_location(bookmark_vaddr, bm_sym, sizeof(bm_sym));
        kprintf_color((stats.faults_found > 0U) ? COLOR_NEON_RED : COLOR_NEON_GREEN,
                      (stats.faults_found > 0U) ? ANSI_RED : ANSI_GREEN,
                      "  Winning Input    : \"%s\" | Hex: [%s] (%u bytes) | Bookmark: %s @ 0x%08llx %s\n",
                      win_esc,
                      win_hex,
                      (unsigned)win_len,
                      applied_bookmark,
                      (unsigned long long)bookmark_vaddr,
                      bm_sym);
    } else {
        kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                      "  Best Input       : \"%s\" | Hex: [%s] (%u bytes) | Exit: %d\n",
                      win_esc,
                      win_hex,
                      (unsigned)win_len,
                      g_last_win_exit);
    }

    char toast[96];
    if (stats.exit0_solutions > 0U) {
        ksnprintf(toast, sizeof(toast),
                  "FUZZ WIN: \"%s\" unlocked EXIT=0 (%u execs, %u insns)",
                  win_esc, stats.total_execs, stats.best_cov_insns);
    } else if (stats.faults_found > 0U) {
        ksnprintf(toast, sizeof(toast),
                  "FUZZ CRASH: \"%s\" Vec #%llu @ 0x%08llx (%u execs)",
                  win_esc,
                  (unsigned long long)g_last_fault_vec,
                  (unsigned long long)g_last_fault_rip,
                  stats.total_execs);
    } else {
        ksnprintf(toast, sizeof(toast),
                  "FUZZ: %u execs | %u corpus | peak %u insns",
                  stats.total_execs, stats.corpus_count, stats.best_cov_insns);
    }
    ui_notify(toast);

    kfree(ws);
    return true;
}

void fuzz_print_corpus(void) {
    kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                  "\n=== [NEXUS v7.0 GREYBOX FUZZER CORPUS & CAMPAIGN TELEMETRY] ===\n");

    if (!g_has_campaign || g_corpus_count == 0U) {
        kprintf_color(COLOR_FG_DIM, ANSI_DIM,
                      "  (corpus empty — run 'fuzz [max_iters] [seed]' to launch a coverage-guided campaign)\n");
        return;
    }

    char win_esc[64];
    char win_hex[96];
    const uint16_t win_len = (uint16_t)kstrlen(g_last_stats.winning_input);
    format_escaped_str(g_last_stats.winning_input, win_len, win_esc, sizeof(win_esc));
    format_hex_preview(g_last_stats.winning_input, win_len, win_hex, sizeof(win_hex));
    build_corpus_chain_line(g_chain_buf, sizeof(g_chain_buf));

    kprintf_color(COLOR_FG_PRIMARY, ANSI_WHITE,
                  "  Last Target   : %s\n"
                  "  Summary       : %u execs | %u/%u corpus entries | Baseline -> Peak: %u -> %u insns\n"
                  "  Findings      : %u exit-0 solution(s) | %u crash fault(s)\n"
                  "  Winning Input : \"%s\" | Hex: [%s] (%u bytes)\n",
                  g_last_target[0] ? g_last_target : "<unknown>",
                  g_last_stats.total_execs,
                  g_last_stats.corpus_count,
                  (unsigned)FUZZ_MAX_CORPUS,
                  g_last_base_cov,
                  g_last_stats.best_cov_insns,
                  g_last_stats.exit0_solutions,
                  g_last_stats.faults_found,
                  win_esc,
                  win_hex,
                  (unsigned)win_len);

    kprintf_color(COLOR_NEON_MAGENTA, ANSI_MAGENTA,
                  "  Corpus Chain  : %s\n",
                  g_chain_buf);

    kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                  "  Discovered Corpus Entries (%u):\n",
                  g_corpus_count);
    print_corpus_rows();
}

EXTERN_C_END
