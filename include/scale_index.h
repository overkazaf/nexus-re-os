#pragma once

#include "types.h"
#include "re_core.h"

EXTERN_C_BEGIN

// ============================================================================
// NEXUS-RE OS v8.0 ENTERPRISE // High-Capacity Scale Index & 4-Core SMP Indexer
// ============================================================================
// Eliminates fixed small-sample array caps (128 funcs / 256 syms / 512 xrefs)
// by backing commercial-scale metadata inside the 128 MiB Enterprise Arena:
//   - 65,536 Symbols with 131,072-slot FNV-1a Open-Addressing O(1) Hash Table
//   - 32,768 Functions with Sorted Interval O(log N) Binary Search
//   - 131,072 XREFs sorted by target address for O(log N) Range Queries
//   - 32,768 ASCII & UTF-16LE Wide Strings
//   - 4-Core SMP Parallel .text / .rodata Chunk Indexer + LRU Decompiler Cache
// ============================================================================

#define SCALE_MAX_SYMBOLS        65536U
#define SCALE_HASH_SLOTS         131072U // 2x load-factor power-of-two table
#define SCALE_MAX_FUNCTIONS      32768U
#define SCALE_MAX_XREFS          131072U
#define SCALE_MAX_STRINGS        32768U
#define SCALE_DECOMP_CACHE_SLOTS 16U

typedef struct {
    char     name[56];
    uint64_t vaddr;
    uint64_t size;
    uint8_t  type;
    uint8_t  bind;
    uint8_t  source; // 0=symtab/dynsym, 1=eh_frame/pdata, 2=plt, 3=user/synthetic
    uint8_t  pad;
} scale_sym_entry_t;

typedef struct {
    char     name[56];
    uint64_t start_addr;
    uint64_t end_addr;
    uint32_t insn_count;
    uint32_t block_count;
} scale_func_entry_t;

typedef struct {
    uint64_t vaddr;
    char     value[68];
    uint16_t len;
    uint8_t  is_utf16le;
    uint8_t  pad;
} scale_str_entry_t;

typedef struct {
    uint32_t sym_count;
    uint32_t func_count;
    uint32_t xref_count;
    uint32_t str_count;
    uint32_t utf16_str_count;
    uint32_t smp_cores_used;
    uint32_t smp_chunks_processed;
    uint64_t smp_wall_cycles;
    uint64_t smp_agg_core_cycles;
    uint32_t cache_hits;
    uint32_t cache_misses;
    size_t   arena_bytes_allocated;
} scale_index_stats_t;

void scale_index_init(void);
void scale_index_reset(void);
bool scale_index_is_ready(void);

// Bulk / Incremental Insertion APIs
bool scale_add_symbol(const char *name, uint64_t vaddr, uint64_t size,
                      uint8_t type, uint8_t bind, uint8_t source);
bool scale_add_function(const char *name, uint64_t start_addr, uint64_t end_addr,
                        uint32_t insn_count, uint32_t block_count);
bool scale_add_xref(uint64_t from_addr, uint64_t to_addr, re_xref_type_t type);
bool scale_add_string(uint64_t vaddr, const char *preview, uint16_t len, bool is_utf16le);

// Sort interval arrays (symbols by vaddr, functions by start_addr, xrefs by to_addr)
// and rebuild O(1) FNV-1a open-addressing hash table
void scale_finalize_sort(void);

// O(1) Hash & O(log N) Binary Search Query Fast-Paths
bool scale_find_symbol_o1(const char *name, uint64_t *out_vaddr, uint32_t *out_probes);
bool scale_symbol_at_ologn(uint64_t vaddr, char *out_name, size_t max_len, uint64_t *out_delta);
bool scale_function_at_ologn(uint64_t vaddr, scale_func_entry_t *out_fn);
int  scale_get_xrefs_to_ologn(uint64_t target_addr, re_xref_t *out_xrefs, int max_out);

// Direct table accessors for pagination & plugins
uint32_t                  scale_symbol_count(void);
uint32_t                  scale_function_count(void);
uint32_t                  scale_xref_count(void);
uint32_t                  scale_string_count(void);
const scale_sym_entry_t  *scale_get_symbol(uint32_t idx);
const scale_func_entry_t *scale_get_function(uint32_t idx);
const scale_str_entry_t  *scale_get_string(uint32_t idx);

// 4-Core SMP Parallel .text / .rodata Chunk Indexer (Call/Branch/Data XREFs + ASCII/UTF-16LE Strings)
bool scale_build_smp_index(scale_index_stats_t *out_stats);
void scale_get_stats(scale_index_stats_t *out_stats);

// LRU Pseudo-C Decompiler Cache (16 functions x 128 lines)
bool scale_decomp_cache_lookup(uint64_t func_addr, re_decomp_line_t *out_lines, int max_lines,
                               int *out_line_count, char *out_sig, size_t sig_sz);
void scale_decomp_cache_store(uint64_t func_addr, const re_decomp_line_t *lines, int line_count,
                              const char *sig);
void scale_decomp_cache_invalidate(void);

// Shell Diagnostics, Pagination & RDTSC O(1)/O(log N) vs O(N) Microbenchmark
void scale_print_status(void);
void scale_run_benchmark(void);
void scale_list_functions_page(int page, int page_size);

EXTERN_C_END
