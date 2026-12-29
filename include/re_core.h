#pragma once

#include "types.h"
#include "../sdk/nexus_plugin.h"

EXTERN_C_BEGIN

#define RE_MAX_SECTIONS   64
#define RE_MAX_SEGMENTS   32
#define RE_MAX_SYMBOLS    1024
#define RE_MAX_STRINGS    512
#define RE_MAX_XREFS      2048
#define RE_MAX_COMMENTS   256
#define RE_MAX_BOOKMARKS  64
#define RE_MAX_PATCHES    256
#define RE_MAX_FUNCTIONS  512
#define RE_MAX_CFG_BLOCKS 256
#define RE_MAX_IMPORTS    128

typedef struct {
    char     name[32];
    uint32_t sh_type;
    uint64_t sh_flags;
    uint64_t vaddr;
    uint64_t file_offset;
    uint64_t size;
    uint32_t entropy_hundredths; // 0..800 (e.g. 792 = 7.92 bits/byte)
} re_section_t;

typedef struct {
    uint32_t p_type;
    uint32_t p_flags;
    uint64_t file_offset;
    uint64_t vaddr;
    uint64_t filesz;
    uint64_t memsz;
} re_segment_t;

typedef struct {
    char     name[48];
    uint64_t vaddr;
    uint64_t size;
    uint8_t  type;   // STT_FUNC = 2, STT_OBJECT = 1, etc.
    uint8_t  bind;   // STB_GLOBAL = 1, STB_LOCAL = 0
} re_symbol_t;

typedef struct {
    uint64_t vaddr;
    char     value[64];
    uint16_t len;
} re_string_t;

typedef enum {
    XREF_CALL   = 1,
    XREF_BRANCH = 2,
    XREF_DATA   = 3
} re_xref_type_t;

typedef struct {
    uint64_t       from_addr;
    uint64_t       to_addr;
    re_xref_type_t type;
} re_xref_t;

typedef struct {
    uint64_t vaddr;
    char     text[80];
} re_comment_t;

typedef struct {
    uint64_t vaddr;
    char     label[48];
} re_bookmark_t;

typedef struct {
    uint64_t vaddr;
    uint8_t  orig_byte;
    uint8_t  new_byte;
} re_patch_t;

typedef struct {
    char     name[48];
    uint64_t start_addr;
    uint64_t end_addr;
    uint32_t insn_count;
    uint32_t block_count;
} re_function_t;

typedef struct {
    uint64_t start_addr;
    uint64_t end_addr;       // inclusive end or address after last insn
    uint64_t out_true;       // branch target (0 if none)
    uint64_t out_false;      // fallthrough target (0 if none)
    uint32_t insn_count;
} re_basic_block_t;

typedef struct {
    bool          loaded;
    char          filepath[96];
    uint8_t      *raw_data;
    size_t        raw_size;

    // ELF64 metadata & security posture
    bool          is_elf64;
    bool          is_pie;
    bool          has_nx;
    bool          is_stripped;
    uint16_t      elf_type;
    uint16_t      elf_machine;
    uint64_t      entry_vaddr;
    uint64_t      load_bias;
    uint64_t      base_vaddr;
    uint64_t      end_vaddr;
    uint32_t      overall_entropy_hundredths;

    int           section_count;
    re_section_t  sections[RE_MAX_SECTIONS];

    int           segment_count;
    re_segment_t  segments[RE_MAX_SEGMENTS];

    int           symbol_count;
    re_symbol_t   symbols[RE_MAX_SYMBOLS];

    int           string_count;
    re_string_t   strings[RE_MAX_STRINGS];

    int           xref_count;
    re_xref_t     xrefs[RE_MAX_XREFS];

    int           comment_count;
    re_comment_t  comments[RE_MAX_COMMENTS];

    int           bookmark_count;
    re_bookmark_t bookmarks[RE_MAX_BOOKMARKS];

    int           patch_count;
    re_patch_t    patches[RE_MAX_PATCHES];

    int           function_count;
    re_function_t functions[RE_MAX_FUNCTIONS];

    // v3.0 Windows x64 PE32+ (.exe / .dll) & Import Address Table (IAT) metadata
    bool          is_pe64;
    uint64_t      orig_image_base;
    int           import_count;
    struct {
        char     dll_name[24];
        char     func_name[40];
        uint64_t iat_vaddr;
        uint64_t thunk_vaddr;
        uint32_t winapi_id;
    } imports[128];
} re_target_t;

extern re_target_t g_target;

// Core Target Lifecycle & ELF64 Analyzer
void     re_core_init(void);
bool     re_load_target(const char *tarfs_path);
bool     re_read_vmem(uint64_t vaddr, void *out_buf, size_t len);
bool     re_write_vmem(uint64_t vaddr, const void *buf, size_t len); // updates mapped memory + raw ELF + patch table
bool     re_is_byte_patched(uint64_t vaddr, uint8_t *out_orig);
bool     re_save_patched_target(const char *dest_tarfs_path);

// Symbol / Section / Comment / Bookmark Helpers
const re_section_t *re_section_for_vaddr(uint64_t vaddr);
bool                re_symbol_at(uint64_t vaddr, char *out_name, size_t max_len, uint64_t *out_delta);
bool                re_find_symbol(const char *name, uint64_t *out_vaddr);
void                re_add_comment(uint64_t vaddr, const char *text);
const char         *re_get_comment(uint64_t vaddr);
void                re_add_bookmark(uint64_t vaddr, const char *label);

// x86_64 Table-Driven Disassembler
int      re_disasm_one(uint64_t vaddr, nexus_insn_t *out_insn);
int      re_disasm_buffer(const uint8_t *buf, size_t avail, uint64_t vaddr, nexus_insn_t *out_insn);

// CFG & XREF Analysis
void     re_analyze_xrefs_and_functions(void);
int      re_build_function_cfg(uint64_t func_addr, re_basic_block_t *out_blocks, int max_blocks);
int      re_get_xrefs_to(uint64_t target_addr, re_xref_t *out_xrefs, int max_out);

// Entropy, Strings, Wildcard Pattern Search & Mini-Assembler/Patcher
uint32_t re_calc_entropy_hundredths(const uint8_t *data, size_t len);
void     re_extract_strings(size_t min_len);
int      re_scan_pattern(const char *hex_pattern_str, uint64_t *out_matches, int max_matches); // e.g. "48 89 ?? E8 ?? ?? ?? ??"
int      re_mini_assemble(uint64_t vaddr, const char *asm_text, uint8_t *out_bytes);          // nop, ret, int3, jmp, je/jne, mov eax, imm32

// v2.0 Hex-Rays Style x86_64 -> Pseudo-C Decompiler Engine
#define DECOMP_MAX_LINES 128

typedef struct {
    uint64_t addr;       // Corresponding instruction vaddr (0 for structural braces/headers)
    uint32_t color;      // Suggested ARGB syntax color for HUD rendering
    char     text[96];   // Indented Pseudo-C line
} re_decomp_line_t;

int re_decompile_function(uint64_t func_or_cursor_addr,
                          re_decomp_line_t *out_lines,
                          int max_lines,
                          char *out_signature,
                          size_t sig_size);

EXTERN_C_END
