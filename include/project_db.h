#pragma once

#include "types.h"

EXTERN_C_BEGIN

#define PROJ_MAX_VAR_RENAMES   64
#define PROJ_MAX_STRUCTS       16
#define PROJ_MAX_STRUCT_FIELDS 12
#define PROJ_MAX_STRUCT_BINDS  32

typedef struct {
    uint16_t offset;
    uint16_t size;
    char     type_name[20]; // e.g. "uint32_t", "uint64_t", "char*", "uint8_t[16]"
    char     field_name[28];
} proj_struct_field_t;

typedef struct {
    bool                used;
    char                name[32];
    uint32_t            total_size;
    int                 field_count;
    proj_struct_field_t fields[PROJ_MAX_STRUCT_FIELDS];
} proj_struct_def_t;

typedef struct {
    bool     used;
    uint64_t func_addr;     // 0 = global address binding, else function start vaddr
    char     reg_name[16];  // e.g. "rdi", "rsi", "rbx" (or "" if global vaddr)
    uint64_t global_vaddr;
    char     struct_name[32];
} proj_struct_bind_t;

typedef struct {
    bool     used;
    uint64_t func_addr;
    char     old_name[24];  // e.g. "arg1_rdi", "rdi", "rax", "stack_buf"
    char     new_name[32];  // e.g. "candidate_token", "vault_ctx"
} proj_var_rename_t;

void proj_db_init(void);
void proj_db_clear_for_new_target(void);

// Interactive Symbol & Local Variable Renaming
bool        proj_rename_symbol(uint64_t vaddr_or_0, const char *old_or_addr, const char *new_name);
bool        proj_rename_var(uint64_t func_addr, const char *old_var, const char *new_var);
const char *proj_lookup_var_alias(uint64_t func_addr, const char *var_or_reg);

// Structured C Type System
bool                     proj_struct_define(const char *name, int field_specs_count, const char *const *specs);
const proj_struct_def_t *proj_struct_find(const char *name);
int                      proj_struct_count(void);
const proj_struct_def_t *proj_struct_get(int idx);
void                     proj_struct_dump_at(const char *struct_name, uint64_t vaddr);
bool                     proj_struct_bind(uint64_t func_or_global_addr, const char *reg_or_empty, const char *struct_name);
const char              *proj_lookup_field_access(uint64_t func_addr, const char *base_reg, int64_t disp, char *out_expr, size_t cap);

// Persistent .nxproj Project Serialization on ATA NXFS (/disk/<name>.nxproj)
bool proj_save_nxproj(const char *proj_filename);
bool proj_load_nxproj(const char *proj_filename);
void proj_print_summary(void);

EXTERN_C_END
