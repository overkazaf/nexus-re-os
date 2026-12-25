#pragma once

#include "types.h"
#include "arch_x86_64.h"
#include "../sdk/nexus_plugin.h"

EXTERN_C_BEGIN

#define MAX_LOADED_PLUGINS   16
#define MAX_PLUGIN_COMMANDS  32
#define MAX_PLUGIN_ANALYZERS 16
#define MAX_PLUGIN_TRAPS     16

typedef struct {
    bool                       active;
    int                        id;
    char                       name[32];
    char                       version[16];
    char                       author[32];
    char                       description[80];
    char                       source_path[64];
    void                      *arena_base;
    size_t                     arena_size;
    const nexus_plugin_desc_t *desc;
} loaded_plugin_t;

typedef struct {
    bool         active;
    int          plugin_id;
    char         cmd[24];
    char         usage[48];
    char         help[80];
    nexus_cmd_fn fn;
} plugin_cmd_entry_t;

void plugin_mgr_init(void);

// Dynamic ELF64 ET_REL loader / unloader
bool plugin_load_from_memory(const char *source_label, const void *elf_bytes, size_t elf_size);
bool plugin_load_from_tarfs(const char *tarfs_path);
bool plugin_unload_by_name(const char *name);
void plugin_autoload_all(void);

// Live binary hot-injection over COM2 (0x2F8)!
// Protocol: Magic "NEXP" (4B) + Name[32] + Size (uint32 LE) + CRC32 (uint32 LE) + Raw ELF64 .rpl bytes
bool plugin_hotload_com2(uint32_t wait_spins);

// Inspection & Dispatch
int                     plugin_loaded_count(void);
const loaded_plugin_t  *plugin_get_slot(int idx);
int                     plugin_cmd_count(void);
const plugin_cmd_entry_t *plugin_cmd_get(int idx);
bool                    plugin_try_dispatch_cmd(int argc, char **argv, int *out_rc);
void                    plugin_run_analyzers(void);
int                     plugin_dispatch_trap(int event_type, cpu_context_t *ctx, uint64_t fault_or_dr6);

EXTERN_C_END
