#pragma once

#include "types.h"
#include "../sdk/nexus_plugin.h"

EXTERN_C_BEGIN

void host_io_stealth_init(void);

// 1) COM2 NXIO Zero-Repack Host <-> Guest Binary File Streaming Bus
//    Commands:
//      hostio push [dest_tarfs_path]
//      hostio pull <src_tarfs_path>
//      hostio ls
int cmd_hostio(int argc, char **argv);

// 2) Zero-Byte Page-Guard Execution Hooks (breaks 4-slot DR0-DR3 limit, 0 bytes modified in .text)
//    Commands:
//      pghook add <sym|addr> [log | ret <val>]
//      pghook del <id|sym|addr>
//      pghook list
//      pghook clear
//      pghook status
int  cmd_pghook(int argc, char **argv);
void pghook_clear_all(void);
int  pghook_active_count(void);
void pghook_sync_pages(void);

// 3) 4-KiB Incremental Dirty-Page / Copy-on-Write Sandbox Snapshots (32 MiB coverage)
//    Commands:
//      cowsnap base [label]
//      cowsnap save [label]
//      cowsnap restore <slot_id>
//      cowsnap diff [slot_id]
//      cowsnap list
//      cowsnap clear
int cmd_cowsnap(int argc, char **argv);

// 4) Standard SMT-LIB2 (QF_BV) Constraint Script Exporter for Z3 / Bitwuzla Collaboration
//    Commands:
//      smt2 export <func|addr> [--ret <hex>] [out.smt2]
int cmd_smt2(int argc, char **argv);

EXTERN_C_END
