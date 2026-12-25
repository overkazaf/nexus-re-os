#pragma once

#include "types.h"

EXTERN_C_BEGIN

// Enter x86_64 GDB Remote Serial Protocol (RSP) server loop over SERIAL_COM2 (0x2F8).
// Supports standard GNU GDB (`target remote unix:/tmp/nexus_com2.sock`), breakpoints,
// hardware watchpoints (DR0-DR3), single-stepping, memory inspection/patching, and detach.
void gdb_stub_enter_com2(void);

EXTERN_C_END
