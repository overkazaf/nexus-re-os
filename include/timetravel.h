#pragma once

#include "types.h"

EXTERN_C_BEGIN

#define TTD_RING_CAPACITY    32
#define SNAP_MAX_NAMED       8

void ttd_init(void);
void ttd_clear_history(void);

// Auto-recording circular history during stepping / tracing
void ttd_set_auto_record(bool enable);
bool ttd_get_auto_record(void);
void ttd_record_step_checkpoint(void);
bool ttd_reverse_step(uint32_t back_steps); // Rewind CPU + stack + writable data by N steps!
int  ttd_history_depth(void);

// Named Full VM Sandbox Snapshots & Byte-Level Memory Diffing
bool snap_save_named(const char *tag);
bool snap_restore_named(const char *tag);
int  snap_named_count(void);
void snap_list_all(void);
void snap_diff_against_current(const char *tag);

EXTERN_C_END
