#pragma once

#include "types.h"

EXTERN_C_BEGIN

void   memory_init(void);

// General kernel heap (16 MiB .. 48 MiB)
void  *kmalloc(size_t size);
void  *kzalloc(size_t size);
void  *kmalloc_aligned(size_t size, size_t align);
void   kfree(void *ptr);

// Executable Plugin Arena (48 MiB .. 64 MiB, RWX in Ring-0 Long Mode)
void  *plugin_arena_alloc(size_t size, size_t align);
void   plugin_arena_free(void *ptr, size_t size);

// Heap telemetry for HUD status bar
size_t memory_heap_used(void);
size_t memory_heap_total(void);
size_t memory_plugin_used(void);

EXTERN_C_END
