#include "memory.h"
#include "klibc.h"

namespace {

constexpr uint32_t kBlockMagic = 0x4E584850U; // 'NXHP'
constexpr size_t   kMinSplit   = 16;

// 32-byte block header (exact multiple of 16 bytes for natural alignment)
struct heap_block_t {
    uint32_t      magic;
    uint32_t      is_free;
    size_t        size;
    heap_block_t *next;
    heap_block_t *prev;
};

static_assert(sizeof(heap_block_t) == 32, "heap_block_t must be 32 bytes");

struct arena_state_t {
    uintptr_t     base;
    size_t        total_size;
    size_t        used_bytes;
    heap_block_t *head;
};

arena_state_t g_kernel_heap;
arena_state_t g_plugin_arena;
arena_state_t g_enterprise_arena;

size_t align_up(size_t val, size_t align) {
    return (val + align - 1) & ~(align - 1);
}

void arena_init(arena_state_t *arena, uintptr_t base, size_t total_size) {
    arena->base       = base;
    arena->total_size = total_size;
    arena->used_bytes = 0;

    heap_block_t *first = (heap_block_t *)base;
    first->magic        = kBlockMagic;
    first->is_free      = 1;
    first->size         = total_size - sizeof(heap_block_t);
    first->next         = nullptr;
    first->prev         = nullptr;
    arena->head         = first;
}

void arena_split_tail(heap_block_t *blk, size_t needed) {
    if (blk->size >= needed + sizeof(heap_block_t) + kMinSplit) {
        uint8_t      *payload = (uint8_t *)blk + sizeof(heap_block_t);
        heap_block_t *rem     = (heap_block_t *)(payload + needed);
        rem->magic            = kBlockMagic;
        rem->is_free          = 1;
        rem->size             = blk->size - needed - sizeof(heap_block_t);
        rem->next             = blk->next;
        rem->prev             = blk;
        if (rem->next) {
            rem->next->prev = rem;
        }
        blk->next = rem;
        blk->size = needed;
    }
}

void *arena_alloc(arena_state_t *arena, size_t size, size_t align) {
    if (!arena->head) {
        return nullptr;
    }
    if (size == 0) {
        size = 16;
    }
    if (align < 16) {
        align = 16;
    }
    // Enforce power-of-two alignment
    if ((align & (align - 1)) != 0) {
        size_t p2 = 16;
        while (p2 < align) {
            p2 <<= 1;
        }
        align = p2;
    }

    const size_t needed = align_up(size, 16);

    for (heap_block_t *blk = arena->head; blk != nullptr; blk = blk->next) {
        if (!blk->is_free || blk->size < needed) {
            continue;
        }

        const uintptr_t p_start = (uintptr_t)blk + sizeof(heap_block_t);
        const uintptr_t p_end   = p_start + blk->size;

        if ((p_start & (align - 1)) == 0) {
            arena_split_tail(blk, needed);
            blk->is_free = 0;
            arena->used_bytes += blk->size + sizeof(heap_block_t);
            return (void *)p_start;
        }

        // Carve a prefix free block before the aligned block header
        const uintptr_t min_aligned = p_start + sizeof(heap_block_t) + kMinSplit;
        const uintptr_t aligned_p   = (min_aligned + align - 1) & ~(align - 1);
        if (aligned_p + needed > p_end) {
            continue;
        }

        heap_block_t *aligned_blk = (heap_block_t *)(aligned_p - sizeof(heap_block_t));
        const size_t  prefix_size = (uintptr_t)aligned_blk - p_start;

        aligned_blk->magic   = kBlockMagic;
        aligned_blk->is_free = 0;
        aligned_blk->size    = p_end - aligned_p;
        aligned_blk->next    = blk->next;
        aligned_blk->prev    = blk;
        if (aligned_blk->next) {
            aligned_blk->next->prev = aligned_blk;
        }

        blk->size = prefix_size;
        blk->next = aligned_blk;

        arena_split_tail(aligned_blk, needed);
        arena->used_bytes += aligned_blk->size + sizeof(heap_block_t);
        return (void *)aligned_p;
    }

    return nullptr;
}

void arena_free(arena_state_t *arena, void *ptr) {
    if (!ptr) {
        return;
    }
    const uintptr_t addr = (uintptr_t)ptr;
    if (addr < arena->base + sizeof(heap_block_t) || addr >= arena->base + arena->total_size) {
        return;
    }

    heap_block_t *blk = (heap_block_t *)(addr - sizeof(heap_block_t));
    if (blk->magic != kBlockMagic || blk->is_free) {
        return;
    }

    const size_t released = blk->size + sizeof(heap_block_t);
    if (arena->used_bytes >= released) {
        arena->used_bytes -= released;
    } else {
        arena->used_bytes = 0;
    }
    blk->is_free = 1;

    // Coalesce forward with next free block
    if (blk->next && blk->next->is_free) {
        heap_block_t *nxt = blk->next;
        blk->size += sizeof(heap_block_t) + nxt->size;
        blk->next  = nxt->next;
        if (blk->next) {
            blk->next->prev = blk;
        }
        nxt->magic = 0;
    }

    // Coalesce backward with previous free block
    if (blk->prev && blk->prev->is_free) {
        heap_block_t *prv = blk->prev;
        prv->size += sizeof(heap_block_t) + blk->size;
        prv->next  = blk->next;
        if (prv->next) {
            prv->next->prev = prv;
        }
        blk->magic = 0;
    }
}

} // namespace

extern "C" void memory_init(void) {
    arena_init(&g_kernel_heap, (uintptr_t)NEXUS_HEAP_BASE, (size_t)NEXUS_HEAP_SIZE);
    arena_init(&g_plugin_arena, (uintptr_t)NEXUS_PLUGIN_BASE, (size_t)NEXUS_PLUGIN_SIZE);
    arena_init(&g_enterprise_arena, (uintptr_t)NEXUS_ENTERPRISE_HEAP_BASE, (size_t)NEXUS_ENTERPRISE_HEAP_SIZE);
}

extern "C" void *kmalloc(size_t size) {
    void *p = arena_alloc(&g_kernel_heap, size, 16);
    if (!p) {
        p = arena_alloc(&g_enterprise_arena, size, 16);
    }
    return p;
}

extern "C" void *kzalloc(size_t size) {
    void *p = kmalloc(size);
    if (p) {
        kmemset(p, 0, size ? size : 16);
    }
    return p;
}

extern "C" void *kmalloc_aligned(size_t size, size_t align) {
    void *p = arena_alloc(&g_kernel_heap, size, align);
    if (!p) {
        p = arena_alloc(&g_enterprise_arena, size, align);
    }
    return p;
}

extern "C" void kfree(void *ptr) {
    if (!ptr) {
        return;
    }
    const uintptr_t addr = (uintptr_t)ptr;
    if (addr >= g_enterprise_arena.base && addr < g_enterprise_arena.base + g_enterprise_arena.total_size) {
        arena_free(&g_enterprise_arena, ptr);
        return;
    }
    arena_free(&g_kernel_heap, ptr);
}

extern "C" void *enterprise_alloc(size_t size) {
    void *p = arena_alloc(&g_enterprise_arena, size, 16);
    if (!p) {
        p = arena_alloc(&g_kernel_heap, size, 16);
    }
    return p;
}

extern "C" void *enterprise_zalloc(size_t size) {
    void *p = enterprise_alloc(size);
    if (p) {
        kmemset(p, 0, size ? size : 16);
    }
    return p;
}

extern "C" void enterprise_free(void *ptr) {
    kfree(ptr);
}

extern "C" void *plugin_arena_alloc(size_t size, size_t align) {
    void *p = arena_alloc(&g_plugin_arena, size, align);
    if (p) {
        kmemset(p, 0, size ? size : 16);
    }
    return p;
}

extern "C" void plugin_arena_free(void *ptr, size_t size) {
    (void)size;
    arena_free(&g_plugin_arena, ptr);
}

extern "C" size_t memory_heap_used(void) {
    return g_kernel_heap.used_bytes;
}

extern "C" size_t memory_heap_total(void) {
    return g_kernel_heap.total_size;
}

extern "C" size_t memory_plugin_used(void) {
    return g_plugin_arena.used_bytes;
}

extern "C" size_t memory_enterprise_used(void) {
    return g_enterprise_arena.used_bytes;
}

extern "C" size_t memory_enterprise_total(void) {
    return g_enterprise_arena.total_size;
}
