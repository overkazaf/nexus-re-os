#include "arch_x86_64.h"

namespace {

// DR7 architectural constants:
// - Bit 10 is reserved-1 (0x400)
// - Bits 11..15 (including GD bit 13) and bits 63..32 MUST be 0
// - Bits 8..9 are LE | GE (0x300)
constexpr uint64_t kDr7ReservedOne = (1ULL << 10);
constexpr uint64_t kDr7SafeMask    = 0x00000000FFFF03FFULL;

uint64_t g_shadow_dr_addr[4] = {0, 0, 0, 0};
uint64_t g_shadow_dr7        = kDr7ReservedOne;
bool     g_hw_active_in_cpu  = false;

void write_hw_dr_addr(int slot, uint64_t addr) {
    switch (slot) {
        case 0: __asm__ volatile("mov %0, %%dr0" : : "r"(addr)); break;
        case 1: __asm__ volatile("mov %0, %%dr1" : : "r"(addr)); break;
        case 2: __asm__ volatile("mov %0, %%dr2" : : "r"(addr)); break;
        case 3: __asm__ volatile("mov %0, %%dr3" : : "r"(addr)); break;
        default: break;
    }
}

uint64_t read_hw_dr_addr(int slot) {
    uint64_t val = 0;
    switch (slot) {
        case 0: __asm__ volatile("mov %%dr0, %0" : "=r"(val)); break;
        case 1: __asm__ volatile("mov %%dr1, %0" : "=r"(val)); break;
        case 2: __asm__ volatile("mov %%dr2, %0" : "=r"(val)); break;
        case 3: __asm__ volatile("mov %%dr3, %0" : "=r"(val)); break;
        default: break;
    }
    return val;
}

void sync_hw_dr7() {
    const uint64_t val = g_hw_active_in_cpu
                             ? ((g_shadow_dr7 & kDr7SafeMask) | kDr7ReservedOne)
                             : kDr7ReservedOne;
    __asm__ volatile("mov %0, %%dr7" : : "r"(val));
}

} // namespace

// Internal sandbox hooks: arm hardware DR7 only while target context executes
// so kernel UI/disassembler reads of watched target memory never trap on IST1.
extern "C" void hw_debug_activate_hardware(void) {
    g_hw_active_in_cpu = true;
    for (int i = 0; i < 4; ++i) {
        write_hw_dr_addr(i, g_shadow_dr_addr[i]);
    }
    sync_hw_dr7();
}

extern "C" void hw_debug_deactivate_hardware(void) {
    g_hw_active_in_cpu = false;
    __asm__ volatile("mov %0, %%dr7" : : "r"(kDr7ReservedOne));
}

extern "C" bool hw_debug_set_slot(int slot, uint64_t addr, hw_bp_type_t type, hw_bp_len_t len) {
    if (slot < 0 || slot > 3) {
        return false;
    }

    // x86 architecture requires LEN == 00b (1-byte) for instruction execution breakpoints
    if (type == HW_BP_EXEC) {
        len = HW_BP_LEN_1;
    }

    g_shadow_dr_addr[slot] = addr;
    write_hw_dr_addr(slot, addr);

    uint64_t dr7 = (g_shadow_dr7 & kDr7SafeMask) | kDr7ReservedOne;

    // Clear and set Local + Global enable bits for slot (bits slot*2 and slot*2 + 1)
    const uint64_t enable_bits = 0x3ULL << (slot * 2);
    dr7 |= enable_bits;
    dr7 |= (1ULL << 8) | (1ULL << 9); // LE | GE

    // Configure 4-bit condition + length nibble at bits [16 + slot*4 .. 19 + slot*4]
    const int nibble_shift = 16 + slot * 4;
    const uint64_t nibble  = (((uint64_t)len & 0x3ULL) << 2) | ((uint64_t)type & 0x3ULL);
    dr7 &= ~(0xFULL << nibble_shift);
    dr7 |= (nibble << nibble_shift);

    g_shadow_dr7 = (dr7 & kDr7SafeMask) | kDr7ReservedOne;
    sync_hw_dr7();
    return true;
}

extern "C" void hw_debug_clear_slot(int slot) {
    if (slot < 0 || slot > 3) {
        return;
    }

    g_shadow_dr_addr[slot] = 0;
    write_hw_dr_addr(slot, 0);

    uint64_t dr7 = (g_shadow_dr7 & kDr7SafeMask) | kDr7ReservedOne;
    dr7 &= ~(0x3ULL << (slot * 2));
    dr7 &= ~(0xFULL << (16 + slot * 4));
    if ((dr7 & 0xFFULL) == 0) {
        dr7 &= ~((1ULL << 8) | (1ULL << 9));
    }

    g_shadow_dr7 = (dr7 & kDr7SafeMask) | kDr7ReservedOne;
    sync_hw_dr7();
}

extern "C" void hw_debug_clear_all(void) {
    for (int i = 0; i < 4; ++i) {
        g_shadow_dr_addr[i] = 0;
        write_hw_dr_addr(i, 0);
    }
    g_shadow_dr7 = kDr7ReservedOne;
    sync_hw_dr7();
    hw_debug_write_dr6(0);
}

extern "C" uint64_t hw_debug_get_addr(int slot) {
    if (slot < 0 || slot > 3) {
        return 0;
    }
    if (g_hw_active_in_cpu) {
        return read_hw_dr_addr(slot);
    }
    return g_shadow_dr_addr[slot];
}

extern "C" bool hw_debug_is_enabled(int slot) {
    if (slot < 0 || slot > 3) {
        return false;
    }
    return (g_shadow_dr7 & (0x3ULL << (slot * 2))) != 0;
}

extern "C" uint64_t hw_debug_read_dr6(void) {
    uint64_t val = 0;
    __asm__ volatile("mov %%dr6, %0" : "=r"(val));
    return val;
}

extern "C" void hw_debug_write_dr6(uint64_t val) {
    // Upper 32 bits of DR6 are reserved-zero in 64-bit mode (#GP if non-zero)
    const uint64_t safe_val = val & 0x00000000FFFF0FFFULL;
    __asm__ volatile("mov %0, %%dr6" : : "r"(safe_val));
}

extern "C" uint64_t hw_debug_read_dr7(void) {
    return g_shadow_dr7;
}
