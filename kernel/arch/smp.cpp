#include "smp.h"
#include "arch_x86_64.h"
#include "klibc.h"
#include "re_core.h"

// ============================================================================
// NEXUS-RE OS v4.0 OMEGA // Bare-Metal x86_64 SMP APIC & Parallel Sweep Engine
// - ACPI RSDP -> RSDT / XSDT -> MADT ("APIC") Multi-Core Topology Discovery
// - LAPIC INIT-SIPI-SIPI Wakeup + 16->32->64-bit Trampoline @ Phys 0x00008000
// - Lock-Free Atomic Work-Stealing Multi-Core Binary Analysis & 16-MiB Bench
// - Pure Integer (-mno-sse -mno-mmx compliant, zero FPU/SIMD instructions)
// ============================================================================

namespace {

// Physical layout inside temporary 4-KiB low-memory page [0x00008000..0x00008FFF]
constexpr uint64_t kTrampolinePhys = 0x00008000ULL;
constexpr uint8_t  kSipiVector     = 0x08U;         // 0x08 << 12 == 0x00008000
constexpr uint64_t kTempGdtPhys    = 0x00008E00ULL;
constexpr uint64_t kMailboxPhys    = 0x00008F00ULL;

// Local APIC MMIO & MSR constants
constexpr uint32_t kMsrApicBase       = 0x0000001BU;
constexpr uint64_t kApicBaseGlobalEn  = (1ULL << 11);
constexpr uint64_t kApicBaseX2ApicEn  = (1ULL << 10);
constexpr uint64_t kDefaultLapicPhys  = 0xFEE00000ULL;

constexpr uint32_t kLapicRegId        = 0x0020U;
constexpr uint32_t kLapicRegSvr       = 0x00F0U;
constexpr uint32_t kLapicRegEsr       = 0x0280U;
constexpr uint32_t kLapicRegIcrLow    = 0x0300U;
constexpr uint32_t kLapicRegIcrHigh   = 0x0310U;

constexpr uint32_t kLapicSvrEnable    = 0x000001FFU; // Bit 8 Software Enable | Vector 0xFF
constexpr uint32_t kLapicIcrPending   = (1U << 12);
constexpr uint32_t kLapicIcrInit      = 0x00004500U; // INIT, Assert, Edge
constexpr uint32_t kLapicIcrSipiBase  = 0x00004600U; // SIPI, Assert, Edge | vector

// Parallel job slicing & entropy constants
constexpr uint32_t kSweepMaxChunks    = 256U;
constexpr uint32_t kSweepMinChunks    = 64U;
constexpr uint32_t kHighEntropyThresh = 650U;        // >= 6.50 bits/byte (packed/encrypted)
constexpr size_t   kBenchTotalBytes   = 16ULL * 1024ULL * 1024ULL; // 16 MiB across NEXUS_HEAP_BASE
constexpr uint32_t kBenchChunks       = 256U;                      // 256 x 64-KiB chunks

enum smp_arch_hint_t : uint32_t {
    SMP_ARCH_X86_64  = 0,
    SMP_ARCH_ARM64   = 1,
    SMP_ARCH_RISCV64 = 2
};

// ----------------------------------------------------------------------------
// ACPI 1.0 / 2.0+ RSDP, RSDT, XSDT, and MADT ("APIC") Structures
// ----------------------------------------------------------------------------

struct PACKED acpi_rsdp_t {
    char     signature[8];     // "RSD PTR "
    uint8_t  checksum;         // 20-byte ACPI 1.0 checksum
    char     oem_id[6];
    uint8_t  revision;         // 0 = ACPI 1.0, >= 2 = ACPI 2.0+
    uint32_t rsdt_addr;
    uint32_t length;
    uint64_t xsdt_addr;
    uint8_t  ext_checksum;
    uint8_t  reserved[3];
};

struct PACKED acpi_sdt_hdr_t {
    char     signature[4];
    uint32_t length;
    uint8_t  revision;
    uint8_t  checksum;
    char     oem_id[6];
    char     oem_table_id[8];
    uint32_t oem_revision;
    uint32_t creator_id;
    uint32_t creator_revision;
};

struct PACKED acpi_madt_t {
    acpi_sdt_hdr_t hdr;
    uint32_t       lapic_addr;
    uint32_t       flags;
};

struct PACKED madt_lapic_entry_t {
    uint8_t  type;             // 0 = Processor Local APIC
    uint8_t  length;           // 8
    uint8_t  acpi_proc_id;
    uint8_t  apic_id;
    uint32_t flags;            // bit 0 = Enabled, bit 1 = Online Capable
};

struct PACKED madt_lapic_override_t {
    uint8_t  type;             // 5 = Local APIC Address Override
    uint8_t  length;           // 12
    uint16_t reserved;
    uint64_t lapic_phys_addr;
};

// ----------------------------------------------------------------------------
// Trampoline Temporary GDT (0x8E00) & AP Boot Mailbox (0x8F00)
// ----------------------------------------------------------------------------

struct PACKED ap_temp_gdt_area_t {
    uint16_t limit;            // 0x8E00: 31 (4 * 8 - 1)
    uint32_t base;             // 0x8E02: 0x00008E10
    uint8_t  pad[10];          // 0x8E06..0x8E0F
    uint64_t entries[4];       // 0x8E10..0x8E2F: Null, Code32, Data32/64, Code64
};

static_assert(__builtin_offsetof(ap_temp_gdt_area_t, limit)   == 0x00, "GDTR limit @ 0x8E00");
static_assert(__builtin_offsetof(ap_temp_gdt_area_t, base)    == 0x02, "GDTR base  @ 0x8E02");
static_assert(__builtin_offsetof(ap_temp_gdt_area_t, entries) == 0x10, "GDT table  @ 0x8E10");

struct PACKED ap_desc_ptr_t {
    uint16_t limit;
    uint64_t base;
};

struct ap_mailbox_t {
    uint32_t          pml4_phys;      // 0x8F00: low 32-bit physical CR3 (v2_pml4)
    uint32_t          reserved0;      // 0x8F04
    uint64_t          ap_stack_top;   // 0x8F08: 16-byte aligned top of per-AP 16 KiB stack
    uint64_t          ap_entry_fn;    // 0x8F10: 64-bit &ap_worker_entry
    uint32_t          logical_id;     // 0x8F18: AP logical CPU index (1..N-1)
    volatile uint32_t ack_flag;       // 0x8F1C: AP sets to 1 once in Long Mode C++ worker
    ap_desc_ptr_t     bsp_gdtr;       // 0x8F20: 10-byte BSP SGDT descriptor
    uint8_t           pad_gdtr[6];    // 0x8F2A..0x8F2F
    ap_desc_ptr_t     bsp_idtr;       // 0x8F30: 10-byte BSP SIDT descriptor
    uint8_t           pad_idtr[6];    // 0x8F3A..0x8F3F
};

static_assert(__builtin_offsetof(ap_mailbox_t, pml4_phys)    == 0x00, "pml4_phys    @ 0x8F00");
static_assert(__builtin_offsetof(ap_mailbox_t, ap_stack_top) == 0x08, "ap_stack_top @ 0x8F08");
static_assert(__builtin_offsetof(ap_mailbox_t, ap_entry_fn)  == 0x10, "ap_entry_fn  @ 0x8F10");
static_assert(__builtin_offsetof(ap_mailbox_t, logical_id)   == 0x18, "logical_id   @ 0x8F18");
static_assert(__builtin_offsetof(ap_mailbox_t, ack_flag)     == 0x1C, "ack_flag     @ 0x8F1C");
static_assert(__builtin_offsetof(ap_mailbox_t, bsp_gdtr)     == 0x20, "bsp_gdtr     @ 0x8F20");
static_assert(__builtin_offsetof(ap_mailbox_t, bsp_idtr)     == 0x30, "bsp_idtr     @ 0x8F30");

// ----------------------------------------------------------------------------
// NASM + ndisasm Bit-Verified 16->32->64-bit AP Trampoline @ org 0x8000 (258 B)
//
//   0x8000 [bits 16]: cli; cld; jmp 0x0000:0x8007; zero ds/es/ss; sp=0x8DF0;
//                     o32 lgdt [0x8E00]; cr0 |= PE; jmp dword 0x08:0x802A
//   0x802A [bits 32]: ds/es/ss/fs/gs=0x10; esp=0x8DF0; cr4=(cr4 & ~0x600)|PAE;
//                     cr3=[0x8F00]; cpuid 0x80000001 -> EFER |= LME | (NX?NXE:0),
//                     EFER &= ~SCE; cr0=(cr0 | PG | PE) & ~WP; jmp 0x18:0x80A0
//   0x80A0 [bits 64]: ds/es/ss=0x10, fs/gs=0; rsp=[0x8F08] & -16;
//                     lgdt [0x8F20]; lidt [0x8F30]; retfq -> CS=0x08 @ 0x80D9;
//                     edi=[0x8F18]; rax=[0x8F10]; call rax; cli; hlt
// ----------------------------------------------------------------------------
const uint8_t kApTrampoline[] = {
    0xFA, 0xFC, 0xEA, 0x07, 0x80, 0x00, 0x00, 0x31, 0xC0, 0x8E, 0xD8, 0x8E,
    0xC0, 0x8E, 0xD0, 0xBC, 0xF0, 0x8D, 0x66, 0x0F, 0x01, 0x16, 0x00, 0x8E,
    0x0F, 0x20, 0xC0, 0x66, 0x83, 0xC8, 0x01, 0x0F, 0x22, 0xC0, 0x66, 0xEA,
    0x2A, 0x80, 0x00, 0x00, 0x08, 0x00, 0x66, 0xB8, 0x10, 0x00, 0x8E, 0xD8,
    0x8E, 0xC0, 0x8E, 0xD0, 0x8E, 0xE0, 0x8E, 0xE8, 0xBC, 0xF0, 0x8D, 0x00,
    0x00, 0x0F, 0x20, 0xE0, 0x25, 0xFF, 0xF9, 0xFF, 0xFF, 0x83, 0xC8, 0x20,
    0x0F, 0x22, 0xE0, 0xA1, 0x00, 0x8F, 0x00, 0x00, 0x0F, 0x22, 0xD8, 0xB8,
    0x00, 0x00, 0x00, 0x80, 0x0F, 0xA2, 0xBE, 0x00, 0x01, 0x00, 0x00, 0x3D,
    0x01, 0x00, 0x00, 0x80, 0x72, 0x15, 0xB8, 0x01, 0x00, 0x00, 0x80, 0x0F,
    0xA2, 0xF7, 0xC2, 0x00, 0x00, 0x10, 0x00, 0x74, 0x06, 0x81, 0xCE, 0x00,
    0x08, 0x00, 0x00, 0xB9, 0x80, 0x00, 0x00, 0xC0, 0x0F, 0x32, 0x09, 0xF0,
    0x83, 0xE0, 0xFE, 0x0F, 0x30, 0x0F, 0x20, 0xC0, 0x0D, 0x01, 0x00, 0x00,
    0x80, 0x25, 0xFF, 0xFF, 0xFE, 0xFF, 0x0F, 0x22, 0xC0, 0xEA, 0xA0, 0x80,
    0x00, 0x00, 0x18, 0x00, 0x66, 0xB8, 0x10, 0x00, 0x8E, 0xD8, 0x8E, 0xC0,
    0x8E, 0xD0, 0x66, 0x31, 0xC0, 0x8E, 0xE0, 0x8E, 0xE8, 0x48, 0x8B, 0x24,
    0x25, 0x08, 0x8F, 0x00, 0x00, 0x48, 0x83, 0xE4, 0xF0, 0x0F, 0x01, 0x14,
    0x25, 0x20, 0x8F, 0x00, 0x00, 0x0F, 0x01, 0x1C, 0x25, 0x30, 0x8F, 0x00,
    0x00, 0x6A, 0x08, 0x48, 0x8D, 0x05, 0x03, 0x00, 0x00, 0x00, 0x50, 0x48,
    0xCB, 0x66, 0xB8, 0x10, 0x00, 0x8E, 0xD8, 0x8E, 0xC0, 0x8E, 0xD0, 0x66,
    0x31, 0xC0, 0x8E, 0xE0, 0x8E, 0xE8, 0x48, 0x31, 0xED, 0x8B, 0x3C, 0x25,
    0x18, 0x8F, 0x00, 0x00, 0x48, 0x8B, 0x04, 0x25, 0x10, 0x8F, 0x00, 0x00,
    0xFF, 0xD0, 0xFA, 0xF4, 0xEB, 0xFC
};

static_assert(sizeof(kApTrampoline) == 258, "Verified 258-byte AP trampoline blob");
static_assert(sizeof(kApTrampoline) < 0x0D00, "Trampoline fits cleanly below temp stack 0x8DF0");

// ----------------------------------------------------------------------------
// SMP Pool State, Dedicated 16-KiB Per-AP Stacks & Lock-Free Job Queue
// ----------------------------------------------------------------------------

ALIGNED(16) uint8_t        g_ap_stacks[SMP_MAX_CPUS][16384];
ALIGNED(16) uint8_t        g_trampoline_backup[4096];
ALIGNED(64) smp_cpu_info_t g_cpus[SMP_MAX_CPUS];

uint32_t g_cpu_count       = 0;
uint64_t g_lapic_base      = kDefaultLapicPhys;
bool     g_lapic_usable    = false;
bool     g_smp_initialized = false;

// Lock-free epoch & work-stealing job state:
// Odd g_job_epoch = active parallel job; Even g_job_epoch = idle/closed.
ALIGNED(64) volatile uint32_t g_job_epoch          = 0;
volatile uint32_t             g_active_workers     = 0;
volatile uint32_t             g_epoch_entered      = 0;
volatile uint32_t             g_next_chunk         = 0;
volatile uint32_t             g_chunks_done        = 0;

const uint8_t                *g_job_data           = nullptr;
size_t                        g_job_len            = 0;
uint32_t                      g_total_chunks       = 0;
uint32_t                      g_job_arch_hint      = SMP_ARCH_X86_64;
smp_chunk_worker_fn           g_custom_worker_fn   = nullptr;
void                         *g_custom_worker_ctx  = nullptr;

// Lock-free atomic reduction accumulators for current epoch
ALIGNED(64) volatile uint32_t g_acc_high_entropy   = 0;
volatile uint32_t             g_acc_branch_ops     = 0;
volatile uint32_t             g_acc_sig_hits       = 0;
volatile uint32_t             g_acc_fnv1a_xor      = 0;
volatile uint64_t             g_acc_core_cycles    = 0;

// ----------------------------------------------------------------------------
// Pure-Integer Q16 Log2 Lookup Table for 256-Bin Shannon Entropy (Zero FPU/SSE)
// ----------------------------------------------------------------------------

const uint32_t kLog2LutQ16[33] = {
        0U,  2909U,  5732U,  8473U, 11136U, 13727U, 16248U, 18704U,
    21098U, 23433U, 25711U, 27936U, 30109U, 32234U, 34312U, 36346U,
    38336U, 40286U, 42196U, 44068U, 45904U, 47705U, 49472U, 51207U,
    52911U, 54584U, 56229U, 57845U, 59434U, 60997U, 62534U, 64047U,
    65536U
};

inline uint64_t log2_u64_q16(uint64_t x) {
    if (x <= 1ULL) {
        return 0ULL;
    }
    const uint32_t k = 63U - (uint32_t)__builtin_clzll(x);
    uint32_t frac16;
    if (k >= 16U) {
        frac16 = (uint32_t)((x >> (k - 16U)) & 0xFFFFULL);
    } else {
        frac16 = (uint32_t)((x << (16U - k)) & 0xFFFFULL);
    }
    const uint32_t idx  = frac16 >> 11;
    const uint32_t rem  = frac16 & 0x7FFU;
    const uint32_t y0   = kLog2LutQ16[idx];
    const uint32_t y1   = kLog2LutQ16[idx + 1U];
    const uint32_t l2_f = y0 + (((y1 - y0) * rem + 1024U) >> 11);
    return ((uint64_t)k << 16) + (uint64_t)l2_f;
}

uint32_t calc_window_entropy_hundredths(const uint8_t *data, size_t len) {
    if (!data || len <= 1) {
        return 0U;
    }

    uint32_t counts[256];
    kmemset(counts, 0, sizeof(counts));
    for (size_t i = 0; i < len; ++i) {
        counts[data[i]]++;
    }

    uint64_t sum_c_log2c = 0ULL;
    for (uint32_t b = 0; b < 256U; ++b) {
        const uint32_t c = counts[b];
        if (c > 1U) {
            sum_c_log2c += (uint64_t)c * log2_u64_q16((uint64_t)c);
        }
    }

    const uint64_t log2_n_q16 = log2_u64_q16((uint64_t)len);
    const uint64_t avg_q16    = sum_c_log2c / (uint64_t)len;
    const uint64_t h_q16      = (log2_n_q16 > avg_q16) ? (log2_n_q16 - avg_q16) : 0ULL;

    uint32_t hundredths = (uint32_t)((h_q16 * 100ULL + 32768ULL) >> 16);
    if (hundredths > 800U) {
        hundredths = 800U;
    }
    return hundredths;
}

// ----------------------------------------------------------------------------
// Low-Level CPUID, MSR, CR3, LAPIC MMIO, and PIT Channel-2 Delay Helpers
// ----------------------------------------------------------------------------

inline void cpuid_leaf(uint32_t leaf, uint32_t *eax, uint32_t *ebx, uint32_t *ecx, uint32_t *edx) {
    __asm__ volatile("cpuid"
                     : "=a"(*eax), "=b"(*ebx), "=c"(*ecx), "=d"(*edx)
                     : "a"(leaf), "c"(0));
}

inline uint64_t rdmsr_u64(uint32_t msr) {
    uint32_t lo = 0;
    uint32_t hi = 0;
    __asm__ volatile("rdmsr" : "=a"(lo), "=d"(hi) : "c"(msr));
    return ((uint64_t)hi << 32) | lo;
}

inline void wrmsr_u64(uint32_t msr, uint64_t val) {
    const uint32_t lo = (uint32_t)(val & 0xFFFFFFFFULL);
    const uint32_t hi = (uint32_t)(val >> 32);
    __asm__ volatile("wrmsr" : : "c"(msr), "a"(lo), "d"(hi));
}

inline uint64_t read_cr3_phys() {
    uint64_t cr3 = 0;
    __asm__ volatile("mov %%cr3, %0" : "=r"(cr3));
    return cr3 & 0x000FFFFFFFFFF000ULL;
}

inline uint32_t lapic_read(uint32_t reg_offset) {
    const volatile uint32_t *reg =
        (const volatile uint32_t *)(uintptr_t)(g_lapic_base + (uint64_t)reg_offset);
    return *reg;
}

inline void lapic_write(uint32_t reg_offset, uint32_t val) {
    volatile uint32_t *reg =
        (volatile uint32_t *)(uintptr_t)(g_lapic_base + (uint64_t)reg_offset);
    *reg = val;
    (void)lapic_read(kLapicRegId); // serialize MMIO write posted buffer
}

void lapic_wait_icr_idle() {
    for (uint32_t spin = 0; spin < 200000U; ++spin) {
        if ((lapic_read(kLapicRegIcrLow) & kLapicIcrPending) == 0U) {
            return;
        }
        __builtin_ia32_pause();
    }
}

void lapic_icr_send(uint32_t dest_apic_id, uint32_t icr_low) {
    lapic_wait_icr_idle();
    lapic_write(kLapicRegEsr, 0U);
    lapic_write(kLapicRegEsr, 0U);
    lapic_write(kLapicRegIcrHigh, (dest_apic_id & 0xFFU) << 24);
    lapic_write(kLapicRegIcrLow, icr_low);
    lapic_wait_icr_idle();
}

void lapic_enable_current_cpu() {
    const uint64_t apic_msr = rdmsr_u64(kMsrApicBase);
    if ((apic_msr & kApicBaseGlobalEn) == 0ULL) {
        wrmsr_u64(kMsrApicBase, apic_msr | kApicBaseGlobalEn);
    }
    const uint32_t svr = lapic_read(kLapicRegSvr);
    lapic_write(kLapicRegSvr, svr | kLapicSvrEnable);
    lapic_write(kLapicRegEsr, 0U);
}

// 1-millisecond hardware delay via i8254 PIT Channel 2 (1,193,182 Hz -> 1193 ticks = 1 ms)
// on port 0x61/0x43/0x42, with early-exit on optional ack_flag and bounded poll cap.
bool pit_wait_1ms_or_ack(const volatile uint32_t *ack_flag) {
    if (ack_flag && __atomic_load_n(ack_flag, __ATOMIC_ACQUIRE) == 1U) {
        return true;
    }

    constexpr uint16_t kTicks1Ms = 1193U;
    const uint8_t      orig_p61  = inb(0x61);

    // Disable PIT Ch2 gate & speaker output while programming Mode 0 one-shot count
    outb(0x61, (uint8_t)(orig_p61 & 0xFCU));
    outb(0x43, 0xB0U); // Ch2, lobyte/hibyte, Mode 0 (interrupt on terminal count), binary
    io_wait();
    outb(0x42, (uint8_t)(kTicks1Ms & 0xFFU));
    io_wait();
    outb(0x42, (uint8_t)((kTicks1Ms >> 8) & 0xFFU));
    io_wait();

    // Raise Ch2 gate (bit 0 = 1, bit 1 speaker = 0) to start countdown; OUT2 (bit 5) goes HIGH at 0
    outb(0x61, (uint8_t)((orig_p61 & 0xFCU) | 0x01U));

    bool acked = false;
    for (uint32_t polls = 0; polls < 50000U; ++polls) {
        if (ack_flag && __atomic_load_n(ack_flag, __ATOMIC_ACQUIRE) == 1U) {
            acked = true;
            break;
        }
        if ((inb(0x61) & 0x20U) != 0U) {
            break;
        }
        __builtin_ia32_pause();
    }

    outb(0x61, (uint8_t)(orig_p61 & 0xFCU));
    if (!acked && ack_flag && __atomic_load_n(ack_flag, __ATOMIC_ACQUIRE) == 1U) {
        acked = true;
    }
    return acked;
}

void pit_delay_ms(uint32_t ms) {
    for (uint32_t i = 0; i < ms; ++i) {
        (void)pit_wait_1ms_or_ack(nullptr);
    }
}

bool wait_for_ap_ack_ms(const volatile uint32_t *ack_flag, uint32_t timeout_ms) {
    if (__atomic_load_n(ack_flag, __ATOMIC_ACQUIRE) == 1U) {
        return true;
    }
    for (uint32_t i = 0; i < timeout_ms; ++i) {
        if (pit_wait_1ms_or_ack(ack_flag)) {
            return true;
        }
    }
    return __atomic_load_n(ack_flag, __ATOMIC_ACQUIRE) == 1U;
}

// ----------------------------------------------------------------------------
// ACPI Checksum & RSDP -> RSDT / XSDT -> MADT ("APIC") Table Walker
// ----------------------------------------------------------------------------

bool acpi_checksum_valid(const void *ptr, size_t len) {
    if (!ptr || len == 0) {
        return false;
    }
    const uint8_t *bytes = (const uint8_t *)ptr;
    uint8_t        sum   = 0;
    for (size_t i = 0; i < len; ++i) {
        sum = (uint8_t)(sum + bytes[i]);
    }
    return sum == 0U;
}

const acpi_rsdp_t *scan_range_for_rsdp(uint64_t start_phys, uint64_t end_phys) {
    const uint64_t aligned_start = (start_phys + 15ULL) & ~15ULL;
    for (uint64_t addr = aligned_start; addr + 20ULL <= end_phys; addr += 16ULL) {
        const acpi_rsdp_t *cand = (const acpi_rsdp_t *)(uintptr_t)addr;
        if (kmemcmp(cand->signature, "RSD PTR ", 8) != 0) {
            continue;
        }
        if (!acpi_checksum_valid(cand, 20)) {
            continue;
        }
        return cand;
    }
    return nullptr;
}

inline const volatile void *phys_cptr(uint64_t phys) {
    const volatile void *p = (const volatile void *)(uintptr_t)phys;
    __asm__ volatile("" : "+r"(p));
    return p;
}

const acpi_rsdp_t *acpi_find_rsdp() {
    // 1. Scan first 1 KiB of EBDA pointed to by BDA real-mode segment word @ 0x040E
    const uint16_t ebda_seg  = *(const volatile uint16_t *)phys_cptr(0x0000040EULL);
    const uint64_t ebda_phys = ((uint64_t)ebda_seg) << 4;
    if (ebda_phys >= 0x00000400ULL && ebda_phys + 1024ULL <= 0x000A0000ULL) {
        const acpi_rsdp_t *rsdp = scan_range_for_rsdp(ebda_phys, ebda_phys + 1024ULL);
        if (rsdp) {
            return rsdp;
        }
    }

    // 2. Scan main BIOS ROM region 0x000E0000 .. 0x000FFFFF on 16-byte boundaries
    return scan_range_for_rsdp(0x000E0000ULL, 0x00100000ULL);
}

const acpi_sdt_hdr_t *acpi_validate_sdt(uint64_t phys_addr, const char expected_sig[4]) {
    if (phys_addr == 0ULL || phys_addr + sizeof(acpi_sdt_hdr_t) > 0x100000000ULL) {
        return nullptr;
    }
    const acpi_sdt_hdr_t *hdr = (const acpi_sdt_hdr_t *)(uintptr_t)phys_addr;
    if (expected_sig && kmemcmp(hdr->signature, expected_sig, 4) != 0) {
        return nullptr;
    }
    if (hdr->length < sizeof(acpi_sdt_hdr_t) || hdr->length > (256U * 1024U)) {
        return nullptr;
    }
    if (phys_addr + (uint64_t)hdr->length > 0x100000000ULL) {
        return nullptr;
    }
    if (!acpi_checksum_valid(hdr, (size_t)hdr->length)) {
        return nullptr;
    }
    return hdr;
}

const acpi_madt_t *acpi_find_madt() {
    const acpi_rsdp_t *rsdp = acpi_find_rsdp();
    if (!rsdp) {
        return nullptr;
    }

    // Prefer ACPI 2.0+ 64-bit XSDT when revision >= 2, extended checksum passes, and < 4 GiB
    if (rsdp->revision >= 2U && rsdp->length >= 36U &&
        acpi_checksum_valid(rsdp, 36) &&
        rsdp->xsdt_addr != 0ULL && rsdp->xsdt_addr < 0x100000000ULL) {
        const acpi_sdt_hdr_t *xsdt = acpi_validate_sdt(rsdp->xsdt_addr, "XSDT");
        if (xsdt) {
            const uint8_t *entries   = (const uint8_t *)xsdt + sizeof(acpi_sdt_hdr_t);
            const size_t   num_ents  = (xsdt->length - sizeof(acpi_sdt_hdr_t)) / sizeof(uint64_t);
            for (size_t i = 0; i < num_ents; ++i) {
                uint64_t child_phys = 0;
                kmemcpy(&child_phys, entries + i * sizeof(uint64_t), sizeof(uint64_t));
                const acpi_sdt_hdr_t *madt_hdr = acpi_validate_sdt(child_phys, "APIC");
                if (madt_hdr && madt_hdr->length >= sizeof(acpi_madt_t)) {
                    return (const acpi_madt_t *)madt_hdr;
                }
            }
        }
    }

    // Walk ACPI 1.0 32-bit RSDT
    if (rsdp->rsdt_addr != 0U) {
        const acpi_sdt_hdr_t *rsdt = acpi_validate_sdt((uint64_t)rsdp->rsdt_addr, "RSDT");
        if (rsdt) {
            const uint8_t *entries  = (const uint8_t *)rsdt + sizeof(acpi_sdt_hdr_t);
            const size_t   num_ents = (rsdt->length - sizeof(acpi_sdt_hdr_t)) / sizeof(uint32_t);
            for (size_t i = 0; i < num_ents; ++i) {
                uint32_t child_phys = 0;
                kmemcpy(&child_phys, entries + i * sizeof(uint32_t), sizeof(uint32_t));
                const acpi_sdt_hdr_t *madt_hdr = acpi_validate_sdt((uint64_t)child_phys, "APIC");
                if (madt_hdr && madt_hdr->length >= sizeof(acpi_madt_t)) {
                    return (const acpi_madt_t *)madt_hdr;
                }
            }
        }
    }

    return nullptr;
}

bool apic_id_already_registered(uint32_t apic_id) {
    for (uint32_t i = 0; i < g_cpu_count; ++i) {
        if (g_cpus[i].apic_id == apic_id) {
            return true;
        }
    }
    return false;
}

// ----------------------------------------------------------------------------
// Per-Chunk Multi-Core Binary Analysis Kernel (Entropy + FNV-1a + Branch + Sig)
// ----------------------------------------------------------------------------

uint32_t count_chunk_branch_ops(const uint8_t *ptr, size_t len, uint32_t arch_hint) {
    uint32_t ops = 0;

    if (arch_hint == SMP_ARCH_ARM64) {
        for (size_t i = 0; i + 4 <= len; i += 4) {
            uint32_t insn = 0;
            kmemcpy(&insn, ptr + i, sizeof(uint32_t));
            if ((insn & 0x7C000000U) == 0x14000000U || // B / BL
                (insn & 0xFF000010U) == 0x54000000U || // B.cond
                (insn & 0x7E000000U) == 0x34000000U || // CBZ / CBNZ
                (insn & 0x7E000000U) == 0x36000000U || // TBZ / TBNZ
                (insn & 0xFE1FFC1FU) == 0xD61F0000U || // BR / BLR / RET
                (insn & 0xFFE0001FU) == 0xD4000001U) { // SVC
                ++ops;
            }
        }
        return ops;
    }

    if (arch_hint == SMP_ARCH_RISCV64) {
        size_t i = 0;
        while (i + 2 <= len) {
            const uint16_t hw = (uint16_t)((uint16_t)ptr[i] | ((uint16_t)ptr[i + 1] << 8));
            if ((hw & 0x3U) != 0x3U) {
                const uint16_t quadrant = hw & 0x3U;
                const uint16_t funct3   = (hw >> 13) & 0x7U;
                if ((quadrant == 0x1U && (funct3 == 0x1U || funct3 == 0x5U || funct3 >= 0x6U)) ||
                    (quadrant == 0x2U && funct3 == 0x4U && ((hw & 0x78U) == 0U) && ((hw & 0x0F80U) != 0U))) {
                    ++ops;
                }
                i += 2;
            } else if (i + 4 <= len) {
                uint32_t insn = 0;
                kmemcpy(&insn, ptr + i, sizeof(uint32_t));
                const uint32_t opc = insn & 0x7FU;
                if (opc == 0x6FU || opc == 0x67U || opc == 0x63U ||
                    (opc == 0x73U && ((insn >> 7) == 0U))) {
                    ++ops;
                }
                i += 4;
            } else {
                break;
            }
        }
        return ops;
    }

    // Default x86_64 / Win64 PE32+ branch, call, ret, and syscall opcode density scan
    for (size_t i = 0; i < len; ++i) {
        const uint8_t b0 = ptr[i];
        if (b0 == 0xE8U || b0 == 0xE9U || b0 == 0xEBU ||
            b0 == 0xC3U || b0 == 0xC2U || b0 == 0xCCU ||
            (b0 >= 0x70U && b0 <= 0x7FU)) {
            ++ops;
        } else if (b0 == 0x0FU && (i + 1 < len)) {
            const uint8_t b1 = ptr[i + 1];
            if (b1 == 0x05U || (b1 >= 0x80U && b1 <= 0x8FU)) {
                ++ops;
            }
        } else if (b0 == 0xFFU && (i + 1 < len)) {
            const uint8_t reg_op = (uint8_t)((ptr[i + 1] >> 3) & 0x7U);
            if (reg_op == 2U || reg_op == 4U) { // CALL r/m64 or JMP r/m64
                ++ops;
            }
        } else if (b0 == 0xCDU && (i + 1 < len) && ptr[i + 1] == 0x80U) {
            ++ops;
        }
    }
    return ops;
}

uint32_t count_chunk_signatures(const uint8_t *full_buf, size_t full_len, size_t start_off, size_t chunk_len) {
    uint32_t hits = 0;
    const size_t end_off = start_off + chunk_len;

    for (size_t pos = start_off; pos < end_off; ++pos) {
        const size_t  avail = full_len - pos;
        const uint8_t b0    = full_buf[pos];

        if (avail >= 4) {
            const uint8_t b1 = full_buf[pos + 1];
            const uint8_t b2 = full_buf[pos + 2];
            const uint8_t b3 = full_buf[pos + 3];

            // ELF64 magic ("\x7FELF"), PE header ("PE\0\0"), UPX packer ("UPX!")
            if ((b0 == 0x7FU && b1 == 'E' && b2 == 'L' && b3 == 'F') ||
                (b0 == 'P'   && b1 == 'E' && b2 == 0x00U && b3 == 0x00U) ||
                (b0 == 'U'   && b1 == 'P' && b2 == 'X'   && b3 == '!')) {
                ++hits;
                continue;
            }
            // x86_64 frame prologue (push rbp; mov rbp, rsp) & CET endbr64
            if ((b0 == 0x55U && b1 == 0x48U && b2 == 0x89U && b3 == 0xE5U) ||
                (b0 == 0xF3U && b1 == 0x0FU && b2 == 0x1EU && b3 == 0xFAU)) {
                ++hits;
                continue;
            }
            // Crypto constants: AES forward S-box, SHA-256 H0, ChaCha20 "expa"
            if ((b0 == 0x63U && b1 == 0x7CU && b2 == 0x77U && b3 == 0x7BU) ||
                (b0 == 0x67U && b1 == 0xE6U && b2 == 0x09U && b3 == 0x6AU) ||
                (b0 == 'e'   && b1 == 'x'   && b2 == 'p'   && b3 == 'a')) {
                ++hits;
                continue;
            }
            // ARM64 RET (C0 03 5F D6) & RISC-V ECALL (73 00 00 00)
            if ((b0 == 0xC0U && b1 == 0x03U && b2 == 0x5FU && b3 == 0xD6U) ||
                (b0 == 0x73U && b1 == 0x00U && b2 == 0x00U && b3 == 0x00U)) {
                ++hits;
                continue;
            }
        }

        if (avail >= 2) {
            const uint8_t b1 = full_buf[pos + 1];
            // Linux x86_64 syscall (0F 05), int 0x80 (CD 80), Win64/PLT RIP-indirect call/jmp (FF 15 / FF 25)
            if ((b0 == 0x0FU && b1 == 0x05U) ||
                (b0 == 0xCDU && b1 == 0x80U) ||
                (b0 == 0xFFU && (b1 == 0x15U || b1 == 0x25U))) {
                ++hits;
            }
        }
    }
    return hits;
}

void execute_epoch_chunks(uint32_t logical_id) {
    __atomic_fetch_add(&g_epoch_entered, 1U, __ATOMIC_ACQUIRE);

    // Brief non-blocking micro-rendezvous (~2048 pause ticks) so all online APs and BSP
    // enter the lock-free work-stealing loop concurrently without risking any deadlock.
    const uint32_t target_online = smp_online_count();
    for (uint32_t spin = 0; spin < 2048U; ++spin) {
        if (__atomic_load_n(&g_epoch_entered, __ATOMIC_ACQUIRE) >= target_online) {
            break;
        }
        __builtin_ia32_pause();
    }

    const uint8_t      *full_buf     = g_job_data;
    const size_t        full_len     = g_job_len;
    const uint32_t      total_chunks = g_total_chunks;
    const uint32_t      arch_hint    = g_job_arch_hint;
    smp_chunk_worker_fn custom_fn    = g_custom_worker_fn;
    void               *custom_ctx   = g_custom_worker_ctx;

    uint32_t local_high_entropy = 0;
    uint32_t local_branch_ops   = 0;
    uint32_t local_sig_hits     = 0;
    uint32_t local_fnv_xor      = 0;
    uint64_t local_chunks_run   = 0;
    uint64_t local_bytes_run    = 0;
    uint64_t local_cycles_run   = 0;

    for (;;) {
        const uint32_t chunk_idx = __atomic_fetch_add(&g_next_chunk, 1U, __ATOMIC_SEQ_CST);
        if (chunk_idx >= total_chunks) {
            break;
        }

        const uint64_t t0 = read_rdtsc();
        size_t chunk_len = 0;

        if (custom_fn != nullptr) {
            custom_fn(chunk_idx, total_chunks, logical_id, custom_ctx);
            chunk_len = 4096U;
        } else {
            const size_t start_off = (size_t)(((uint64_t)chunk_idx * (uint64_t)full_len) / (uint64_t)total_chunks);
            const size_t end_off   = (size_t)(((uint64_t)(chunk_idx + 1U) * (uint64_t)full_len) / (uint64_t)total_chunks);
            chunk_len = (end_off > start_off) ? (end_off - start_off) : 0;

            if (chunk_len > 0 && full_buf != nullptr) {
                const uint8_t *ptr = full_buf + start_off;

                // 1. 256-bin Pure-Integer Shannon Entropy (per 4-KiB page when >= 4 KiB, else per chunk)
                if (chunk_len >= 4096U) {
                    for (size_t p_off = 0; p_off < chunk_len; p_off += 4096U) {
                        const size_t win = (chunk_len - p_off >= 4096U) ? 4096U : (chunk_len - p_off);
                        if (calc_window_entropy_hundredths(ptr + p_off, win) >= kHighEntropyThresh) {
                            ++local_high_entropy;
                        }
                    }
                } else if (chunk_len >= 16U) {
                    if (calc_window_entropy_hundredths(ptr, chunk_len) >= kHighEntropyThresh) {
                        ++local_high_entropy;
                    }
                }

                // 2. 64-bit FNV-1a Hash folded to 32-bit commutative XOR digest
                uint64_t fnv = 14695981039346656037ULL ^ ((uint64_t)chunk_idx * 0x9E3779B97F4A7C15ULL);
                for (size_t i = 0; i < chunk_len; ++i) {
                    fnv ^= (uint64_t)ptr[i];
                    fnv *= 1099511628211ULL;
                }
                local_fnv_xor ^= (uint32_t)(fnv ^ (fnv >> 32));

                // 3. Multi-Arch Control-Flow / Branch / Call Opcode Density
                local_branch_ops += count_chunk_branch_ops(ptr, chunk_len, arch_hint);

                // 4. Executable / Packer / Crypto / Syscall Signature Hits
                local_sig_hits += count_chunk_signatures(full_buf, full_len, start_off, chunk_len);
            }
        }

        const uint64_t dt = read_rdtsc() - t0;
        local_chunks_run += 1ULL;
        local_bytes_run  += (uint64_t)chunk_len;
        local_cycles_run += dt;

        __atomic_fetch_add(&g_chunks_done, 1U, __ATOMIC_RELEASE);
    }

    if (local_chunks_run > 0ULL && logical_id < SMP_MAX_CPUS) {
        __atomic_add_fetch(&g_cpus[logical_id].jobs_completed,  local_chunks_run, __ATOMIC_RELAXED);
        __atomic_add_fetch(&g_cpus[logical_id].bytes_processed, local_bytes_run,  __ATOMIC_RELAXED);
        __atomic_add_fetch(&g_cpus[logical_id].last_cycles,     local_cycles_run, __ATOMIC_RELAXED);

        __atomic_fetch_add(&g_acc_high_entropy, local_high_entropy, __ATOMIC_RELAXED);
        __atomic_fetch_add(&g_acc_branch_ops,   local_branch_ops,   __ATOMIC_RELAXED);
        __atomic_fetch_add(&g_acc_sig_hits,     local_sig_hits,     __ATOMIC_RELAXED);
        __atomic_fetch_xor(&g_acc_fnv1a_xor,    local_fnv_xor,      __ATOMIC_RELAXED);
        __atomic_fetch_add(&g_acc_core_cycles,  local_cycles_run,   __ATOMIC_RELEASE);
    }
}

bool smp_dispatch_parallel_job(const uint8_t     *data,
                               size_t             len,
                               uint32_t           num_chunks,
                               uint32_t           arch_hint,
                               smp_sweep_report_t *out_report) {
    if (!data || len == 0 || num_chunks == 0) {
        return false;
    }
    if (!g_smp_initialized) {
        smp_init();
    }

    // Ensure no trailing AP workers remain inside any previous epoch
    while (__atomic_load_n(&g_active_workers, __ATOMIC_ACQUIRE) != 0U) {
        __builtin_ia32_pause();
    }

    for (uint32_t i = 0; i < g_cpu_count; ++i) {
        __atomic_store_n(&g_cpus[i].last_cycles, 0ULL, __ATOMIC_RELAXED);
    }

    g_job_data          = data;
    g_job_len           = len;
    g_total_chunks      = num_chunks;
    g_job_arch_hint     = arch_hint;
    g_custom_worker_fn  = nullptr;
    g_custom_worker_ctx = nullptr;

    __atomic_store_n(&g_acc_high_entropy, 0U,   __ATOMIC_RELAXED);
    __atomic_store_n(&g_acc_branch_ops,   0U,   __ATOMIC_RELAXED);
    __atomic_store_n(&g_acc_sig_hits,     0U,   __ATOMIC_RELAXED);
    __atomic_store_n(&g_acc_fnv1a_xor,    0U,   __ATOMIC_RELAXED);
    __atomic_store_n(&g_acc_core_cycles,  0ULL, __ATOMIC_RELAXED);

    __atomic_store_n(&g_epoch_entered,    0U,   __ATOMIC_RELAXED);
    __atomic_store_n(&g_next_chunk,       0U,   __ATOMIC_RELAXED);
    __atomic_store_n(&g_chunks_done,      0U,   __ATOMIC_RELAXED);

    __atomic_thread_fence(__ATOMIC_SEQ_CST);

    const uint64_t wall_t0 = read_rdtsc();

    // Advance g_job_epoch to an ODD number to wake all spinning AP workers simultaneously!
    __atomic_add_fetch(&g_job_epoch, 1U, __ATOMIC_SEQ_CST);

    // BSP (Logical Core 0) participates alongside AP Cores 1..N-1
    execute_epoch_chunks(0U);

    // Wait for all chunks across all cores to complete
    while (__atomic_load_n(&g_chunks_done, __ATOMIC_ACQUIRE) < num_chunks) {
        __builtin_ia32_pause();
    }

    // Close the epoch (advance g_job_epoch to EVEN) and drain active AP workers
    __atomic_add_fetch(&g_job_epoch, 1U, __ATOMIC_SEQ_CST);
    while (__atomic_load_n(&g_active_workers, __ATOMIC_ACQUIRE) != 0U) {
        __builtin_ia32_pause();
    }

    uint64_t wall_cycles = read_rdtsc() - wall_t0;
    if (wall_cycles == 0ULL) {
        wall_cycles = 1ULL;
    }

    if (out_report) {
        out_report->total_cpus_online     = smp_online_count();
        out_report->high_entropy_pages    = __atomic_load_n(&g_acc_high_entropy, __ATOMIC_ACQUIRE);
        out_report->exec_branch_ops       = __atomic_load_n(&g_acc_branch_ops,   __ATOMIC_ACQUIRE);
        out_report->signature_hits        = __atomic_load_n(&g_acc_sig_hits,     __ATOMIC_ACQUIRE);
        out_report->image_fnv1a_xor       = __atomic_load_n(&g_acc_fnv1a_xor,    __ATOMIC_ACQUIRE);
        out_report->wall_cycles           = wall_cycles;
        out_report->aggregate_core_cycles = __atomic_load_n(&g_acc_core_cycles,  __ATOMIC_ACQUIRE);
    }

    return true;
}

} // namespace

// ============================================================================
// 64-bit Application Processor Long-Mode Entry Point & Lock-Free Worker Loop
// ============================================================================

extern "C" NORETURN void ap_worker_entry(uint32_t logical_id) {
    __asm__ volatile("cli");

    if (g_lapic_usable) {
        lapic_enable_current_cpu();
    }

    if (logical_id < SMP_MAX_CPUS) {
        __atomic_store_n(&g_cpus[logical_id].online, true, __ATOMIC_RELEASE);
    }

    // Signal BSP via mailbox at 0x8F00; never access 0x8000..0x8FFF again after this store!
    ap_mailbox_t *mailbox = (ap_mailbox_t *)(uintptr_t)kMailboxPhys;
    __atomic_store_n(&mailbox->ack_flag, 1U, __ATOMIC_SEQ_CST);

    uint32_t seen_epoch = 0U;
    for (;;) {
        const uint32_t ep = __atomic_load_n(&g_job_epoch, __ATOMIC_ACQUIRE);
        if ((ep & 1U) == 0U || ep == seen_epoch) {
            __builtin_ia32_pause();
            continue;
        }

        __atomic_fetch_add(&g_active_workers, 1U, __ATOMIC_SEQ_CST);
        if (__atomic_load_n(&g_job_epoch, __ATOMIC_SEQ_CST) == ep) {
            seen_epoch = ep;
            execute_epoch_chunks(logical_id);
        }
        __atomic_fetch_sub(&g_active_workers, 1U, __ATOMIC_SEQ_CST);
    }
}

// ============================================================================
// Public SMP APIC Discovery, Trampoline Boot & Parallel Analysis API
// ============================================================================

EXTERN_C_BEGIN

void smp_init(void) {
    if (g_smp_initialized) {
        return;
    }

    kmemset(g_cpus, 0, sizeof(g_cpus));
    g_cpu_count    = 1U;
    g_lapic_base   = kDefaultLapicPhys;
    g_lapic_usable = false;

    // Default BSP record (Logical Core 0)
    g_cpus[0].logical_id = 0U;
    g_cpus[0].apic_id    = 0U;
    g_cpus[0].is_bsp     = true;
    __atomic_store_n(&g_cpus[0].online, true, __ATOMIC_RELEASE);

    // 1. Check CPUID.01h:EDX[9] for on-chip Local APIC & verify xAPIC MMIO availability
    uint32_t eax = 0, ebx = 0, ecx = 0, edx = 0;
    cpuid_leaf(1U, &eax, &ebx, &ecx, &edx);
    const bool has_hw_apic = ((edx & (1U << 9)) != 0U);

    const acpi_madt_t *madt = acpi_find_madt();
    if (madt && madt->lapic_addr != 0U) {
        g_lapic_base = (uint64_t)madt->lapic_addr;
    }

    // Check MADT for optional Type 5 (64-bit Local APIC Address Override)
    if (madt) {
        const uint8_t *base    = (const uint8_t *)madt;
        const uint32_t tot_len = madt->hdr.length;
        uint32_t       off     = (uint32_t)sizeof(acpi_madt_t);
        while (off + 2U <= tot_len) {
            const uint8_t rec_type = base[off];
            const uint8_t rec_len  = base[off + 1U];
            if (rec_len < 2U || off + rec_len > tot_len) {
                break;
            }
            if (rec_type == 5U && rec_len >= sizeof(madt_lapic_override_t)) {
                madt_lapic_override_t ovr;
                kmemcpy(&ovr, base + off, sizeof(ovr));
                if (ovr.lapic_phys_addr != 0ULL && ovr.lapic_phys_addr < 0x100000000ULL) {
                    g_lapic_base = ovr.lapic_phys_addr;
                }
            }
            off += rec_len;
        }
    }

    if (has_hw_apic) {
        const uint64_t apic_msr = rdmsr_u64(kMsrApicBase);
        if (!madt) {
            const uint64_t msr_phys = apic_msr & 0x0000000FFFFFF000ULL;
            if (msr_phys != 0ULL && msr_phys < 0x100000000ULL) {
                g_lapic_base = msr_phys;
            }
        }
        if ((apic_msr & kApicBaseX2ApicEn) == 0ULL && g_lapic_base < 0x100000000ULL) {
            g_lapic_usable = true;
            lapic_enable_current_cpu();
            g_cpus[0].apic_id = (lapic_read(kLapicRegId) >> 24) & 0xFFU;
        }
    }

    // 2. Enumerate Processor Local APIC entries (MADT Type 0, flags & 0x3 enabled/online-capable)
    if (madt) {
        const uint8_t *base    = (const uint8_t *)madt;
        const uint32_t tot_len = madt->hdr.length;
        uint32_t       off     = (uint32_t)sizeof(acpi_madt_t);

        while (off + 2U <= tot_len && g_cpu_count < SMP_MAX_CPUS) {
            const uint8_t rec_type = base[off];
            const uint8_t rec_len  = base[off + 1U];
            if (rec_len < 2U || off + rec_len > tot_len) {
                break;
            }

            if (rec_type == 0U && rec_len >= sizeof(madt_lapic_entry_t)) {
                madt_lapic_entry_t lapic_rec;
                kmemcpy(&lapic_rec, base + off, sizeof(lapic_rec));
                if ((lapic_rec.flags & 0x3U) != 0U &&
                    !apic_id_already_registered((uint32_t)lapic_rec.apic_id)) {
                    const uint32_t lid = g_cpu_count++;
                    g_cpus[lid].logical_id = lid;
                    g_cpus[lid].apic_id    = (uint32_t)lapic_rec.apic_id;
                    g_cpus[lid].is_bsp     = false;
                    __atomic_store_n(&g_cpus[lid].online, false, __ATOMIC_RELAXED);
                }
            }
            off += rec_len;
        }
    }

    g_smp_initialized = true;

    // Graceful single-core fallback when running -smp 1 or without MADT / xAPIC MMIO
    const uint64_t pml4_phys = read_cr3_phys();
    if (g_cpu_count <= 1U || !g_lapic_usable || pml4_phys == 0ULL || pml4_phys >= 0x100000000ULL) {
        return;
    }

    // 3. Stage 16->32->64-bit AP Trampoline at physical 0x00008000 (preserve & restore original 4 KiB!)
    kmemcpy(g_trampoline_backup, (const void *)(uintptr_t)kTrampolinePhys, sizeof(g_trampoline_backup));
    kmemset((void *)(uintptr_t)kTrampolinePhys, 0, sizeof(g_trampoline_backup));
    kmemcpy((void *)(uintptr_t)kTrampolinePhys, kApTrampoline, sizeof(kApTrampoline));

    // Populate temporary GDTR @ 0x8E00 and 4-entry GDT @ 0x8E10
    ap_temp_gdt_area_t *temp_gdt = (ap_temp_gdt_area_t *)(uintptr_t)kTempGdtPhys;
    temp_gdt->limit      = (uint16_t)(sizeof(temp_gdt->entries) - 1U);
    temp_gdt->base       = (uint32_t)(kTempGdtPhys + 0x10ULL);
    temp_gdt->entries[0] = 0x0000000000000000ULL; // 0x00: Null
    temp_gdt->entries[1] = 0x00CF9A000000FFFFULL; // 0x08: 32-bit Protected Mode Ring-0 Code
    temp_gdt->entries[2] = 0x00CF92000000FFFFULL; // 0x10: 32/64-bit Ring-0 Data
    temp_gdt->entries[3] = 0x00AF9A000000FFFFULL; // 0x18: 64-bit Long Mode Ring-0 Code

    // Populate shared invariant fields in AP Mailbox @ 0x8F00
    ap_mailbox_t *mailbox = (ap_mailbox_t *)(uintptr_t)kMailboxPhys;
    mailbox->pml4_phys    = (uint32_t)pml4_phys;
    mailbox->ap_entry_fn  = (uint64_t)(uintptr_t)&ap_worker_entry;
    __asm__ volatile("sgdt %0" : "=m"(mailbox->bsp_gdtr));
    __asm__ volatile("sidt %0" : "=m"(mailbox->bsp_idtr));

    // 4. Sequentially wake Application Processors (logical_id = 1 .. g_cpu_count - 1) via INIT-SIPI-SIPI
    for (uint32_t lid = 1U; lid < g_cpu_count; ++lid) {
        const uint64_t stack_top =
            ((uint64_t)(uintptr_t)&g_ap_stacks[lid][sizeof(g_ap_stacks[lid])]) & ~0xFULL;

        mailbox->ap_stack_top = stack_top;
        mailbox->logical_id   = lid;
        __atomic_store_n(&mailbox->ack_flag, 0U, __ATOMIC_SEQ_CST);
        __asm__ volatile("mfence" ::: "memory");

        const uint32_t target_apic = g_cpus[lid].apic_id;

        // Send LAPIC INIT IPI and wait 5 ms
        lapic_icr_send(target_apic, kLapicIcrInit);
        pit_delay_ms(5U);

        // Send first SIPI (vector 0x08 -> 0x00008000) and poll up to 10 ms for Long Mode ack
        lapic_icr_send(target_apic, kLapicIcrSipiBase | (uint32_t)kSipiVector);
        bool woke = wait_for_ap_ack_ms(&mailbox->ack_flag, 10U);

        if (!woke) {
            // Send second SIPI per Intel MP specification and poll up to 50 ms
            lapic_icr_send(target_apic, kLapicIcrSipiBase | (uint32_t)kSipiVector);
            woke = wait_for_ap_ack_ms(&mailbox->ack_flag, 50U);
        }

        if (!woke) {
            // Park unresponsive AP in wait-for-SIPI state before restoring 0x00008000
            lapic_icr_send(target_apic, kLapicIcrInit);
        }
    }

    // 5. Restore original 4-KiB low memory page at 0x00008000
    kmemcpy((void *)(uintptr_t)kTrampolinePhys, g_trampoline_backup, sizeof(g_trampoline_backup));
    __asm__ volatile("mfence" ::: "memory");
}

uint32_t smp_cpu_count(void) {
    return (g_cpu_count > 0U) ? g_cpu_count : 1U;
}

uint32_t smp_online_count(void) {
    if (g_cpu_count == 0U) {
        return 1U;
    }
    uint32_t online = 0U;
    for (uint32_t i = 0U; i < g_cpu_count; ++i) {
        if (__atomic_load_n(&g_cpus[i].online, __ATOMIC_ACQUIRE)) {
            ++online;
        }
    }
    return (online > 0U) ? online : 1U;
}

const smp_cpu_info_t *smp_get_cpu_info(uint32_t logical_id) {
    if (!g_smp_initialized || logical_id >= g_cpu_count || logical_id >= SMP_MAX_CPUS) {
        return nullptr;
    }
    return &g_cpus[logical_id];
}

bool smp_run_parallel_sweep(smp_sweep_report_t *out_report) {
    if (!g_target.loaded) {
        return false;
    }

    const uint8_t *sweep_ptr = nullptr;
    size_t         sweep_len = 0;

    if (g_target.raw_data != nullptr && g_target.raw_size > 0) {
        sweep_ptr = g_target.raw_data;
        sweep_len = g_target.raw_size;
    } else if (g_target.end_vaddr > g_target.base_vaddr &&
               g_target.base_vaddr >= NEXUS_SANDBOX_BASE &&
               g_target.end_vaddr <= (NEXUS_SANDBOX_BASE + NEXUS_SANDBOX_SIZE)) {
        sweep_ptr = (const uint8_t *)(uintptr_t)g_target.base_vaddr;
        sweep_len = (size_t)(g_target.end_vaddr - g_target.base_vaddr);
    }

    if (!sweep_ptr || sweep_len == 0) {
        return false;
    }

    // Slice target image into 64..256 balanced chunks so BSP + all online APs sweep concurrently
    uint32_t num_chunks = kSweepMaxChunks;
    if (sweep_len < (size_t)kSweepMinChunks * 16ULL) {
        num_chunks = (uint32_t)(sweep_len / 16ULL);
        if (num_chunks < 1U) {
            num_chunks = 1U;
        }
    } else if (sweep_len < (size_t)kSweepMaxChunks * 64ULL) {
        num_chunks = (uint32_t)(sweep_len / 64ULL);
        if (num_chunks < kSweepMinChunks) {
            num_chunks = kSweepMinChunks;
        }
        if (num_chunks > kSweepMaxChunks) {
            num_chunks = kSweepMaxChunks;
        }
    }

    uint32_t arch_hint = SMP_ARCH_X86_64;
    if (!g_target.is_pe64) {
        if (g_target.elf_machine == 183U) {
            arch_hint = SMP_ARCH_ARM64;
        } else if (g_target.elf_machine == 243U) {
            arch_hint = SMP_ARCH_RISCV64;
        }
    }

    return smp_dispatch_parallel_job(sweep_ptr, sweep_len, num_chunks, arch_hint, out_report);
}

bool smp_run_parallel_bench(smp_sweep_report_t *out_report) {
    const uint8_t *heap_arena = (const uint8_t *)(uintptr_t)NEXUS_HEAP_BASE;
    return smp_dispatch_parallel_job(heap_arena,
                                     kBenchTotalBytes,
                                     kBenchChunks,
                                     SMP_ARCH_X86_64,
                                     out_report);
}

bool smp_run_custom_parallel(smp_chunk_worker_fn fn,
                             void               *ctx,
                             uint32_t            num_chunks,
                             uint64_t           *out_wall_cycles,
                             uint64_t           *out_agg_core_cycles) {
    if (!fn || num_chunks == 0U) {
        return false;
    }
    if (!g_smp_initialized) {
        smp_init();
    }

    while (__atomic_load_n(&g_active_workers, __ATOMIC_ACQUIRE) != 0U) {
        __builtin_ia32_pause();
    }

    for (uint32_t i = 0; i < g_cpu_count; ++i) {
        __atomic_store_n(&g_cpus[i].last_cycles, 0ULL, __ATOMIC_RELAXED);
    }

    g_job_data          = nullptr;
    g_job_len           = 0;
    g_total_chunks      = num_chunks;
    g_job_arch_hint     = SMP_ARCH_X86_64;
    g_custom_worker_fn  = fn;
    g_custom_worker_ctx = ctx;

    __atomic_store_n(&g_acc_core_cycles, 0ULL, __ATOMIC_RELAXED);
    __atomic_store_n(&g_epoch_entered,   0U,   __ATOMIC_RELAXED);
    __atomic_store_n(&g_next_chunk,      0U,   __ATOMIC_RELAXED);
    __atomic_store_n(&g_chunks_done,     0U,   __ATOMIC_RELAXED);

    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    const uint64_t wall_t0 = read_rdtsc();

    __atomic_add_fetch(&g_job_epoch, 1U, __ATOMIC_SEQ_CST);
    execute_epoch_chunks(0U);

    while (__atomic_load_n(&g_chunks_done, __ATOMIC_ACQUIRE) < num_chunks) {
        __builtin_ia32_pause();
    }

    __atomic_add_fetch(&g_job_epoch, 1U, __ATOMIC_SEQ_CST);
    while (__atomic_load_n(&g_active_workers, __ATOMIC_ACQUIRE) != 0U) {
        __builtin_ia32_pause();
    }

    g_custom_worker_fn  = nullptr;
    g_custom_worker_ctx = nullptr;

    uint64_t wall_cycles = read_rdtsc() - wall_t0;
    if (wall_cycles == 0ULL) {
        wall_cycles = 1ULL;
    }
    if (out_wall_cycles) {
        *out_wall_cycles = wall_cycles;
    }
    if (out_agg_core_cycles) {
        *out_agg_core_cycles = __atomic_load_n(&g_acc_core_cycles, __ATOMIC_ACQUIRE);
    }
    return true;
}

EXTERN_C_END
