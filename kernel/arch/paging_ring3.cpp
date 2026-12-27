#include "paging_ring3.h"
#include "arch_x86_64.h"
#include "klibc.h"
#include "re_core.h"
#include "sandbox.h"

namespace {

constexpr uint64_t PTE_PRESENT  = (1ULL << 0);
constexpr uint64_t PTE_WRITABLE = (1ULL << 1);
constexpr uint64_t PTE_USER     = (1ULL << 2);
constexpr uint64_t PTE_PS       = (1ULL << 7);
constexpr uint64_t PTE_NX       = (1ULL << 63);

constexpr uint32_t MSR_IA32_EFER = 0xC0000080U;
constexpr uint64_t EFER_SCE      = (1ULL << 0);
constexpr uint64_t EFER_NXE      = (1ULL << 11);

constexpr uint32_t ELF_PT_LOAD   = 1U;
constexpr uint32_t ELF_PF_X      = 0x1U;
constexpr uint32_t ELF_PF_W      = 0x2U;
constexpr uint32_t ELF_PF_R      = 0x4U;

constexpr uint64_t ELF_SHF_WRITE     = 0x1ULL;
constexpr uint64_t ELF_SHF_ALLOC     = 0x2ULL;
constexpr uint64_t ELF_SHF_EXECINSTR = 0x4ULL;

constexpr uint64_t kSandboxTotalSize    = (NEXUS_SANDBOX_EXT_LIMIT - NEXUS_SANDBOX_BASE); // 128 MiB
constexpr uint32_t kSandboxPrimaryPages = (uint32_t)(NEXUS_SANDBOX_SIZE >> 12);           // 8192 pages (32 MiB)
constexpr uint32_t kSandboxPageCount    = (uint32_t)(kSandboxTotalSize >> 12);            // 32768 pages (128 MiB)

// 4-Level Page-Table Hierarchy in 4-KiB-aligned BSS:
// - 0..192 MiB: 96 x 4-KiB fine-grained page tables (v2_pt_low192m) covering 128 MiB Ring-3 Sandbox
// - 192 MiB..4 GiB: 2-MiB huge pages (0x83, Supervisor-only) for Enterprise Index Heap & VBE MMIO LFB
ALIGNED(4096) uint64_t v2_pml4[512];
ALIGNED(4096) uint64_t v2_pdpt[512];
ALIGNED(4096) uint64_t v2_pd[4][512];
ALIGNED(4096) uint64_t v2_pt_low192m[96][512];

// Per-page ELF segment permission union scratchpad (bit 7 = touched, bits 0..2 = PF_X|PF_W|PF_R)
uint8_t g_sandbox_page_pf[kSandboxPageCount];

bool g_ring3_mode   = true;
bool g_nx_enforce   = true;
bool g_hw_nx_avail  = false;
bool g_paging_ready = false;

inline void cpuid_query(uint32_t leaf, uint32_t *eax, uint32_t *ebx, uint32_t *ecx, uint32_t *edx) {
    __asm__ volatile("cpuid"
                     : "=a"(*eax), "=b"(*ebx), "=c"(*ecx), "=d"(*edx)
                     : "a"(leaf), "c"(0));
}

inline uint64_t rdmsr64(uint32_t msr) {
    uint32_t lo = 0;
    uint32_t hi = 0;
    __asm__ volatile("rdmsr" : "=a"(lo), "=d"(hi) : "c"(msr));
    return ((uint64_t)hi << 32) | lo;
}

inline void wrmsr64(uint32_t msr, uint64_t val) {
    const uint32_t lo = (uint32_t)(val & 0xFFFFFFFFULL);
    const uint32_t hi = (uint32_t)(val >> 32);
    __asm__ volatile("wrmsr" : : "c"(msr), "a"(lo), "d"(hi));
}

inline void write_cr3(uint64_t pml4_phys) {
    __asm__ volatile("mov %0, %%cr3" : : "r"(pml4_phys) : "memory");
}

inline void flush_tlb_all() {
    uint64_t cr3_val = 0;
    __asm__ volatile("mov %%cr3, %0" : "=r"(cr3_val));
    __asm__ volatile("mov %0, %%cr3" : : "r"(cr3_val) : "memory");
}

void mark_sandbox_range_perms(uint64_t range_start, uint64_t range_len, uint8_t pf_bits) {
    if (range_len == 0) {
        return;
    }
    uint64_t range_end = range_start + range_len;
    if (range_end < range_start) {
        return;
    }

    const uint64_t arena_start = NEXUS_SANDBOX_BASE;
    const uint64_t arena_end   = NEXUS_SANDBOX_EXT_LIMIT;
    if (range_end <= arena_start || range_start >= arena_end) {
        return;
    }
    if (range_start < arena_start) {
        range_start = arena_start;
    }
    if (range_end > arena_end) {
        range_end = arena_end;
    }

    const uint32_t first_page = (uint32_t)((range_start - arena_start) >> 12);
    const uint32_t last_page  = (uint32_t)(((range_end - 1ULL) - arena_start) >> 12);
    for (uint32_t p = first_page; p <= last_page && p < kSandboxPageCount; ++p) {
        g_sandbox_page_pf[p] |= (uint8_t)(0x80U | (pf_bits & (ELF_PF_X | ELF_PF_W | ELF_PF_R)));
    }
}

} // namespace

extern "C" void paging_sync_sandbox_perms(void) {
    if (!g_paging_ready) {
        return;
    }

    const uint64_t user_bit = g_ring3_mode ? PTE_USER : 0ULL;
    const uint64_t nx_bit   = (g_nx_enforce && g_hw_nx_avail) ? PTE_NX : 0ULL;

    uint32_t active_pages = kSandboxPrimaryPages;
    if (g_target.loaded && g_target.end_vaddr > (NEXUS_SANDBOX_BASE + NEXUS_SANDBOX_SIZE)) {
        uint64_t capped_end = g_target.end_vaddr;
        if (capped_end > NEXUS_SANDBOX_EXT_LIMIT) {
            capped_end = NEXUS_SANDBOX_EXT_LIMIT;
        }
        const uint32_t needed = (uint32_t)(((capped_end - NEXUS_SANDBOX_BASE) + 0xFFFULL) >> 12);
        if (needed > active_pages && needed <= kSandboxPageCount) {
            active_pages = needed;
        }
    }

    // Default active sandbox 4-KiB pages [0x04000000, 0x04000000 + active_pages*4K) to RW + (NX if enforced).
    const uint64_t default_flags = PTE_PRESENT | user_bit | PTE_WRITABLE | nx_bit;
    for (uint32_t p = 0; p < active_pages; ++p) {
        const uint64_t phys = NEXUS_SANDBOX_BASE + ((uint64_t)p << 12);
        const uint32_t vpn  = (uint32_t)(phys >> 12);
        v2_pt_low192m[vpn >> 9][vpn & 0x1FFU] = phys | default_flags;
    }

    if (g_target.loaded) {
        kmemset(g_sandbox_page_pf, 0, active_pages);
        bool any_mapped = false;

        // Union permissions across all PT_LOAD segments per 4-KiB page
        for (int i = 0; i < g_target.segment_count; ++i) {
            const re_segment_t &seg = g_target.segments[i];
            if (seg.p_type != ELF_PT_LOAD || seg.memsz == 0) {
                continue;
            }
            uint64_t seg_vaddr = seg.vaddr;
            if (seg_vaddr < NEXUS_SANDBOX_BASE) {
                seg_vaddr += g_target.load_bias;
            }
            const uint8_t pf = (uint8_t)(seg.p_flags & (ELF_PF_X | ELF_PF_W | ELF_PF_R));
            mark_sandbox_range_perms(seg_vaddr, seg.memsz, pf);
            any_mapped = true;
        }

        // Fallback for ET_REL objects that have SHF_ALLOC sections without PT_LOAD headers
        if (!any_mapped && g_target.segment_count == 0) {
            for (int i = 0; i < g_target.section_count; ++i) {
                const re_section_t &sec = g_target.sections[i];
                if ((sec.sh_flags & ELF_SHF_ALLOC) == 0 || sec.size == 0) {
                    continue;
                }
                uint8_t pf = ELF_PF_R;
                if ((sec.sh_flags & ELF_SHF_WRITE) != 0) {
                    pf |= ELF_PF_W;
                }
                if ((sec.sh_flags & ELF_SHF_EXECINSTR) != 0) {
                    pf |= ELF_PF_X;
                }
                mark_sandbox_range_perms(sec.vaddr, sec.size, pf);
            }
        }

        for (uint32_t p = 0; p < active_pages; ++p) {
            const uint8_t pf = g_sandbox_page_pf[p];
            if ((pf & 0x80U) == 0) {
                continue;
            }
            const uint64_t phys  = NEXUS_SANDBOX_BASE + ((uint64_t)p << 12);
            uint64_t       flags = PTE_PRESENT | user_bit;
            if ((pf & ELF_PF_W) != 0) {
                flags |= PTE_WRITABLE;
            }
            if (g_nx_enforce && g_hw_nx_avail && ((pf & ELF_PF_X) == 0)) {
                flags |= PTE_NX;
            }
            const uint32_t vpn = (uint32_t)(phys >> 12);
            v2_pt_low192m[vpn >> 9][vpn & 0x1FFU] = phys | flags;
        }
    }

    flush_tlb_all();
}

extern "C" void paging_ring3_init(void) {
    // 1. Enable IA32_EFER.NXE (bit 11) if supported by CPU while keeping EFER.SCE = 0
    uint32_t eax = 0, ebx = 0, ecx = 0, edx = 0;
    cpuid_query(0x80000000U, &eax, &ebx, &ecx, &edx);
    if (eax >= 0x80000001U) {
        cpuid_query(0x80000001U, &eax, &ebx, &ecx, &edx);
        if ((edx & (1U << 20)) != 0) {
            uint64_t efer = rdmsr64(MSR_IA32_EFER);
            efer = (efer | EFER_NXE) & ~EFER_SCE;
            wrmsr64(MSR_IA32_EFER, efer);
            g_hw_nx_avail = true;
        }
    }

    // 2. Keep CR0.WP = 0 so Ring-0 live binary patcher and 0xCC SW BP arming work on RO user pages
    uint64_t cr0 = 0;
    __asm__ volatile("mov %%cr0, %0" : "=r"(cr0));
    cr0 &= ~(1ULL << 16);
    __asm__ volatile("mov %0, %%cr0" : : "r"(cr0) : "memory");

    // 3. Construct 4-level page-table hierarchy
    kmemset(v2_pml4, 0, sizeof(v2_pml4));
    kmemset(v2_pdpt, 0, sizeof(v2_pdpt));
    kmemset(v2_pd, 0, sizeof(v2_pd));
    kmemset(v2_pt_low192m, 0, sizeof(v2_pt_low192m));

    v2_pml4[0] = ((uint64_t)(uintptr_t)&v2_pdpt[0]) | PTE_PRESENT | PTE_WRITABLE | PTE_USER;

    // 0..1 GiB PDPT entry carries PTE_USER so leaf PDEs/PTEs in [64 MiB, 192 MiB) can grant CPL=3 access;
    // 1..4 GiB PDPT entries are strictly Supervisor-only.
    v2_pdpt[0] = ((uint64_t)(uintptr_t)&v2_pd[0][0]) | PTE_PRESENT | PTE_WRITABLE | PTE_USER;
    for (uint64_t g = 1; g < 4; ++g) {
        v2_pdpt[g] = ((uint64_t)(uintptr_t)&v2_pd[g][0]) | PTE_PRESENT | PTE_WRITABLE;
    }

    // Populate all 4 GiB with 2-MiB Supervisor-only huge pages (0x83) first (covers 192 MiB..4 GiB & VBE LFB)
    for (uint64_t g = 0; g < 4; ++g) {
        for (uint64_t i = 0; i < 512; ++i) {
            const uint64_t phys_2m = ((g * 512ULL) + i) << 21;
            v2_pd[g][i] = phys_2m | PTE_PRESENT | PTE_WRITABLE | PTE_PS;
        }
    }

    // Replace low 192 MiB (v2_pd[0][0..95]) with 96 fine-grained 4-KiB Page Tables.
    // PDEs 32..95 ([64 MiB, 192 MiB) 128 MiB Ring-3 sandbox arena) set PTE_USER at directory level!
    for (uint64_t pt = 0; pt < 96; ++pt) {
        const uint64_t pt_phys  = (uint64_t)(uintptr_t)&v2_pt_low192m[pt][0];
        const uint64_t pde_user = (pt >= 32 && pt < 96) ? PTE_USER : 0ULL;
        v2_pd[0][pt] = pt_phys | PTE_PRESENT | PTE_WRITABLE | pde_user;

        for (uint64_t pte = 0; pte < 512; ++pte) {
            const uint64_t phys_4k = ((pt * 512ULL) + pte) << 12;
            const uint64_t pte_usr = (pt >= 32 && pt < 96) ? PTE_USER : 0ULL;
            v2_pt_low192m[pt][pte] = phys_4k | PTE_PRESENT | PTE_WRITABLE | pte_usr;
        }
    }

    g_ring3_mode   = true;
    g_nx_enforce   = true;
    g_paging_ready = true;

    // Configure initial [0x04000000, 0x0C000000) sandbox PTE permissions and switch CR3
    paging_sync_sandbox_perms();
    write_cr3((uint64_t)(uintptr_t)&v2_pml4[0]);
}

extern "C" void sandbox_set_ring3_mode(bool enable) {
    g_ring3_mode = enable;
    if (g_sandbox.state != SANDBOX_EXITED) {
        g_sandbox.regs.cs = enable ? GDT_USER_CS : GDT_KERNEL_CS;
        g_sandbox.regs.ss = enable ? GDT_USER_DS : GDT_KERNEL_DS;
    }
    paging_sync_sandbox_perms();
}

extern "C" bool sandbox_get_ring3_mode(void) {
    return g_ring3_mode;
}

extern "C" void sandbox_set_nx_enforce(bool enable) {
    g_nx_enforce = enable;
    paging_sync_sandbox_perms();
}

extern "C" bool sandbox_get_nx_enforce(void) {
    return g_nx_enforce;
}

extern "C" bool paging_set_sandbox_page_perms(uint64_t vaddr, bool writable, bool executable) {
    if (!g_paging_ready || vaddr < NEXUS_SANDBOX_BASE || vaddr >= NEXUS_SANDBOX_EXT_LIMIT) {
        return false;
    }
    const uint64_t page_va = vaddr & ~0xFFFULL;
    const uint32_t vpn     = (uint32_t)(page_va >> 12);
    uint64_t       pte     = v2_pt_low192m[vpn >> 9][vpn & 0x1FFU];
    if ((pte & PTE_PRESENT) == 0ULL) {
        const uint64_t user_bit = g_ring3_mode ? PTE_USER : 0ULL;
        pte = page_va | PTE_PRESENT | user_bit;
    }
    if (writable) {
        pte |= PTE_WRITABLE;
    } else {
        pte &= ~PTE_WRITABLE;
    }
    if (!executable && g_hw_nx_avail) {
        pte |= PTE_NX;
    } else {
        pte &= ~PTE_NX;
    }
    v2_pt_low192m[vpn >> 9][vpn & 0x1FFU] = pte;
    __asm__ volatile("invlpg (%0)" : : "r"(page_va) : "memory");
    return true;
}

extern "C" bool paging_get_sandbox_page_perms(uint64_t vaddr, bool *out_writable, bool *out_executable) {
    if (!g_paging_ready || vaddr < NEXUS_SANDBOX_BASE || vaddr >= NEXUS_SANDBOX_EXT_LIMIT) {
        return false;
    }
    const uint32_t vpn = (uint32_t)((vaddr & ~0xFFFULL) >> 12);
    const uint64_t pte = v2_pt_low192m[vpn >> 9][vpn & 0x1FFU];
    if ((pte & PTE_PRESENT) == 0ULL) {
        return false;
    }
    if (out_writable) {
        *out_writable = (pte & PTE_WRITABLE) != 0ULL;
    }
    if (out_executable) {
        *out_executable = (!g_hw_nx_avail) || ((pte & PTE_NX) == 0ULL);
    }
    return true;
}

