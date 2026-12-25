#include "re_core.h"
#include "klibc.h"

#define SHF_ALLOC_MASK     0x2ULL
#define SHF_EXECINSTR_MASK 0x4ULL
#define PT_LOAD_TYPE       1U
#define PF_X_MASK          0x1U

#define STT_NOTYPE_VAL     0U
#define STT_FUNC_VAL       2U

#define CFG_MAX_INSNS      512

typedef struct {
    uint64_t addr;
    uint64_t target;
    uint8_t  len;
    bool     is_branch;
    bool     is_cond;
    bool     is_ret;
    bool     has_target;
} cfg_insn_t;

// Static BSS scratch buffers keep Ring-0 kernel stack frames tiny (< 256 bytes)
static cfg_insn_t       s_cfg_insns[CFG_MAX_INSNS];
static uint64_t         s_cfg_leaders[RE_MAX_CFG_BLOCKS + 16];
static re_basic_block_t s_tmp_cfg_blocks[RE_MAX_CFG_BLOCKS];

static void copy_name_safe(char *dst, size_t cap, const char *src) {
    if (!dst || cap == 0) return;
    size_t i = 0;
    if (src) {
        while (i + 1 < cap && src[i] != '\0') {
            dst[i] = src[i];
            i++;
        }
    }
    dst[i] = '\0';
}

static bool get_exec_bounds_for_vaddr(uint64_t vaddr, uint64_t *out_start, uint64_t *out_end) {
    bool has_exec_sections = false;
    for (int i = 0; i < g_target.section_count; i++) {
        const re_section_t *sec = &g_target.sections[i];
        if ((sec->sh_flags & SHF_EXECINSTR_MASK) && sec->size > 0) {
            has_exec_sections = true;
            if (vaddr >= sec->vaddr && vaddr < sec->vaddr + sec->size) {
                if (out_start) *out_start = sec->vaddr;
                if (out_end)   *out_end   = sec->vaddr + sec->size;
                return true;
            }
        }
    }

    if (!has_exec_sections) {
        for (int i = 0; i < g_target.segment_count; i++) {
            const re_segment_t *seg = &g_target.segments[i];
            if (seg->p_type == PT_LOAD_TYPE && (seg->p_flags & PF_X_MASK) && seg->memsz > 0) {
                if (vaddr >= seg->vaddr && vaddr < seg->vaddr + seg->memsz) {
                    if (out_start) *out_start = seg->vaddr;
                    if (out_end)   *out_end   = seg->vaddr + seg->memsz;
                    return true;
                }
            }
        }
    }
    return false;
}

static bool is_exec_vaddr(uint64_t vaddr) {
    return get_exec_bounds_for_vaddr(vaddr, NULL, NULL);
}

static bool is_mapped_image_vaddr(uint64_t vaddr) {
    if (vaddr < g_target.base_vaddr || vaddr >= g_target.end_vaddr) return false;
    for (int i = 0; i < g_target.section_count; i++) {
        const re_section_t *sec = &g_target.sections[i];
        if ((sec->sh_flags & SHF_ALLOC_MASK) && sec->size > 0) {
            if (vaddr >= sec->vaddr && vaddr < sec->vaddr + sec->size) {
                return true;
            }
        }
    }
    for (int i = 0; i < g_target.segment_count; i++) {
        const re_segment_t *seg = &g_target.segments[i];
        if (seg->p_type == PT_LOAD_TYPE && seg->memsz > 0) {
            if (vaddr >= seg->vaddr && vaddr < seg->vaddr + seg->memsz) {
                return true;
            }
        }
    }
    return false;
}

static const re_symbol_t *find_exact_elf_symbol(uint64_t vaddr) {
    for (int i = 0; i < g_target.symbol_count; i++) {
        if (g_target.symbols[i].vaddr == vaddr) {
            return &g_target.symbols[i];
        }
        if (g_target.symbols[i].vaddr > vaddr) break;
    }
    return NULL;
}

static void record_xref(uint64_t from_addr, uint64_t to_addr, re_xref_type_t type) {
    if (to_addr == 0 || g_target.xref_count >= RE_MAX_XREFS) return;
    if (g_target.xref_count > 0) {
        const re_xref_t *prev = &g_target.xrefs[g_target.xref_count - 1];
        if (prev->from_addr == from_addr && prev->to_addr == to_addr && prev->type == type) {
            return;
        }
    }
    re_xref_t *xr = &g_target.xrefs[g_target.xref_count++];
    xr->from_addr = from_addr;
    xr->to_addr   = to_addr;
    xr->type      = type;
}

static void register_function_candidate(uint64_t start_addr, const char *preferred_name) {
    if (start_addr == 0 || !is_exec_vaddr(start_addr)) return;

    for (int i = 0; i < g_target.function_count; i++) {
        if (g_target.functions[i].start_addr == start_addr) {
            if (preferred_name && preferred_name[0] &&
                kstrncmp(g_target.functions[i].name, "sub_", 4) == 0 &&
                kstrncmp(preferred_name, "sub_", 4) != 0) {
                copy_name_safe(g_target.functions[i].name,
                               sizeof(g_target.functions[i].name),
                               preferred_name);
            }
            return;
        }
    }

    if (g_target.function_count >= RE_MAX_FUNCTIONS) return;

    re_function_t *fn = &g_target.functions[g_target.function_count++];
    kmemset(fn, 0, sizeof(*fn));
    fn->start_addr = start_addr;

    if (preferred_name && preferred_name[0]) {
        copy_name_safe(fn->name, sizeof(fn->name), preferred_name);
    } else {
        const re_symbol_t *sym = find_exact_elf_symbol(start_addr);
        if (sym && sym->name[0]) {
            copy_name_safe(fn->name, sizeof(fn->name), sym->name);
        } else if (start_addr == g_target.entry_vaddr) {
            copy_name_safe(fn->name, sizeof(fn->name), "_start");
        } else {
            ksnprintf(fn->name, sizeof(fn->name), "sub_%llx", (unsigned long long)start_addr);
        }
    }
}

static void sort_functions_by_addr(void) {
    for (int i = 1; i < g_target.function_count; i++) {
        re_function_t key = g_target.functions[i];
        int j = i - 1;
        while (j >= 0 && g_target.functions[j].start_addr > key.start_addr) {
            g_target.functions[j + 1] = g_target.functions[j];
            j--;
        }
        g_target.functions[j + 1] = key;
    }
}

// Detects immediate absolute pointer operands commonly emitted by `-fno-pie` x86_64 builds
// (e.g. `mov edi, 0x04002010`, `movabs rdi, 0x04002010`, `mov qword ptr [...], 0x04002010`, `push 0x04002010`)
static bool extract_imm_pointer_candidate(const nexus_insn_t *insn, uint64_t *out_imm) {
    if (!insn || insn->len < 5 || insn->has_target) return false;
    if (g_target.base_vaddr < 0x00400000ULL) return false;

    size_t idx = 0;
    // Skip legacy prefixes
    while (idx < insn->len) {
        uint8_t b = insn->bytes[idx];
        if (b == 0x66U || b == 0x67U || b == 0xF0U || b == 0xF2U || b == 0xF3U ||
            b == 0x64U || b == 0x65U || b == 0x26U || b == 0x2EU || b == 0x36U || b == 0x3EU) {
            idx++;
        } else {
            break;
        }
    }
    bool rex_w = false;
    if (idx < insn->len && (insn->bytes[idx] & 0xF0U) == 0x40U) {
        rex_w = ((insn->bytes[idx] >> 3) & 1U) != 0;
        idx++;
    }
    if (idx >= insn->len) return false;

    uint8_t op = insn->bytes[idx++];
    uint64_t val = 0;

    if (op >= 0xB8U && op <= 0xBFU) {
        if (rex_w && idx + 8 <= insn->len) {
            for (int k = 0; k < 8; k++) {
                val |= ((uint64_t)insn->bytes[idx + k]) << (k * 8);
            }
            *out_imm = val;
            return true;
        } else if (!rex_w && idx + 4 <= insn->len) {
            for (int k = 0; k < 4; k++) {
                val |= ((uint64_t)insn->bytes[idx + k]) << (k * 8);
            }
            *out_imm = val;
            return true;
        }
    } else if ((op == 0x68U && idx + 4 == insn->len) ||
               (op == 0xC7U && insn->len >= idx + 5)) {
        // Last 4 bytes of `push imm32` or `mov r/m, imm32`
        size_t imm_off = insn->len - 4;
        int32_t s32 = (int32_t)((uint32_t)insn->bytes[imm_off] |
                                ((uint32_t)insn->bytes[imm_off + 1] << 8) |
                                ((uint32_t)insn->bytes[imm_off + 2] << 16) |
                                ((uint32_t)insn->bytes[imm_off + 3] << 24));
        *out_imm = (uint64_t)(int64_t)s32;
        return true;
    }

    return false;
}

static void compute_function_span(uint64_t start_addr,
                                  uint64_t hard_limit,
                                  uint64_t sym_size,
                                  uint64_t *out_end,
                                  uint32_t *out_insn_count) {
    uint64_t limit = hard_limit;
    bool exact_sym_bound = false;
    if (sym_size > 0 && start_addr + sym_size <= hard_limit) {
        limit = start_addr + sym_size;
        exact_sym_bound = true;
    }

    uint64_t pc                = start_addr;
    uint64_t last_end          = start_addr;
    uint64_t max_branch_within = start_addr;
    uint32_t count             = 0;

    while (pc < limit && count < 4096U) {
        nexus_insn_t insn;
        int len = re_disasm_one(pc, &insn);
        if (len <= 0 || pc + (uint64_t)len > limit) break;

        count++;
        last_end = pc + (uint64_t)len;

        if (insn.is_branch && insn.has_target) {
            if (insn.target_addr > start_addr && insn.target_addr < limit) {
                if (insn.target_addr > max_branch_within) {
                    max_branch_within = insn.target_addr;
                }
            }
        }

        if (!exact_sym_bound) {
            bool terminal = insn.is_ret ||
                            kstrcmp(insn.mnemonic, "ud2") == 0 ||
                            kstrcmp(insn.mnemonic, "hlt") == 0;
            if (!terminal && insn.is_branch && !insn.is_cond_branch) {
                // Unconditional jump outside current function bounds (tail-call)
                if (!insn.has_target || insn.target_addr < start_addr || insn.target_addr >= limit) {
                    terminal = true;
                }
            }
            // Also detect INT 0x80 sys_exit or syscall exit followed by padding if no forward branches remain
            if (terminal && pc >= max_branch_within) {
                break;
            }
        }

        pc += (uint64_t)len;
    }

    if (last_end <= start_addr) {
        last_end = (start_addr + 1 <= hard_limit) ? (start_addr + 1) : start_addr;
    }
    if (out_end)        *out_end        = last_end;
    if (out_insn_count) *out_insn_count = count;
}

static void sweep_executable_range(uint64_t range_start, uint64_t range_end) {
    uint64_t pc = range_start;
    while (pc < range_end) {
        nexus_insn_t insn;
        int len = re_disasm_one(pc, &insn);
        if (len <= 0) {
            pc++;
            continue;
        }

        if (insn.has_target) {
            if (insn.is_call) {
                record_xref(pc, insn.target_addr, XREF_CALL);
                if (is_exec_vaddr(insn.target_addr)) {
                    register_function_candidate(insn.target_addr, NULL);
                }
            } else if (insn.is_branch) {
                record_xref(pc, insn.target_addr, XREF_BRANCH);
            } else {
                record_xref(pc, insn.target_addr, XREF_DATA);
            }
        } else {
            uint64_t imm_ptr = 0;
            if (extract_imm_pointer_candidate(&insn, &imm_ptr) && is_mapped_image_vaddr(imm_ptr)) {
                record_xref(pc, imm_ptr, XREF_DATA);
            }
        }

        pc += (uint64_t)len;
    }
}

static void add_cfg_leader(uint64_t addr, int *leader_count, int max_cap) {
    for (int i = 0; i < *leader_count; i++) {
        if (s_cfg_leaders[i] == addr) return;
    }
    if (*leader_count < max_cap) {
        s_cfg_leaders[(*leader_count)++] = addr;
    }
}

static void sort_leaders(int count) {
    for (int i = 1; i < count; i++) {
        uint64_t key = s_cfg_leaders[i];
        int j = i - 1;
        while (j >= 0 && s_cfg_leaders[j] > key) {
            s_cfg_leaders[j + 1] = s_cfg_leaders[j];
            j--;
        }
        s_cfg_leaders[j + 1] = key;
    }
}

// ============================================================================
// Public CFG & Cross-Reference Analysis API
// ============================================================================

EXTERN_C_BEGIN

void re_analyze_xrefs_and_functions(void) {
    g_target.xref_count     = 0;
    g_target.function_count = 0;
    if (!g_target.loaded) return;

    // 1) Seed entry point + function symbols
    if (is_exec_vaddr(g_target.entry_vaddr)) {
        const re_symbol_t *entry_sym = find_exact_elf_symbol(g_target.entry_vaddr);
        register_function_candidate(g_target.entry_vaddr,
                                    (entry_sym && entry_sym->name[0]) ? entry_sym->name : "_start");
    }

    for (int i = 0; i < g_target.symbol_count; i++) {
        const re_symbol_t *sym = &g_target.symbols[i];
        if (!is_exec_vaddr(sym->vaddr)) continue;
        if (sym->type == STT_FUNC_VAL ||
            (sym->type == STT_NOTYPE_VAL && sym->name[0] != '.' && sym->name[0] != '\0')) {
            register_function_candidate(sym->vaddr, sym->name);
        }
    }

    // 2) Sweep all executable sections (or executable PT_LOAD segments if sectionless)
    bool swept_any_section = false;
    for (int i = 0; i < g_target.section_count; i++) {
        const re_section_t *sec = &g_target.sections[i];
        if ((sec->sh_flags & SHF_EXECINSTR_MASK) && sec->size > 0) {
            swept_any_section = true;
            sweep_executable_range(sec->vaddr, sec->vaddr + sec->size);
        }
    }

    if (!swept_any_section) {
        for (int i = 0; i < g_target.segment_count; i++) {
            const re_segment_t *seg = &g_target.segments[i];
            if (seg->p_type == PT_LOAD_TYPE && (seg->p_flags & PF_X_MASK) && seg->memsz > 0) {
                sweep_executable_range(seg->vaddr, seg->vaddr + seg->memsz);
            }
        }
    }

    // 3) Sort discovered functions & compute end_addr, insn_count, and CFG block_count
    sort_functions_by_addr();

    for (int i = 0; i < g_target.function_count; i++) {
        re_function_t *fn = &g_target.functions[i];
        uint64_t exec_start = 0, exec_end = 0;
        if (!get_exec_bounds_for_vaddr(fn->start_addr, &exec_start, &exec_end)) {
            fn->end_addr    = fn->start_addr + 1;
            fn->insn_count  = 0;
            fn->block_count = 0;
            continue;
        }

        uint64_t limit = exec_end;
        if (i + 1 < g_target.function_count && g_target.functions[i + 1].start_addr < limit) {
            limit = g_target.functions[i + 1].start_addr;
        }

        const re_symbol_t *sym = find_exact_elf_symbol(fn->start_addr);
        uint64_t sym_sz = (sym != NULL) ? sym->size : 0;

        compute_function_span(fn->start_addr, limit, sym_sz, &fn->end_addr, &fn->insn_count);
    }

    for (int i = 0; i < g_target.function_count; i++) {
        re_function_t *fn = &g_target.functions[i];
        int blks = re_build_function_cfg(fn->start_addr, s_tmp_cfg_blocks, RE_MAX_CFG_BLOCKS);
        fn->block_count = (blks > 0) ? (uint32_t)blks : 1U;
    }
}

int re_build_function_cfg(uint64_t func_addr, re_basic_block_t *out_blocks, int max_blocks) {
    if (!g_target.loaded || !out_blocks || max_blocks <= 0) return 0;

    uint64_t exec_start = 0, exec_end = 0;
    if (!get_exec_bounds_for_vaddr(func_addr, &exec_start, &exec_end)) {
        return 0;
    }

    uint64_t func_end = 0;
    for (int i = 0; i < g_target.function_count; i++) {
        const re_function_t *fn = &g_target.functions[i];
        if (fn->start_addr == func_addr && fn->end_addr > func_addr) {
            func_end = fn->end_addr;
            break;
        }
        if (func_addr > fn->start_addr && func_addr < fn->end_addr) {
            func_end = fn->end_addr;
            break;
        }
    }

    if (func_end == 0) {
        uint64_t limit = exec_end;
        for (int i = 0; i < g_target.function_count; i++) {
            if (g_target.functions[i].start_addr > func_addr &&
                g_target.functions[i].start_addr < limit) {
                limit = g_target.functions[i].start_addr;
                break;
            }
        }
        uint32_t dummy_cnt = 0;
        compute_function_span(func_addr, limit, 0, &func_end, &dummy_cnt);
    }

    // Decode all instructions in [func_addr, func_end)
    int num_insns = 0;
    uint64_t pc = func_addr;
    while (pc < func_end && num_insns < CFG_MAX_INSNS) {
        nexus_insn_t dis;
        int len = re_disasm_one(pc, &dis);
        if (len <= 0 || pc + (uint64_t)len > func_end) break;

        cfg_insn_t *ci = &s_cfg_insns[num_insns++];
        ci->addr       = pc;
        ci->len        = (uint8_t)len;
        ci->is_branch  = dis.is_branch;
        ci->is_cond    = dis.is_cond_branch;
        ci->is_ret     = dis.is_ret;
        ci->has_target = dis.has_target;
        ci->target     = dis.target_addr;

        pc += (uint64_t)len;
    }

    if (num_insns == 0) return 0;
    uint64_t actual_end = s_cfg_insns[num_insns - 1].addr + s_cfg_insns[num_insns - 1].len;

    // Identify basic block leaders:
    //  1) Function entry
    //  2) Intra-function branch targets matching decoded instruction boundaries
    //  3) Instructions immediately following any branch or return
    int leader_cap = (max_blocks < RE_MAX_CFG_BLOCKS) ? max_blocks : RE_MAX_CFG_BLOCKS;
    int num_leaders = 0;
    add_cfg_leader(func_addr, &num_leaders, leader_cap + 16);

    for (int i = 0; i < num_insns; i++) {
        const cfg_insn_t *ci = &s_cfg_insns[i];
        if (ci->is_branch || ci->is_ret) {
            if (ci->is_branch && ci->has_target &&
                ci->target >= func_addr && ci->target < actual_end) {
                // Verify target aligns with a decoded instruction
                for (int k = 0; k < num_insns; k++) {
                    if (s_cfg_insns[k].addr == ci->target) {
                        add_cfg_leader(ci->target, &num_leaders, leader_cap + 16);
                        break;
                    }
                }
            }

            uint64_t fallthrough = ci->addr + (uint64_t)ci->len;
            if (fallthrough < actual_end) {
                add_cfg_leader(fallthrough, &num_leaders, leader_cap + 16);
            }
        }
    }

    sort_leaders(num_leaders);
    if (num_leaders > max_blocks) {
        num_leaders = max_blocks;
    }

    // Construct basic blocks and outgoing control-flow edges
    int cur_insn = 0;
    for (int b = 0; b < num_leaders; b++) {
        uint64_t blk_start = s_cfg_leaders[b];
        uint64_t blk_limit = (b + 1 < num_leaders) ? s_cfg_leaders[b + 1] : actual_end;

        while (cur_insn < num_insns && s_cfg_insns[cur_insn].addr < blk_start) {
            cur_insn++;
        }

        re_basic_block_t *blk = &out_blocks[b];
        kmemset(blk, 0, sizeof(*blk));
        blk->start_addr = blk_start;
        blk->end_addr   = blk_start;

        const cfg_insn_t *last_ci = NULL;
        while (cur_insn < num_insns && s_cfg_insns[cur_insn].addr < blk_limit) {
            last_ci = &s_cfg_insns[cur_insn];
            blk->insn_count++;
            blk->end_addr = last_ci->addr + (uint64_t)last_ci->len;
            cur_insn++;
        }

        if (last_ci == NULL) {
            blk->end_addr = blk_limit;
            continue;
        }

        if (last_ci->is_ret) {
            blk->out_true  = 0;
            blk->out_false = 0;
        } else if (last_ci->is_branch && last_ci->is_cond) {
            blk->out_true  = last_ci->has_target ? last_ci->target : 0;
            uint64_t next_addr = last_ci->addr + (uint64_t)last_ci->len;
            blk->out_false = (next_addr < actual_end) ? next_addr : 0;
        } else if (last_ci->is_branch && !last_ci->is_cond) {
            blk->out_true  = last_ci->has_target ? last_ci->target : 0;
            blk->out_false = 0;
        } else {
            // Unconditional fallthrough into adjacent leader block
            blk->out_true  = 0;
            blk->out_false = (b + 1 < num_leaders) ? s_cfg_leaders[b + 1] : 0;
        }
    }

    return num_leaders;
}

int re_get_xrefs_to(uint64_t target_addr, re_xref_t *out_xrefs, int max_out) {
    if (!g_target.loaded) return 0;
    if (out_xrefs && max_out <= 0) return 0;

    int count = 0;
    for (int i = 0; i < g_target.xref_count; i++) {
        if (g_target.xrefs[i].to_addr == target_addr) {
            if (out_xrefs) {
                if (count >= max_out) break;
                out_xrefs[count] = g_target.xrefs[i];
            }
            count++;
        }
    }
    return count;
}

EXTERN_C_END
