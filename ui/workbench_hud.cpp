#include "ui_shell.h"
#include "drivers.h"
#include "re_core.h"
#include "ssa_ir.h"
#include "sandbox.h"
#include "paging_ring3.h"
#include "plugin_mgr.h"
#include "ata_disk.h"
#include "timetravel.h"
#include "coverage.h"
#include "cpp_rtti_vtable.h"
#include "pe_win64.h"
#include "smp.h"
#include "cross_arch.h"
#include "memory.h"
#include "arch_x86_64.h"
#include "klibc.h"

// ============================================================================
// NEXUS-RE OS v7.0 SINGULARITY // 4-Pane Multi-Arch & SMP VBE Graphical RE Workbench
// Target Resolution: 1280x800 x 32-bit TrueColor (Zero FPU/SSE instructions!)
// ============================================================================

#define CONSOLE_RING_CAP   128
#define CONSOLE_WRAP_COLS  152

namespace {

// Keep SSA IR & decompiler line buffers in .bss so Ring-0 stack frames stay tiny
static re_ssa_line_t s_ssa_lines[128];
static char          s_ssa_hdr[128];
re_decomp_line_t     g_hud_decomp_lines[DECOMP_MAX_LINES];
char                 g_hud_decomp_sig[128];

uint8_t effective_left_pane_mode(void) {
    if (g_ui.left_pane_mode == 0U && g_ui.left_pane_decompiler) {
        return 2U;
    }
    return (g_ui.left_pane_mode <= 2U) ? g_ui.left_pane_mode : 0U;
}

struct console_line_t {
    char     text[CONSOLE_WRAP_COLS + 2];
    uint16_t len;
    uint32_t fg_color;
};

console_line_t g_console_ring[CONSOLE_RING_CAP];
int            g_console_head      = 0;     // index of oldest line when full, or 0
int            g_console_count     = 0;     // total committed + active lines (0..128)
bool           g_partial_line_open = false; // true if last line hasn't seen '\n' yet

int console_open_new_line(uint32_t fg_color) {
    int slot = 0;
    if (g_console_count < CONSOLE_RING_CAP) {
        slot = (g_console_head + g_console_count) % CONSOLE_RING_CAP;
        g_console_count++;
    } else {
        slot = g_console_head;
        g_console_head = (g_console_head + 1) % CONSOLE_RING_CAP;
    }
    g_console_ring[slot].text[0]  = '\0';
    g_console_ring[slot].len      = 0;
    g_console_ring[slot].fg_color = (fg_color != 0) ? fg_color : COLOR_FG_PRIMARY;
    g_partial_line_open           = true;
    return slot;
}

int console_tail_slot(uint32_t fg_color) {
    if (!g_partial_line_open || g_console_count == 0) {
        return console_open_new_line(fg_color);
    }
    int slot = (g_console_head + g_console_count - 1) % CONSOLE_RING_CAP;
    // Upgrade default foreground color if a colored span is appended onto a fresh/default line
    if (fg_color != 0 && fg_color != COLOR_FG_PRIMARY &&
        g_console_ring[slot].fg_color == COLOR_FG_PRIMARY) {
        g_console_ring[slot].fg_color = fg_color;
    }
    return slot;
}

uint32_t ansi_sgr_to_neon(int code, uint32_t fallback) {
    switch (code) {
        case 31: case 91: return COLOR_NEON_RED;
        case 32: case 92: return COLOR_NEON_GREEN;
        case 33: case 93: return COLOR_NEON_AMBER;
        case 34: case 94: return COLOR_BORDER_ACTIVE;
        case 35: case 95: return COLOR_NEON_MAGENTA;
        case 36: case 96: return COLOR_NEON_CYAN;
        case 90:          return COLOR_FG_DIM;
        case 37: case 97: return COLOR_FG_PRIMARY;
        default:          return fallback;
    }
}

uint32_t color_for_entropy(uint32_t ent_hundredths) {
    if (ent_hundredths < 500U) {
        return COLOR_NEON_GREEN;
    }
    if (ent_hundredths <= 680U) {
        return COLOR_NEON_AMBER;
    }
    return COLOR_NEON_MAGENTA;
}

uint32_t color_for_mnemonic(const nexus_insn_t &insn) {
    const char *m = insn.mnemonic;
    // Calls: x86_64 (call/callq), ARM64 (bl/blr), RISC-V (jal/jalr/c.jal/c.jalr)
    if (insn.is_call ||
        kstrcmp(m, "call") == 0 || kstrcmp(m, "callq") == 0 ||
        kstrcmp(m, "bl") == 0 || kstrcmp(m, "blr") == 0 ||
        kstrcmp(m, "jal") == 0 || kstrcmp(m, "jalr") == 0 ||
        kstrcmp(m, "c.jal") == 0 || kstrcmp(m, "c.jalr") == 0) {
        return COLOR_NEON_GREEN;
    }
    // Explicit Returns & Traps: ret, svc, brk, ecall, ebreak, syscall, int, int3, rdtsc
    if (kstrncmp(m, "ret", 3) == 0 ||
        kstrcmp(m, "svc") == 0 || kstrcmp(m, "brk") == 0 ||
        kstrcmp(m, "ecall") == 0 || kstrcmp(m, "ebreak") == 0 || kstrcmp(m, "c.ebreak") == 0 ||
        kstrcmp(m, "syscall") == 0 || kstrcmp(m, "sysret") == 0 ||
        kstrcmp(m, "int") == 0 || kstrcmp(m, "int3") == 0 || kstrncmp(m, "int", 3) == 0 ||
        kstrcmp(m, "rdtsc") == 0 || kstrcmp(m, "ud2") == 0 || kstrcmp(m, "hlt") == 0) {
        return COLOR_NEON_MAGENTA;
    }
    // Unconditional jumps: b, br, j, jr, c.j, c.jr, jmp, jmpq
    if (kstrcmp(m, "b") == 0 || kstrcmp(m, "br") == 0 ||
        kstrcmp(m, "j") == 0 || kstrcmp(m, "jr") == 0 ||
        kstrcmp(m, "c.j") == 0 || kstrcmp(m, "c.jr") == 0 ||
        kstrcmp(m, "jmp") == 0 || kstrcmp(m, "jmpq") == 0) {
        return COLOR_NEON_CYAN;
    }
    if (insn.is_ret || insn.is_trap_or_priv) {
        return COLOR_NEON_MAGENTA;
    }
    // Conditional branches: ARM64 (b.eq, b.ne, cbz, cbnz, tbz, tbnz),
    // RISC-V (beq, bne, beqz, bnez, blt, bge, bltu, bgeu, c.beqz, c.bnez), x86_64 (j*)
    if (insn.is_cond_branch ||
        kstrncmp(m, "b.", 2) == 0 ||
        kstrcmp(m, "cbz") == 0 || kstrcmp(m, "cbnz") == 0 ||
        kstrcmp(m, "tbz") == 0 || kstrcmp(m, "tbnz") == 0 ||
        kstrcmp(m, "beq") == 0 || kstrcmp(m, "bne") == 0 ||
        kstrcmp(m, "beqz") == 0 || kstrcmp(m, "bnez") == 0 ||
        kstrcmp(m, "blt") == 0 || kstrcmp(m, "bge") == 0 ||
        kstrcmp(m, "bltu") == 0 || kstrcmp(m, "bgeu") == 0 ||
        kstrcmp(m, "blez") == 0 || kstrcmp(m, "bgtz") == 0 ||
        kstrcmp(m, "bltz") == 0 || kstrcmp(m, "bgez") == 0 ||
        kstrcmp(m, "c.beqz") == 0 || kstrcmp(m, "c.bnez") == 0 ||
        (m[0] == 'j' && m[1] != '\0')) {
        return COLOR_NEON_AMBER;
    }
    if (insn.is_branch) {
        return COLOR_NEON_CYAN;
    }
    if (kstrncmp(m, "nop", 3) == 0 || kstrcmp(m, "c.nop") == 0 || kstrcmp(m, "endbr64") == 0) {
        return COLOR_FG_DIM;
    }
    return COLOR_FG_PRIMARY;
}

bool has_hw_bp_at(uint64_t addr) {
    for (int slot = 0; slot < 4; ++slot) {
        if (hw_debug_is_enabled(slot) && hw_debug_get_addr(slot) == addr) {
            return true;
        }
    }
    return false;
}

// Draw Cyberpunk tactical panel with customizable neon border/corner/header accents
void draw_cyber_pane_ex(int x, int y, int w, int h,
                        const char *title, const char *right_meta,
                        bool active, int header_h,
                        uint32_t border_col, uint32_t corner_col,
                        uint32_t glow_col, uint32_t pill_col, uint32_t title_col) {
    fb_fill_rect(x, y, w, h, COLOR_BG_PANEL);
    fb_fill_rect(x + 1, y + 1, w - 2, header_h, COLOR_BG_HEADER);
    fb_draw_hline(x + 1, y + header_h + 1, w - 2, border_col);
    fb_draw_rect(x, y, w, h, border_col);

    if (active || glow_col != 0) {
        // Inner top highlight glow
        fb_draw_hline(x + 1, y + 1, w - 2, (glow_col != 0) ? glow_col : COLOR_NEON_CYAN);
    }

    // Tactical L-bracket corner accents (10px arms)
    const int arm = 10;
    // Top-left
    fb_draw_hline(x, y, arm, corner_col);
    fb_draw_vline(x, y, arm, corner_col);
    // Top-right
    fb_draw_hline(x + w - arm, y, arm, corner_col);
    fb_draw_vline(x + w - 1, y, arm, corner_col);
    // Bottom-left
    fb_draw_hline(x, y + h - 1, arm, corner_col);
    fb_draw_vline(x, y + h - arm, arm, corner_col);
    // Bottom-right
    fb_draw_hline(x + w - arm, y + h - 1, arm, corner_col);
    fb_draw_vline(x + w - 1, y + h - arm, arm, corner_col);

    // Left neon vertical pill inside header
    const int text_y = y + (header_h - 16) / 2 + 1;
    fb_fill_rect(x + 5, text_y + 1, 3, 14, pill_col);

    int title_end_x = x + 220;
    if (title) {
        fb_draw_text(x + 13, text_y, title, title_col, COLOR_BG_HEADER);
        int end_cand = x + 13 + (int)kstrlen(title) * 8 + 12;
        if (end_cand > title_end_x) {
            title_end_x = end_cand;
        }
    }

    if (right_meta && right_meta[0] != '\0') {
        int mlen = (int)kstrlen(right_meta);
        int mx   = x + w - 10 - mlen * 8;
        if (mx > title_end_x) {
            fb_draw_text(mx, text_y, right_meta, COLOR_FG_DIM, COLOR_BG_HEADER);
        }
    }
}

void draw_cyber_pane(int x, int y, int w, int h,
                     const char *title, const char *right_meta,
                     bool active, int header_h = 22) {
    draw_cyber_pane_ex(x, y, w, h, title, right_meta, active, header_h,
                       active ? COLOR_BORDER_ACTIVE : COLOR_BORDER_NEON,
                       active ? COLOR_NEON_GREEN    : COLOR_NEON_CYAN,
                       active ? COLOR_NEON_CYAN     : 0U,
                       active ? COLOR_NEON_GREEN    : COLOR_NEON_CYAN,
                       active ? COLOR_NEON_CYAN     : COLOR_FG_PRIMARY);
}

int draw_pill(int x, int y, const char *label, uint32_t fg, uint32_t bg, uint32_t border) {
    int len = (int)kstrlen(label);
    int pw  = len * 8 + 8;
    fb_fill_rect(x, y - 1, pw, 18, bg);
    fb_draw_rect(x, y - 1, pw, 18, border);
    fb_draw_text(x + 4, y, label, fg, bg);
    return pw + 4;
}

void format_cov_hit_badge(uint16_t hits, char out_buf[8]) {
    if (hits > 99U) {
        kstrcpy(out_buf, "99+");
    } else if (hits >= 10U) {
        ksnprintf(out_buf, 8, "%2ux", (unsigned)hits);
    } else {
        ksnprintf(out_buf, 8, " %ux", (unsigned)hits);
    }
}

// ============================================================================
// Top Telemetry Bar (y = 0..26)
// ============================================================================
void render_top_telemetry_bar(void) {
    fb_fill_rect(0, 0, 1280, 26, COLOR_BG_HEADER);
    fb_draw_hline(0, 25, 1280, COLOR_BORDER_NEON);
    fb_draw_hline(0, 26, 1280, COLOR_NEON_CYAN);

    const int ty = 5;

    // Left Brand: [NEXUS-RE v7.0]
    fb_draw_text(8,   ty, "[",        COLOR_NEON_CYAN,  COLOR_BG_HEADER);
    fb_draw_text(16,  ty, "NEXUS-RE", COLOR_NEON_CYAN,  COLOR_BG_HEADER);
    fb_draw_text(80,  ty, " v7.0",    COLOR_NEON_GREEN, COLOR_BG_HEADER);
    fb_draw_text(120, ty, "]",        COLOR_NEON_CYAN,  COLOR_BG_HEADER);

    const bool     ring3_on   = sandbox_get_ring3_mode();
    const bool     wx_on      = sandbox_get_nx_enforce();
    const int      ttd_depth  = ttd_history_depth();
    const bool     disk_ready = ata_disk_is_present();
    const uint32_t cov_insns  = cov_unique_insns_hit();
    uint32_t       smp_cores  = smp_online_count();
    if (smp_cores == 0U) {
        smp_cores = 1U;
    }

    char smp_pill[16];
    ksnprintf(smp_pill, sizeof(smp_pill), "SMP:%uC", smp_cores);

    // Center: Target Filename + Multi-Arch Format Pill + CPL/W^X/SMP + COV/TTD/DISK + Sandbox Badge
    int cx = 136;
    if (g_target.loaded) {
        const char *short_name = kstrrchr(g_target.filepath, '/');
        short_name = short_name ? (short_name + 1) : g_target.filepath;

        char name_buf[20];
        kstrncpy(name_buf, short_name, sizeof(name_buf) - 1);
        name_buf[sizeof(name_buf) - 1] = '\0';

        fb_draw_text(cx, ty, name_buf, COLOR_FG_PRIMARY, COLOR_BG_HEADER);
        cx += (int)kstrlen(name_buf) * 8 + 6;

        // Dynamic Multi-Arch & Format Pill
        if (g_target.is_pe64) {
            cx += draw_pill(cx, ty, "PE32+/WIN64",
                            COLOR_NEON_PURPLE, COLOR_BG_PANEL, COLOR_NEON_PURPLE);
        } else if (g_target.elf_machine == NEXUS_EM_AARCH64) {
            cx += draw_pill(cx, ty, "ELF64/ARM64",
                            COLOR_NEON_AMBER, COLOR_BG_PANEL, COLOR_NEON_AMBER);
        } else if (g_target.elf_machine == NEXUS_EM_RISCV) {
            cx += draw_pill(cx, ty, "ELF64/RV64",
                            COLOR_NEON_YELLOW, COLOR_BG_PANEL, COLOR_NEON_YELLOW);
        } else {
            cx += draw_pill(cx, ty, "ELF64/X64",
                            COLOR_NEON_CYAN, COLOR_BG_PANEL, COLOR_BORDER_NEON);
        }

        // PIE / EXEC tag
        cx += draw_pill(cx, ty, g_target.is_pie ? "PIE" : "EXEC",
                        COLOR_NEON_PURPLE, COLOR_BG_PANEL, COLOR_BORDER_NEON);
        // Binary NX tag
        cx += draw_pill(cx, ty, g_target.has_nx ? "NX" : "RWX",
                        g_target.has_nx ? COLOR_NEON_GREEN : COLOR_NEON_AMBER,
                        COLOR_BG_PANEL, COLOR_BORDER_NEON);

        // Live Hardware Ring-3 (CPL=3 vs CPL=0), W^X (EFER.NXE) & Multi-Core SMP badges
        cx += draw_pill(cx, ty,
                        ring3_on ? "CPL=3" : "CPL=0",
                        ring3_on ? COLOR_NEON_GREEN : COLOR_NEON_AMBER,
                        COLOR_BG_PANEL,
                        ring3_on ? COLOR_NEON_GREEN : COLOR_NEON_AMBER);
        cx += draw_pill(cx, ty,
                        wx_on ? "W^X" : "RWX",
                        wx_on ? COLOR_NEON_CYAN : COLOR_NEON_RED,
                        COLOR_BG_PANEL,
                        wx_on ? COLOR_NEON_CYAN : COLOR_NEON_RED);
        cx += draw_pill(cx, ty, smp_pill,
                        COLOR_NEON_GREEN, COLOR_BG_PANEL, COLOR_NEON_GREEN);

        // Entropy tag (integer hundredths -> X.XX)
        char ent_tag[20];
        uint32_t eh = g_target.overall_entropy_hundredths;
        ksnprintf(ent_tag, sizeof(ent_tag), "ENT:%u.%02u", eh / 100U, eh % 100U);
        cx += draw_pill(cx, ty, ent_tag,
                        color_for_entropy(eh), COLOR_BG_PANEL, COLOR_BORDER_NEON);
    } else {
        fb_draw_text(cx, ty, "[NO TARGET // 'open samples/crackme_01_xor']",
                     COLOR_FG_DIM, COLOR_BG_HEADER);
        cx += 46 * 8;

        // Always show live hardware Ring-3, W^X & SMP security/telemetry badges
        cx += draw_pill(cx, ty,
                        ring3_on ? "CPL=3" : "CPL=0",
                        ring3_on ? COLOR_NEON_GREEN : COLOR_NEON_AMBER,
                        COLOR_BG_PANEL,
                        ring3_on ? COLOR_NEON_GREEN : COLOR_NEON_AMBER);
        cx += draw_pill(cx, ty,
                        wx_on ? "W^X" : "RWX",
                        wx_on ? COLOR_NEON_CYAN : COLOR_NEON_RED,
                        COLOR_BG_PANEL,
                        wx_on ? COLOR_NEON_CYAN : COLOR_NEON_RED);
        cx += draw_pill(cx, ty, smp_pill,
                        COLOR_NEON_GREEN, COLOR_BG_PANEL, COLOR_NEON_GREEN);
    }

    // Live Lighthouse Code-Coverage Telemetry Pill [COV:%u]
    if (cov_insns > 0U) {
        char cov_pill[20];
        ksnprintf(cov_pill, sizeof(cov_pill), "[COV:%u]", cov_insns);
        cx += draw_pill(cx, ty, cov_pill,
                        COLOR_NEON_GREEN, COLOR_BG_PANEL, COLOR_NEON_GREEN);
    }

    // Compact Time-Travel Debugging [TTD] & Persistent ATA [DISK] Telemetry Badges
    if (ttd_depth > 0) {
        cx += draw_pill(cx, ty, "[TTD]",
                        COLOR_NEON_GREEN, COLOR_BG_PANEL, COLOR_NEON_GREEN);
    } else if (disk_ready) {
        cx += draw_pill(cx, ty, "[DISK]",
                        COLOR_NEON_CYAN, COLOR_BG_PANEL, COLOR_NEON_CYAN);
    }
    if (ttd_depth > 0 && disk_ready) {
        cx += draw_pill(cx, ty, "[DISK]",
                        COLOR_NEON_CYAN, COLOR_BG_PANEL, COLOR_NEON_CYAN);
    }

    // Sandbox Status Badge
    char     sb_label[24];
    uint32_t sb_fg     = COLOR_FG_DIM;
    uint32_t sb_border = COLOR_BORDER_NEON;
    uint32_t sb_bg     = COLOR_BG_PANEL;

    switch (g_sandbox.state) {
        case SANDBOX_IDLE:
            kstrcpy(sb_label, "[IDLE]");
            sb_fg = COLOR_FG_DIM;
            break;
        case SANDBOX_RUNNING:
            kstrcpy(sb_label, "[RUNNING]");
            sb_fg     = COLOR_NEON_GREEN;
            sb_border = COLOR_NEON_GREEN;
            break;
        case SANDBOX_PAUSED_BP:
            kstrcpy(sb_label, "[PAUSED @ BP]");
            sb_fg     = COLOR_NEON_RED;
            sb_border = COLOR_NEON_RED;
            sb_bg     = COLOR_BG_HIGHLIGHT;
            break;
        case SANDBOX_PAUSED_STEP:
            kstrcpy(sb_label, "[STEP]");
            sb_fg     = COLOR_NEON_CYAN;
            sb_border = COLOR_NEON_CYAN;
            sb_bg     = COLOR_BG_HIGHLIGHT;
            break;
        case SANDBOX_EXITED:
            ksnprintf(sb_label, sizeof(sb_label), "[EXITED:%d]", g_sandbox.exit_code);
            sb_fg     = COLOR_NEON_GREEN;
            sb_border = COLOR_NEON_GREEN;
            break;
        case SANDBOX_FAULTED:
            kstrcpy(sb_label, "[FAULT]");
            sb_fg     = COLOR_NEON_MAGENTA;
            sb_border = COLOR_NEON_MAGENTA;
            sb_bg     = COLOR_BG_HIGHLIGHT;
            break;
    }
    cx += 2;
    draw_pill(cx, ty, sb_label, sb_fg, sb_bg, sb_border);

    // Far Right: PLUGINS: N + HEAP: XX KB
    char right_buf[40];
    uint32_t heap_kb = (uint32_t)(memory_heap_used() / 1024ULL);
    ksnprintf(right_buf, sizeof(right_buf), "PLUGINS:%d | HEAP:%u KB",
              plugin_loaded_count(), heap_kb);
    int rlen = (int)kstrlen(right_buf);
    int rx   = 1272 - rlen * 8;
    fb_draw_text(rx, ty, right_buf, COLOR_NEON_CYAN, COLOR_BG_HEADER);

    // Live Toast Notification Overlay (if toast_ttl > 0)
    if (g_ui.toast_ttl > 0 && g_ui.toast_msg[0] != '\0') {
        char toast_disp[48];
        ksnprintf(toast_disp, sizeof(toast_disp), "! %s", g_ui.toast_msg);
        int tlen = (int)kstrlen(toast_disp);
        if (tlen > 44) tlen = 44;
        int tw   = tlen * 8 + 12;
        int tx   = rx - tw - 10;
        if (tx < 712) {
            tx = 712;
        }
        fb_fill_rect(tx, 3, tw, 20, COLOR_BG_HIGHLIGHT);
        fb_draw_rect(tx, 3, tw, 20, COLOR_NEON_AMBER);
        fb_draw_text_clipped(tx + 6, ty, 44, toast_disp, COLOR_NEON_YELLOW, COLOR_BG_HIGHLIGHT);
        g_ui.toast_ttl--;
    }
}

// ============================================================================
// Pane 1 (Mode A): Disassembly & Control-Flow View (x=6, y=32, w=758, h=504)
// ============================================================================
void render_disasm_pane(void) {
    const int px = 6;
    const int py = 32;
    const int pw = 758;
    const int ph = 504;

    const uint32_t cov_total     = cov_unique_insns_hit();
    const bool     cov_gutter_on = g_ui.show_cov_gutter && (cov_total > 0U);

    char meta[48];
    if (g_target.loaded) {
        const re_section_t *sec = re_section_for_vaddr(g_ui.disasm_cursor);
        if (cov_total > 0U) {
            ksnprintf(meta, sizeof(meta), "SEC:%s PATCH:%d COV:%s",
                      sec ? sec->name : "raw",
                      g_target.patch_count,
                      g_ui.show_cov_gutter ? "ON" : "OFF");
        } else {
            ksnprintf(meta, sizeof(meta), "SEC:%s  PATCHES:%d",
                      sec ? sec->name : "raw", g_target.patch_count);
        }
    } else {
        kstrcpy(meta, "STANDBY");
    }

    const char *disasm_title = "[F1/TAB] DISASSEMBLY // X86_64 (F6:SSA-IR)";
    if (g_target.loaded && g_target.is_pe64) {
        disasm_title = "[F1/TAB] DISASSEMBLY // PE32+ X64 (F6:SSA-IR)";
    } else if (g_target.loaded) {
        if (g_target.elf_machine == NEXUS_EM_AARCH64) {
            disasm_title = "[F1/TAB] DISASSEMBLY // AARCH64 (F6:SSA-IR)";
        } else if (g_target.elf_machine == NEXUS_EM_RISCV) {
            disasm_title = "[F1/TAB] DISASSEMBLY // RISC-V 64 (F6:SSA-IR)";
        }
    }

    draw_cyber_pane(px, py, pw, ph,
                    disasm_title,
                    meta,
                    g_ui.active_pane == UI_PANE_DISASM,
                    22);

    if (!g_target.loaded) {
        fb_draw_text(px + 24, py + 56,
                     "NEXUS-RE v7.0 SINGULARITY // FUZZER, C++ RTTI/VTABLE, OLLVM/MBA & SYNC READY",
                     COLOR_NEON_CYAN, COLOR_BG_PANEL);
        fb_draw_text(px + 24, py + 84,
                     "Quick Start SINGULARITY v7.0 Workflow:",
                     COLOR_NEON_GREEN, COLOR_BG_PANEL);
        fb_draw_text(px + 36, py + 108,
                     "1. open samples/cpp_ollvm_lab     ; Load C++20 RTTI/VTable & OLLVM ELF64",
                     COLOR_NEON_GREEN, COLOR_BG_PANEL);
        fb_draw_text(px + 36, py + 128,
                     "2. rtti / demangle <sym>          ; Recover C++ VTables & Demangle Itanium",
                     COLOR_NEON_AMBER, COLOR_BG_PANEL);
        fb_draw_text(px + 36, py + 148,
                     "3. deflat <fn> / mba <fn>         ; OLLVM De-Flattening & 256-Vec MBA Fold",
                     COLOR_NEON_CYAN, COLOR_BG_PANEL);
        fb_draw_text(px + 36, py + 168,
                     "4. fuzz 400 AAAA / sync commit    ; Greybox Fuzzer & Multi-Analyst Sync",
                     COLOR_NEON_PURPLE, COLOR_BG_PANEL);
        fb_draw_text(px + 36, py + 188,
                     "5. F6 (ASM/SSA/C) / F3 / F4       ; 3-Mode Pane 1, Cov Gutter & Pane 3",
                     COLOR_FG_PRIMARY, COLOR_BG_PANEL);
        return;
    }

    const int max_rows  = 27;
    const int row_h     = 17;
    const int start_y   = py + 29;
    uint64_t  cur_addr  = g_ui.disasm_cursor;
    int       row       = 0;

    while (row < max_rows) {
        // Check if a function/object symbol starts exactly at cur_addr (delta == 0)
        char     sym_name[48];
        uint64_t sym_delta = 0;
        if (re_symbol_at(cur_addr, sym_name, sizeof(sym_name), &sym_delta) &&
            sym_delta == 0 && sym_name[0] != '\0' && (row + 1 < max_rows)) {
            int sy = start_y + row * row_h;
            const int max_hdr_chars = (pw - 36) / 8;
            char hdr[160];
            char dem_buf[96];
            dem_buf[0] = '\0';
            if (sym_name[0] == '_' && sym_name[1] == 'Z' &&
                re_cpp_demangle(sym_name, dem_buf, sizeof(dem_buf)) && dem_buf[0] != '\0') {
                ksnprintf(hdr, sizeof(hdr), "<%s>: // %s", sym_name, dem_buf);
            } else {
                ksnprintf(hdr, sizeof(hdr), "<%s>:", sym_name);
            }
            fb_draw_text_clipped(px + 26, sy, max_hdr_chars, hdr, COLOR_NEON_GREEN, COLOR_BG_PANEL);
            int hlen = (int)kstrlen(hdr);
            if (hlen > max_hdr_chars) {
                hlen = max_hdr_chars;
            }
            int line_x = px + 26 + hlen * 8 + 8;
            if (line_x < px + pw - 24) {
                fb_draw_hline(line_x, sy + 8, (px + pw - 16) - line_x, COLOR_BORDER_NEON);
            }
            row++;
        }

        int            ry     = start_y + row * row_h;
        const bool     is_rip = (g_sandbox.regs.rip == cur_addr && g_sandbox.regs.rip != 0);
        const bool     is_cur = (cur_addr == g_ui.disasm_cursor);
        const uint16_t hits   = (cov_gutter_on && cur_addr != 0ULL)
                                ? cov_get_hit_count(cur_addr)
                                : 0U;

        // IDA Pro Lighthouse-style subtle dark-emerald background highlight on covered lines
        const uint32_t cov_bg = (hits >= 10U) ? 0xFF0F3023U : 0xFF0B241BU;
        const uint32_t row_bg = is_rip ? COLOR_BG_HIGHLIGHT
                                       : ((hits > 0U) ? cov_bg
                                                      : (is_cur ? 0xFF101B2EU : COLOR_BG_PANEL));

        if (row_bg != COLOR_BG_PANEL) {
            fb_fill_rect(px + 2, ry, pw - 4, 16, row_bg);
        }
        if (is_cur) {
            fb_fill_rect(px + 2, ry, 3, 16, is_rip ? COLOR_NEON_GREEN : COLOR_NEON_CYAN);
        } else if (hits > 0U) {
            fb_fill_rect(px + 2, ry, 2, 16, COLOR_NEON_GREEN);
        }

        // Column 1: BP marker (0x07 ●) + Current RIP arrow (0x10 ►)
        const int bp_x  = cov_gutter_on ? (px + 6)  : (px + 8);
        const int ptr_x = cov_gutter_on ? (px + 15) : (px + 18);
        bool has_bp = (sandbox_find_sw_bp(cur_addr) != nullptr) || has_hw_bp_at(cur_addr);
        if (has_bp) {
            fb_draw_char(bp_x, ry, 0x07U, COLOR_NEON_RED, row_bg);
        }
        if (is_rip) {
            fb_draw_char(ptr_x, ry, 0x10U, COLOR_NEON_GREEN, row_bg);
        } else if (is_cur) {
            fb_draw_char(ptr_x, ry, '>', COLOR_NEON_CYAN, row_bg);
        }

        // Column 2: Virtual Address + Lighthouse Coverage Hit Counter Gutter Badge
        char addr_buf[20];
        ksnprintf(addr_buf, sizeof(addr_buf), "0x%08llx", (unsigned long long)cur_addr);
        uint32_t addr_col = (is_rip || hits > 0U)
                            ? COLOR_NEON_GREEN
                            : (is_cur ? COLOR_NEON_CYAN : COLOR_FG_DIM);
        const int addr_x = cov_gutter_on ? (px + 25) : (px + 30);
        fb_draw_text(addr_x, ry, addr_buf, addr_col, row_bg);

        if (cov_gutter_on && hits > 0U) {
            char hit_badge[8];
            format_cov_hit_badge(hits, hit_badge);
            const uint32_t pill_bg = is_rip ? COLOR_BG_HIGHLIGHT : 0xFF123E2DU;
            fb_fill_rect(px + 108, ry, 26, 15, pill_bg);
            fb_draw_text(px + 109, ry, hit_badge, COLOR_NEON_GREEN, pill_bg);
        }

        const int bx       = cov_gutter_on ? (px + 142) : (px + 118);
        const int max_hex  = cov_gutter_on ? 6 : 7;

        // Disassemble instruction at cur_addr
        nexus_insn_t insn;
        kmemset(&insn, 0, sizeof(insn));
        int dlen = re_disasm_one(cur_addr, &insn);

        if (dlen <= 0) {
            uint8_t raw_b = 0;
            if (re_read_vmem(cur_addr, &raw_b, 1)) {
                char hex_b[8];
                ksnprintf(hex_b, sizeof(hex_b), "%02X", (unsigned)raw_b);
                bool p = re_is_byte_patched(cur_addr, nullptr);
                fb_draw_text(bx, ry, hex_b, p ? COLOR_NEON_MAGENTA : COLOR_FG_DIM, row_bg);
                fb_draw_text(px + 290, ry, "db", COLOR_FG_DIM, row_bg);
                char op_b[12];
                ksnprintf(op_b, sizeof(op_b), "0x%02x", (unsigned)raw_b);
                fb_draw_text(px + 358, ry, op_b, COLOR_FG_DIM, row_bg);
            } else {
                fb_draw_text(bx, ry, "??", COLOR_FG_DIM, row_bg);
                fb_draw_text(px + 290, ry, "<unmapped>", COLOR_FG_DIM, row_bg);
            }
            cur_addr += 1ULL;
            row++;
            continue;
        }

        // Column 3: Hex instruction bytes (patched bytes in COLOR_NEON_MAGENTA!)
        int show_bytes = ((int)insn.len > max_hex) ? max_hex : (int)insn.len;
        for (int i = 0; i < show_bytes; ++i) {
            char bstr[4];
            ksnprintf(bstr, sizeof(bstr), "%02X", (unsigned)insn.bytes[i]);
            bool patched = re_is_byte_patched(cur_addr + (uint64_t)i, nullptr);
            fb_draw_text(bx + i * 24, ry, bstr,
                         patched ? COLOR_NEON_MAGENTA : 0xFF7B94B2U, row_bg);
        }
        if ((int)insn.len > max_hex) {
            fb_draw_char(bx + max_hex * 24 - 6, ry, '+', COLOR_FG_DIM, row_bg);
        }

        // Column 4: Syntax-colored mnemonic
        uint32_t mnem_col = color_for_mnemonic(insn);
        fb_draw_text_clipped(px + 290, ry, 8, insn.mnemonic, mnem_col, row_bg);

        // Column 5: Operands + resolved <symbol+0x..> target hint
        char ops_full[72];
        kstrncpy(ops_full, insn.operands, sizeof(ops_full) - 1);
        ops_full[sizeof(ops_full) - 1] = '\0';

        if (insn.has_target && kstrchr(ops_full, '<') == nullptr) {
            char     tsym[36];
            uint64_t tdelta = 0;
            if (re_symbol_at(insn.target_addr, tsym, sizeof(tsym), &tdelta) && tsym[0] != '\0') {
                char hint[48];
                if (tdelta == 0) {
                    ksnprintf(hint, sizeof(hint), " <%s>", tsym);
                } else if (tdelta < 0x1000ULL) {
                    ksnprintf(hint, sizeof(hint), " <%s+0x%llx>",
                              tsym, (unsigned long long)tdelta);
                } else {
                    hint[0] = '\0';
                }
                if (hint[0] != '\0') {
                    size_t cur_l = kstrlen(ops_full);
                    if (cur_l + 2 < sizeof(ops_full)) {
                        kstrncat(ops_full, hint, sizeof(ops_full) - cur_l - 1);
                    }
                }
            }
        }

        // Check inline comment from re_get_comment(cur_addr)
        const char *cmt   = re_get_comment(cur_addr);
        const int   ops_x = px + 358;

        if (cmt && cmt[0] != '\0') {
            // Reserve space on the right for live plugin / user annotation!
            fb_draw_text_clipped(ops_x, ry, 23, ops_full,
                                 insn.has_target ? COLOR_NEON_CYAN : COLOR_FG_PRIMARY, row_bg);
            int ops_chars = (int)kstrlen(ops_full);
            if (ops_chars > 23) ops_chars = 23;
            int cmt_x = ops_x + ops_chars * 8 + 12;
            if (cmt_x < px + 518) {
                cmt_x = px + 518;
            }
            int avail_chars = (px + pw - 10 - cmt_x) / 8;
            if (avail_chars > 3) {
                char cmt_buf[64];
                ksnprintf(cmt_buf, sizeof(cmt_buf), "; %s", cmt);
                uint32_t cmt_col = (cmt[0] == '[' || kstrstr(cmt, "XOR") != nullptr ||
                                    kstrstr(cmt, "KEY") != nullptr || kstrstr(cmt, "CRYPTO") != nullptr)
                                   ? COLOR_NEON_GREEN
                                   : COLOR_NEON_YELLOW;
                fb_draw_text_clipped(cmt_x, ry, avail_chars, cmt_buf, cmt_col, row_bg);
            }
        } else {
            int avail_ops = (px + pw - 10 - ops_x) / 8;
            fb_draw_text_clipped(ops_x, ry, avail_ops, ops_full,
                                 insn.has_target ? COLOR_NEON_CYAN : COLOR_FG_PRIMARY, row_bg);
        }

        cur_addr += (uint64_t)dlen;
        row++;
    }
}

// ============================================================================
// Pane 1 (Mode B): Hex-Rays Style Structured Pseudo-C Decompiler (F6)
// ============================================================================
bool is_c_ident_start(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}

bool is_c_ident_char(char c) {
    return is_c_ident_start(c) || (c >= '0' && c <= '9');
}

bool tok_eq(const char *s, size_t len, const char *kw) {
    size_t klen = kstrlen(kw);
    return (len == klen) && (kstrncmp(s, kw, len) == 0);
}

bool is_c_control_kw(const char *s, size_t len) {
    return tok_eq(s, len, "if")       || tok_eq(s, len, "else")     ||
           tok_eq(s, len, "goto")     || tok_eq(s, len, "return")   ||
           tok_eq(s, len, "while")    || tok_eq(s, len, "for")      ||
           tok_eq(s, len, "do")       || tok_eq(s, len, "break")    ||
           tok_eq(s, len, "continue") || tok_eq(s, len, "switch")   ||
           tok_eq(s, len, "case")     || tok_eq(s, len, "default");
}

bool is_c_type_kw(const char *s, size_t len) {
    return tok_eq(s, len, "void")      || tok_eq(s, len, "int")       ||
           tok_eq(s, len, "char")      || tok_eq(s, len, "short")     ||
           tok_eq(s, len, "long")      || tok_eq(s, len, "unsigned")  ||
           tok_eq(s, len, "signed")    || tok_eq(s, len, "bool")      ||
           tok_eq(s, len, "size_t")    || tok_eq(s, len, "ssize_t")   ||
           tok_eq(s, len, "int8_t")    || tok_eq(s, len, "int16_t")   ||
           tok_eq(s, len, "int32_t")   || tok_eq(s, len, "int64_t")   ||
           tok_eq(s, len, "uint8_t")   || tok_eq(s, len, "uint16_t")  ||
           tok_eq(s, len, "uint32_t")  || tok_eq(s, len, "uint64_t")  ||
           tok_eq(s, len, "uintptr_t") || tok_eq(s, len, "intptr_t")  ||
           tok_eq(s, len, "const")     || tok_eq(s, len, "volatile")  ||
           tok_eq(s, len, "struct")    || tok_eq(s, len, "static");
}

void draw_pseudo_c_line(int x, int y, int max_chars, const char *src, uint32_t hint_col, uint32_t bg) {
    if (!src || max_chars <= 0) {
        return;
    }
    const uint32_t base_col = (hint_col != 0) ? hint_col : COLOR_FG_PRIMARY;
    int col = 0;
    size_t i = 0;

    while (src[i] != '\0' && col < max_chars) {
        char c = src[i];

        // Single-line C++ comment: // ...
        if (c == '/' && src[i + 1] == '/') {
            const char *cmt = src + i;
            uint32_t cmt_col = (kstrstr(cmt, "XOR") != nullptr ||
                                kstrstr(cmt, "KEY") != nullptr ||
                                kstrstr(cmt, "SYSCALL") != nullptr ||
                                kstrstr(cmt, "[") != nullptr)
                               ? COLOR_NEON_GREEN
                               : ((hint_col == COLOR_FG_DIM) ? COLOR_FG_DIM : 0xFF6E8FAEU);
            while (src[i] != '\0' && col < max_chars) {
                fb_draw_char(x + col * 8, y, (uint8_t)src[i], cmt_col, bg);
                ++i;
                ++col;
            }
            break;
        }

        // String or char literal: "..." or '...'
        if (c == '"' || c == '\'') {
            char quote = c;
            fb_draw_char(x + col * 8, y, (uint8_t)src[i++], COLOR_NEON_YELLOW, bg);
            ++col;
            while (src[i] != '\0' && col < max_chars) {
                char sc = src[i++];
                fb_draw_char(x + col * 8, y, (uint8_t)sc, COLOR_NEON_YELLOW, bg);
                ++col;
                if (sc == '\\' && src[i] != '\0' && col < max_chars) {
                    fb_draw_char(x + col * 8, y, (uint8_t)src[i++], COLOR_NEON_YELLOW, bg);
                    ++col;
                } else if (sc == quote) {
                    break;
                }
            }
            continue;
        }

        // Hex or decimal numeric literal
        if (kisdigit(c)) {
            size_t start = i;
            if (c == '0' && (src[i + 1] == 'x' || src[i + 1] == 'X')) {
                i += 2;
                while (kisxdigit(src[i]) || src[i] == 'U' || src[i] == 'L' ||
                       src[i] == 'u' || src[i] == 'l') {
                    ++i;
                }
            } else {
                while (kisdigit(src[i]) || src[i] == 'U' || src[i] == 'L' ||
                       src[i] == 'u' || src[i] == 'l') {
                    ++i;
                }
            }
            for (size_t k = start; k < i && col < max_chars; ++k, ++col) {
                fb_draw_char(x + col * 8, y, (uint8_t)src[k], COLOR_NEON_AMBER, bg);
            }
            continue;
        }

        // Identifier / C keyword / type / function call / label
        if (is_c_ident_start(c)) {
            size_t start = i;
            while (is_c_ident_char(src[i])) {
                ++i;
            }
            size_t tlen = i - start;
            const char *tok = src + start;
            uint32_t tcol = base_col;

            if (is_c_control_kw(tok, tlen)) {
                tcol = COLOR_NEON_MAGENTA;
            } else if (is_c_type_kw(tok, tlen)) {
                tcol = COLOR_NEON_CYAN;
            } else if (tok_eq(tok, tlen, "NULL") || tok_eq(tok, tlen, "true") ||
                       tok_eq(tok, tlen, "false")) {
                tcol = COLOR_NEON_AMBER;
            } else if (src[i] == ':' && src[i + 1] != ':') {
                tcol = COLOR_NEON_PURPLE;
            } else if (src[i] == '(') {
                tcol = COLOR_NEON_GREEN;
            }

            for (size_t k = start; k < i && col < max_chars; ++k, ++col) {
                fb_draw_char(x + col * 8, y, (uint8_t)src[k], tcol, bg);
            }
            continue;
        }

        // Structural braces & operators
        uint32_t pcol = base_col;
        if (c == '{' || c == '}') {
            pcol = COLOR_NEON_PURPLE;
        } else if (c == '=' || c == '!' || c == '<' || c == '>' ||
                   c == '^' || c == '&' || c == '|' || c == '+' ||
                   c == '-' || c == '*' || c == '%' || c == '~') {
            pcol = COLOR_NEON_CYAN;
        }

        fb_draw_char(x + col * 8, y, (uint8_t)c, pcol, bg);
        ++i;
        ++col;
    }
}

// ============================================================================
// Pane 1 (Mode B): NXIR Medium-Level SSA Microcode & Optimizer (O2) (F6)
// ============================================================================
void draw_ssa_ir_line(int x, int y, int max_chars, const char *src, uint32_t hint_col, uint32_t bg) {
    if (!src || max_chars <= 0) {
        return;
    }
    const uint32_t base_col = (hint_col != 0) ? hint_col : COLOR_FG_PRIMARY;
    int    col = 0;
    size_t i   = 0;

    while (src[i] != '\0' && col < max_chars) {
        char c = src[i];

        // Trailing SSA comment: '; ...' or '// ...'
        if (c == ';' || (c == '/' && src[i + 1] == '/')) {
            const char *cmt = src + i;
            uint32_t cmt_col = (kstrstr(cmt, "FOLD") != nullptr ||
                                kstrstr(cmt, "CONST") != nullptr ||
                                kstrstr(cmt, "PHI") != nullptr ||
                                kstrstr(cmt, "[") != nullptr)
                               ? COLOR_NEON_GREEN
                               : COLOR_FG_DIM;
            while (src[i] != '\0' && col < max_chars) {
                fb_draw_char(x + col * 8, y, (uint8_t)src[i], cmt_col, bg);
                ++i;
                ++col;
            }
            break;
        }

        // String literal
        if (c == '"' || c == '\'') {
            char quote = c;
            fb_draw_char(x + col * 8, y, (uint8_t)src[i++], COLOR_NEON_YELLOW, bg);
            ++col;
            while (src[i] != '\0' && col < max_chars) {
                char sc = src[i++];
                fb_draw_char(x + col * 8, y, (uint8_t)sc, COLOR_NEON_YELLOW, bg);
                ++col;
                if (sc == quote) {
                    break;
                }
            }
            continue;
        }

        // Numeric literal (0x... or decimal)
        if (kisdigit(c)) {
            size_t start = i;
            if (c == '0' && (src[i + 1] == 'x' || src[i + 1] == 'X')) {
                i += 2;
                while (kisxdigit(src[i])) {
                    ++i;
                }
            } else {
                while (kisdigit(src[i])) {
                    ++i;
                }
            }
            for (size_t k = start; k < i && col < max_chars; ++k, ++col) {
                fb_draw_char(x + col * 8, y, (uint8_t)src[k], COLOR_NEON_AMBER, bg);
            }
            continue;
        }

        // Identifier, BB label, SSA variable (reg#ver), or SSA keyword
        if (is_c_ident_start(c)) {
            size_t start = i;
            while (is_c_ident_char(src[i]) || src[i] == '.') {
                ++i;
            }
            size_t      tlen = i - start;
            const char *tok  = src + start;
            uint32_t    tcol = base_col;

            if (tok_eq(tok, tlen, "phi") || tok_eq(tok, tlen, "PHI")) {
                tcol = COLOR_NEON_MAGENTA;
            } else if (tok_eq(tok, tlen, "call") || tok_eq(tok, tlen, "CALL")) {
                tcol = COLOR_NEON_GREEN;
            } else if (tok_eq(tok, tlen, "if")   || tok_eq(tok, tlen, "goto") ||
                       tok_eq(tok, tlen, "ret")  || tok_eq(tok, tlen, "return") ||
                       tok_eq(tok, tlen, "br")   || tok_eq(tok, tlen, "syscall") ||
                       tok_eq(tok, tlen, "trap")) {
                tcol = COLOR_NEON_AMBER;
            } else if (tlen >= 3 && tok[0] == 'B' && tok[1] == 'B' && kisdigit(tok[2])) {
                tcol = COLOR_NEON_CYAN;
            } else if (src[i] == '#' && kisdigit(src[i + 1])) {
                tcol = (hint_col == COLOR_FG_DIM) ? COLOR_FG_DIM : COLOR_NEON_CYAN;
            }

            for (size_t k = start; k < i && col < max_chars; ++k, ++col) {
                fb_draw_char(x + col * 8, y, (uint8_t)src[k], tcol, bg);
            }
            // SSA version tag (#0, #1, #2, ...)
            if (src[i] == '#' && kisdigit(src[i + 1])) {
                size_t vstart = i++;
                while (kisdigit(src[i])) {
                    ++i;
                }
                uint32_t vcol = (hint_col == COLOR_FG_DIM) ? COLOR_FG_DIM : COLOR_NEON_PURPLE;
                for (size_t k = vstart; k < i && col < max_chars; ++k, ++col) {
                    fb_draw_char(x + col * 8, y, (uint8_t)src[k], vcol, bg);
                }
            }
            continue;
        }

        uint32_t pcol = base_col;
        if (c == ':' || c == '=' || c == '<' || c == '>' ||
            c == '+' || c == '-' || c == '^' || c == '&' || c == '|' || c == '*') {
            pcol = (hint_col == COLOR_FG_DIM) ? COLOR_FG_DIM : COLOR_NEON_CYAN;
        }
        fb_draw_char(x + col * 8, y, (uint8_t)c, pcol, bg);
        ++i;
        ++col;
    }
}

void render_ssa_pane(void) {
    const int px = 6;
    const int py = 32;
    const int pw = 758;
    const int ph = 504;

    const bool     active        = (g_ui.active_pane == UI_PANE_DISASM);
    const uint32_t cov_total     = cov_unique_insns_hit();
    const bool     cov_gutter_on = g_ui.show_cov_gutter && (cov_total > 0U);

    re_ssa_stats_t stats;
    kmemset(&stats, 0, sizeof(stats));
    s_ssa_hdr[0] = '\0';
    int line_cnt = 0;
    if (g_target.loaded) {
        line_cnt = re_lift_function_ssa(g_ui.disasm_cursor,
                                        2,
                                        s_ssa_lines,
                                        96,
                                        s_ssa_hdr,
                                        sizeof(s_ssa_hdr),
                                        &stats);
    }

    char meta[48];
    if (g_target.loaded) {
        if (cov_total > 0U) {
            ksnprintf(meta, sizeof(meta), "BB:%u IR:%u->%u COV:%s",
                      stats.block_count,
                      stats.raw_ir_ops,
                      stats.opt_ir_ops,
                      g_ui.show_cov_gutter ? "ON" : "OFF");
        } else {
            ksnprintf(meta, sizeof(meta), "BB:%u  OPS:%u->%u  PHI:%u",
                      stats.block_count,
                      stats.raw_ir_ops,
                      stats.opt_ir_ops,
                      stats.phi_count);
        }
    } else {
        kstrcpy(meta, "STANDBY");
    }

    draw_cyber_pane_ex(px, py, pw, ph,
                       "[F6:Pseudo-C] NXIR SSA MICROCODE (O2)",
                       meta,
                       active,
                       22,
                       active ? COLOR_NEON_CYAN  : COLOR_NEON_AMBER,
                       active ? COLOR_NEON_AMBER : COLOR_NEON_CYAN,
                       COLOR_NEON_AMBER,
                       COLOR_NEON_AMBER,
                       active ? COLOR_NEON_CYAN  : COLOR_NEON_AMBER);

    if (!g_target.loaded) {
        fb_draw_text(px + 24, py + 56,
                     "NXIR v7.0 MEDIUM-LEVEL SSA MICROCODE & OPTIMIZER (O2) READY",
                     COLOR_NEON_AMBER, COLOR_BG_PANEL);
        fb_draw_text(px + 24, py + 84,
                     "Load an x86_64, Win64 PE32+, ARM64 or RISC-V64 target to lift into SSA:",
                     COLOR_FG_PRIMARY, COLOR_BG_PANEL);
        fb_draw_text(px + 36, py + 112,
                     "1. open samples/crackme_01_xor    ; Load target binary",
                     COLOR_NEON_GREEN, COLOR_BG_PANEL);
        fb_draw_text(px + 36, py + 132,
                     "2. ir verify_license              ; Print O2-optimized SSA IR + Phi + DSE",
                     COLOR_NEON_AMBER, COLOR_BG_PANEL);
        fb_draw_text(px + 36, py + 152,
                     "3. ir verify_license raw          ; Inspect unoptimized O0 lifted microcode",
                     COLOR_NEON_CYAN, COLOR_BG_PANEL);
        fb_draw_text(px + 36, py + 172,
                     "4. cov run <arg> / F3             ; Overlay Lighthouse Hit Counts on SSA!",
                     COLOR_FG_PRIMARY, COLOR_BG_PANEL);
        return;
    }

    if (line_cnt <= 0) {
        char err_buf[80];
        ksnprintf(err_buf, sizeof(err_buf),
                  "[!] No SSA-liftable function at cursor 0x%08llx.",
                  (unsigned long long)g_ui.disasm_cursor);
        fb_draw_text(px + 24, py + 56, err_buf, COLOR_NEON_AMBER, COLOR_BG_PANEL);
        fb_draw_text(px + 24, py + 80,
                     "Use 'func', 's verify_license', or 'ir <symbol>' to select a function.",
                     COLOR_FG_DIM, COLOR_BG_PANEL);
        return;
    }

    const int start_y  = py + 29;
    const int row_h    = 17;
    const int vis_rows = 26; // Row 0 is the SSA function summary header; rows 1..26 render IR

    // Line 0: SSA Function Summary Header (BBs / raw->opt ops / phi / Fold / DSE)
    char sum_hdr[112];
    if (s_ssa_hdr[0] != '\0') {
        ksnprintf(sum_hdr, sizeof(sum_hdr),
                  "%s | BBs:%u | Ops:%u->%u | Phi:%u | Fold:%u | DSE:%u",
                  s_ssa_hdr,
                  stats.block_count,
                  stats.raw_ir_ops,
                  stats.opt_ir_ops,
                  stats.phi_count,
                  stats.folded_consts,
                  stats.dead_eliminated);
    } else {
        ksnprintf(sum_hdr, sizeof(sum_hdr),
                  "SSA fn@0x%08llx | BBs:%u | Ops:%u->%u | Phi:%u | Fold:%u | DSE:%u",
                  (unsigned long long)g_ui.disasm_cursor,
                  stats.block_count,
                  stats.raw_ir_ops,
                  stats.opt_ir_ops,
                  stats.phi_count,
                  stats.folded_consts,
                  stats.dead_eliminated);
    }
    fb_fill_rect(px + 2, start_y - 1, pw - 4, 17, COLOR_BG_HEADER);
    fb_draw_text_clipped(px + 10, start_y, (pw - 20) / 8, sum_hdr,
                         COLOR_NEON_AMBER, COLOR_BG_HEADER);
    fb_draw_hline(px + 2, start_y + 16, pw - 4, COLOR_BORDER_NEON);

    // Auto-scroll viewport around current cursor/RIP when SSA lines exceed vis_rows
    int first_line = 0;
    if (line_cnt > vis_rows) {
        uint64_t focus_addr = (g_sandbox.regs.rip != 0 &&
                               (g_sandbox.state == SANDBOX_PAUSED_BP ||
                                g_sandbox.state == SANDBOX_PAUSED_STEP))
                              ? g_sandbox.regs.rip
                              : g_ui.disasm_cursor;
        int      best_idx  = 0;
        uint64_t best_dist = ~0ULL;
        for (int i = 0; i < line_cnt; ++i) {
            uint64_t la = s_ssa_lines[i].addr;
            if (la == 0ULL) continue;
            uint64_t dist = (la >= focus_addr) ? (la - focus_addr) : (focus_addr - la);
            if (dist < best_dist) {
                best_dist = dist;
                best_idx  = i;
                if (dist == 0ULL) break;
            }
        }
        first_line = best_idx - (vis_rows / 3);
        if (first_line < 0) {
            first_line = 0;
        }
        if (first_line > line_cnt - vis_rows) {
            first_line = line_cnt - vis_rows;
        }
    }

    const int vline_x     = cov_gutter_on ? (px + 142) : (px + 116);
    const int code_x      = cov_gutter_on ? (px + 150) : (px + 124);
    const int max_ssa_col = (px + pw - 8 - code_x) / 8;

    fb_draw_vline(vline_x, start_y + 17, ph - 47, COLOR_BORDER_NEON);

    for (int row = 0; row < vis_rows && (first_line + row) < line_cnt; ++row) {
        const int            idx    = first_line + row;
        const re_ssa_line_t &sl     = s_ssa_lines[idx];
        const int            ry     = start_y + (row + 1) * row_h;
        const bool           is_rip = (sl.addr != 0ULL && g_sandbox.regs.rip != 0ULL &&
                                       sl.addr == g_sandbox.regs.rip);
        const bool           is_cur = (sl.addr != 0ULL && sl.addr == g_ui.disasm_cursor);
        const uint16_t       hits   = (g_ui.show_cov_gutter && sl.addr != 0ULL)
                                      ? cov_get_hit_count(sl.addr)
                                      : 0U;

        const uint32_t cov_bg = (hits >= 10U) ? 0xFF0F3023U : 0xFF0B241BU;
        const uint32_t row_bg = is_rip ? COLOR_BG_HIGHLIGHT
                                       : ((hits > 0U) ? cov_bg
                                                      : (is_cur ? 0xFF141A2AU : COLOR_BG_PANEL));

        if (row_bg != COLOR_BG_PANEL) {
            fb_fill_rect(px + 2, ry, pw - 4, 16, row_bg);
            fb_fill_rect(px + 2, ry, 3, 16,
                         is_rip ? COLOR_NEON_GREEN
                                : (is_cur ? COLOR_NEON_AMBER : COLOR_NEON_GREEN));
            fb_draw_vline(vline_x, ry, 16, COLOR_BORDER_NEON);
        }

        if (sl.addr != 0ULL) {
            bool has_bp = (sandbox_find_sw_bp(sl.addr) != nullptr) || has_hw_bp_at(sl.addr);
            if (has_bp) {
                fb_draw_char(px + 6, ry, 0x07U, COLOR_NEON_RED, row_bg);
            }
        }
        if (is_rip) {
            fb_draw_char(px + 15, ry, 0x10U, COLOR_NEON_GREEN, row_bg);
        } else if (is_cur) {
            fb_draw_char(px + 15, ry, '>', COLOR_NEON_AMBER, row_bg);
        }

        char lno_buf[8];
        ksnprintf(lno_buf, sizeof(lno_buf), "%02d", idx + 1);
        fb_draw_text(px + 25, ry, lno_buf,
                     is_rip ? COLOR_NEON_GREEN : COLOR_FG_DIM, row_bg);

        char addr_buf[12];
        if (sl.addr != 0ULL) {
            ksnprintf(addr_buf, sizeof(addr_buf), "%08llx",
                      (unsigned long long)(sl.addr & 0xFFFFFFFFULL));
        } else {
            kstrcpy(addr_buf, "        ");
        }
        uint32_t addr_col = (is_rip || hits > 0U)
                            ? COLOR_NEON_GREEN
                            : (is_cur ? COLOR_NEON_CYAN : COLOR_FG_DIM);
        const int addr_x = cov_gutter_on ? (px + 45) : (px + 48);
        fb_draw_text(addr_x, ry, addr_buf, addr_col, row_bg);

        if (g_ui.show_cov_gutter && sl.addr != 0ULL && hits > 0U) {
            char hit_badge[8];
            format_cov_hit_badge(hits, hit_badge);
            const uint32_t pill_bg = is_rip ? COLOR_BG_HIGHLIGHT : 0xFF123E2DU;
            fb_fill_rect(px + 112, ry, 26, 15, pill_bg);
            fb_draw_text(px + 113, ry, hit_badge, COLOR_NEON_GREEN, pill_bg);
        }

        draw_ssa_ir_line(code_x, ry, max_ssa_col, sl.text, sl.color, row_bg);
    }
}

// ============================================================================
// Pane 1 (Mode C): Hex-Rays Style Structured Pseudo-C Decompiler (F6)
// ============================================================================
void render_decompiler_pane(void) {
    const int px = 6;
    const int py = 32;
    const int pw = 758;
    const int ph = 504;

    const bool     active        = (g_ui.active_pane == UI_PANE_DISASM);
    const uint32_t cov_total     = cov_unique_insns_hit();
    const bool     cov_gutter_on = g_ui.show_cov_gutter && (cov_total > 0U);

    int line_cnt = 0;
    g_hud_decomp_sig[0] = '\0';
    if (g_target.loaded) {
        line_cnt = re_decompile_function(g_ui.disasm_cursor,
                                         g_hud_decomp_lines,
                                         DECOMP_MAX_LINES,
                                         g_hud_decomp_sig,
                                         sizeof(g_hud_decomp_sig));
    }

    char meta[48];
    if (g_target.loaded) {
        if (cov_total > 0U) {
            ksnprintf(meta, sizeof(meta), "L:%d @0x%08llX COV:%s",
                      line_cnt,
                      (unsigned long long)g_ui.disasm_cursor,
                      g_ui.show_cov_gutter ? "ON" : "OFF");
        } else {
            ksnprintf(meta, sizeof(meta), "LINES:%d  @0x%08llX",
                      line_cnt, (unsigned long long)g_ui.disasm_cursor);
        }
    } else {
        kstrcpy(meta, "STANDBY");
    }

    // Bright neon purple/cyan border accent for Hex-Lift v7.0 Decompiler view!
    draw_cyber_pane_ex(px, py, pw, ph,
                       "[F6:Disasm] PSEUDO-C DECOMPILER // HEX-LIFT v7.0",
                       meta,
                       active,
                       22,
                       active ? COLOR_NEON_CYAN   : COLOR_NEON_PURPLE,
                       active ? COLOR_NEON_PURPLE : COLOR_NEON_CYAN,
                       COLOR_NEON_PURPLE,
                       COLOR_NEON_PURPLE,
                       active ? COLOR_NEON_CYAN   : COLOR_NEON_PURPLE);

    if (!g_target.loaded) {
        fb_draw_text(px + 24, py + 56,
                     "HEX-LIFT v7.0 STRUCTURED MULTI-ARCH -> PSEUDO-C DECOMPILER READY",
                     COLOR_NEON_PURPLE, COLOR_BG_PANEL);
        fb_draw_text(px + 24, py + 84,
                     "Load an ELF64 or Win64 PE32+ target to lift SysV / MS-x64 ABI into C:",
                     COLOR_FG_PRIMARY, COLOR_BG_PANEL);
        fb_draw_text(px + 36, py + 112,
                     "1. open samples/win64_vault.exe   ; Load Windows x64 PE32+ target",
                     COLOR_NEON_PURPLE, COLOR_BG_PANEL);
        fb_draw_text(px + 36, py + 132,
                     "2. pdc check_win64_token          ; Decompile function to Pseudo-C",
                     COLOR_NEON_GREEN, COLOR_BG_PANEL);
        fb_draw_text(px + 36, py + 152,
                     "3. report audit_report.md         ; Export Markdown Audit & C Report!",
                     COLOR_NEON_CYAN, COLOR_BG_PANEL);
        fb_draw_text(px + 36, py + 172,
                     "4. cov run <arg> / F3             ; Overlay Lighthouse Coverage on C!",
                     COLOR_FG_PRIMARY, COLOR_BG_PANEL);
        return;
    }

    if (line_cnt <= 0) {
        char err_buf[80];
        ksnprintf(err_buf, sizeof(err_buf),
                  "[!] No decompilable function at cursor 0x%08llx.",
                  (unsigned long long)g_ui.disasm_cursor);
        fb_draw_text(px + 24, py + 56, err_buf, COLOR_NEON_AMBER, COLOR_BG_PANEL);
        fb_draw_text(px + 24, py + 80,
                     "Use 'func', 's main', or 'pdc <symbol>' to jump to a valid function.",
                     COLOR_FG_DIM, COLOR_BG_PANEL);
        return;
    }

    const int max_rows = 27;
    const int row_h    = 17;
    const int start_y  = py + 29;

    // Auto-scroll viewport around current cursor/RIP when function exceeds 27 lines
    int first_line = 0;
    if (line_cnt > max_rows) {
        uint64_t focus_addr = (g_sandbox.regs.rip != 0 &&
                               (g_sandbox.state == SANDBOX_PAUSED_BP ||
                                g_sandbox.state == SANDBOX_PAUSED_STEP))
                              ? g_sandbox.regs.rip
                              : g_ui.disasm_cursor;
        int best_idx = 0;
        uint64_t best_dist = ~0ULL;
        for (int i = 0; i < line_cnt; ++i) {
            uint64_t la = g_hud_decomp_lines[i].addr;
            if (la == 0) continue;
            uint64_t dist = (la >= focus_addr) ? (la - focus_addr) : (focus_addr - la);
            if (dist < best_dist) {
                best_dist = dist;
                best_idx  = i;
                if (dist == 0) break;
            }
        }
        first_line = best_idx - (max_rows / 3);
        if (first_line < 0) {
            first_line = 0;
        }
        if (first_line > line_cnt - max_rows) {
            first_line = line_cnt - max_rows;
        }
    }

    // Subtle gutter separator between [BP | ► | 01 | 0400115f | 1x] and C source
    const int vline_x   = cov_gutter_on ? (px + 142) : (px + 116);
    const int code_x    = cov_gutter_on ? (px + 150) : (px + 124);
    const int max_c_col = (px + pw - 8 - code_x) / 8;

    fb_draw_vline(vline_x, py + 24, ph - 26, COLOR_BORDER_NEON);

    for (int row = 0; row < max_rows && (first_line + row) < line_cnt; ++row) {
        const int idx = first_line + row;
        const re_decomp_line_t &dl = g_hud_decomp_lines[idx];
        const int ry = start_y + row * row_h;

        const bool     is_rip = (dl.addr != 0 && g_sandbox.regs.rip != 0 &&
                                 dl.addr == g_sandbox.regs.rip);
        const bool     is_cur = (dl.addr != 0 && dl.addr == g_ui.disasm_cursor);
        const uint16_t hits   = (cov_gutter_on && dl.addr != 0ULL)
                                ? cov_get_hit_count(dl.addr)
                                : 0U;

        const uint32_t cov_bg = (hits >= 10U) ? 0xFF0F3023U : 0xFF0B241BU;
        const uint32_t row_bg = is_rip ? COLOR_BG_HIGHLIGHT
                                       : ((hits > 0U) ? cov_bg
                                                      : (is_cur ? 0xFF12182CU : COLOR_BG_PANEL));

        if (row_bg != COLOR_BG_PANEL) {
            fb_fill_rect(px + 2, ry, pw - 4, 16, row_bg);
            fb_fill_rect(px + 2, ry, 3, 16,
                         is_rip ? COLOR_NEON_GREEN
                                : (is_cur ? COLOR_NEON_PURPLE : COLOR_NEON_GREEN));
            // Redraw gutter separator pixel row over row highlight
            fb_draw_vline(vline_x, ry, 16, COLOR_BORDER_NEON);
        }

        // Breakpoint & live RIP / cursor markers
        if (dl.addr != 0) {
            bool has_bp = (sandbox_find_sw_bp(dl.addr) != nullptr) || has_hw_bp_at(dl.addr);
            if (has_bp) {
                fb_draw_char(px + 6, ry, 0x07U, COLOR_NEON_RED, row_bg);
            }
        }
        if (is_rip) {
            fb_draw_char(px + 15, ry, 0x10U, COLOR_NEON_GREEN, row_bg);
        } else if (is_cur) {
            fb_draw_char(px + 15, ry, '>', COLOR_NEON_PURPLE, row_bg);
        }

        // 2-digit line number (01, 02, ...)
        char lno_buf[8];
        ksnprintf(lno_buf, sizeof(lno_buf), "%02d", idx + 1);
        fb_draw_text(px + 25, ry, lno_buf,
                     is_rip ? COLOR_NEON_GREEN : COLOR_FG_DIM, row_bg);

        // 8-char hex instruction address gutter (0400115f or 8 spaces if addr == 0)
        char addr_buf[12];
        if (dl.addr != 0) {
            ksnprintf(addr_buf, sizeof(addr_buf), "%08llx",
                      (unsigned long long)(dl.addr & 0xFFFFFFFFULL));
        } else {
            kstrcpy(addr_buf, "        ");
        }
        uint32_t addr_col = (is_rip || hits > 0U)
                            ? COLOR_NEON_GREEN
                            : (is_cur ? COLOR_NEON_CYAN : COLOR_FG_DIM);
        const int addr_x = cov_gutter_on ? (px + 45) : (px + 48);
        fb_draw_text(addr_x, ry, addr_buf, addr_col, row_bg);

        if (cov_gutter_on && hits > 0U) {
            char hit_badge[8];
            format_cov_hit_badge(hits, hit_badge);
            const uint32_t pill_bg = is_rip ? COLOR_BG_HIGHLIGHT : 0xFF123E2DU;
            fb_fill_rect(px + 112, ry, 26, 15, pill_bg);
            fb_draw_text(px + 113, ry, hit_badge, COLOR_NEON_GREEN, pill_bg);
        }

        // Token-level syntax-highlighted Pseudo-C line
        draw_pseudo_c_line(code_x, ry, max_c_col, dl.text, dl.color, row_bg);
    }
}

// ============================================================================
// Pane 2: CPU Context & Hardware Debug DR0-DR7 (x=770, y=32, w=504, h=268)
// ============================================================================
void draw_reg_cell(int x, int y, const char *name, uint64_t cur, uint64_t prev, bool is_rip = false) {
    bool changed = (cur != prev);
    char label[8];
    ksnprintf(label, sizeof(label), "%-3s:", name);

    uint32_t name_col = is_rip ? COLOR_NEON_GREEN : (changed ? COLOR_NEON_AMBER : COLOR_NEON_CYAN);
    uint32_t val_col  = changed ? (is_rip ? COLOR_NEON_GREEN : COLOR_NEON_AMBER)
                                : (cur == 0 ? COLOR_FG_DIM : COLOR_FG_PRIMARY);

    fb_draw_text(x, y, label, name_col, COLOR_BG_PANEL);

    char val_buf[24];
    ksnprintf(val_buf, sizeof(val_buf), "%016llX%c",
              (unsigned long long)cur, changed ? '*' : ' ');
    fb_draw_text(x + 36, y, val_buf, val_col, COLOR_BG_PANEL);
}

void render_cpu_pane(void) {
    const int px = 770;
    const int py = 32;
    const int pw = 504;
    const int ph = 268;

    draw_cyber_pane(px, py, pw, ph,
                    sandbox_get_ring3_mode()
                        ? "[CPU CONTEXT // RING-3 (CPL=3) & HW DEBUG]"
                        : "[CPU CONTEXT // RING-0 (CPL=0) & HW DEBUG]",
                    nullptr,
                    g_ui.active_pane == UI_PANE_REGS,
                    22);

    const cpu_context_t &r  = g_sandbox.regs;
    const cpu_context_t &pr = g_sandbox.prev_regs;

    const int col1_x = px + 10;
    const int col2_x = px + 256;
    const int base_y = py + 27;
    const int stride = 16;

    draw_reg_cell(col1_x, base_y + 0 * stride, "RAX", r.rax, pr.rax);
    draw_reg_cell(col2_x, base_y + 0 * stride, "R8",  r.r8,  pr.r8);

    draw_reg_cell(col1_x, base_y + 1 * stride, "RBX", r.rbx, pr.rbx);
    draw_reg_cell(col2_x, base_y + 1 * stride, "R9",  r.r9,  pr.r9);

    draw_reg_cell(col1_x, base_y + 2 * stride, "RCX", r.rcx, pr.rcx);
    draw_reg_cell(col2_x, base_y + 2 * stride, "R10", r.r10, pr.r10);

    draw_reg_cell(col1_x, base_y + 3 * stride, "RDX", r.rdx, pr.rdx);
    draw_reg_cell(col2_x, base_y + 3 * stride, "R11", r.r11, pr.r11);

    draw_reg_cell(col1_x, base_y + 4 * stride, "RSI", r.rsi, pr.rsi);
    draw_reg_cell(col2_x, base_y + 4 * stride, "R12", r.r12, pr.r12);

    draw_reg_cell(col1_x, base_y + 5 * stride, "RDI", r.rdi, pr.rdi);
    draw_reg_cell(col2_x, base_y + 5 * stride, "R13", r.r13, pr.r13);

    draw_reg_cell(col1_x, base_y + 6 * stride, "RBP", r.rbp, pr.rbp);
    draw_reg_cell(col2_x, base_y + 6 * stride, "R14", r.r14, pr.r14);

    draw_reg_cell(col1_x, base_y + 7 * stride, "RSP", r.rsp, pr.rsp);
    draw_reg_cell(col2_x, base_y + 7 * stride, "R15", r.r15, pr.r15);

    // Row 8: RIP + Total Sandbox Steps Executed
    draw_reg_cell(col1_x, base_y + 8 * stride, "RIP", r.rip, pr.rip, true);
    char steps_buf[28];
    ksnprintf(steps_buf, sizeof(steps_buf), "STEPS: %llu",
              (unsigned long long)g_sandbox.total_steps_executed);
    fb_draw_text_clipped(col2_x, base_y + 8 * stride, 28, steps_buf,
                         COLOR_NEON_PURPLE, COLOR_BG_PANEL);

    // Row 9: Decoded RFLAGS visual bit pills
    int fy = base_y + 9 * stride + 3;
    char flg_hdr[16];
    ksnprintf(flg_hdr, sizeof(flg_hdr), "FLG:%04llX", (unsigned long long)(r.rflags & 0xFFFFULL));
    fb_draw_text(col1_x, fy, flg_hdr, COLOR_FG_DIM, COLOR_BG_PANEL);

    struct flag_pill_t {
        const char *label;
        uint64_t    mask;
    };
    const flag_pill_t pills[6] = {
        { "[ZF]", RFLAGS_ZF },
        { "[SF]", RFLAGS_SF },
        { "[CF]", RFLAGS_CF },
        { "[OF]", RFLAGS_OF },
        { "[PF]", RFLAGS_PF },
        { "[TF]", RFLAGS_TF }
    };

    int fx = col1_x + 76;
    for (int i = 0; i < 6; ++i) {
        bool set = (r.rflags & pills[i].mask) != 0;
        uint32_t pbg = set ? COLOR_BG_HIGHLIGHT : COLOR_BG_PANEL;
        uint32_t pfg = set ? COLOR_NEON_GREEN   : COLOR_FG_DIM;
        fb_draw_text(fx, fy, pills[i].label, pfg, pbg);
        fx += 40;
    }

    // Divider before Hardware Debug DR0..DR3 Watchpoints bar
    int div_y = fy + 18;
    fb_draw_hline(px + 8, div_y, pw - 16, COLOR_BORDER_NEON);

    uint64_t dr7 = hw_debug_read_dr7();
    int wy0 = div_y + 3;
    int wy1 = wy0 + 17;

    for (int slot = 0; slot < 4; ++slot) {
        int wx = (slot & 1) ? col2_x : col1_x;
        int wy = (slot < 2) ? wy0 : wy1;

        bool     en    = hw_debug_is_enabled(slot);
        uint64_t daddr = hw_debug_get_addr(slot);
        uint32_t rw    = (uint32_t)((dr7 >> (16 + slot * 4)) & 0x3ULL);
        const char *mode = (rw == 0) ? "EX" : ((rw == 1) ? "WR" : ((rw == 2) ? "IO" : "RW"));

        char dr_lbl[8];
        ksnprintf(dr_lbl, sizeof(dr_lbl), "DR%d:", slot);
        fb_draw_text(wx, wy, dr_lbl, COLOR_NEON_CYAN, COLOR_BG_PANEL);

        char dr_addr[16];
        ksnprintf(dr_addr, sizeof(dr_addr), "0x%08llX", (unsigned long long)daddr);
        fb_draw_text(wx + 36, wy, dr_addr, en ? COLOR_FG_PRIMARY : COLOR_FG_DIM, COLOR_BG_PANEL);

        if (en) {
            char badge[12];
            ksnprintf(badge, sizeof(badge), "[ON:%s]", mode);
            fb_draw_text(wx + 124, wy, badge, COLOR_NEON_RED, COLOR_BG_HIGHLIGHT);
        } else {
            fb_draw_text(wx + 124, wy, "[--]", COLOR_FG_DIM, COLOR_BG_PANEL);
        }
    }
}

// ============================================================================
// Pane 3: Hex / ASCII Memory & Section Entropy (x=770, y=306, w=504, h=230)
// ============================================================================
void select_key_entropy_sections(int out_indices[3], int *out_count) {
    *out_count = 0;
    if (!g_target.loaded || g_target.section_count <= 0) {
        return;
    }

    bool picked[RE_MAX_SECTIONS];
    kmemset(picked, 0, sizeof(picked));

    // Priority 1: .text
    for (int i = 0; i < g_target.section_count && *out_count < 3; ++i) {
        if (g_target.sections[i].size > 0 && kstrcmp(g_target.sections[i].name, ".text") == 0) {
            out_indices[(*out_count)++] = i;
            picked[i] = true;
            break;
        }
    }
    // Priority 2: .rodata
    for (int i = 0; i < g_target.section_count && *out_count < 3; ++i) {
        if (!picked[i] && g_target.sections[i].size > 0 &&
            kstrcmp(g_target.sections[i].name, ".rodata") == 0) {
            out_indices[(*out_count)++] = i;
            picked[i] = true;
            break;
        }
    }
    // Priority 3: Highest-entropy interesting section (.vault, .packed, .data, etc.)
    int best_idx = -1;
    uint32_t best_ent = 0;
    for (int i = 0; i < g_target.section_count; ++i) {
        const re_section_t &s = g_target.sections[i];
        if (picked[i] || s.size == 0 || s.name[0] == '\0') continue;
        if (kstrcmp(s.name, ".vault") == 0 || kstrcmp(s.name, ".packed") == 0 ||
            kstrcmp(s.name, ".crypt") == 0 || s.entropy_hundredths > 680U) {
            if (best_idx < 0 || s.entropy_hundredths >= best_ent) {
                best_idx = i;
                best_ent = s.entropy_hundredths;
            }
        }
    }
    if (best_idx >= 0 && *out_count < 3) {
        out_indices[(*out_count)++] = best_idx;
        picked[best_idx] = true;
    }

    // Priority 4: .data or remaining non-empty sections
    for (int i = 0; i < g_target.section_count && *out_count < 3; ++i) {
        if (!picked[i] && g_target.sections[i].size > 0 &&
            kstrcmp(g_target.sections[i].name, ".data") == 0) {
            out_indices[(*out_count)++] = i;
            picked[i] = true;
            break;
        }
    }
    for (int i = 0; i < g_target.section_count && *out_count < 3; ++i) {
        if (!picked[i] && g_target.sections[i].size > 0 && g_target.sections[i].name[0] != '\0') {
            out_indices[(*out_count)++] = i;
            picked[i] = true;
        }
    }
}

void render_hex_entropy_pane(void) {
    const int px = 770;
    const int py = 306;
    const int pw = 504;
    const int ph = 230;

    char meta[32];
    ksnprintf(meta, sizeof(meta), "@0x%08llX", (unsigned long long)g_ui.hex_cursor);

    draw_cyber_pane(px, py, pw, ph,
                    "[MEMORY INSPECTOR & ENTROPY (F4:Stack)]",
                    meta,
                    g_ui.active_pane == UI_PANE_HEX,
                    20);

    // 10 rows x 8 bytes per row starting at g_ui.hex_cursor
    // py + 23..478 (15px row stride keeps all glyph pixels intact!)
    const int hex_start_y = py + 23;
    const int hex_stride  = 15;

    for (int row = 0; row < 10; ++row) {
        int      ry       = hex_start_y + row * hex_stride;
        uint64_t row_addr = g_ui.hex_cursor + (uint64_t)(row * 8);

        char addr_str[16];
        ksnprintf(addr_str, sizeof(addr_str), "%08llX:", (unsigned long long)row_addr);
        fb_draw_text(px + 10, ry, addr_str,
                     (row == 0) ? COLOR_NEON_CYAN : COLOR_FG_DIM, COLOR_BG_PANEL);

        int hx = px + 94;
        int ax = px + 310;
        fb_draw_char(ax,          ry, '|', COLOR_FG_DIM, COLOR_BG_PANEL);
        fb_draw_char(ax + 9 * 8,  ry, '|', COLOR_FG_DIM, COLOR_BG_PANEL);

        for (int b = 0; b < 8; ++b) {
            uint64_t baddr = row_addr + (uint64_t)b;
            int      cell_x = hx + b * 24 + ((b >= 4) ? 8 : 0);
            uint8_t  val    = 0;

            if (g_target.loaded && re_read_vmem(baddr, &val, 1)) {
                bool     patched = re_is_byte_patched(baddr, nullptr);
                uint32_t bcol    = COLOR_FG_PRIMARY;
                char     ach     = '.';
                uint32_t acol    = COLOR_FG_DIM;

                if (patched) {
                    bcol = COLOR_NEON_MAGENTA;
                    acol = COLOR_NEON_MAGENTA;
                    ach  = kisprint((char)val) ? (char)val : '*';
                } else if (val == 0x00U) {
                    bcol = COLOR_FG_DIM;
                    acol = COLOR_FG_DIM;
                    ach  = '.';
                } else if (kisprint((char)val)) {
                    bcol = COLOR_NEON_CYAN;
                    acol = COLOR_NEON_CYAN;
                    ach  = (char)val;
                }

                char hbyte[4];
                ksnprintf(hbyte, sizeof(hbyte), "%02X", (unsigned)val);
                fb_draw_text(cell_x, ry, hbyte, bcol, COLOR_BG_PANEL);
                fb_draw_char(ax + (b + 1) * 8, ry, (uint8_t)ach, acol, COLOR_BG_PANEL);
            } else {
                fb_draw_text(cell_x, ry, "--", COLOR_FG_DIM, COLOR_BG_PANEL);
                fb_draw_char(ax + (b + 1) * 8, ry, '.', COLOR_FG_DIM, COLOR_BG_PANEL);
            }
        }
    }

    // Bottom Divider + Compact Section Entropy Visual Bar Graph (up to 3 key sections)
    const int div_y = py + 175; // y = 481
    fb_draw_hline(px + 8, div_y, pw - 16, COLOR_BORDER_NEON);

    int sec_indices[3] = {0, 0, 0};
    int sec_cnt        = 0;
    select_key_entropy_sections(sec_indices, &sec_cnt);

    if (sec_cnt == 0) {
        fb_draw_text(px + 12, div_y + 10,
                     "ENTROPY TELEMETRY: Load an ELF64/PE32+ binary to profile",
                     COLOR_FG_DIM, COLOR_BG_PANEL);
        return;
    }

    const int bar_cells = 22;
    for (int i = 0; i < sec_cnt; ++i) {
        const re_section_t &sec = g_target.sections[sec_indices[i]];
        int sy = div_y + 2 + i * 17; // 483, 500, 517 (each 16px tall -> <= 533 < 535!)

        char sname[10];
        ksnprintf(sname, sizeof(sname), "%-8.8s", sec.name);
        fb_draw_text(px + 10, sy, sname, COLOR_FG_PRIMARY, COLOR_BG_PANEL);

        uint32_t eh     = sec.entropy_hundredths;
        uint32_t ecol   = color_for_entropy(eh);
        int      filled = (int)((eh * (uint32_t)bar_cells + 400U) / 800U);
        if (filled < 0) filled = 0;
        if (filled > bar_cells) filled = bar_cells;

        int bx = px + 82;
        for (int c = 0; c < bar_cells; ++c) {
            if (c < filled) {
                fb_draw_char(bx + c * 8, sy, 0xDBU, ecol, COLOR_BG_PANEL);
            } else {
                fb_draw_char(bx + c * 8, sy, 0xB0U, COLOR_BORDER_NEON, COLOR_BG_PANEL);
            }
        }

        char eright[24];
        const char *tag = (eh > 680U) ? "PACK!" : ((eh >= 500U) ? "CODE" : "DATA");
        ksnprintf(eright, sizeof(eright), "%u.%02u %-5s", eh / 100U, eh % 100U, tag);
        fb_draw_text_clipped(bx + bar_cells * 8 + 8, sy, 14, eright, ecol, COLOR_BG_PANEL);
    }
}

// ============================================================================
// Pane 3 (Mode B): pwndbg / GEF Telescoping Stack & Call-Chain (F4)
// ============================================================================
bool hud_read_vmem_or_sandbox(uint64_t vaddr, void *out_buf, size_t len) {
    if (!out_buf || len == 0) {
        return false;
    }
    if (vaddr + len < vaddr) {
        return false;
    }
    if (g_target.loaded && re_read_vmem(vaddr, out_buf, len)) {
        return true;
    }
    // Direct Ring-0 fallback for live sandbox stack & Win64 TEB/PEB/thunk RAM
    if (vaddr >= NEXUS_SANDBOX_BASE &&
        (vaddr + len) <= (NEXUS_SANDBOX_BASE + NEXUS_SANDBOX_SIZE)) {
        uint8_t *dst = (uint8_t *)out_buf;
        for (size_t i = 0; i < len; ++i) {
            uint64_t cur = vaddr + i;
            uint8_t  b   = *(const volatile uint8_t *)(uintptr_t)cur;
            if (b == 0xCCU) {
                const sw_bp_t *bp = sandbox_find_sw_bp(cur);
                if (bp && bp->active) {
                    b = bp->saved_byte;
                }
            }
            dst[i] = b;
        }
        return true;
    }
    return false;
}

bool hud_resolve_symbol_or_import(uint64_t vaddr, char *out_buf, size_t cap) {
    if (!out_buf || cap == 0 || !g_target.loaded || vaddr == 0) {
        return false;
    }
    out_buf[0] = '\0';

    // Check Win64 IAT Thunks & IAT Slots first for exact DLL!Function names
    if (g_target.is_pe64 && g_target.import_count > 0) {
        for (int i = 0; i < g_target.import_count; ++i) {
            const auto &imp = g_target.imports[i];
            if (vaddr == imp.thunk_vaddr || vaddr == imp.iat_vaddr) {
                ksnprintf(out_buf, cap, "<%s!%s>", imp.dll_name, imp.func_name);
                return true;
            }
        }
    }

    char     sname[48];
    uint64_t delta = 0;
    if (re_symbol_at(vaddr, sname, sizeof(sname), &delta) && sname[0] != '\0') {
        if (delta == 0) {
            ksnprintf(out_buf, cap, "<%s>", sname);
            return true;
        }
        if (delta < 0x2000ULL) {
            ksnprintf(out_buf, cap, "<%s+0x%llx>", sname, (unsigned long long)delta);
            return true;
        }
    }
    return false;
}

bool hud_try_read_ascii_string(uint64_t vaddr, char *out_quoted, size_t cap) {
    if (!out_quoted || cap < 8 || vaddr < 0x1000ULL) {
        return false;
    }

    char   raw[44];
    size_t len        = 0;
    bool   terminated = false;

    for (size_t i = 0; i < sizeof(raw) - 1; ++i) {
        uint8_t b = 0;
        if (!hud_read_vmem_or_sandbox(vaddr + (uint64_t)i, &b, 1)) {
            break;
        }
        if (b >= 0x20U && b <= 0x7EU) {
            raw[len++] = (char)b;
        } else if (b == '\0' || b == '\n' || b == '\r') {
            terminated = true;
            break;
        } else {
            break;
        }
    }
    raw[len] = '\0';

    if (len < 3 || (!terminated && len < 8)) {
        return false;
    }

    // Fit cleanly inside quotes (e.g. "NEXUS..." up to 28 chars)
    const size_t max_body = (cap > 8 && cap - 6 < 26) ? (cap - 6) : 26;
    if (len > max_body) {
        raw[max_body - 3] = '\0';
        ksnprintf(out_quoted, cap, "\"%s...\"", raw);
    } else {
        ksnprintf(out_quoted, cap, "\"%s\"", raw);
    }
    return true;
}

void render_telescoping_stack_pane(void) {
    const int px = 770;
    const int py = 306;
    const int pw = 504;
    const int ph = 230;

    const bool     active = (g_ui.active_pane == UI_PANE_HEX);
    const uint64_t rsp    = (g_sandbox.regs.rsp != 0)
                            ? g_sandbox.regs.rsp
                            : NEXUS_SANDBOX_STACK_TOP;

    char meta[32];
    ksnprintf(meta, sizeof(meta), "@0x%08llX", (unsigned long long)rsp);

    draw_cyber_pane_ex(px, py, pw, ph,
                       "[TELESCOPING STACK & CALL-CHAIN (F4:BMarks)]",
                       meta,
                       active,
                       20,
                       active ? COLOR_NEON_CYAN   : COLOR_NEON_PURPLE,
                       active ? COLOR_NEON_GREEN  : COLOR_NEON_PURPLE,
                       COLOR_NEON_PURPLE,
                       COLOR_NEON_GREEN,
                       active ? COLOR_NEON_CYAN   : COLOR_NEON_GREEN);

    if (!g_target.loaded && g_sandbox.regs.rsp == 0) {
        fb_draw_text(px + 16, py + 48,
                     "TELESCOPING STACK & CALL-CHAIN INSPECTOR READY",
                     COLOR_NEON_GREEN, COLOR_BG_PANEL);
        fb_draw_text(px + 16, py + 76,
                     "Load an ELF64 or Win64 PE32+ target to inspect RSP",
                     COLOR_FG_PRIMARY, COLOR_BG_PANEL);
        fb_draw_text(px + 16, py + 98,
                     "slots, return addresses, ASCII pointers & [stack] hops.",
                     COLOR_FG_DIM, COLOR_BG_PANEL);
        return;
    }

    const int start_y    = py + 24; // y = 330
    const int row_stride = 18;      // 11 slots * 18px -> y = 330..510 (bottom 526 < 535)

    for (int i = 0; i < 11; ++i) {
        const uint64_t slot_addr = rsp + (uint64_t)(i * 8);
        const int      ry        = start_y + i * row_stride;
        const bool     is_top    = (i == 0);
        const bool     is_rbp    = (g_sandbox.regs.rbp != 0 && slot_addr == g_sandbox.regs.rbp);
        const uint32_t row_bg    = is_top ? 0xFF101B2EU
                                          : (is_rbp ? 0xFF15142CU : COLOR_BG_PANEL);

        if (row_bg != COLOR_BG_PANEL) {
            fb_fill_rect(px + 2, ry, pw - 4, 16, row_bg);
            fb_fill_rect(px + 2, ry, 3, 16, is_top ? COLOR_NEON_CYAN : COLOR_NEON_PURPLE);
        }

        // Column 1: +00: .. +50:
        char off_buf[8];
        ksnprintf(off_buf, sizeof(off_buf), "+%02X:", (unsigned)(i * 8));
        uint32_t off_col = is_top ? COLOR_NEON_CYAN
                                  : (is_rbp ? COLOR_NEON_PURPLE : COLOR_FG_DIM);
        fb_draw_text(px + 8, ry, off_buf, off_col, row_bg);

        // Read 64-bit QWORD from [rsp + i*8]
        uint64_t qval = 0;
        if (!hud_read_vmem_or_sandbox(slot_addr, &qval, sizeof(qval))) {
            fb_draw_text(px + 44, ry, "0x????????????????", COLOR_FG_DIM, row_bg);
            fb_draw_text(px + 196, ry, "-> <unmapped>", COLOR_FG_DIM, row_bg);
            continue;
        }

        char val_buf[24];
        ksnprintf(val_buf, sizeof(val_buf), "0x%016llx", (unsigned long long)qval);

        char chain_buf[48];
        chain_buf[0] = '\0';

        // Auto-Telescope Priority:
        // 1) Symbol / code / Win64 IAT thunk address -> <main+0x29> in COLOR_NEON_GREEN
        // 2) Printable ASCII string (>= 3 chars)     -> "NEXUS..." in COLOR_NEON_AMBER
        // 3) Stack pointer [0x05FA0000, 0x06000000)  -> [stack] 0x... in COLOR_NEON_PURPLE
        // 4) Scalar / dim hex
        if (hud_resolve_symbol_or_import(qval, chain_buf, sizeof(chain_buf))) {
            fb_draw_text(px + 44,  ry, val_buf, COLOR_NEON_GREEN, row_bg);
            fb_draw_text(px + 194, ry, "->",    COLOR_FG_DIM,     row_bg);
            fb_draw_text_clipped(px + 216, ry, 35, chain_buf, COLOR_NEON_GREEN, row_bg);
        } else if (hud_try_read_ascii_string(qval, chain_buf, sizeof(chain_buf))) {
            fb_draw_text(px + 44,  ry, val_buf, COLOR_FG_PRIMARY, row_bg);
            fb_draw_text(px + 194, ry, "->",    COLOR_FG_DIM,     row_bg);
            fb_draw_text_clipped(px + 216, ry, 35, chain_buf, COLOR_NEON_AMBER, row_bg);
        } else if (qval >= 0x05FA0000ULL && qval < 0x06000000ULL) {
            uint64_t hop_val = 0;
            if (hud_read_vmem_or_sandbox(qval, &hop_val, sizeof(hop_val))) {
                ksnprintf(chain_buf, sizeof(chain_buf),
                          "[stack] 0x%016llx", (unsigned long long)hop_val);
            } else {
                kstrcpy(chain_buf, "[stack] <unmapped>");
            }
            fb_draw_text(px + 44,  ry, val_buf, COLOR_NEON_PURPLE, row_bg);
            fb_draw_text(px + 194, ry, "->",    COLOR_FG_DIM,      row_bg);
            fb_draw_text_clipped(px + 216, ry, 35, chain_buf, COLOR_NEON_PURPLE, row_bg);
        } else {
            uint32_t scalar_col = (qval == 0) ? COLOR_FG_DIM : 0xFF829AB8U;
            fb_draw_text(px + 44, ry, val_buf, scalar_col, row_bg);
        }
    }
}

// ============================================================================
// Pane 3 (Mode C): Bookmarks & Lighthouse Coverage Intelligence (F4)
// ============================================================================
uint32_t color_for_bookmark_label(const char *lbl) {
    if (!lbl || lbl[0] == '\0') {
        return COLOR_NEON_CYAN;
    }
    if (kstrstr(lbl, "BINDIFF") != nullptr || kstrstr(lbl, "PATCH") != nullptr ||
        kstrstr(lbl, "MOD") != nullptr) {
        return COLOR_NEON_MAGENTA;
    }
    if (kstrstr(lbl, "COV") != nullptr || kstrstr(lbl, "UNLOCK") != nullptr ||
        kstrstr(lbl, "HIT") != nullptr) {
        return COLOR_NEON_GREEN;
    }
    if (kstrstr(lbl, "CRYPTO") != nullptr || kstrstr(lbl, "XOR") != nullptr ||
        kstrstr(lbl, "YARA") != nullptr || kstrstr(lbl, "KEY") != nullptr) {
        return COLOR_NEON_AMBER;
    }
    return COLOR_NEON_CYAN;
}

void render_bookmarks_coverage_pane(void) {
    const int px = 770;
    const int py = 306;
    const int pw = 504;
    const int ph = 230;

    const bool     active    = (g_ui.active_pane == UI_PANE_HEX);
    const uint32_t cov_insns = cov_unique_insns_hit();
    const int      bm_total  = g_target.loaded ? g_target.bookmark_count : 0;

    char meta[24];
    ksnprintf(meta, sizeof(meta), "BM:%d/%d", bm_total, RE_MAX_BOOKMARKS);

    draw_cyber_pane_ex(px, py, pw, ph,
                       "[BOOKMARKS & COVERAGE INTELLIGENCE (F4:Hex)]",
                       meta,
                       active,
                       20,
                       active ? COLOR_NEON_CYAN  : COLOR_NEON_GREEN,
                       active ? COLOR_NEON_GREEN : COLOR_NEON_CYAN,
                       COLOR_NEON_GREEN,
                       COLOR_NEON_GREEN,
                       active ? COLOR_NEON_CYAN  : COLOR_NEON_GREEN);

    // Live Coverage Stats Header Strip (y = py + 24)
    const int cov_y = py + 24;
    char cov_line[64];
    ksnprintf(cov_line, sizeof(cov_line),
              "Unique Hit Insns: %-6u | Gutter(F3): %-3s | Patches: %d",
              cov_insns,
              g_ui.show_cov_gutter ? "ON" : "OFF",
              g_target.loaded ? g_target.patch_count : 0);
    fb_draw_text_clipped(px + 10, cov_y, 60, cov_line,
                         (cov_insns > 0U) ? COLOR_NEON_GREEN : COLOR_FG_DIM,
                         COLOR_BG_PANEL);

    const int div_y = py + 43;
    fb_draw_hline(px + 8, div_y, pw - 16, COLOR_BORDER_NEON);

    if (!g_target.loaded) {
        fb_draw_text(px + 16, div_y + 18,
                     "BOOKMARKS & LIGHTHOUSE COVERAGE ENGINE READY",
                     COLOR_NEON_GREEN, COLOR_BG_PANEL);
        fb_draw_text(px + 16, div_y + 44,
                     "Run 'cov profile', 'cov diff', 'bindiff', or 'bm add'",
                     COLOR_FG_PRIMARY, COLOR_BG_PANEL);
        fb_draw_text(px + 16, div_y + 66,
                     "to populate live bookmarks and execution frontiers.",
                     COLOR_FG_DIM, COLOR_BG_PANEL);
        return;
    }

    if (bm_total <= 0) {
        fb_draw_text(px + 14, div_y + 18,
                     "No active bookmarks recorded for current target.",
                     COLOR_NEON_AMBER, COLOR_BG_PANEL);
        fb_draw_text(px + 14, div_y + 42,
                     "Use 'bm add <addr|sym> <TAG>', 'cov diff', or 'bindiff'",
                     COLOR_FG_DIM, COLOR_BG_PANEL);
        fb_draw_text(px + 14, div_y + 62,
                     "to tag modified sites, crypto constants & unlocked blocks.",
                     COLOR_FG_DIM, COLOR_BG_PANEL);
        return;
    }

    // List up to 9 active bookmarks (most recent window if > 9, or 0..8)
    const int max_vis   = 9;
    const int start_idx = (bm_total > max_vis) ? (bm_total - max_vis) : 0;
    const int show_cnt  = bm_total - start_idx;
    const int list_y    = div_y + 4; // y = 353
    const int stride    = 19;        // 9 * 19 = 171 -> 353..505 (bottom 521 < 535!)

    for (int i = 0; i < show_cnt; ++i) {
        const int            bidx   = start_idx + i;
        const re_bookmark_t &bm     = g_target.bookmarks[bidx];
        const int            ry     = list_y + i * stride;
        const bool           is_cur = (bm.vaddr == g_ui.disasm_cursor);
        const uint16_t       hits   = (bm.vaddr != 0ULL) ? cov_get_hit_count(bm.vaddr) : 0U;
        const uint32_t       row_bg = is_cur ? 0xFF101B2EU
                                             : ((hits > 0U) ? 0xFF0B241BU : COLOR_BG_PANEL);

        if (row_bg != COLOR_BG_PANEL) {
            fb_fill_rect(px + 2, ry, pw - 4, 16, row_bg);
            fb_fill_rect(px + 2, ry, 3, 16, is_cur ? COLOR_NEON_CYAN : COLOR_NEON_GREEN);
        }

        // [01] 0x04001380 LABEL <sym>
        char idx_str[8];
        ksnprintf(idx_str, sizeof(idx_str), "[%02d]", bidx + 1);
        fb_draw_text(px + 10, ry, idx_str, COLOR_NEON_CYAN, row_bg);

        char addr_str[16];
        ksnprintf(addr_str, sizeof(addr_str), "0x%08llx", (unsigned long long)bm.vaddr);
        fb_draw_text(px + 50, ry, addr_str,
                     (hits > 0U) ? COLOR_NEON_GREEN : COLOR_FG_PRIMARY, row_bg);

        const uint32_t lbl_col = color_for_bookmark_label(bm.label);
        fb_draw_text_clipped(px + 138, ry, 24, bm.label, lbl_col, row_bg);

        char sym_hint[32];
        if (hud_resolve_symbol_or_import(bm.vaddr, sym_hint, sizeof(sym_hint))) {
            int lbl_len = (int)kstrlen(bm.label);
            if (lbl_len > 24) lbl_len = 24;
            int sx = px + 138 + lbl_len * 8 + 8;
            if (sx < px + 340) sx = px + 340;
            int avail = (px + pw - 8 - sx) / 8;
            if (avail > 4) {
                fb_draw_text_clipped(sx, ry, avail, sym_hint, COLOR_FG_DIM, row_bg);
            }
        }
    }
}

// ============================================================================
// Pane 4: Interactive NEXUS-RE Command Console (x=6, y=542, w=1268, h=230)
// ============================================================================
void render_console_pane(const char *current_cmdline) {
    const int px = 6;
    const int py = 542;
    const int pw = 1268;
    const int ph = 230;

    draw_cyber_pane(px, py, pw, ph,
                    "[NEXUS-RE INTERACTIVE SHELL // COM1 + PS/2 SYNC]",
                    "DUAL-HEAD ANSI + VBE",
                    g_ui.active_pane == UI_PANE_CONSOLE,
                    20);

    // Render last 12 lines from console ring buffer
    const int visible_lines = 12;
    const int log_start_y   = py + 24; // 566
    const int log_stride    = 15;      // 12 * 15 = 180 -> 566..745

    int start_offset = (g_console_count > visible_lines)
                       ? (g_console_count - visible_lines)
                       : 0;
    int to_draw      = g_console_count - start_offset;

    for (int i = 0; i < to_draw; ++i) {
        int slot = (g_console_head + start_offset + i) % CONSOLE_RING_CAP;
        int ly   = log_start_y + i * log_stride;
        fb_draw_text_clipped(px + 12, ly, CONSOLE_WRAP_COLS,
                             g_console_ring[slot].text,
                             g_console_ring[slot].fg_color,
                             COLOR_BG_PANEL);
    }

    // Live Command Prompt Bar at bottom of Pane 4 (y = 747..768)
    const int prompt_bar_y = py + ph - 24; // 748
    fb_fill_rect(px + 4, prompt_bar_y, pw - 8, 20, COLOR_BG_HEADER);
    fb_draw_hline(px + 4, prompt_bar_y, pw - 8, COLOR_BORDER_NEON);

    const int pty = prompt_bar_y + 2; // 750..765
    char pfx_addr[20];
    ksnprintf(pfx_addr, sizeof(pfx_addr), "0x%08llx", (unsigned long long)g_ui.disasm_cursor);

    int cx = px + 10;
    fb_draw_text(cx, pty, "nexus:", COLOR_NEON_CYAN, COLOR_BG_HEADER);
    cx += 6 * 8;
    fb_draw_text(cx, pty, pfx_addr, COLOR_NEON_GREEN, COLOR_BG_HEADER);
    cx += (int)kstrlen(pfx_addr) * 8;
    fb_draw_text(cx, pty, "> ", COLOR_NEON_CYAN, COLOR_BG_HEADER);
    cx += 2 * 8;

    const char *cmd = current_cmdline ? current_cmdline : "";
    int cmd_len     = (int)kstrlen(cmd);
    int max_cmd_vis = (px + pw - 24 - cx) / 8;
    if (max_cmd_vis < 1) max_cmd_vis = 1;

    const char *vis_cmd = cmd;
    int         vis_len = cmd_len;
    if (cmd_len > max_cmd_vis) {
        vis_cmd = cmd + (cmd_len - max_cmd_vis);
        vis_len = max_cmd_vis;
    }

    fb_draw_text_clipped(cx, pty, vis_len, vis_cmd, COLOR_FG_PRIMARY, COLOR_BG_HEADER);
    // Bright cyan block/underscore cursor
    fb_draw_char(cx + vis_len * 8, pty, '_', COLOR_NEON_CYAN, COLOR_BG_HEADER);
}

// ============================================================================
// Bottom Shortcut Keybar (y = 776..800)
// ============================================================================
void render_bottom_keybar(void) {
    fb_fill_rect(0, 776, 1280, 24, COLOR_BG_HEADER);
    fb_draw_hline(0, 776, 1280, COLOR_BORDER_NEON);

    struct key_hint_t {
        const char *key;
        const char *desc;
    };
    const key_hint_t hints[] = {
        { "F1", ":Help"            },
        { "F2", ":BP"              },
        { "F3", ":CovMap"          },
        { "F4", ":Pane3"           },
        { "F5", ":Run"             },
        { "F6", ":Mode(ASM/SSA/C)" },
        { "F7", ":Step"            },
        { "F8", ":Trace"           },
        { "F9", ":RevStep"         }
    };

    const uint8_t pane1_mode = effective_left_pane_mode();
    const bool    ttd_ready  = (ttd_history_depth() > 0);
    const bool    cov_ready  = g_ui.show_cov_gutter && (cov_unique_insns_hit() > 0U);
    const int     ky         = 780;
    int           kx         = 10;

    for (size_t i = 0; i < sizeof(hints) / sizeof(hints[0]); ++i) {
        const bool is_f3_active = (i == 2 && cov_ready);
        const bool is_f4_stack  = (i == 3 && g_ui.right_mid_stack_view);
        const bool is_f4_bmarks = (i == 3 && g_ui.right_mid_bookmarks_view);
        const bool is_f6_ssa    = (i == 5 && pane1_mode == 1U);
        const bool is_f6_decomp = (i == 5 && pane1_mode == 2U);
        const bool is_f9_active = (i == 8 && ttd_ready);

        uint32_t kcol = COLOR_NEON_CYAN;
        uint32_t dcol = COLOR_FG_PRIMARY;
        if (is_f6_ssa) {
            kcol = COLOR_NEON_AMBER;
            dcol = COLOR_NEON_AMBER;
        } else if (is_f4_stack || is_f6_decomp) {
            kcol = COLOR_NEON_PURPLE;
            dcol = COLOR_NEON_PURPLE;
        } else if (is_f3_active || is_f4_bmarks || is_f9_active) {
            kcol = COLOR_NEON_GREEN;
            dcol = COLOR_NEON_GREEN;
        } else if (i == 2 && !g_ui.show_cov_gutter) {
            dcol = COLOR_FG_DIM;
        }

        int klen = (int)kstrlen(hints[i].key);
        fb_fill_rect(kx - 2, ky - 1, klen * 8 + 4, 18, COLOR_BG_HIGHLIGHT);
        fb_draw_text(kx, ky, hints[i].key, kcol, COLOR_BG_HIGHLIGHT);
        kx += klen * 8 + 2;

        fb_draw_text(kx, ky, hints[i].desc, dcol, COLOR_BG_HEADER);
        kx += (int)kstrlen(hints[i].desc) * 8 + 12;
    }

    const char *status_str = "| SINGULARITY v7.0";
    int rx = 1270 - (int)kstrlen(status_str) * 8;
    fb_draw_text(rx,       ky, "| ",          COLOR_FG_DIM,     COLOR_BG_HEADER);
    fb_draw_text(rx + 16,  ky, "SINGULARITY", COLOR_NEON_CYAN,  COLOR_BG_HEADER);
    fb_draw_text(rx + 104, ky, " v7.0",       COLOR_NEON_GREEN, COLOR_BG_HEADER);
}

} // namespace

// ============================================================================
// Public UI & HUD API Implementation
// ============================================================================

EXTERN_C_BEGIN

ui_state_t g_ui;

void ui_console_clear(void) {
    kmemset(g_console_ring, 0, sizeof(g_console_ring));
    g_console_head      = 0;
    g_console_count     = 0;
    g_partial_line_open = false;
    g_ui.dirty          = true;
}

void ui_init(void) {
    kmemset(&g_ui, 0, sizeof(g_ui));
    g_ui.disasm_cursor   = NEXUS_SANDBOX_BASE;
    g_ui.hex_cursor      = NEXUS_SANDBOX_BASE;
    g_ui.active_pane     = UI_PANE_DISASM;
    g_ui.show_cov_gutter = true;
    g_ui.dirty           = true;
    ui_console_clear();
}

void ui_console_append_raw(const char *text, uint32_t fg_color) {
    if (!text || text[0] == '\0') {
        return;
    }

    uint32_t active_fg = (fg_color != 0) ? fg_color : COLOR_FG_PRIMARY;
    const char *p = text;

    while (*p != '\0') {
        // Strip ANSI CSI escape sequences (\x1b[...m or \x1b[...A-Za-z)
        if ((uint8_t)*p == 0x1BU && p[1] == '[') {
            p += 2;
            int sgr_val = 0;
            bool has_num = false;
            while (*p != '\0') {
                if (kisdigit(*p)) {
                    sgr_val = sgr_val * 10 + (*p - '0');
                    has_num = true;
                    ++p;
                } else if (*p == ';') {
                    if (has_num && fg_color == COLOR_FG_PRIMARY) {
                        active_fg = ansi_sgr_to_neon(sgr_val, active_fg);
                    }
                    sgr_val = 0;
                    has_num = false;
                    ++p;
                } else {
                    if (*p == 'm' && has_num && fg_color == COLOR_FG_PRIMARY) {
                        active_fg = ansi_sgr_to_neon(sgr_val, active_fg);
                    }
                    ++p;
                    break;
                }
            }
            continue;
        }

        char ch = *p++;
        if (ch == '\r') {
            continue;
        }
        if (ch == '\n') {
            if (!g_partial_line_open) {
                console_open_new_line(active_fg);
            }
            g_partial_line_open = false;
            continue;
        }

        if (ch == '\t') {
            int slot = console_tail_slot(active_fg);
            int spaces = 4 - (g_console_ring[slot].len % 4);
            for (int s = 0; s < spaces; ++s) {
                if (g_console_ring[slot].len >= CONSOLE_WRAP_COLS) {
                    slot = console_open_new_line(active_fg);
                }
                g_console_ring[slot].text[g_console_ring[slot].len++] = ' ';
                g_console_ring[slot].text[g_console_ring[slot].len]   = '\0';
            }
            continue;
        }

        if ((uint8_t)ch < 0x20U && (uint8_t)ch != 0x07U && (uint8_t)ch != 0x10U) {
            continue;
        }

        int slot = console_tail_slot(active_fg);
        if (g_console_ring[slot].len >= CONSOLE_WRAP_COLS) {
            slot = console_open_new_line(active_fg);
        }
        g_console_ring[slot].text[g_console_ring[slot].len++] = ch;
        g_console_ring[slot].text[g_console_ring[slot].len]   = '\0';
    }

    g_ui.dirty = true;
}

void ui_console_append_line(const char *text, uint32_t fg_color) {
    if (g_partial_line_open) {
        g_partial_line_open = false;
    }
    if (!text || text[0] == '\0') {
        console_open_new_line(fg_color);
        g_partial_line_open = false;
        g_ui.dirty          = true;
        return;
    }
    ui_console_append_raw(text, fg_color);
    g_partial_line_open = false;
    g_ui.dirty          = true;
}

void ui_notify(const char *msg) {
    if (!msg) {
        g_ui.toast_msg[0] = '\0';
        g_ui.toast_ttl    = 0;
    } else {
        kstrncpy(g_ui.toast_msg, msg, sizeof(g_ui.toast_msg) - 1);
        g_ui.toast_msg[sizeof(g_ui.toast_msg) - 1] = '\0';
        g_ui.toast_ttl = 12;
    }
    g_ui.dirty = true;
}

void ui_set_cursor(uint64_t vaddr) {
    g_ui.disasm_cursor = vaddr;
    g_ui.hex_cursor    = vaddr;
    g_ui.dirty         = true;
}

void ui_render_hud(const char *current_cmdline) {
    if (!g_fb.available) {
        g_ui.dirty = false;
        return;
    }

    fb_clear(COLOR_BG_DARK);

    render_top_telemetry_bar();
    const uint8_t pane1_mode = effective_left_pane_mode();
    if (pane1_mode == 1U) {
        render_ssa_pane();
    } else if (pane1_mode == 2U) {
        render_decompiler_pane();
    } else {
        render_disasm_pane();
    }
    render_cpu_pane();
    if (g_ui.right_mid_stack_view) {
        render_telescoping_stack_pane();
    } else if (g_ui.right_mid_bookmarks_view) {
        render_bookmarks_coverage_pane();
    } else {
        render_hex_entropy_pane();
    }
    render_console_pane(current_cmdline);
    render_bottom_keybar();

    fb_present();
    g_ui.dirty = false;
}

EXTERN_C_END
