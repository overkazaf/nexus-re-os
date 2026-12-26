#pragma once

#include "types.h"

EXTERN_C_BEGIN

typedef enum {
    UI_PANE_DISASM  = 0,
    UI_PANE_REGS    = 1,
    UI_PANE_HEX     = 2,
    UI_PANE_CONSOLE = 3
} ui_pane_t;

typedef struct {
    uint64_t  disasm_cursor;
    uint64_t  hex_cursor;
    ui_pane_t active_pane;
    bool      left_pane_decompiler;     // Legacy flag kept synced when left_pane_mode == 2
    uint8_t   left_pane_mode;           // 0 = Disasm, 1 = NXIR SSA Microcode, 2 = Hex-Lift Pseudo-C (F6)
    bool      right_mid_stack_view;     // Pane 3 mode 1: Telescoping Stack/BT (F4 cycle)
    bool      right_mid_bookmarks_view; // Pane 3 mode 2: Bookmarks & Coverage Frontier (F4 cycle)
    bool      show_cov_gutter;          // Show Lighthouse execution hit-count gutter in Pane 1 (F3)
    char      toast_msg[96];
    uint32_t  toast_ttl;
    bool      dirty;
} ui_state_t;

extern ui_state_t g_ui;

void ui_init(void);
void ui_console_append_line(const char *text, uint32_t fg_color);
void ui_console_append_raw(const char *text, uint32_t fg_color);
void ui_notify(const char *msg);
void ui_set_cursor(uint64_t vaddr);
void ui_render_hud(const char *current_cmdline);

// Interactive Shell
void shell_init(void);
int  shell_execute_line(const char *cmdline);
void shell_run_loop(void) NORETURN;

EXTERN_C_END
