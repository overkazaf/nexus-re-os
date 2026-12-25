#pragma once

#include "types.h"

EXTERN_C_BEGIN

// Special non-ASCII key codes returned by keyboard_poll_key()
#define KEY_NONE        0
#define KEY_UP          0x101
#define KEY_DOWN        0x102
#define KEY_LEFT        0x103
#define KEY_RIGHT       0x104
#define KEY_PGUP        0x105
#define KEY_PGDN        0x106
#define KEY_HOME        0x107
#define KEY_END         0x108
#define KEY_F1          0x111
#define KEY_F2          0x112
#define KEY_F3          0x113
#define KEY_F4          0x114
#define KEY_F5          0x115
#define KEY_F6          0x116
#define KEY_F7          0x117
#define KEY_F8          0x118
#define KEY_F9          0x119

// Serial Ports: COM1 (0x3F8) = ANSI Console, COM2 (0x2F8) = Binary Plugin Hot-Loader
#define SERIAL_COM1     0x3F8
#define SERIAL_COM2     0x2F8

void    serial_init(void);
void    serial_putc(uint16_t port, char c);
void    serial_puts(uint16_t port, const char *s);
bool    serial_has_data(uint16_t port);
uint8_t serial_getc_blocking(uint16_t port);
int     serial_poll_char(uint16_t port); // returns -1 if empty, else 0..255
bool    serial_read_exact_timeout(uint16_t port, void *buf, size_t len, uint32_t max_spins);

// PS/2 Keyboard Driver
void    keyboard_init(void);
int     keyboard_poll_key(void); // returns KEY_NONE if no key pressed

// Unified console input polling (merges PS/2 keyboard + COM1 serial + ANSI escape sequences)
int     input_poll_key(void);

// High-Res 32-bit Framebuffer Driver (Multiboot2 FB + Bochs BGA 1280x800x32 fallback/switch)
typedef struct {
    bool      available;
    uint32_t  width;
    uint32_t  height;
    uint32_t  pitch_pixels;
    uint32_t *hw_fb;
    uint32_t *backbuf;
} framebuffer_t;

extern framebuffer_t g_fb;

bool fb_init(uint32_t desired_w, uint32_t desired_h);
void fb_clear(uint32_t argb);
void fb_put_pixel(int x, int y, uint32_t argb);
void fb_fill_rect(int x, int y, int w, int h, uint32_t argb);
void fb_draw_rect(int x, int y, int w, int h, uint32_t argb);
void fb_draw_hline(int x, int y, int w, uint32_t argb);
void fb_draw_vline(int x, int y, int h, uint32_t argb);
void fb_draw_char(int x, int y, uint8_t ch, uint32_t fg, uint32_t bg);
void fb_draw_text(int x, int y, const char *str, uint32_t fg, uint32_t bg);
void fb_draw_text_clipped(int x, int y, int max_chars, const char *str, uint32_t fg, uint32_t bg);
void fb_present(void); // Blits backbuffer to hardware VBE/BGA framebuffer

// 8x16 Bitmap Font Table (256 glyphs x 16 rows)
extern const uint8_t g_font8x16[256][16];

EXTERN_C_END
