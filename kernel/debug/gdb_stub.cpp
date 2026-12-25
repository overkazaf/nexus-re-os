#include "gdb_stub.h"
#include "sandbox.h"
#include "re_core.h"
#include "arch_x86_64.h"
#include "drivers.h"
#include "ui_shell.h"
#include "klibc.h"

// ============================================================================
// NEXUS-RE OS v2.0 // Ring-0 x86_64 GDB Remote Serial Protocol (RSP) Server
// Transport: SERIAL_COM2 (0x2F8) -> GNU GDB 15.x (`target remote ...`)
// ============================================================================

namespace {

constexpr size_t   kMaxRxPacketSize = 4352;
constexpr size_t   kMaxTxPacketSize = 8448;
constexpr size_t   kMaxMemChunk     = 4096;
constexpr uint32_t kAckWaitSpins    = 2500000U;
constexpr int      kMaxTxRetries    = 3;

constexpr const char kTargetXml[] =
    "<target version=\"1.0\"><architecture>i386:x86-64</architecture></target>";

constexpr const char kHexDigits[] = "0123456789abcdef";

// Static BSS buffers to keep Ring-0 kernel stack footprint minimal
char    g_rx_buf[kMaxRxPacketSize];
char    g_tx_buf[kMaxTxPacketSize];
uint8_t g_mem_buf[kMaxMemChunk];
int     g_unget_com2_byte = -1;

// ----------------------------------------------------------------------------
// Hex Encoding / Decoding Helpers (Strict Integer-Only, Little-Endian)
// ----------------------------------------------------------------------------

int hex_nibble(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + (c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + (c - 'A');
    }
    return -1;
}

bool parse_hex_byte(const char *p, uint8_t *out_val) {
    const int hi = hex_nibble(p[0]);
    const int lo = hex_nibble(p[1]);
    if (hi < 0 || lo < 0) {
        return false;
    }
    *out_val = (uint8_t)((hi << 4) | lo);
    return true;
}

bool parse_hex_u64(const char *str, const char **out_end, uint64_t *out_val) {
    if (!str || hex_nibble(str[0]) < 0) {
        return false;
    }
    uint64_t val = 0;
    const char *p = str;
    while (true) {
        const int nib = hex_nibble(*p);
        if (nib < 0) {
            break;
        }
        val = (val << 4) | (uint64_t)nib;
        ++p;
    }
    if (out_end) {
        *out_end = p;
    }
    *out_val = val;
    return true;
}

char *append_hex_bytes(char *dst, const uint8_t *src, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        const uint8_t b = src[i];
        *dst++ = kHexDigits[(b >> 4) & 0x0FU];
        *dst++ = kHexDigits[b & 0x0FU];
    }
    return dst;
}

char *append_le64_hex(char *dst, uint64_t val) {
    uint8_t bytes[8];
    for (int i = 0; i < 8; ++i) {
        bytes[i] = (uint8_t)((val >> (i * 8)) & 0xFFULL);
    }
    return append_hex_bytes(dst, bytes, 8);
}

char *append_le32_hex(char *dst, uint32_t val) {
    uint8_t bytes[4];
    for (int i = 0; i < 4; ++i) {
        bytes[i] = (uint8_t)((val >> (i * 8)) & 0xFFU);
    }
    return append_hex_bytes(dst, bytes, 4);
}

char *append_zero_bytes_hex(char *dst, size_t byte_count) {
    for (size_t i = 0; i < byte_count * 2; ++i) {
        *dst++ = '0';
    }
    return dst;
}

bool decode_le_hex_u64(const char *hex_str, size_t max_bytes, uint64_t *out_val) {
    if (!hex_str || !out_val) {
        return false;
    }
    const size_t slen = kstrlen(hex_str);
    if (slen < 2 || (slen & 1U) != 0) {
        return false;
    }
    size_t nbytes = slen / 2;
    if (nbytes > max_bytes) {
        nbytes = max_bytes;
    }
    uint64_t val = 0;
    for (size_t i = 0; i < nbytes; ++i) {
        uint8_t b = 0;
        if (!parse_hex_byte(hex_str + i * 2, &b)) {
            return false;
        }
        if (i < 8) {
            val |= ((uint64_t)b) << (i * 8);
        }
    }
    *out_val = val;
    return true;
}

// ----------------------------------------------------------------------------
// Console Abort Polling & COM2 Framing / Checksum Layer
// ----------------------------------------------------------------------------

bool check_local_console_abort() {
    const int kbd = keyboard_poll_key();
    if (kbd == 0x1B || kbd == 0x03) {
        return true;
    }

    const int com1 = serial_poll_char(SERIAL_COM1);
    if (com1 == 0x03) {
        return true;
    }
    if (com1 == 0x1B) {
        // Distinguish bare ESC key from multi-byte ANSI escape sequences on COM1
        for (uint32_t spin = 0; spin < 8000U; ++spin) {
            if (serial_has_data(SERIAL_COM1)) {
                (void)serial_poll_char(SERIAL_COM1);
                while (serial_poll_char(SERIAL_COM1) >= 0) {
                    // Drain remainder of ANSI sequence
                }
                return false;
            }
            __asm__ volatile("pause");
        }
        return true;
    }
    return false;
}

int poll_com2_char() {
    if (g_unget_com2_byte >= 0) {
        const int ch = g_unget_com2_byte;
        g_unget_com2_byte = -1;
        return ch;
    }
    return serial_poll_char(SERIAL_COM2);
}

// Waits for 1 byte on COM2 while checking COM1 / PS/2 keyboard for ESC/Ctrl-C.
// Returns -1 only if local operator aborted on console.
int read_com2_or_abort() {
    uint32_t poll_ticks = 0;
    while (true) {
        const int ch = poll_com2_char();
        if (ch >= 0) {
            return ch;
        }
        if ((++poll_ticks & 0x3FFU) == 0) {
            if (check_local_console_abort()) {
                return -1;
            }
        }
        __asm__ volatile("pause");
    }
}

void drain_com2_rx() {
    g_unget_com2_byte = -1;
    for (int i = 0; i < 4096; ++i) {
        if (serial_poll_char(SERIAL_COM2) < 0) {
            break;
        }
    }
}

void transmit_raw_frame(const char *payload) {
    serial_putc(SERIAL_COM2, '$');
    uint8_t csum = 0;
    for (size_t i = 0; payload[i] != '\0'; ++i) {
        const uint8_t b = (uint8_t)payload[i];
        if (b == '$' || b == '#' || b == '}' || b == '*') {
            const uint8_t esc = (uint8_t)(b ^ 0x20U);
            serial_putc(SERIAL_COM2, '}');
            serial_putc(SERIAL_COM2, (char)esc);
            csum = (uint8_t)(csum + (uint8_t)'}');
            csum = (uint8_t)(csum + esc);
        } else {
            serial_putc(SERIAL_COM2, (char)b);
            csum = (uint8_t)(csum + b);
        }
    }
    serial_putc(SERIAL_COM2, '#');
    serial_putc(SERIAL_COM2, kHexDigits[(csum >> 4) & 0x0FU]);
    serial_putc(SERIAL_COM2, kHexDigits[csum & 0x0FU]);
}

// Sends `$payload#XX` and waits for `+` ACK (unless QStartNoAckMode is enabled)
// with bounded retries and spin timeout so COM2 can never deadlock.
bool gdb_send_packet(const char *payload, bool no_ack_mode) {
    if (!payload) {
        payload = "";
    }

    for (int attempt = 0; attempt < kMaxTxRetries; ++attempt) {
        transmit_raw_frame(payload);

        if (no_ack_mode) {
            return true;
        }

        for (uint32_t spin = 0; spin < kAckWaitSpins; ++spin) {
            const int ch = poll_com2_char();
            if (ch == '+') {
                return true;
            }
            if (ch == '-') {
                break; // Retransmit frame
            }
            if (ch == '$') {
                // Client pipelined next packet without explicit '+'; push '$' back!
                g_unget_com2_byte = '$';
                return true;
            }
            if (ch == 0x03) {
                g_unget_com2_byte = 0x03;
                return true;
            }
            if ((spin & 0x7FFU) == 0 && check_local_console_abort()) {
                return false;
            }
            __asm__ volatile("pause");
        }
    }
    return true;
}

enum rx_status_t {
    RX_PACKET_OK     = 0,
    RX_CTRL_C        = 1,
    RX_LOCAL_ABORT   = 2
};

rx_status_t gdb_recv_packet(char *out_buf, size_t buf_cap, bool no_ack_mode) {
    while (true) {
        // 1. Scan for frame start '$' or remote Ctrl-C interrupt (0x03)
        int ch = read_com2_or_abort();
        if (ch < 0) {
            return RX_LOCAL_ABORT;
        }
        if (ch == 0x03) {
            return RX_CTRL_C;
        }
        if (ch != '$') {
            continue;
        }

        // 2. Collect frame payload up to '#', computing raw wire modulo-256 checksum
        //    and unescaping '}' (0x7D) -> (next_byte ^ 0x20).
        size_t  len       = 0;
        uint8_t calc_csum = 0;
        bool    escaped   = false;
        bool    overflow  = false;

        while (true) {
            ch = read_com2_or_abort();
            if (ch < 0) {
                return RX_LOCAL_ABORT;
            }

            const uint8_t b = (uint8_t)ch;
            if (!escaped && b == '#') {
                break;
            }
            if (!escaped && b == '$') {
                // Resynchronize on unexpected start-of-packet marker
                len       = 0;
                calc_csum = 0;
                escaped   = false;
                overflow  = false;
                continue;
            }

            calc_csum = (uint8_t)(calc_csum + b);

            if (!escaped && b == 0x7DU) {
                escaped = true;
                continue;
            }

            const uint8_t decoded = escaped ? (uint8_t)(b ^ 0x20U) : b;
            escaped = false;

            if (len + 1 < buf_cap) {
                out_buf[len++] = (char)decoded;
            } else {
                overflow = true;
            }
        }

        // 3. Read 2-digit hex checksum
        const int c1 = read_com2_or_abort();
        if (c1 < 0) {
            return RX_LOCAL_ABORT;
        }
        const int c2 = read_com2_or_abort();
        if (c2 < 0) {
            return RX_LOCAL_ABORT;
        }

        const char csum_chars[2] = {(char)c1, (char)c2};
        uint8_t rx_csum = 0;
        const bool valid_csum = !overflow &&
                                parse_hex_byte(csum_chars, &rx_csum) &&
                                (rx_csum == calc_csum);

        if (valid_csum) {
            out_buf[len] = '\0';
            if (!no_ack_mode) {
                serial_putc(SERIAL_COM2, '+');
            }
            return RX_PACKET_OK;
        }

        if (!no_ack_mode) {
            serial_putc(SERIAL_COM2, '-');
        }
    }
}

// ----------------------------------------------------------------------------
// x86_64 Register Marshalling (`i386:x86-64` Target ABI)
// ----------------------------------------------------------------------------
// 0..15 : rax, rbx, rcx, rdx, rsi, rdi, rbp, rsp, r8..r15 (64-bit LE each)
// 16    : rip    (64-bit LE)
// 17    : eflags (32-bit LE)
// 18..23: cs, ss, ds, es, fs, gs (32-bit LE each)

uint64_t read_gpr64_by_gdb_idx(uint64_t idx) {
    switch (idx) {
        case 0:  return g_sandbox.regs.rax;
        case 1:  return g_sandbox.regs.rbx;
        case 2:  return g_sandbox.regs.rcx;
        case 3:  return g_sandbox.regs.rdx;
        case 4:  return g_sandbox.regs.rsi;
        case 5:  return g_sandbox.regs.rdi;
        case 6:  return g_sandbox.regs.rbp;
        case 7:  return g_sandbox.regs.rsp;
        case 8:  return g_sandbox.regs.r8;
        case 9:  return g_sandbox.regs.r9;
        case 10: return g_sandbox.regs.r10;
        case 11: return g_sandbox.regs.r11;
        case 12: return g_sandbox.regs.r12;
        case 13: return g_sandbox.regs.r13;
        case 14: return g_sandbox.regs.r14;
        case 15: return g_sandbox.regs.r15;
        case 16: return g_sandbox.regs.rip;
        default: return 0ULL;
    }
}

void write_gpr64_by_gdb_idx(uint64_t idx, uint64_t val) {
    switch (idx) {
        case 0:  g_sandbox.regs.rax = val; break;
        case 1:  g_sandbox.regs.rbx = val; break;
        case 2:  g_sandbox.regs.rcx = val; break;
        case 3:  g_sandbox.regs.rdx = val; break;
        case 4:  g_sandbox.regs.rsi = val; break;
        case 5:  g_sandbox.regs.rdi = val; break;
        case 6:  g_sandbox.regs.rbp = val; break;
        case 7:  g_sandbox.regs.rsp = val; break;
        case 8:  g_sandbox.regs.r8  = val; break;
        case 9:  g_sandbox.regs.r9  = val; break;
        case 10: g_sandbox.regs.r10 = val; break;
        case 11: g_sandbox.regs.r11 = val; break;
        case 12: g_sandbox.regs.r12 = val; break;
        case 13: g_sandbox.regs.r13 = val; break;
        case 14: g_sandbox.regs.r14 = val; break;
        case 15: g_sandbox.regs.r15 = val; break;
        case 16: g_sandbox.regs.rip = val; break;
        default: break;
    }
}

uint32_t seg_or_flags32_by_gdb_idx(uint64_t idx) {
    const uint32_t cs_val = (g_sandbox.regs.cs != 0) ? (uint32_t)g_sandbox.regs.cs : GDT_KERNEL_CS;
    const uint32_t ss_val = (g_sandbox.regs.ss != 0) ? (uint32_t)g_sandbox.regs.ss : GDT_KERNEL_DS;
    switch (idx) {
        case 17: return (uint32_t)g_sandbox.regs.rflags;
        case 18: return cs_val;
        case 19: return ss_val;
        case 20: return ss_val; // ds
        case 21: return ss_val; // es
        case 22: return 0U;     // fs
        case 23: return 0U;     // gs
        default: return 0U;
    }
}

void handle_read_all_regs(char *tx) {
    char *p = tx;
    for (uint64_t i = 0; i <= 16; ++i) {
        p = append_le64_hex(p, read_gpr64_by_gdb_idx(i));
    }
    for (uint64_t i = 17; i <= 23; ++i) {
        p = append_le32_hex(p, seg_or_flags32_by_gdb_idx(i));
    }
    *p = '\0';
}

bool handle_write_all_regs(const char *hex_data) {
    const size_t slen = kstrlen(hex_data);
    g_sandbox.prev_regs = g_sandbox.regs;

    size_t pos = 0;
    for (uint64_t i = 0; i <= 16; ++i) {
        if (pos + 16 > slen) {
            break;
        }
        uint64_t val = 0;
        for (int b_idx = 0; b_idx < 8; ++b_idx) {
            uint8_t byte_val = 0;
            if (!parse_hex_byte(hex_data + pos + b_idx * 2, &byte_val)) {
                return false;
            }
            val |= ((uint64_t)byte_val) << (b_idx * 8);
        }
        write_gpr64_by_gdb_idx(i, val);
        pos += 16;
    }

    for (uint64_t i = 17; i <= 19; ++i) {
        if (pos + 8 > slen) {
            break;
        }
        uint32_t val32 = 0;
        for (int b_idx = 0; b_idx < 4; ++b_idx) {
            uint8_t byte_val = 0;
            if (!parse_hex_byte(hex_data + pos + b_idx * 2, &byte_val)) {
                return false;
            }
            val32 |= ((uint32_t)byte_val) << (b_idx * 8);
        }
        if (i == 17) {
            g_sandbox.regs.rflags = (uint64_t)val32 | 0x002ULL;
        } else if (i == 18 && val32 != 0) {
            g_sandbox.regs.cs = (uint64_t)val32;
        } else if (i == 19 && val32 != 0) {
            g_sandbox.regs.ss = (uint64_t)val32;
        }
        pos += 8;
    }

    ui_set_cursor(g_sandbox.regs.rip);
    ui_render_hud("[GDB REMOTE CONTROL]");
    return true;
}

void handle_read_one_reg(const char *pkt, char *tx) {
    const char *end = nullptr;
    uint64_t reg_idx = 0;
    if (!parse_hex_u64(pkt + 1, &end, &reg_idx) || *end != '\0') {
        kstrcpy(tx, "E22");
        return;
    }

    char *p = tx;
    if (reg_idx <= 16) {
        p = append_le64_hex(p, read_gpr64_by_gdb_idx(reg_idx));
    } else if (reg_idx <= 23) {
        p = append_le32_hex(p, seg_or_flags32_by_gdb_idx(reg_idx));
    } else if (reg_idx >= 24 && reg_idx <= 31) {
        // x87 st0..st7: 80-bit (10 bytes)
        p = append_zero_bytes_hex(p, 10);
    } else if (reg_idx >= 32 && reg_idx <= 39) {
        // x87 control/status regs (fctrl..fop): 32-bit (4 bytes)
        p = append_zero_bytes_hex(p, 4);
    } else if (reg_idx >= 40 && reg_idx <= 55) {
        // SSE xmm0..xmm15: 128-bit (16 bytes)
        p = append_zero_bytes_hex(p, 16);
    } else if (reg_idx == 56) {
        // mxcsr: 32-bit (4 bytes)
        p = append_zero_bytes_hex(p, 4);
    } else {
        // orig_rax (57), fs_base (58), gs_base (59), etc.: 64-bit (8 bytes)
        p = append_zero_bytes_hex(p, 8);
    }
    *p = '\0';
}

bool handle_write_one_reg(const char *pkt) {
    const char *end = nullptr;
    uint64_t reg_idx = 0;
    if (!parse_hex_u64(pkt + 1, &end, &reg_idx) || *end != '=') {
        return false;
    }
    const char *val_hex = end + 1;

    g_sandbox.prev_regs = g_sandbox.regs;
    if (reg_idx <= 16) {
        uint64_t val64 = 0;
        if (!decode_le_hex_u64(val_hex, 8, &val64)) {
            return false;
        }
        write_gpr64_by_gdb_idx(reg_idx, val64);
        if (reg_idx == 16) {
            ui_set_cursor(g_sandbox.regs.rip);
        }
    } else if (reg_idx == 17) {
        uint64_t val32 = 0;
        if (!decode_le_hex_u64(val_hex, 4, &val32)) {
            return false;
        }
        g_sandbox.regs.rflags = (val32 & 0xFFFFFFFFULL) | 0x002ULL;
    } else if (reg_idx == 18) {
        uint64_t val32 = 0;
        if (!decode_le_hex_u64(val_hex, 4, &val32)) {
            return false;
        }
        if (val32 != 0) {
            g_sandbox.regs.cs = val32 & 0xFFFFULL;
        }
    } else if (reg_idx == 19) {
        uint64_t val32 = 0;
        if (!decode_le_hex_u64(val_hex, 4, &val32)) {
            return false;
        }
        if (val32 != 0) {
            g_sandbox.regs.ss = val32 & 0xFFFFULL;
        }
    } else {
        // Validate hex format for higher architectural / pseudo registers
        uint64_t dummy = 0;
        if (!decode_le_hex_u64(val_hex, 64, &dummy)) {
            return false;
        }
    }

    ui_render_hud("[GDB REMOTE CONTROL]");
    return true;
}

// ----------------------------------------------------------------------------
// Target Virtual Memory Access (ELF Image + Live Sandbox Stack/Heap Arena)
// ----------------------------------------------------------------------------

bool is_in_sandbox_arena(uint64_t vaddr) {
    return vaddr >= NEXUS_SANDBOX_BASE &&
           vaddr < (NEXUS_SANDBOX_BASE + NEXUS_SANDBOX_SIZE);
}

bool gdb_read_byte(uint64_t vaddr, uint8_t *out_byte) {
    if (g_target.loaded && re_read_vmem(vaddr, out_byte, 1)) {
        return true;
    }
    if (is_in_sandbox_arena(vaddr)) {
        uint8_t b = *(const volatile uint8_t *)(uintptr_t)vaddr;
        if (b == 0xCCU) {
            const sw_bp_t *bp = sandbox_find_sw_bp(vaddr);
            if (bp && bp->active) {
                b = bp->saved_byte;
            }
        }
        *out_byte = b;
        return true;
    }
    return false;
}

void handle_read_memory(const char *pkt, char *tx) {
    const char *p = nullptr;
    uint64_t addr = 0;
    uint64_t len  = 0;
    if (!parse_hex_u64(pkt + 1, &p, &addr) || *p != ',' ||
        !parse_hex_u64(p + 1, &p, &len) || *p != '\0') {
        kstrcpy(tx, "E22");
        return;
    }

    if (len == 0) {
        tx[0] = '\0';
        return;
    }
    if (len > kMaxMemChunk) {
        len = kMaxMemChunk;
    }

    size_t got = 0;
    for (size_t i = 0; i < (size_t)len; ++i) {
        uint8_t b = 0;
        if (!gdb_read_byte(addr + i, &b)) {
            break;
        }
        g_mem_buf[got++] = b;
    }

    if (got == 0) {
        kstrcpy(tx, "E14");
        return;
    }

    char *out = append_hex_bytes(tx, g_mem_buf, got);
    *out = '\0';
}

void handle_write_memory(const char *pkt, char *tx) {
    const char *p = nullptr;
    uint64_t addr = 0;
    uint64_t len  = 0;
    if (!parse_hex_u64(pkt + 1, &p, &addr) || *p != ',' ||
        !parse_hex_u64(p + 1, &p, &len) || *p != ':') {
        kstrcpy(tx, "E22");
        return;
    }

    const char *hex_data = p + 1;
    if (len == 0) {
        kstrcpy(tx, "OK");
        return;
    }
    if (len > kMaxMemChunk || (addr + len) < addr) {
        kstrcpy(tx, "E14");
        return;
    }

    for (size_t i = 0; i < (size_t)len; ++i) {
        if (!parse_hex_byte(hex_data + i * 2, &g_mem_buf[i])) {
            kstrcpy(tx, "E22");
            return;
        }
    }

    // Prefer re_write_vmem so ELF image edits record Neon Magenta HUD patches!
    if (g_target.loaded && re_write_vmem(addr, g_mem_buf, (size_t)len)) {
        ui_render_hud("[GDB REMOTE CONTROL]");
        kstrcpy(tx, "OK");
        return;
    }

    // Fallback: direct sandbox RAM write (e.g., live stack/heap edits)
    if (addr >= NEXUS_SANDBOX_BASE &&
        (addr + len) <= (NEXUS_SANDBOX_BASE + NEXUS_SANDBOX_SIZE)) {
        for (size_t i = 0; i < (size_t)len; ++i) {
            const uint64_t cur = addr + i;
            if (g_target.loaded && re_write_vmem(cur, &g_mem_buf[i], 1)) {
                continue;
            }
            const sw_bp_t *bp = sandbox_find_sw_bp(cur);
            if (bp && bp->active) {
                sandbox_clear_sw_bp(cur);
                *(volatile uint8_t *)(uintptr_t)cur = g_mem_buf[i];
                sandbox_set_sw_bp(cur);
            } else {
                *(volatile uint8_t *)(uintptr_t)cur = g_mem_buf[i];
            }
        }
        ui_render_hud("[GDB REMOTE CONTROL]");
        kstrcpy(tx, "OK");
        return;
    }

    kstrcpy(tx, "E14");
}

// ----------------------------------------------------------------------------
// Software Breakpoints (INT3) & Hardware Breakpoints/Watchpoints (DR0-DR3)
// ----------------------------------------------------------------------------

bool map_watch_len(uint64_t byte_len, hw_bp_len_t *out_len) {
    switch (byte_len) {
        case 1: *out_len = HW_BP_LEN_1; return true;
        case 2: *out_len = HW_BP_LEN_2; return true;
        case 4: *out_len = HW_BP_LEN_4; return true;
        case 8: *out_len = HW_BP_LEN_8; return true;
        default: return false;
    }
}

void handle_breakpoint_packet(const char *pkt, char *tx) {
    const bool is_insert = (pkt[0] == 'Z');
    const char type_ch   = pkt[1];
    if (type_ch < '0' || type_ch > '4' || pkt[2] != ',') {
        tx[0] = '\0'; // Unsupported Z/z type -> empty reply per RSP spec
        return;
    }

    const char *p    = nullptr;
    uint64_t    addr = 0;
    uint64_t    kind = 0;
    if (!parse_hex_u64(pkt + 3, &p, &addr) || *p != ',' ||
        !parse_hex_u64(p + 1, &p, &kind) || (*p != '\0' && *p != ';')) {
        kstrcpy(tx, "E22");
        return;
    }

    // Z0 / z0: Software Breakpoint (0xCC)
    if (type_ch == '0') {
        if (is_insert) {
            if (!sandbox_set_sw_bp(addr)) {
                kstrcpy(tx, "E0E");
                return;
            }
        } else {
            (void)sandbox_clear_sw_bp(addr);
        }
        ui_render_hud("[GDB REMOTE CONTROL]");
        kstrcpy(tx, "OK");
        return;
    }

    // Z1..Z4 / z1..z4: Hardware Debug Registers DR0..DR3
    hw_bp_type_t hw_type = HW_BP_EXEC;
    hw_bp_len_t  hw_len  = HW_BP_LEN_1;

    if (type_ch == '1') {
        hw_type = HW_BP_EXEC;
        hw_len  = HW_BP_LEN_1;
    } else if (type_ch == '2') {
        hw_type = HW_BP_WRITE;
        if (!map_watch_len(kind, &hw_len)) {
            kstrcpy(tx, "E22");
            return;
        }
    } else {
        // Z3 (read watchpoint) & Z4 (access watchpoint) -> x86 DR7 11b READWRITE
        hw_type = HW_BP_READWRITE;
        if (!map_watch_len(kind, &hw_len)) {
            kstrcpy(tx, "E22");
            return;
        }
    }

    const uint64_t dr7 = hw_debug_read_dr7();
    const uint64_t expected_nibble =
        (((uint64_t)hw_len & 0x3ULL) << 2) | ((uint64_t)hw_type & 0x3ULL);

    if (is_insert) {
        // Idempotent check: already present in DR0..DR3?
        for (int slot = 0; slot < 4; ++slot) {
            if (hw_debug_is_enabled(slot) && hw_debug_get_addr(slot) == addr) {
                const uint64_t cur_nib = (dr7 >> (16 + slot * 4)) & 0xFULL;
                if (cur_nib == expected_nibble) {
                    kstrcpy(tx, "OK");
                    return;
                }
            }
        }
        // Allocate first free hardware slot 0..3
        for (int slot = 0; slot < 4; ++slot) {
            if (!hw_debug_is_enabled(slot)) {
                if (hw_debug_set_slot(slot, addr, hw_type, hw_len)) {
                    ui_render_hud("[GDB REMOTE CONTROL]");
                    kstrcpy(tx, "OK");
                    return;
                }
            }
        }
        kstrcpy(tx, "E0E");
        return;
    } else {
        bool cleared = false;
        for (int slot = 0; slot < 4; ++slot) {
            if (hw_debug_is_enabled(slot) && hw_debug_get_addr(slot) == addr) {
                const uint64_t cur_type = (dr7 >> (16 + slot * 4)) & 0x3ULL;
                if (cur_type == (uint64_t)hw_type) {
                    hw_debug_clear_slot(slot);
                    cleared = true;
                }
            }
        }
        if (!cleared) {
            for (int slot = 0; slot < 4; ++slot) {
                if (hw_debug_is_enabled(slot) && hw_debug_get_addr(slot) == addr) {
                    hw_debug_clear_slot(slot);
                }
            }
        }
        ui_render_hud("[GDB REMOTE CONTROL]");
        kstrcpy(tx, "OK");
        return;
    }
}

// ----------------------------------------------------------------------------
// Target Stop-Reply & Execution Control (`?`, `s`, `c`, `vCont`, `qXfer`)
// ----------------------------------------------------------------------------

void format_stop_reply(char *tx, bool allow_exited) {
    if (allow_exited && g_sandbox.state == SANDBOX_EXITED) {
        const uint8_t code = (uint8_t)(g_sandbox.exit_code & 0xFF);
        tx[0] = 'W';
        tx[1] = kHexDigits[(code >> 4) & 0x0FU];
        tx[2] = kHexDigits[code & 0x0FU];
        tx[3] = '\0';
        return;
    }
    if (g_sandbox.state == SANDBOX_FAULTED) {
        kstrcpy(tx, "S0B");
        return;
    }
    kstrcpy(tx, "S05");
}

void execute_gdb_step(char *tx) {
    if (g_sandbox.state != SANDBOX_EXITED && g_sandbox.state != SANDBOX_FAULTED) {
        (void)sandbox_step_single();
    }
    ui_set_cursor(g_sandbox.regs.rip);
    ui_render_hud("[GDB REMOTE CONTROL]");
    format_stop_reply(tx, true);
}

void execute_gdb_continue(char *tx) {
    if (g_sandbox.state != SANDBOX_EXITED && g_sandbox.state != SANDBOX_FAULTED) {
        (void)sandbox_continue(200000U);
    }
    ui_set_cursor(g_sandbox.regs.rip);
    ui_render_hud("[GDB REMOTE CONTROL]");
    format_stop_reply(tx, true);
}

bool thread_spec_matches_target(const char *tid_str, size_t len) {
    if (len == 0) {
        return true;
    }
    // Single-process / single-thread target (TID 1); match "1", "-1", "0", "p1.1", "p1.-1", "p-1.-1"
    if (len == 1 && (tid_str[0] == '1' || tid_str[0] == '0')) {
        return true;
    }
    if (len == 2 && tid_str[0] == '-' && tid_str[1] == '1') {
        return true;
    }
    if (tid_str[0] == 'p') {
        return true;
    }
    return false;
}

void handle_vcont(const char *pkt, char *tx) {
    // Parse `vCont[;action[:tid]]...` picking the first action matching our thread 1
    const char *p = pkt + 5; // right after "vCont"
    while (*p == ';') {
        ++p;
        const char *act_start = p;
        const char *colon     = nullptr;
        while (*p != '\0' && *p != ';') {
            if (*p == ':' && !colon) {
                colon = p;
            }
            ++p;
        }
        const char *act_end = p;
        if (act_start == act_end) {
            continue;
        }

        bool applies = true;
        if (colon != nullptr) {
            applies = thread_spec_matches_target(colon + 1, (size_t)(act_end - (colon + 1)));
        }
        if (!applies) {
            continue;
        }

        const char action = act_start[0];
        if (action == 's' || action == 'S') {
            execute_gdb_step(tx);
            return;
        }
        if (action == 'c' || action == 'C') {
            execute_gdb_continue(tx);
            return;
        }
    }

    tx[0] = '\0';
}

void handle_qxfer_target_xml(const char *args, char *tx) {
    const char *p      = nullptr;
    uint64_t    offset = 0;
    uint64_t    length = 0;
    if (!parse_hex_u64(args, &p, &offset) || *p != ',' ||
        !parse_hex_u64(p + 1, &p, &length)) {
        kstrcpy(tx, "E22");
        return;
    }

    const size_t xml_len = sizeof(kTargetXml) - 1;
    if (offset >= xml_len) {
        tx[0] = 'l';
        tx[1] = '\0';
        return;
    }

    size_t avail = xml_len - (size_t)offset;
    size_t chunk = ((size_t)length < avail) ? (size_t)length : avail;
    if (chunk + 2 > kMaxTxPacketSize) {
        chunk = kMaxTxPacketSize - 2;
    }

    tx[0] = ((size_t)offset + chunk >= xml_len) ? 'l' : 'm';
    kmemcpy(tx + 1, kTargetXml + (size_t)offset, chunk);
    tx[1 + chunk] = '\0';
}

} // namespace

// ============================================================================
// Public Entry Point: Ring-0 GDB RSP Server over SERIAL_COM2 (0x2F8)
// ============================================================================

extern "C" void gdb_stub_enter_com2(void) {
    // Ensure loaded target has a valid runnable initial RIP (e.g. 0x04001000)
    if (g_target.loaded &&
        (g_sandbox.state == SANDBOX_EXITED ||
         (g_sandbox.state == SANDBOX_IDLE && g_sandbox.regs.rip == 0) ||
         g_sandbox.regs.rip == 0)) {
        sandbox_reset_target("");
        ui_set_cursor(g_sandbox.regs.rip);
    }

    drain_com2_rx();

    kprintf_color(COLOR_NEON_CYAN, "\x1b[96m",
                  "[GDB-RSP] Waiting for GNU GDB connection on COM2 (0x2F8)... (Press ESC on console to abort)\n");
    ui_notify("GDB Stub listening on COM2");
    ui_render_hud("");

    bool no_ack_mode      = false;
    bool client_connected = false;

    while (true) {
        const rx_status_t st = gdb_recv_packet(g_rx_buf, sizeof(g_rx_buf), no_ack_mode);
        if (st == RX_LOCAL_ABORT) {
            kprintf_color(COLOR_NEON_AMBER, "\x1b[93m",
                          "[GDB-RSP] Aborted by local console operator. Returning to NEXUS-RE shell.\n");
            ui_notify("GDB Stub aborted");
            ui_render_hud("");
            return;
        }

        if (st == RX_CTRL_C) {
            ui_set_cursor(g_sandbox.regs.rip);
            ui_render_hud("[GDB REMOTE CONTROL]");
            if (!gdb_send_packet("S02", no_ack_mode)) {
                ui_notify("GDB Stub aborted");
                ui_render_hud("");
                return;
            }
            continue;
        }

        if (!client_connected) {
            client_connected = true;
            kprintf_color(COLOR_NEON_GREEN, "\x1b[92m",
                          "[GDB-RSP] Remote GNU GDB client connected on COM2.\n");
            ui_notify("GDB Client Connected");
            ui_render_hud("[GDB REMOTE CONTROL]");
        }

        const char *pkt = g_rx_buf;
        g_tx_buf[0]     = '\0';

        // --------------------------------------------------------------------
        // Dispatch Standard x86_64 GNU GDB RSP Commands
        // --------------------------------------------------------------------
        if (kstrncmp(pkt, "qSupported", 10) == 0 &&
            (pkt[10] == '\0' || pkt[10] == ':')) {
            if (no_ack_mode) {
                serial_putc(SERIAL_COM2, '+');
                no_ack_mode = false;
            }
            if (g_target.loaded &&
                (g_sandbox.state == SANDBOX_EXITED || g_sandbox.regs.rip == 0)) {
                sandbox_reset_target("");
                ui_set_cursor(g_sandbox.regs.rip);
            }
            kstrcpy(g_tx_buf,
                    "PacketSize=1000;QStartNoAckMode+;qXfer:features:read+;swbreak+;hwbreak+");
        } else if (kstrcmp(pkt, "QStartNoAckMode") == 0) {
            no_ack_mode = true;
            if (!gdb_send_packet("OK", true)) {
                ui_notify("GDB Stub aborted");
                ui_render_hud("");
                return;
            }
            continue;
        } else if (kstrncmp(pkt, "qXfer:features:read:target.xml:", 31) == 0) {
            handle_qxfer_target_xml(pkt + 31, g_tx_buf);
        } else if (kstrcmp(pkt, "?") == 0) {
            format_stop_reply(g_tx_buf, false);
        } else if (pkt[0] == 'H' && (pkt[1] == 'g' || pkt[1] == 'c')) {
            kstrcpy(g_tx_buf, "OK");
        } else if (pkt[0] == 'T' && pkt[1] != '\0') {
            kstrcpy(g_tx_buf, "OK");
        } else if (kstrcmp(pkt, "qC") == 0) {
            kstrcpy(g_tx_buf, "QC1");
        } else if (kstrcmp(pkt, "qfThreadInfo") == 0) {
            kstrcpy(g_tx_buf, "m1");
        } else if (kstrcmp(pkt, "qsThreadInfo") == 0) {
            kstrcpy(g_tx_buf, "l");
        } else if (kstrcmp(pkt, "qAttached") == 0 ||
                   kstrncmp(pkt, "qAttached:", 10) == 0) {
            kstrcpy(g_tx_buf, "1");
        } else if (kstrcmp(pkt, "vCont?") == 0) {
            kstrcpy(g_tx_buf, "vCont;c;C;s;S");
        } else if (kstrncmp(pkt, "vCont;", 6) == 0) {
            handle_vcont(pkt, g_tx_buf);
        } else if (kstrcmp(pkt, "g") == 0) {
            handle_read_all_regs(g_tx_buf);
        } else if (pkt[0] == 'G') {
            kstrcpy(g_tx_buf, handle_write_all_regs(pkt + 1) ? "OK" : "E22");
        } else if (pkt[0] == 'p' && pkt[1] != '\0') {
            handle_read_one_reg(pkt, g_tx_buf);
        } else if (pkt[0] == 'P' && pkt[1] != '\0') {
            kstrcpy(g_tx_buf, handle_write_one_reg(pkt) ? "OK" : "E22");
        } else if (pkt[0] == 'm' && pkt[1] != '\0') {
            handle_read_memory(pkt, g_tx_buf);
        } else if (pkt[0] == 'M' && pkt[1] != '\0') {
            handle_write_memory(pkt, g_tx_buf);
        } else if ((pkt[0] == 'Z' || pkt[0] == 'z') && pkt[1] != '\0') {
            handle_breakpoint_packet(pkt, g_tx_buf);
        } else if (pkt[0] == 's' && (pkt[1] == '\0' || kisxdigit(pkt[1]))) {
            if (pkt[1] != '\0') {
                uint64_t new_rip = 0;
                const char *end  = nullptr;
                if (parse_hex_u64(pkt + 1, &end, &new_rip) && *end == '\0') {
                    g_sandbox.regs.rip = new_rip;
                }
            }
            execute_gdb_step(g_tx_buf);
        } else if (pkt[0] == 'S' && kisxdigit(pkt[1])) {
            const char *semi = kstrchr(pkt + 1, ';');
            if (semi != nullptr) {
                uint64_t new_rip = 0;
                const char *end  = nullptr;
                if (parse_hex_u64(semi + 1, &end, &new_rip) && *end == '\0') {
                    g_sandbox.regs.rip = new_rip;
                }
            }
            execute_gdb_step(g_tx_buf);
        } else if (pkt[0] == 'c' && (pkt[1] == '\0' || kisxdigit(pkt[1]))) {
            if (pkt[1] != '\0') {
                uint64_t new_rip = 0;
                const char *end  = nullptr;
                if (parse_hex_u64(pkt + 1, &end, &new_rip) && *end == '\0') {
                    g_sandbox.regs.rip = new_rip;
                }
            }
            execute_gdb_continue(g_tx_buf);
        } else if (pkt[0] == 'C' && kisxdigit(pkt[1])) {
            const char *semi = kstrchr(pkt + 1, ';');
            if (semi != nullptr) {
                uint64_t new_rip = 0;
                const char *end  = nullptr;
                if (parse_hex_u64(semi + 1, &end, &new_rip) && *end == '\0') {
                    g_sandbox.regs.rip = new_rip;
                }
            }
            execute_gdb_continue(g_tx_buf);
        } else if (pkt[0] == 'D' && (pkt[1] == '\0' || pkt[1] == ';')) {
            (void)gdb_send_packet("OK", no_ack_mode);
            kprintf_color(COLOR_NEON_CYAN, "\x1b[96m",
                          "[GDB-RSP] Remote GDB client detached. Returning to local NEXUS-RE shell.\n");
            ui_notify("GDB Detached");
            ui_render_hud("");
            return;
        } else if (kstrcmp(pkt, "k") == 0 || kstrncmp(pkt, "vKill;", 6) == 0) {
            if (pkt[0] == 'v') {
                (void)gdb_send_packet("OK", no_ack_mode);
            }
            if (g_target.loaded) {
                sandbox_reset_target("");
                ui_set_cursor(g_sandbox.regs.rip);
            }
            kprintf_color(COLOR_NEON_CYAN, "\x1b[96m",
                          "[GDB-RSP] Remote GDB client detached. Returning to local NEXUS-RE shell.\n");
            ui_notify("GDB Detached");
            ui_render_hud("");
            return;
        } else {
            // Unknown / unsupported RSP packet -> empty reply "$#00" per GDB spec
            g_tx_buf[0] = '\0';
        }

        if (!gdb_send_packet(g_tx_buf, no_ack_mode)) {
            kprintf_color(COLOR_NEON_AMBER, "\x1b[93m",
                          "[GDB-RSP] Aborted by local console operator. Returning to NEXUS-RE shell.\n");
            ui_notify("GDB Stub aborted");
            ui_render_hud("");
            return;
        }
    }
}
