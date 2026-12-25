#include "drivers.h"
#include "arch_x86_64.h"

namespace {

bool g_shift_held = false;
bool g_caps_lock  = false;
bool g_ext_e0     = false;

// PS/2 Scancode Set 1 -> unshifted ASCII
const char kScancodeNormal[89] = {
    0,   27,  '1', '2', '3', '4', '5', '6', '7', '8', '9', '0', '-', '=', '\b',
    '\t','q', 'w', 'e', 'r', 't', 'y', 'u', 'i', 'o', 'p', '[', ']', '\n',
    0,   'a', 's', 'd', 'f', 'g', 'h', 'j', 'k', 'l', ';', '\'','`',
    0,   '\\','z', 'x', 'c', 'v', 'b', 'n', 'm', ',', '.', '/', 0,
    '*', 0,   ' ', 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // F1..F10 (0x3B..0x44)
    0, 0,
    '7', '8', '9', '-', '4', '5', '6', '+', '1', '2', '3', '0', '.',
    0, 0, 0, 0, 0
};

// PS/2 Scancode Set 1 -> shifted ASCII
const char kScancodeShifted[89] = {
    0,   27,  '!', '@', '#', '$', '%', '^', '&', '*', '(', ')', '_', '+', '\b',
    '\t','Q', 'W', 'E', 'R', 'T', 'Y', 'U', 'I', 'O', 'P', '{', '}', '\n',
    0,   'A', 'S', 'D', 'F', 'G', 'H', 'J', 'K', 'L', ':', '"', '~',
    0,   '|', 'Z', 'X', 'C', 'V', 'B', 'N', 'M', '<', '>', '?', 0,
    '*', 0,   ' ', 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0,
    '7', '8', '9', '-', '4', '5', '6', '+', '1', '2', '3', '0', '.',
    0, 0, 0, 0, 0
};

int serial_wait_short_char(uint16_t port, uint32_t spins) {
    for (uint32_t i = 0; i < spins; ++i) {
        if (serial_has_data(port)) {
            return (int)inb(port);
        }
        __asm__ volatile("pause");
    }
    return -1;
}

} // namespace

extern "C" void keyboard_init(void) {
    g_shift_held = false;
    g_caps_lock  = false;
    g_ext_e0     = false;

    // Drain any stale bytes waiting in the i8042 output buffer
    for (int i = 0; i < 64; ++i) {
        if ((inb(0x64) & 0x01U) == 0) {
            break;
        }
        (void)inb(0x60);
    }
}

extern "C" int keyboard_poll_key(void) {
    for (int guard = 0; guard < 16; ++guard) {
        const uint8_t status = inb(0x64);
        if ((status & 0x01U) == 0) {
            return KEY_NONE;
        }

        const uint8_t sc = inb(0x60);

        // Ignore AUX / PS/2 mouse data (status bit 5 = 0x20)
        if ((status & 0x20U) != 0) {
            continue;
        }

        if (sc == 0xE0U) {
            g_ext_e0 = true;
            continue;
        }
        if (sc == 0xE1U) {
            continue;
        }

        if (g_ext_e0) {
            g_ext_e0 = false;
            if ((sc & 0x80U) != 0) {
                continue;
            }
            switch (sc) {
                case 0x48: return KEY_UP;
                case 0x50: return KEY_DOWN;
                case 0x4B: return KEY_LEFT;
                case 0x4D: return KEY_RIGHT;
                case 0x49: return KEY_PGUP;
                case 0x51: return KEY_PGDN;
                case 0x47: return KEY_HOME;
                case 0x4F: return KEY_END;
                case 0x53: return '\b'; // Delete
                case 0x1C: return '\n'; // Keypad Enter
                case 0x35: return '/';  // Keypad Slash
                default:   continue;
            }
        }

        // Shift press / release
        if (sc == 0x2AU || sc == 0x36U) {
            g_shift_held = true;
            continue;
        }
        if (sc == 0xAAU || sc == 0xB6U) {
            g_shift_held = false;
            continue;
        }
        if (sc == 0x3AU) {
            g_caps_lock = !g_caps_lock;
            continue;
        }

        // Key release
        if ((sc & 0x80U) != 0) {
            continue;
        }

        // Function keys F1..F9 (0x3B..0x43)
        if (sc >= 0x3BU && sc <= 0x43U) {
            return KEY_F1 + (int)(sc - 0x3BU);
        }

        if (sc < sizeof(kScancodeNormal)) {
            char ch = g_shift_held ? kScancodeShifted[sc] : kScancodeNormal[sc];
            if (ch == 0) {
                continue;
            }
            if (g_caps_lock) {
                if (ch >= 'a' && ch <= 'z') {
                    ch = (char)(ch - ('a' - 'A'));
                } else if (ch >= 'A' && ch <= 'Z') {
                    ch = (char)(ch + ('a' - 'A'));
                }
            }
            return (int)(uint8_t)ch;
        }
    }

    return KEY_NONE;
}

extern "C" int input_poll_key(void) {
    const int ps2_key = keyboard_poll_key();
    if (ps2_key != KEY_NONE) {
        return ps2_key;
    }

    const int ch = serial_poll_char(SERIAL_COM1);
    if (ch < 0) {
        return KEY_NONE;
    }

    if (ch == '\r' || ch == '\n') {
        return '\n';
    }
    if (ch == 0x7F || ch == 0x08) {
        return '\b';
    }

    // Parse ANSI / VT100 escape sequences on COM1
    if (ch == 0x1B) {
        const int c1 = serial_wait_short_char(SERIAL_COM1, 25000U);
        if (c1 < 0) {
            return 27;
        }

        if (c1 == 'O') {
            const int c2 = serial_wait_short_char(SERIAL_COM1, 25000U);
            switch (c2) {
                case 'P': return KEY_F1;
                case 'Q': return KEY_F2;
                case 'R': return KEY_F3;
                case 'S': return KEY_F4;
                case 'H': return KEY_HOME;
                case 'F': return KEY_END;
                default:  return 27;
            }
        }

        if (c1 == '[') {
            const int c2 = serial_wait_short_char(SERIAL_COM1, 25000U);
            if (c2 < 0) {
                return 27;
            }
            switch (c2) {
                case 'A': return KEY_UP;
                case 'B': return KEY_DOWN;
                case 'C': return KEY_RIGHT;
                case 'D': return KEY_LEFT;
                case 'H': return KEY_HOME;
                case 'F': return KEY_END;
                default:  break;
            }

            if (c2 >= '0' && c2 <= '9') {
                int num = c2 - '0';
                for (int k = 0; k < 3; ++k) {
                    const int cx = serial_wait_short_char(SERIAL_COM1, 25000U);
                    if (cx < 0) {
                        break;
                    }
                    if (cx >= '0' && cx <= '9') {
                        num = num * 10 + (cx - '0');
                    } else if (cx == '~') {
                        switch (num) {
                            case 1:  return KEY_HOME;
                            case 3:  return '\b';
                            case 4:  return KEY_END;
                            case 5:  return KEY_PGUP;
                            case 6:  return KEY_PGDN;
                            case 7:  return KEY_HOME;
                            case 8:  return KEY_END;
                            case 11: return KEY_F1;
                            case 12: return KEY_F2;
                            case 13: return KEY_F3;
                            case 14: return KEY_F4;
                            case 15: return KEY_F5;
                            case 17: return KEY_F6;
                            case 18: return KEY_F7;
                            case 19: return KEY_F8;
                            case 20: return KEY_F9;
                            default: return KEY_NONE;
                        }
                    } else {
                        break;
                    }
                }
            }
            return KEY_NONE;
        }

        return 27;
    }

    return ch;
}
