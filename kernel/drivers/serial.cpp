#include "drivers.h"
#include "arch_x86_64.h"

namespace {

void init_uart_port(uint16_t port) {
    outb(port + 1, 0x00); // Disable UART interrupts
    outb(port + 3, 0x80); // Enable DLAB (set baud rate divisor)
    outb(port + 0, 0x01); // Divisor = 1 -> 115200 baud (lo)
    outb(port + 1, 0x00); // Divisor (hi)
    outb(port + 3, 0x03); // 8 bits, no parity, 1 stop bit (8N1)
    outb(port + 2, 0xC7); // Enable FIFO, clear RX/TX FIFOs, 14-byte trigger
    outb(port + 4, 0x0B); // DTR + RTS + OUT2
}

} // namespace

extern "C" void serial_init(void) {
    init_uart_port(SERIAL_COM1);
    init_uart_port(SERIAL_COM2);
}

extern "C" void serial_putc(uint16_t port, char c) {
    for (uint32_t spins = 0; spins < 200000U; ++spins) {
        if ((inb(port + 5) & 0x20U) != 0) {
            break;
        }
        __asm__ volatile("pause");
    }
    outb(port, (uint8_t)c);
}

extern "C" void serial_puts(uint16_t port, const char *s) {
    if (!s) {
        return;
    }
    while (*s != '\0') {
        serial_putc(port, *s++);
    }
}

extern "C" bool serial_has_data(uint16_t port) {
    return (inb(port + 5) & 0x01U) != 0;
}

extern "C" uint8_t serial_getc_blocking(uint16_t port) {
    while (!serial_has_data(port)) {
        __asm__ volatile("pause");
    }
    return inb(port);
}

extern "C" int serial_poll_char(uint16_t port) {
    if (!serial_has_data(port)) {
        return -1;
    }
    return (int)inb(port);
}

extern "C" bool serial_read_exact_timeout(uint16_t port, void *buf, size_t len, uint32_t max_spins) {
    if (!buf && len > 0) {
        return false;
    }
    uint8_t *dst = (uint8_t *)buf;
    for (size_t i = 0; i < len; ++i) {
        uint32_t spins = 0;
        while (!serial_has_data(port)) {
            if (++spins >= max_spins) {
                return false;
            }
            __asm__ volatile("pause");
        }
        dst[i] = inb(port);
    }
    return true;
}
