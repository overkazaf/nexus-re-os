#include "klibc.h"
#include "drivers.h"
#include "memory.h"
#include "ui_shell.h"

EXTERN_C_BEGIN

void *kmemcpy(void *dst, const void *src, size_t n) {
    uint8_t       *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    while (n >= 8 && (((uintptr_t)d | (uintptr_t)s) & 7ULL) == 0) {
        *(uint64_t *)d = *(const uint64_t *)s;
        d += 8;
        s += 8;
        n -= 8;
    }
    while (n--) {
        *d++ = *s++;
    }
    return dst;
}

void *kmemmove(void *dst, const void *src, size_t n) {
    uint8_t       *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    if (d == s || n == 0) {
        return dst;
    }
    if (d < s) {
        while (n--) {
            *d++ = *s++;
        }
    } else {
        d += n;
        s += n;
        while (n--) {
            *--d = *--s;
        }
    }
    return dst;
}

void *kmemset(void *dst, int c, size_t n) {
    uint8_t      *d = (uint8_t *)dst;
    const uint8_t b = (uint8_t)c;
    const uint64_t w = (uint64_t)b * 0x0101010101010101ULL;
    while (n && ((uintptr_t)d & 7ULL) != 0) {
        *d++ = b;
        --n;
    }
    while (n >= 8) {
        *(uint64_t *)d = w;
        d += 8;
        n -= 8;
    }
    while (n--) {
        *d++ = b;
    }
    return dst;
}

int kmemcmp(const void *s1, const void *s2, size_t n) {
    const uint8_t *a = (const uint8_t *)s1;
    const uint8_t *b = (const uint8_t *)s2;
    for (size_t i = 0; i < n; ++i) {
        if (a[i] != b[i]) {
            return (int)a[i] - (int)b[i];
        }
    }
    return 0;
}

// Standard C symbols required by GCC freestanding codegen
void *memcpy(void *dst, const void *src, size_t n) {
    return kmemcpy(dst, src, n);
}

void *memmove(void *dst, const void *src, size_t n) {
    return kmemmove(dst, src, n);
}

void *memset(void *dst, int c, size_t n) {
    return kmemset(dst, c, n);
}

int memcmp(const void *s1, const void *s2, size_t n) {
    return kmemcmp(s1, s2, n);
}

size_t kstrlen(const char *s) {
    if (!s) {
        return 0;
    }
    size_t len = 0;
    while (s[len] != '\0') {
        ++len;
    }
    return len;
}

char *kstrcpy(char *dst, const char *src) {
    if (!dst) {
        return nullptr;
    }
    char *out = dst;
    if (src) {
        while ((*dst++ = *src++) != '\0') {
        }
    } else {
        *dst = '\0';
    }
    return out;
}

char *kstrncpy(char *dst, const char *src, size_t n) {
    if (!dst) {
        return nullptr;
    }
    size_t i = 0;
    if (src) {
        for (; i < n && src[i] != '\0'; ++i) {
            dst[i] = src[i];
        }
    }
    for (; i < n; ++i) {
        dst[i] = '\0';
    }
    return dst;
}

char *kstrcat(char *dst, const char *src) {
    if (!dst) {
        return nullptr;
    }
    char *d = dst + kstrlen(dst);
    if (src) {
        while ((*d++ = *src++) != '\0') {
        }
    }
    return dst;
}

char *kstrncat(char *dst, const char *src, size_t n) {
    if (!dst) {
        return nullptr;
    }
    char *d = dst + kstrlen(dst);
    size_t i = 0;
    if (src) {
        for (; i < n && src[i] != '\0'; ++i) {
            d[i] = src[i];
        }
    }
    d[i] = '\0';
    return dst;
}

int kstrcmp(const char *s1, const char *s2) {
    if (s1 == s2) {
        return 0;
    }
    if (!s1) {
        return -1;
    }
    if (!s2) {
        return 1;
    }
    while (*s1 && (*s1 == *s2)) {
        ++s1;
        ++s2;
    }
    return (int)(uint8_t)*s1 - (int)(uint8_t)*s2;
}

int kstrncmp(const char *s1, const char *s2, size_t n) {
    if (n == 0 || s1 == s2) {
        return 0;
    }
    if (!s1) {
        return -1;
    }
    if (!s2) {
        return 1;
    }
    for (size_t i = 0; i < n; ++i) {
        const uint8_t c1 = (uint8_t)s1[i];
        const uint8_t c2 = (uint8_t)s2[i];
        if (c1 != c2 || c1 == '\0') {
            return (int)c1 - (int)c2;
        }
    }
    return 0;
}

int kstrcasecmp(const char *s1, const char *s2) {
    if (s1 == s2) {
        return 0;
    }
    if (!s1) {
        return -1;
    }
    if (!s2) {
        return 1;
    }
    while (*s1 && (ktolower(*s1) == ktolower(*s2))) {
        ++s1;
        ++s2;
    }
    return (int)(uint8_t)ktolower(*s1) - (int)(uint8_t)ktolower(*s2);
}

const char *kstrchr(const char *s, int c) {
    if (!s) {
        return nullptr;
    }
    const char target = (char)c;
    while (*s) {
        if (*s == target) {
            return s;
        }
        ++s;
    }
    return (target == '\0') ? s : nullptr;
}

const char *kstrrchr(const char *s, int c) {
    if (!s) {
        return nullptr;
    }
    const char  target = (char)c;
    const char *last   = nullptr;
    while (*s) {
        if (*s == target) {
            last = s;
        }
        ++s;
    }
    return (target == '\0') ? s : last;
}

const char *kstrstr(const char *haystack, const char *needle) {
    if (!haystack || !needle) {
        return nullptr;
    }
    if (*needle == '\0') {
        return haystack;
    }
    const size_t nlen = kstrlen(needle);
    for (const char *p = haystack; *p != '\0'; ++p) {
        if (*p == *needle && kstrncmp(p, needle, nlen) == 0) {
            return p;
        }
    }
    return nullptr;
}

bool kisspace(char c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f';
}

bool kisprint(char c) {
    const uint8_t u = (uint8_t)c;
    return u >= 0x20U && u <= 0x7EU;
}

bool kisdigit(char c) {
    return c >= '0' && c <= '9';
}

bool kisxdigit(char c) {
    return (c >= '0' && c <= '9') ||
           (c >= 'a' && c <= 'f') ||
           (c >= 'A' && c <= 'F');
}

char ktolower(char c) {
    if (c >= 'A' && c <= 'Z') {
        return (char)(c + ('a' - 'A'));
    }
    return c;
}

char ktoupper(char c) {
    if (c >= 'a' && c <= 'z') {
        return (char)(c - ('a' - 'A'));
    }
    return c;
}

uint64_t kstrtoull(const char *str, const char **endptr, int base) {
    if (!str) {
        if (endptr) {
            *endptr = nullptr;
        }
        return 0;
    }

    const char *p = str;
    while (kisspace(*p)) {
        ++p;
    }

    bool neg = false;
    if (*p == '+') {
        ++p;
    } else if (*p == '-') {
        neg = true;
        ++p;
    }

    if ((base == 0 || base == 16) && p[0] == '0' && (p[1] == 'x' || p[1] == 'X') && kisxdigit(p[2])) {
        base = 16;
        p += 2;
    } else if ((base == 0 || base == 2) && p[0] == '0' && (p[1] == 'b' || p[1] == 'B') && (p[2] == '0' || p[2] == '1')) {
        base = 2;
        p += 2;
    } else if (base == 0) {
        base = (*p == '0') ? 8 : 10;
    }

    if (base < 2 || base > 36) {
        if (endptr) {
            *endptr = str;
        }
        return 0;
    }

    uint64_t result   = 0;
    bool     any_used = false;

    while (*p != '\0') {
        int digit = -1;
        if (*p >= '0' && *p <= '9') {
            digit = *p - '0';
        } else if (*p >= 'a' && *p <= 'z') {
            digit = *p - 'a' + 10;
        } else if (*p >= 'A' && *p <= 'Z') {
            digit = *p - 'A' + 10;
        } else {
            break;
        }

        if (digit < 0 || digit >= base) {
            break;
        }
        result   = result * (uint64_t)base + (uint64_t)digit;
        any_used = true;
        ++p;
    }

    if (endptr) {
        *endptr = any_used ? p : str;
    }
    return neg ? (0ULL - result) : result;
}

int64_t kstrtoll(const char *str, const char **endptr, int base) {
    if (!str) {
        if (endptr) {
            *endptr = nullptr;
        }
        return 0;
    }
    const char *p = str;
    while (kisspace(*p)) {
        ++p;
    }
    bool neg = false;
    if (*p == '+') {
        ++p;
    } else if (*p == '-') {
        neg = true;
        ++p;
    }
    const char    *sub_end = nullptr;
    const uint64_t mag     = kstrtoull(p, &sub_end, base);
    if (sub_end == p) {
        if (endptr) {
            *endptr = str;
        }
        return 0;
    }
    if (endptr) {
        *endptr = sub_end;
    }
    return neg ? -(int64_t)mag : (int64_t)mag;
}

namespace {

void fmt_putc(char *buf, size_t size, size_t *idx, char c) {
    if (buf && size > 0 && *idx + 1 < size) {
        buf[*idx] = c;
    }
    (*idx)++;
}

} // namespace

int kvsnprintf(char *buf, size_t size, const char *fmt, va_list ap) {
    size_t out_idx = 0;
    if (!fmt) {
        if (buf && size > 0) {
            buf[0] = '\0';
        }
        return 0;
    }

    while (*fmt != '\0') {
        if (*fmt != '%') {
            fmt_putc(buf, size, &out_idx, *fmt++);
            continue;
        }
        ++fmt; // consume '%'

        if (*fmt == '%') {
            fmt_putc(buf, size, &out_idx, *fmt++);
            continue;
        }

        // Parse flags
        bool flag_left  = false;
        bool flag_zero  = false;
        bool flag_plus  = false;
        bool flag_space = false;
        bool flag_alt   = false;

        for (;;) {
            if (*fmt == '-') {
                flag_left = true;
                ++fmt;
            } else if (*fmt == '0') {
                flag_zero = true;
                ++fmt;
            } else if (*fmt == '+') {
                flag_plus = true;
                ++fmt;
            } else if (*fmt == ' ') {
                flag_space = true;
                ++fmt;
            } else if (*fmt == '#') {
                flag_alt = true;
                ++fmt;
            } else {
                break;
            }
        }

        // Parse field width
        int width = 0;
        if (*fmt == '*') {
            width = va_arg(ap, int);
            if (width < 0) {
                flag_left = true;
                width     = -width;
            }
            ++fmt;
        } else {
            while (kisdigit(*fmt)) {
                width = width * 10 + (*fmt - '0');
                ++fmt;
            }
        }

        // Parse precision
        int  prec     = -1;
        if (*fmt == '.') {
            ++fmt;
            prec = 0;
            if (*fmt == '*') {
                prec = va_arg(ap, int);
                if (prec < 0) {
                    prec = -1;
                }
                ++fmt;
            } else {
                while (kisdigit(*fmt)) {
                    prec = prec * 10 + (*fmt - '0');
                    ++fmt;
                }
            }
        }

        // Parse length modifier
        enum { LEN_DEFAULT, LEN_HH, LEN_H, LEN_L, LEN_LL, LEN_Z } length = LEN_DEFAULT;
        if (*fmt == 'h') {
            ++fmt;
            if (*fmt == 'h') {
                length = LEN_HH;
                ++fmt;
            } else {
                length = LEN_H;
            }
        } else if (*fmt == 'l') {
            ++fmt;
            if (*fmt == 'l') {
                length = LEN_LL;
                ++fmt;
            } else {
                length = LEN_L;
            }
        } else if (*fmt == 'z' || *fmt == 't') {
            length = LEN_Z;
            ++fmt;
        }

        const char spec = *fmt;
        if (spec == '\0') {
            break;
        }
        ++fmt;

        if (spec == 'c') {
            const char ch = (char)va_arg(ap, int);
            if (!flag_left) {
                for (int i = 1; i < width; ++i) {
                    fmt_putc(buf, size, &out_idx, ' ');
                }
            }
            fmt_putc(buf, size, &out_idx, ch);
            if (flag_left) {
                for (int i = 1; i < width; ++i) {
                    fmt_putc(buf, size, &out_idx, ' ');
                }
            }
            continue;
        }

        if (spec == 's') {
            const char *s = va_arg(ap, const char *);
            if (!s) {
                s = "(null)";
            }
            int slen = 0;
            if (prec >= 0) {
                while (slen < prec && s[slen] != '\0') {
                    ++slen;
                }
            } else {
                while (s[slen] != '\0') {
                    ++slen;
                }
            }

            if (!flag_left) {
                for (int i = slen; i < width; ++i) {
                    fmt_putc(buf, size, &out_idx, ' ');
                }
            }
            for (int i = 0; i < slen; ++i) {
                fmt_putc(buf, size, &out_idx, s[i]);
            }
            if (flag_left) {
                for (int i = slen; i < width; ++i) {
                    fmt_putc(buf, size, &out_idx, ' ');
                }
            }
            continue;
        }

        // Numeric formatting
        bool     is_signed = (spec == 'd' || spec == 'i');
        uint64_t uval      = 0;
        bool     negative  = false;
        uint32_t base      = 10;
        bool     uppercase = false;

        if (spec == 'p') {
            uval     = (uint64_t)(uintptr_t)va_arg(ap, void *);
            base     = 16;
            flag_alt = true;
        } else if (is_signed) {
            int64_t sval = 0;
            switch (length) {
                case LEN_HH:      sval = (signed char)va_arg(ap, int); break;
                case LEN_H:       sval = (short)va_arg(ap, int); break;
                case LEN_L:       sval = va_arg(ap, long); break;
                case LEN_LL:      sval = va_arg(ap, long long); break;
                case LEN_Z:       sval = (int64_t)va_arg(ap, size_t); break;
                case LEN_DEFAULT: sval = va_arg(ap, int); break;
            }
            if (sval < 0) {
                negative = true;
                uval     = 0ULL - (uint64_t)sval;
            } else {
                uval = (uint64_t)sval;
            }
        } else if (spec == 'u' || spec == 'x' || spec == 'X' || spec == 'o') {
            switch (length) {
                case LEN_HH:      uval = (unsigned char)va_arg(ap, unsigned int); break;
                case LEN_H:       uval = (unsigned short)va_arg(ap, unsigned int); break;
                case LEN_L:       uval = va_arg(ap, unsigned long); break;
                case LEN_LL:      uval = va_arg(ap, unsigned long long); break;
                case LEN_Z:       uval = va_arg(ap, size_t); break;
                case LEN_DEFAULT: uval = va_arg(ap, unsigned int); break;
            }
            if (spec == 'x') {
                base = 16;
            } else if (spec == 'X') {
                base      = 16;
                uppercase = true;
            } else if (spec == 'o') {
                base = 8;
            }
        } else {
            fmt_putc(buf, size, &out_idx, '%');
            fmt_putc(buf, size, &out_idx, spec);
            continue;
        }

        if (flag_left || prec >= 0) {
            flag_zero = false;
        }

        const char *digits = uppercase ? "0123456789ABCDEF" : "0123456789abcdef";
        char        rev[32];
        int         dlen = 0;

        if (uval == 0) {
            if (prec != 0) {
                rev[dlen++] = '0';
            }
        } else {
            while (uval != 0) {
                rev[dlen++] = digits[uval % base];
                uval /= base;
            }
        }

        char prefix[4];
        int  plen = 0;
        if (is_signed) {
            if (negative) {
                prefix[plen++] = '-';
            } else if (flag_plus) {
                prefix[plen++] = '+';
            } else if (flag_space) {
                prefix[plen++] = ' ';
            }
        } else if (flag_alt && base == 16 && (spec == 'p' || dlen > 0)) {
            if (spec == 'p' || rev[0] != '0' || dlen > 1) {
                prefix[plen++] = '0';
                prefix[plen++] = uppercase ? 'X' : 'x';
            }
        }

        const int zero_prec = (prec > dlen) ? (prec - dlen) : 0;
        const int total_len = plen + zero_prec + dlen;
        const int pad_len   = (width > total_len) ? (width - total_len) : 0;

        if (!flag_left && !flag_zero) {
            for (int i = 0; i < pad_len; ++i) {
                fmt_putc(buf, size, &out_idx, ' ');
            }
        }

        for (int i = 0; i < plen; ++i) {
            fmt_putc(buf, size, &out_idx, prefix[i]);
        }

        if (!flag_left && flag_zero) {
            for (int i = 0; i < pad_len; ++i) {
                fmt_putc(buf, size, &out_idx, '0');
            }
        }

        for (int i = 0; i < zero_prec; ++i) {
            fmt_putc(buf, size, &out_idx, '0');
        }

        for (int i = dlen - 1; i >= 0; --i) {
            fmt_putc(buf, size, &out_idx, rev[i]);
        }

        if (flag_left) {
            for (int i = 0; i < pad_len; ++i) {
                fmt_putc(buf, size, &out_idx, ' ');
            }
        }
    }

    if (buf && size > 0) {
        buf[(out_idx < size) ? out_idx : (size - 1)] = '\0';
    }
    return (int)out_idx;
}

int ksnprintf(char *buf, size_t size, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    const int rc = kvsnprintf(buf, size, fmt, ap);
    va_end(ap);
    return rc;
}

namespace {

void emit_dual_console(uint32_t fg_argb, const char *ansi_code, const char *buf) {
    if (ansi_code && ansi_code[0] != '\0') {
        serial_puts(SERIAL_COM1, ansi_code);
    }
    char prev = '\0';
    for (const char *p = buf; *p != '\0'; ++p) {
        if (*p == '\n' && prev != '\r') {
            serial_putc(SERIAL_COM1, '\r');
        }
        serial_putc(SERIAL_COM1, *p);
        prev = *p;
    }
    if (ansi_code && ansi_code[0] != '\0') {
        serial_puts(SERIAL_COM1, "\x1b[0m");
    }

    ui_console_append_raw(buf, fg_argb);
}

} // namespace

void kprintf(const char *fmt, ...) {
    char    buf[1024];
    va_list ap;
    va_start(ap, fmt);
    kvsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);

    emit_dual_console(COLOR_FG_PRIMARY, nullptr, buf);
}

void kprintf_color(uint32_t fg_argb, const char *ansi_code, const char *fmt, ...) {
    char    buf[1024];
    va_list ap;
    va_start(ap, fmt);
    kvsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);

    emit_dual_console(fg_argb, ansi_code, buf);
}

uint32_t kcrc32(const void *data, size_t len) {
    const uint8_t *bytes = (const uint8_t *)data;
    uint32_t       crc   = 0xFFFFFFFFU;
    for (size_t i = 0; i < len; ++i) {
        crc ^= (uint32_t)bytes[i];
        for (int bit = 0; bit < 8; ++bit) {
            const uint32_t mask = 0U - (crc & 1U);
            crc = (crc >> 1) ^ (0xEDB88320U & mask);
        }
    }
    return ~crc;
}

int ktokenize(char *line, char **argv, int max_args) {
    if (!line || !argv || max_args <= 0) {
        return 0;
    }

    int   argc = 0;
    char *p    = line;

    while (*p != '\0' && argc < max_args) {
        while (*p != '\0' && kisspace(*p)) {
            ++p;
        }
        if (*p == '\0') {
            break;
        }

        if (*p == '"' || *p == '\'') {
            const char quote = *p++;
            char      *dst   = p;
            argv[argc++]     = p;
            while (*p != '\0' && *p != quote) {
                if (*p == '\\' && p[1] != '\0') {
                    ++p;
                }
                *dst++ = *p++;
            }
            if (*p == quote) {
                ++p;
            }
            *dst = '\0';
        } else {
            argv[argc++] = p;
            while (*p != '\0' && !kisspace(*p)) {
                ++p;
            }
            if (*p != '\0') {
                *p++ = '\0';
            }
        }
    }

    return argc;
}

void __cxa_pure_virtual(void) {
    for (;;) {
        __asm__ volatile("cli; hlt");
    }
}

EXTERN_C_END

void *operator new(size_t s) {
    return kmalloc(s ? s : 1);
}

void *operator new[](size_t s) {
    return kmalloc(s ? s : 1);
}

void operator delete(void *p) noexcept {
    kfree(p);
}

void operator delete(void *p, size_t) noexcept {
    kfree(p);
}

void operator delete[](void *p) noexcept {
    kfree(p);
}

void operator delete[](void *p, size_t) noexcept {
    kfree(p);
}
