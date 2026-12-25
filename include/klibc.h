#pragma once

#include "types.h"

EXTERN_C_BEGIN

void *kmemcpy(void *dst, const void *src, size_t n);
void *kmemmove(void *dst, const void *src, size_t n);
void *kmemset(void *dst, int c, size_t n);
int   kmemcmp(const void *s1, const void *s2, size_t n);

size_t kstrlen(const char *s);
char  *kstrcpy(char *dst, const char *src);
char  *kstrncpy(char *dst, const char *src, size_t n);
char  *kstrcat(char *dst, const char *src);
char  *kstrncat(char *dst, const char *src, size_t n);
int    kstrcmp(const char *s1, const char *s2);
int    kstrncmp(const char *s1, const char *s2, size_t n);
int    kstrcasecmp(const char *s1, const char *s2);
const char *kstrchr(const char *s, int c);
const char *kstrrchr(const char *s, int c);
const char *kstrstr(const char *haystack, const char *needle);

bool   kisspace(char c);
bool   kisprint(char c);
bool   kisdigit(char c);
bool   kisxdigit(char c);
char   ktolower(char c);
char   ktoupper(char c);

uint64_t kstrtoull(const char *str, const char **endptr, int base);
int64_t  kstrtoll(const char *str, const char **endptr, int base);

int kvsnprintf(char *buf, size_t size, const char *fmt, va_list ap);
int ksnprintf(char *buf, size_t size, const char *fmt, ...);

// Console & dual-head output hook: prints to serial COM1 AND appends to UI console log!
void kprintf(const char *fmt, ...);
void kprintf_color(uint32_t fg_argb, const char *ansi_code, const char *fmt, ...);

uint32_t kcrc32(const void *data, size_t len);

// Tokenize command line in-place (supports quoted strings), returns argc up to max_args
int ktokenize(char *line, char **argv, int max_args);

EXTERN_C_END
