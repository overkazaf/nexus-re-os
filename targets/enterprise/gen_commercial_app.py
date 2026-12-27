#!/usr/bin/env python3
"""
Generates a clean-room synthetic 1,060-function Commercial-Scale C Application
(`build/commercial_stripped_app.c`) compiled with `-O2 -fomit-frame-pointer
-fasynchronous-unwind-tables` and stripped with `strip --strip-all` so `.symtab`
is 100% gone while `.eh_frame` DWARF CFI, `.dynsym`/`.rela.plt` dynamic stubs,
cross-function Call/Data XREFs, and UTF-16LE wide strings remain intact.
"""
import sys
from pathlib import Path

OUT_C = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("build/commercial_stripped_app.c")
OUT_C.parent.mkdir(parents=True, exist_ok=True)

NUM_FUNCS = 1060

lines = [
    "/* Auto-generated clean-room 1,060-function commercial-scale stripped benchmark target */",
    "#include <stdint.h>",
    "#include <stddef.h>",
    "",
    "/* UTF-16LE wide strings typical of commercial enterprise & cross-platform modules */",
    "__attribute__((used, aligned(2))) const uint16_t WSTR_PRODUCT_ID[] = {",
    "    'N','E','X','U','S','_','E','N','T','E','R','P','R','I','S','E','_','C','O','R','E','_','v','8','.','0', 0",
    "};",
    "__attribute__((used, aligned(2))) const uint16_t WSTR_TELEMETRY_ENDPOINT[] = {",
    "    'h','t','t','p','s',':','/','/','t','e','l','e','m','e','t','r','y','.','n','e','x','u','s','-','r','e','.','i','n','t','e','r','n','a','l','/','v','8', 0",
    "};",
    "__attribute__((used, aligned(2))) const uint16_t WSTR_POLICY_ENGINE[] = {",
    "    'E','N','T','E','R','P','R','I','S','E','_','Z','E','R','O','_','T','R','U','S','T','_','P','O','L','I','C','Y', 0",
    "};",
    "",
    "__attribute__((used)) const char ASCII_BUILD_TAG[] = \"NEXUS-COMMERCIAL-STRIPPED-BUILD-1060-FUNCS\";",
    "volatile uint64_t g_enterprise_state_sink = 0x5A17C0DECAFEBABEULL;",
    "",
    "/* External dynamic import prototypes (resolved via .dynsym / .rela.plt in shared/pie link) */",
    "extern uint64_t nexus_ext_crypto_mix(uint64_t a, uint64_t b) __attribute__((weak));",
    "extern uint64_t nexus_ext_audit_log(const void *wstr, uint64_t code) __attribute__((weak));",
    "",
]

for i in range(NUM_FUNCS):
    c1 = (0x9E3779B97F4A7C15 ^ (i * 0x1000193 + 0x517CC1B727220A95)) & 0xFFFFFFFFFFFFFFFF
    c2 = ((i + 17) * 0x2545F4914F6CDD1D) & 0xFFFFFFFF
    lines.append(f"__attribute__((noinline, used)) uint64_t ent_worker_{i:04d}(uint64_t x, uint64_t y) {{")
    lines.append(f"    uint64_t acc = (x ^ 0x{c1:016X}ULL) + (y * 0x{c2 | 1:08X}ULL) + {i}ULL;")
    if i > 0:
        prev = i - 1
        lines.append(f"    if ((acc & 3ULL) != 0ULL) {{ acc ^= ent_worker_{prev:04d}(acc, x + {i}ULL); }}")
    if i >= 7 and (i % 11 == 0):
        target2 = i - 7
        lines.append(f"    acc += ent_worker_{target2:04d}(y ^ {i}ULL, acc);")
    if i % 97 == 0:
        wref = ["WSTR_PRODUCT_ID", "WSTR_TELEMETRY_ENDPOINT", "WSTR_POLICY_ENGINE"][(i // 97) % 3]
        lines.append(f"    acc ^= (uint64_t)(uintptr_t){wref}[0] + (uint64_t)(uintptr_t){wref};")
    if i % 131 == 0:
        lines.append("    if (nexus_ext_crypto_mix) { acc ^= nexus_ext_crypto_mix(acc, y); }")
    if i % 211 == 0:
        lines.append("    if (nexus_ext_audit_log) { acc ^= nexus_ext_audit_log(WSTR_PRODUCT_ID, acc); }")
    lines.append("    g_enterprise_state_sink ^= (acc >> 7);")
    lines.append("    return (acc << 5) | (acc >> 59);")
    lines.append("}")
    lines.append("")

lines += [
    "__attribute__((noinline, used)) uint64_t enterprise_dispatch_tree(uint64_t seed) {",
    "    uint64_t r = seed ^ (uint64_t)(uintptr_t)ASCII_BUILD_TAG;",
    f"    r ^= ent_worker_{NUM_FUNCS - 1:04d}(r, 0x12345678ULL);",
    f"    r += ent_worker_{NUM_FUNCS // 2:04d}(r, 0x87654321ULL);",
    f"    r ^= ent_worker_{NUM_FUNCS // 3:04d}(r, (uint64_t)(uintptr_t)WSTR_TELEMETRY_ENDPOINT);",
    "    return r;",
    "}",
    "",
    "void _start(void) {",
    "    uint64_t res = enterprise_dispatch_tree(0x4E45585553563830ULL);",
    "    g_enterprise_state_sink = res;",
    "    const char msg[] = \"[ENTERPRISE-APP] 1060-func stripped commercial engine ok\\n\";",
    "    __asm__ volatile(",
    "        \"mov $4, %%rax\\n\\t\"",
    "        \"mov $1, %%rbx\\n\\t\"",
    "        \"mov %0, %%rcx\\n\\t\"",
    "        \"mov %1, %%rdx\\n\\t\"",
    "        \"int $0x80\\n\\t\"",
    "        \"mov $1, %%rax\\n\\t\"",
    "        \"xor %%rbx, %%rbx\\n\\t\"",
    "        \"int $0x80\\n\\t\"",
    "        : : \"r\"(msg), \"r\"((uint64_t)(sizeof(msg) - 1))",
    "        : \"rax\", \"rbx\", \"rcx\", \"rdx\", \"memory\"",
    "    );",
    "    __builtin_unreachable();",
    "}",
]

OUT_C.write_text("\n".join(lines) + "\n", encoding="utf-8")
print(f"[+] Generated {OUT_C} ({NUM_FUNCS + 2} functions)")
