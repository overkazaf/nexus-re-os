#pragma once

#include "types.h"
#include "re_core.h"

EXTERN_C_BEGIN

// ============================================================================
// NEXUS-RE OS v8.1 ENTERPRISE // Deliverable Artifact Forge & Minimal Bundler
// ============================================================================
// Turns reverse-engineering sessions (SoFixer, Unidbg Zero-Mock JNI, Trace,
// angr Claripy SMT, Hex-Lift Pseudo-C, and TIL/RTTI) into concrete, portable,
// host-executable deliverables persisted to TarFS & ATA NXFS ("disk/..."):
//   1) Reconstructed Scripts (.py + .nx):
//      - Standalone runnable Python 3 algorithm, ctypes/dlopen verifier,
//        angr/Claripy witness assertion, and Zero-Mock JNI contract harness
//      - Headless NEXUS-RE `.nx` automation replay playbook
//   2) Reconstructed Library & C/JNI SDK (.so/.elf + .h + .c):
//      - Unpacked, Elf64_Shdr-repaired, dlopen/IDA/Ghidra-ready binary/library
//      - Production C/C++ SDK header (`<prefix>_sdk.h`) with recovered protos
//      - Compilable C99 reconstructed source (`<prefix>_reconstructed.c`)
//   3) Minimal Reproducible Bundle (`disk/<prefix>_bundle.tar`):
//      - Standards-compliant POSIX `ustar` archive containing `manifest.json`,
//        `Makefile`, `lib/`, `include/`, `src/`, and `scripts/`
// ============================================================================

typedef struct {
    bool     has_run;
    bool     auto_repaired_so;
    uint16_t arch_machine;
    char     prefix[32];
    char     target_name[64];
    char     focus_func[48];
    char     bundle_tar_path[96];
    char     lib_entry_name[64];
    char     hdr_entry_name[64];
    char     c_entry_name[64];
    char     py_entry_name[64];
    uint32_t exported_funcs;
    uint32_t lifted_c_funcs;
    uint32_t jni_contracts;
    size_t   lib_bytes;
    size_t   tar_total_bytes;
} bundler_report_t;

void bundler_init(void);

// 1. Export standalone runnable Python 3 algorithm & verification script
bool bundler_export_script(const char *focus_func_or_null, const char *out_py_path);

// 2. Export compilable C99 reconstructed source (.c) and C/JNI SDK header (.h)
bool bundler_export_c_sdk(const char *focus_func_or_null,
                          const char *out_c_path,
                          const char *out_h_path);

// 3. Export clean, unpacked, Elf64_Shdr-valid shared library / patched binary
bool bundler_export_library(const char *out_lib_path);

// 4. Package all deliverables (manifest.json + Makefile + lib/ + include/ +
//    src/ + scripts/) into a POSIX ustar `.tar` Minimal Repro Bundle on NXFS!
bool bundler_export_minibundle(const char *out_tar_path,
                               const char *focus_func_or_null,
                               bundler_report_t *out_rep);

void bundler_print_status(void);
const bundler_report_t *bundler_get_last_report(void);

EXTERN_C_END
