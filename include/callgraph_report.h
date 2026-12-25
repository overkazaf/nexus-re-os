#pragma once

#include "types.h"

EXTERN_C_BEGIN

// Render whole-program caller -> callee hierarchy tree starting from `root_sym_or_Null`
// (defaults to entry point / WinMainCRTStartup / _start) up to `max_depth` (default 5),
// highlighting syscalls, Win64 IAT APIs, recursion cycles, leaf functions, and dead functions.
void re_print_callgraph(const char *root_sym_or_null, int max_depth);

// Generate a comprehensive, professional Markdown Reverse Engineering Audit & Triage Report
// for the currently loaded target (identity hashes, mitigations, sections/entropy, imports,
// call-graph, annotations/YARA/crypto/strings, and Pseudo-C decompilation of key functions)
// and persist it to `/disk/<dest_filename>` via NXFS (with TarFS mirror).
bool re_export_audit_report(const char *dest_filename);

EXTERN_C_END
