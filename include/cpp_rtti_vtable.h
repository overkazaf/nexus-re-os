#pragma once

#include "types.h"

EXTERN_C_BEGIN

/*
 * NEXUS-RE OS v7.0 SINGULARITY — C++ ABI Symbol Demangler, RTTI & VTable Class Recovery
 * Supports Itanium C++ ABI (_Z..., _ZTV..., _ZTI..., _ZTS...) and MSVC (?...@) symbols,
 * reconstructs polymorphic vtables & single-inheritance hierarchies into project_db.
 */

#define CPP_MAX_CLASSES   24
#define CPP_MAX_VMETHODS  12

typedef struct {
    bool     used;
    char     class_name[48];
    char     base_class[48];      // "" if root polymorphic class
    uint64_t vtable_vaddr;        // Address of first virtual function pointer slot (vptr target)
    uint64_t typeinfo_vaddr;      // Address of _ZTI / RTTI descriptor (0 if stripped heuristic)
    int      method_count;
    uint64_t method_addrs[CPP_MAX_VMETHODS];
    char     method_names[CPP_MAX_VMETHODS][56];
} cpp_class_info_t;

// Demangle an Itanium (_Z...) or MSVC (?...) C++ symbol into readable C++ signature
bool re_cpp_demangle(const char *mangled, char *out_buf, size_t out_cap);

// Scan active target for C++ RTTI descriptors, vtables, demangled symbols & vcall sites
int  re_cpp_analyze_rtti_vtables(bool register_structs_and_comments);

// Print recovered C++ class hierarchy, vtable layout, and demangled virtual methods
void re_cpp_print_classes(void);

EXTERN_C_END
