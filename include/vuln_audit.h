#pragma once

#include "types.h"

EXTERN_C_BEGIN

/*
 * NEXUS-RE OS v6.0 ZENITH — Commercial CWE Vulnerability & Taint Sink Auditor + SARIF v2.1.0 Exporter
 * Defensive static dataflow, stack-frame bounds, integer-overflow, crypto, and W^X posture analyzer.
 */

#define VULN_MAX_FINDINGS 32

typedef enum {
    VULN_SEV_INFO     = 0,
    VULN_SEV_LOW      = 1,
    VULN_SEV_MEDIUM   = 2,
    VULN_SEV_HIGH     = 3,
    VULN_SEV_CRITICAL = 4
} vuln_severity_t;

typedef struct {
    char            cwe_id[16];       // e.g. "CWE-121", "CWE-190", "CWE-327", "CWE-798"
    char            rule_name[40];    // e.g. "StackBufferOverflowSink"
    vuln_severity_t severity;
    uint32_t        cvss_tenths;      // e.g. 93 = 9.3 (pure integer, zero float/SSE!)
    uint64_t        vaddr;
    char            func_name[48];
    char            evidence[96];     // Taint/bounds evidence summary
    char            remediation[80];  // Defensive fix recommendation
} vuln_finding_t;

typedef struct {
    int            count;
    uint32_t       risk_score_100;    // 0..100 overall binary risk index
    uint32_t       critical_count;
    uint32_t       high_count;
    uint32_t       medium_count;
    uint32_t       low_info_count;
    vuln_finding_t items[VULN_MAX_FINDINGS];
} vuln_report_t;

// Run commercial CWE security audit on currently loaded target (g_target)
int  re_vuln_audit_analyze(vuln_report_t *out_report, bool annotate_target);

// Run and print formatted CWE vulnerability & taint sink audit table to console
void re_vuln_audit_print(void);

// Export OASIS SARIF v2.1.0 JSON report to ATA persistent disk (/disk/<dest_filename>)
bool re_vuln_export_sarif(const char *dest_filename);

EXTERN_C_END
