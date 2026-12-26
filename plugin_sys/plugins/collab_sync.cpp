/*
 * NEXUS-RE OS v7.0 SINGULARITY // Ring-0 Dynamic Plugin: collab_sync.rpl
 * Lumina / BinSync-Style Multi-Analyst Incremental Annotation & Patch Sync
 *
 * Commands:
 *   sync status                         - Show active target FNV-1a fingerprint,
 *                                         staged tags, live byte patches & repo state
 *   sync tag <addr_or_sym> <lbl> [cmt]  - Stage & apply explicit shared bookmark/comment
 *   sync commit <tag> [note]            - Snapshot binary FNV-1a, live patches, staged
 *                                         tags & harvested functions/strings + JSONL wire preview
 *   sync pull <tag>                     - Verify FNV-1a fingerprint and replay bookmarks,
 *                                         comments, and byte patches onto loaded target
 *   sync log                            - Display multi-revision analyst commit history
 *   sync diff <tag>                     - Show additive annotation & byte-patch diff vs live target
 *
 * Freestanding Ring-0 constraints:
 *   -ffreestanding -mno-sse -mno-sse2 -mno-mmx -fno-exceptions -fno-rtti
 *   Zero floating-point types/ops; zero external symbols (pure nexus_api_t).
 */

#include <nexus_plugin.h>

namespace {

constexpr uint32_t COL_CYAN    = 0xFF00F0FFU;
constexpr uint32_t COL_GREEN   = 0xFF00FF9CU;
constexpr uint32_t COL_AMBER   = 0xFFFFB000U;
constexpr uint32_t COL_MAGENTA = 0xFFFF2A85U;
constexpr uint32_t COL_PURPLE  = 0xFFB86BFFU;
constexpr uint32_t COL_PRIMARY = 0xFFD8E4F0U;
constexpr uint32_t COL_DIM     = 0xFF637B96U;
constexpr uint32_t COL_RED     = 0xFFFF3B3BU;

const char *const ANSI_CYAN    = "\x1b[96m";
const char *const ANSI_GREEN   = "\x1b[92m";
const char *const ANSI_AMBER   = "\x1b[93m";
const char *const ANSI_MAGENTA = "\x1b[95m";
const char *const ANSI_PURPLE  = "\x1b[35m";
const char *const ANSI_WHITE   = "\x1b[97m";
const char *const ANSI_DIM     = "\x1b[90m";
const char *const ANSI_RED     = "\x1b[91m";

const nexus_api_t *g_api = nullptr;
int g_plugin_id = 0;

// ============================================================================
// Freestanding Memory, String & Hash Utilities (Zero implicit libc calls)
// ============================================================================

void cs_zero(void *dst, size_t n) {
    uint8_t *p = static_cast<uint8_t *>(dst);
    for (size_t i = 0; i < n; ++i) {
        p[i] = 0;
        __asm__ volatile("" ::: "memory");
    }
}

size_t cs_strlen(const char *s) {
    if (!s) return 0;
    size_t n = 0;
    while (s[n] != '\0') ++n;
    return n;
}

void cs_strcpy(char *dst, size_t cap, const char *src) {
    if (!dst || cap == 0) return;
    size_t i = 0;
    if (src) {
        while (src[i] != '\0' && i + 1 < cap) {
            dst[i] = src[i];
            ++i;
        }
    }
    dst[i] = '\0';
}

void cs_strcat(char *dst, size_t cap, const char *src) {
    if (!dst || cap == 0 || !src) return;
    size_t cur = cs_strlen(dst);
    size_t i = 0;
    while (src[i] != '\0' && cur + i + 1 < cap) {
        dst[cur + i] = src[i];
        ++i;
    }
    if (cur + i < cap) {
        dst[cur + i] = '\0';
    }
}

char cs_tolower(char c) {
    if (c >= 'A' && c <= 'Z') return static_cast<char>(c + ('a' - 'A'));
    return c;
}

char cs_toupper(char c) {
    if (c >= 'a' && c <= 'z') return static_cast<char>(c - ('a' - 'A'));
    return c;
}

bool cs_isxdigit(char c) {
    return (c >= '0' && c <= '9') ||
           (c >= 'a' && c <= 'f') ||
           (c >= 'A' && c <= 'F');
}

bool cs_isprint(uint8_t c) {
    return c >= 0x20U && c <= 0x7EU;
}

int cs_strcmp(const char *a, const char *b) {
    if (!a && !b) return 0;
    if (!a) return -1;
    if (!b) return 1;
    size_t i = 0;
    while (a[i] != '\0' && a[i] == b[i]) ++i;
    return static_cast<int>(static_cast<uint8_t>(a[i])) -
           static_cast<int>(static_cast<uint8_t>(b[i]));
}

int cs_strcasecmp(const char *a, const char *b) {
    if (!a && !b) return 0;
    if (!a) return -1;
    if (!b) return 1;
    size_t i = 0;
    while (a[i] != '\0' && cs_tolower(a[i]) == cs_tolower(b[i])) ++i;
    return static_cast<int>(static_cast<uint8_t>(cs_tolower(a[i]))) -
           static_cast<int>(static_cast<uint8_t>(cs_tolower(b[i])));
}

bool cs_starts_with_ci(const char *s, const char *pfx) {
    if (!s || !pfx) return false;
    size_t i = 0;
    while (pfx[i] != '\0') {
        if (cs_tolower(s[i]) != cs_tolower(pfx[i])) return false;
        ++i;
    }
    return true;
}

bool cs_contains_ci(const char *hay, const char *needle) {
    if (!hay || !needle || needle[0] == '\0') return false;
    size_t nlen = cs_strlen(needle);
    for (size_t i = 0; hay[i] != '\0'; ++i) {
        size_t j = 0;
        while (j < nlen && hay[i + j] != '\0' &&
               cs_tolower(hay[i + j]) == cs_tolower(needle[j])) {
            ++j;
        }
        if (j == nlen) return true;
    }
    return false;
}

uint32_t cs_hex_val(char c) {
    if (c >= '0' && c <= '9') return static_cast<uint32_t>(c - '0');
    if (c >= 'a' && c <= 'f') return static_cast<uint32_t>(10 + (c - 'a'));
    if (c >= 'A' && c <= 'F') return static_cast<uint32_t>(10 + (c - 'A'));
    return 0xFFU;
}

void cs_append_hex(char *dst, size_t cap, uint64_t val, bool with_prefix) {
    const char *digits = "0123456789ABCDEF";
    if (with_prefix) cs_strcat(dst, cap, "0x");
    char rev[20];
    int n = 0;
    if (val == 0) {
        rev[n++] = '0';
    } else {
        while (val != 0 && n < 16) {
            rev[n++] = digits[val & 0xFULL];
            val >>= 4;
        }
    }
    char out[20];
    for (int i = 0; i < n; ++i) {
        out[i] = rev[n - 1 - i];
    }
    out[n] = '\0';
    cs_strcat(dst, cap, out);
}

void cs_json_escape(const char *src, char *dst, size_t cap) {
    if (!dst || cap == 0) return;
    size_t w = 0;
    if (src) {
        for (size_t i = 0; src[i] != '\0' && w + 2 < cap; ++i) {
            char c = src[i];
            if (c == '"' || c == '\\') {
                dst[w++] = '\\';
                dst[w++] = c;
            } else if (c >= 0x20 && c <= 0x7E) {
                dst[w++] = c;
            }
        }
    }
    dst[w] = '\0';
}

bool cs_resolve_addr(const char *tok, uint64_t *out_addr) {
    if (!tok || tok[0] == '\0' || !out_addr) return false;
    if (g_api->has_target() && g_api->find_symbol(tok, out_addr)) {
        return true;
    }
    const char *p = tok;
    if (cs_starts_with_ci(p, "sub_") || cs_starts_with_ci(p, "loc_") || cs_starts_with_ci(p, "fun_")) {
        p += 4;
    } else if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
        p += 2;
    }
    if (*p == '\0') return false;
    uint64_t v = 0;
    while (*p != '\0') {
        if (!cs_isxdigit(*p)) return false;
        v = (v << 4) | static_cast<uint64_t>(cs_hex_val(*p));
        ++p;
    }
    *out_addr = v;
    return true;
}

// 64-bit FNV-1a and IEEE 802.3 CRC32 (pure integer arithmetic)
constexpr uint64_t FNV64_OFFSET_BASIS = 0xCBF29CE484222325ULL;
constexpr uint64_t FNV64_PRIME        = 0x00000100000001B3ULL;

uint64_t fnv1a_update(uint64_t h, const void *data, size_t len) {
    const uint8_t *b = static_cast<const uint8_t *>(data);
    for (size_t i = 0; i < len; ++i) {
        h ^= static_cast<uint64_t>(b[i]);
        h *= FNV64_PRIME;
    }
    return h;
}

uint32_t crc32_update(uint32_t crc_in, const void *data, size_t len) {
    const uint8_t *b = static_cast<const uint8_t *>(data);
    uint32_t crc = ~crc_in;
    for (size_t i = 0; i < len; ++i) {
        crc ^= static_cast<uint32_t>(b[i]);
        for (int bit = 0; bit < 8; ++bit) {
            uint32_t mask = 0U - (crc & 1U);
            crc = (crc >> 1) ^ (0xEDB88320U & mask);
        }
    }
    return ~crc;
}

uint64_t compute_live_raw_fnv1a(size_t *out_sz) {
    size_t sz = 0;
    const uint8_t *raw = g_api->raw_image(&sz);
    if (out_sz) *out_sz = sz;
    if (!raw || sz == 0) return 0ULL;
    return fnv1a_update(FNV64_OFFSET_BASIS, raw, sz);
}

// ============================================================================
// Multi-Revision Collaboration Repository Structures
// ============================================================================

constexpr int    MAX_COMMITS          = 8;
constexpr int    MAX_COMMIT_BOOKMARKS = 32;
constexpr int    MAX_COMMIT_COMMENTS  = 48;
constexpr int    MAX_COMMIT_PATCHES   = 64;
constexpr int    MAX_STAGED_TAGS      = 32;
constexpr int    MAX_BASELINE_SECS    = 16;
constexpr size_t MAX_BASELINE_BYTES   = 262144U; // 256 KiB pristine section snapshot cap

struct SyncBookmark {
    uint64_t vaddr;
    char     label[40];
};

struct SyncComment {
    uint64_t vaddr;
    char     text[76];
};

struct SyncPatch {
    uint64_t vaddr;
    uint8_t  orig_byte;
    uint8_t  new_byte;
};

struct StagedTag {
    uint64_t vaddr;
    char     label[40];
    char     comment[76];
};

struct BaselineSecSpan {
    bool     valid;
    char     name[24];
    uint64_t vaddr;
    uint32_t size;
    uint32_t buf_offset;
    uint32_t flags;
};

struct CollabCommit {
    bool         active;
    uint32_t     seq_no;
    char         tag[32];
    char         target_name[72];
    char         note[72];
    uint64_t     pristine_fnv1a;
    uint64_t     snapshot_fnv1a;
    uint64_t     image_size;
    uint32_t     commit_crc32;
    uint64_t     commit_fnv1a;

    int          bookmark_count;
    SyncBookmark bookmarks[MAX_COMMIT_BOOKMARKS];

    int          comment_count;
    SyncComment  comments[MAX_COMMIT_COMMENTS];

    int          patch_count;
    SyncPatch    patches[MAX_COMMIT_PATCHES];
};

struct CollabRepo {
    uint32_t        next_seq;
    CollabCommit    commits[MAX_COMMITS];

    // Active loaded target pristine baseline & staging table
    bool            has_baseline;
    char            baseline_target[72];
    uint64_t        baseline_fnv1a;
    uint64_t        baseline_img_size;
    int             baseline_sec_count;
    BaselineSecSpan baseline_secs[MAX_BASELINE_SECS];
    uint8_t        *baseline_buf;
    size_t          baseline_buf_size;

    int             staged_count;
    StagedTag       staged[MAX_STAGED_TAGS];
};

CollabRepo *g_repo = nullptr;

// ============================================================================
// Pristine Target Baseline Snapshot (Auto-triggered on every `open`)
// ============================================================================

void free_baseline_buffer() {
    if (g_repo && g_repo->baseline_buf) {
        g_api->free(g_repo->baseline_buf);
        g_repo->baseline_buf      = nullptr;
        g_repo->baseline_buf_size = 0;
    }
}

void capture_target_baseline() {
    if (!g_repo || !g_api || !g_api->has_target()) return;

    free_baseline_buffer();
    g_repo->has_baseline       = false;
    g_repo->baseline_sec_count = 0;
    g_repo->staged_count       = 0;

    cs_strcpy(g_repo->baseline_target, sizeof(g_repo->baseline_target), g_api->target_name());
    size_t raw_sz = 0;
    g_repo->baseline_fnv1a    = compute_live_raw_fnv1a(&raw_sz);
    g_repo->baseline_img_size = static_cast<uint64_t>(raw_sz);

    int sec_cnt = g_api->section_count();
    size_t total_needed = 0;

    for (int i = 0; i < sec_cnt && g_repo->baseline_sec_count < MAX_BASELINE_SECS; ++i) {
        nexus_section_info_t sec;
        cs_zero(&sec, sizeof(sec));
        if (!g_api->section_get(i, &sec)) continue;
        if (sec.vaddr == 0 || sec.size == 0) continue;
        // Snapshot allocated executable or data sections (skip .bss if unreadable/huge)
        if (!(sec.flags & 0x2U) && !(sec.flags & 0x4U)) continue;
        if (cs_starts_with_ci(sec.name, ".bss")) continue;
        if (total_needed + static_cast<size_t>(sec.size) > MAX_BASELINE_BYTES) continue;

        BaselineSecSpan &sp = g_repo->baseline_secs[g_repo->baseline_sec_count++];
        cs_zero(&sp, sizeof(sp));
        sp.valid      = true;
        cs_strcpy(sp.name, sizeof(sp.name), sec.name);
        sp.vaddr      = sec.vaddr;
        sp.size       = static_cast<uint32_t>(sec.size);
        sp.buf_offset = static_cast<uint32_t>(total_needed);
        sp.flags      = sec.flags;
        total_needed += static_cast<size_t>(sec.size);
    }

    if (total_needed > 0) {
        g_repo->baseline_buf = static_cast<uint8_t *>(g_api->malloc(total_needed));
        if (g_repo->baseline_buf) {
            g_repo->baseline_buf_size = total_needed;
            cs_zero(g_repo->baseline_buf, total_needed);
            for (int i = 0; i < g_repo->baseline_sec_count; ++i) {
                BaselineSecSpan &sp = g_repo->baseline_secs[i];
                if (!g_api->read_mem(sp.vaddr, g_repo->baseline_buf + sp.buf_offset, sp.size)) {
                    sp.valid = false;
                }
            }
        }
    }

    g_repo->has_baseline = true;
}

void on_target_analyze(uint64_t base_vaddr, size_t image_size) {
    (void)base_vaddr;
    (void)image_size;
    capture_target_baseline();
}

void ensure_target_baseline() {
    if (!g_repo || !g_api->has_target()) return;
    if (!g_repo->has_baseline || cs_strcmp(g_repo->baseline_target, g_api->target_name()) != 0) {
        capture_target_baseline();
    }
}

// ============================================================================
// Commit Building: Patches, Staged Tags & Auto-Harvested Binary Intelligence
// ============================================================================

bool commit_has_bookmark_at(const CollabCommit *cm, uint64_t vaddr) {
    for (int i = 0; i < cm->bookmark_count; ++i) {
        if (cm->bookmarks[i].vaddr == vaddr) return true;
    }
    return false;
}

bool commit_has_comment_at(const CollabCommit *cm, uint64_t vaddr) {
    for (int i = 0; i < cm->comment_count; ++i) {
        if (cm->comments[i].vaddr == vaddr) return true;
    }
    return false;
}

void commit_add_bookmark(CollabCommit *cm, uint64_t vaddr, const char *label) {
    if (!label || label[0] == '\0') return;
    for (int i = 0; i < cm->bookmark_count; ++i) {
        if (cm->bookmarks[i].vaddr == vaddr) {
            cs_strcpy(cm->bookmarks[i].label, sizeof(cm->bookmarks[i].label), label);
            return;
        }
    }
    if (cm->bookmark_count < MAX_COMMIT_BOOKMARKS) {
        SyncBookmark &b = cm->bookmarks[cm->bookmark_count++];
        b.vaddr = vaddr;
        cs_strcpy(b.label, sizeof(b.label), label);
    }
}

void commit_add_comment(CollabCommit *cm, uint64_t vaddr, const char *text) {
    if (!text || text[0] == '\0') return;
    for (int i = 0; i < cm->comment_count; ++i) {
        if (cm->comments[i].vaddr == vaddr) {
            cs_strcpy(cm->comments[i].text, sizeof(cm->comments[i].text), text);
            return;
        }
    }
    if (cm->comment_count < MAX_COMMIT_COMMENTS) {
        SyncComment &c = cm->comments[cm->comment_count++];
        c.vaddr = vaddr;
        cs_strcpy(c.text, sizeof(c.text), text);
    }
}

int collect_live_patches(SyncPatch *out_patches, int max_patches) {
    if (!g_repo || !g_repo->has_baseline || !g_repo->baseline_buf || !g_api->has_target()) {
        return 0;
    }
    uint8_t chunk[128];
    int count = 0;

    for (int s = 0; s < g_repo->baseline_sec_count; ++s) {
        const BaselineSecSpan &sp = g_repo->baseline_secs[s];
        if (!sp.valid || sp.size == 0) continue;

        uint32_t off = 0;
        while (off < sp.size && count < max_patches) {
            uint32_t step = (sp.size - off > sizeof(chunk)) ? static_cast<uint32_t>(sizeof(chunk)) : (sp.size - off);
            if (!g_api->read_mem(sp.vaddr + off, chunk, step)) break;

            const uint8_t *orig_ptr = g_repo->baseline_buf + sp.buf_offset + off;
            for (uint32_t k = 0; k < step && count < max_patches; ++k) {
                if (chunk[k] != orig_ptr[k]) {
                    if (out_patches) {
                        out_patches[count].vaddr     = sp.vaddr + off + k;
                        out_patches[count].orig_byte = orig_ptr[k];
                        out_patches[count].new_byte  = chunk[k];
                    }
                    ++count;
                }
            }
            off += step;
        }
    }
    return count;
}

bool is_boilerplate_symbol(const char *sym) {
    if (!sym || sym[0] == '\0' || sym[0] == '.' || sym[0] == '$') return true;
    if (cs_strcmp(sym, "__cxa_pure_virtual") == 0 ||
        cs_starts_with_ci(sym, "_ZdlPv") ||
        cs_starts_with_ci(sym, "_ZTVN10__cxxabiv1") ||
        cs_starts_with_ci(sym, "__dso_handle")) {
        return true;
    }
    return false;
}

void make_bookmark_label_from_sym(const char *sym, char *out, size_t cap) {
    out[0] = '\0';
    cs_strcat(out, cap, "SYNC_");
    size_t w = cs_strlen(out);
    for (size_t i = 0; sym[i] != '\0' && w + 1 < cap && w < 26; ++i) {
        char c = sym[i];
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
            out[w++] = cs_toupper(c);
        } else if (w > 5 && out[w - 1] != '_') {
            out[w++] = '_';
        }
    }
    out[w] = '\0';
}

void harvest_target_intelligence(CollabCommit *cm) {
    uint64_t entry = g_api->target_entry();
    if (entry != 0 && !commit_has_bookmark_at(cm, entry)) {
        commit_add_bookmark(cm, entry, "SYNC_ENTRYPOINT");
        char cmt[76];
        cmt[0] = '\0';
        cs_strcat(cmt, sizeof(cmt), "[collab:");
        cs_strcat(cmt, sizeof(cmt), cm->tag);
        cs_strcat(cmt, sizeof(cmt), "] Target entrypoint");
        commit_add_comment(cm, entry, cmt);
    }

    int sec_cnt = g_api->section_count();
    int harvested_fns  = 0;
    int harvested_strs = 0;

    // 1. Harvest key functions & syscall sites from executable sections
    for (int s = 0; s < sec_cnt; ++s) {
        nexus_section_info_t sec;
        cs_zero(&sec, sizeof(sec));
        if (!g_api->section_get(s, &sec) || !(sec.flags & 0x4U) || sec.size == 0) continue;

        uint64_t cur = sec.vaddr;
        uint64_t end = sec.vaddr + sec.size;
        if (end - cur > 0x8000ULL) end = cur + 0x8000ULL;

        while (cur < end) {
            char sym[64];
            uint64_t delta = 1;
            bool has_exact_sym = g_api->symbol_at(cur, sym, sizeof(sym), &delta) && (delta == 0);
            if (harvested_fns < 10 && has_exact_sym && !is_boilerplate_symbol(sym)) {
                if (!commit_has_comment_at(cm, cur)) {
                    char lbl[40];
                    make_bookmark_label_from_sym(sym, lbl, sizeof(lbl));
                    commit_add_bookmark(cm, cur, lbl);

                    char cmt[76];
                    cmt[0] = '\0';
                    cs_strcat(cmt, sizeof(cmt), "[");
                    cs_strcat(cmt, sizeof(cmt), cm->tag);
                    cs_strcat(cmt, sizeof(cmt), "] fn ");
                    cs_strcat(cmt, sizeof(cmt), sym);
                    commit_add_comment(cm, cur, cmt);
                    ++harvested_fns;
                }
            }

            nexus_insn_t insn;
            cs_zero(&insn, sizeof(insn));
            int len = g_api->disasm_one(cur, &insn);
            if (len <= 0) {
                ++cur;
                continue;
            }
            if (harvested_fns < 10 && cur != entry && !has_exact_sym &&
                cs_strcasecmp(insn.mnemonic, "endbr64") == 0 &&
                !commit_has_comment_at(cm, cur)) {
                char sub_lbl[40];
                sub_lbl[0] = '\0';
                cs_strcat(sub_lbl, sizeof(sub_lbl), "SYNC_SUB_");
                cs_append_hex(sub_lbl, sizeof(sub_lbl), cur & 0xFFFFULL, false);
                commit_add_bookmark(cm, cur, sub_lbl);

                char cmt[76];
                cmt[0] = '\0';
                cs_strcat(cmt, sizeof(cmt), "[");
                cs_strcat(cmt, sizeof(cmt), cm->tag);
                cs_strcat(cmt, sizeof(cmt), "] Discovered sub_");
                cs_append_hex(cmt, sizeof(cmt), cur, false);
                commit_add_comment(cm, cur, cmt);
                ++harvested_fns;
            }

            cur += static_cast<uint64_t>(len);
        }
    }

    // 2. Harvest high-signal strings from .rodata / .data sections
    uint8_t sbuf[256];
    for (int s = 0; s < sec_cnt && harvested_strs < 6; ++s) {
        nexus_section_info_t sec;
        cs_zero(&sec, sizeof(sec));
        if (!g_api->section_get(s, &sec) || sec.size < 6) continue;
        if ((sec.flags & 0x4U) != 0) continue; // data only
        if (!(sec.flags & 0x2U)) continue;
        if (cs_starts_with_ci(sec.name, ".bss") || cs_starts_with_ci(sec.name, ".eh_frame")) continue;

        size_t scan_len = (sec.size > sizeof(sbuf)) ? sizeof(sbuf) : static_cast<size_t>(sec.size);
        if (!g_api->read_mem(sec.vaddr, sbuf, scan_len)) continue;

        size_t i = 0;
        while (i < scan_len && harvested_strs < 6) {
            if (!cs_isprint(sbuf[i])) {
                ++i;
                continue;
            }
            size_t start = i;
            char str_preview[44];
            size_t plen = 0;
            while (i < scan_len && (cs_isprint(sbuf[i]) || sbuf[i] == '\n')) {
                if (sbuf[i] != '\n' && sbuf[i] != '\r' && plen + 1 < sizeof(str_preview)) {
                    str_preview[plen++] = static_cast<char>(sbuf[i]);
                }
                ++i;
            }
            str_preview[plen] = '\0';
            if (plen >= 8 && (i >= scan_len || sbuf[i] == 0x00U)) {
                bool high_signal = cs_contains_ci(str_preview, "GATE") ||
                                   cs_contains_ci(str_preview, "CIPHER") ||
                                   cs_contains_ci(str_preview, "VAULT") ||
                                   cs_contains_ci(str_preview, "SINGULARITY") ||
                                   cs_contains_ci(str_preview, "FLAG") ||
                                   cs_contains_ci(str_preview, "KEY") ||
                                   cs_contains_ci(str_preview, "AUTH") ||
                                   cs_contains_ci(str_preview, "UNLOCK") ||
                                   plen >= 12;
                if (high_signal) {
                    uint64_t svaddr = sec.vaddr + start;
                    if (!commit_has_comment_at(cm, svaddr)) {
                        char cmt[76];
                        cmt[0] = '\0';
                        cs_strcat(cmt, sizeof(cmt), "[");
                        cs_strcat(cmt, sizeof(cmt), cm->tag);
                        cs_strcat(cmt, sizeof(cmt), "] str: \"");
                        cs_strcat(cmt, sizeof(cmt), str_preview);
                        cs_strcat(cmt, sizeof(cmt), "\"");
                        commit_add_comment(cm, svaddr, cmt);
                        if (harvested_strs < 2 && !commit_has_bookmark_at(cm, svaddr)) {
                            commit_add_bookmark(cm, svaddr, "SYNC_STR_REF");
                        }
                        ++harvested_strs;
                    }
                }
            }
        }
    }
}

void finalize_commit_hashes(CollabCommit *cm) {
    uint32_t crc = 0U;
    uint64_t fnv = FNV64_OFFSET_BASIS;

    auto feed = [&](const void *ptr, size_t len) {
        crc = crc32_update(crc, ptr, len);
        fnv = fnv1a_update(fnv, ptr, len);
    };

    feed(cm->tag, cs_strlen(cm->tag));
    feed(cm->target_name, cs_strlen(cm->target_name));
    feed(&cm->pristine_fnv1a, sizeof(cm->pristine_fnv1a));
    for (int i = 0; i < cm->bookmark_count; ++i) {
        feed(&cm->bookmarks[i].vaddr, sizeof(uint64_t));
        feed(cm->bookmarks[i].label, cs_strlen(cm->bookmarks[i].label));
    }
    for (int i = 0; i < cm->comment_count; ++i) {
        feed(&cm->comments[i].vaddr, sizeof(uint64_t));
        feed(cm->comments[i].text, cs_strlen(cm->comments[i].text));
    }
    for (int i = 0; i < cm->patch_count; ++i) {
        feed(&cm->patches[i].vaddr, sizeof(uint64_t));
        feed(&cm->patches[i].orig_byte, 1);
        feed(&cm->patches[i].new_byte, 1);
    }

    cm->commit_crc32 = crc;
    cm->commit_fnv1a = fnv;
}

CollabCommit *find_commit_by_tag(const char *tag) {
    if (!g_repo || !tag || tag[0] == '\0') return nullptr;
    for (int i = 0; i < MAX_COMMITS; ++i) {
        if (g_repo->commits[i].active && cs_strcasecmp(g_repo->commits[i].tag, tag) == 0) {
            return &g_repo->commits[i];
        }
    }
    return nullptr;
}

CollabCommit *alloc_commit_slot(const char *tag) {
    CollabCommit *existing = find_commit_by_tag(tag);
    if (existing) return existing;

    for (int i = 0; i < MAX_COMMITS; ++i) {
        if (!g_repo->commits[i].active) {
            return &g_repo->commits[i];
        }
    }
    // Evict oldest seq_no
    int oldest = 0;
    for (int i = 1; i < MAX_COMMITS; ++i) {
        if (g_repo->commits[i].seq_no < g_repo->commits[oldest].seq_no) {
            oldest = i;
        }
    }
    return &g_repo->commits[oldest];
}

// ============================================================================
// Subcommand Handlers (`sync status | tag | commit | pull | log | diff`)
// ============================================================================

int handle_sync_status() {
    ensure_target_baseline();

    int active_commits = 0;
    for (int i = 0; i < MAX_COMMITS; ++i) {
        if (g_repo->commits[i].active) ++active_commits;
    }

    g_api->printf_color(COL_CYAN, ANSI_CYAN,
                        "\n==============================================================================\n"
                        "  NEXUS v7.0 // COLLAB_SYNC MULTI-ANALYST REPOSITORY STATUS\n"
                        "==============================================================================\n");

    if (g_api->has_target()) {
        size_t cur_sz = 0;
        uint64_t cur_fnv = compute_live_raw_fnv1a(&cur_sz);
        int live_patches = collect_live_patches(nullptr, MAX_COMMIT_PATCHES);

        g_api->printf_color(COL_PRIMARY, ANSI_WHITE,
                            "  Active Target        : %s (%llu bytes)\n",
                            g_api->target_name(),
                            static_cast<unsigned long long>(cur_sz));
        g_api->printf_color(COL_MAGENTA, ANSI_MAGENTA,
                            "  Pristine FNV-1a (64) : 0x%016llx\n"
                            "  Current  FNV-1a (64) : 0x%016llx%s\n",
                            static_cast<unsigned long long>(g_repo->baseline_fnv1a),
                            static_cast<unsigned long long>(cur_fnv),
                            (cur_fnv == g_repo->baseline_fnv1a) ? " (CLEAN)" : " (MODIFIED)");
        g_api->printf_color(COL_AMBER, ANSI_AMBER,
                            "  Workspace Staging    : %d explicit tag(s), %d live byte patch(es)\n",
                            g_repo->staged_count, live_patches);
    } else {
        g_api->printf_color(COL_AMBER, ANSI_AMBER,
                            "  Active Target        : <none loaded>\n");
    }

    g_api->printf_color(COL_GREEN, ANSI_GREEN,
                        "  Repository Revisions : %d / %d analyst commit slots active\n"
                        "==============================================================================\n",
                        active_commits, MAX_COMMITS);
    return 0;
}

int handle_sync_tag(int argc, char **argv) {
    if (!g_api->has_target()) {
        g_api->printf_color(COL_RED, ANSI_RED, "[SYNC] Load a target binary before tagging addresses.\n");
        return 1;
    }
    if (argc < 4) {
        g_api->printf_color(COL_AMBER, ANSI_AMBER,
                            "Usage: sync tag <addr_or_sym> <label> [comment...]\n");
        return 1;
    }
    ensure_target_baseline();

    uint64_t vaddr = 0;
    if (!cs_resolve_addr(argv[2], &vaddr)) {
        g_api->printf_color(COL_RED, ANSI_RED, "[SYNC] Cannot resolve symbol or address '%s'.\n", argv[2]);
        return 1;
    }

    char comment[76];
    comment[0] = '\0';
    if (argc >= 5) {
        for (int i = 4; i < argc; ++i) {
            if (i > 4) cs_strcat(comment, sizeof(comment), " ");
            cs_strcat(comment, sizeof(comment), argv[i]);
        }
    } else {
        cs_strcat(comment, sizeof(comment), "[collab] ");
        cs_strcat(comment, sizeof(comment), argv[3]);
    }

    // Apply immediately to live DB & record in staging list
    g_api->add_bookmark(vaddr, argv[3]);
    g_api->add_comment(vaddr, comment);

    int slot = -1;
    for (int i = 0; i < g_repo->staged_count; ++i) {
        if (g_repo->staged[i].vaddr == vaddr) {
            slot = i;
            break;
        }
    }
    if (slot < 0 && g_repo->staged_count < MAX_STAGED_TAGS) {
        slot = g_repo->staged_count++;
    }
    if (slot >= 0) {
        g_repo->staged[slot].vaddr = vaddr;
        cs_strcpy(g_repo->staged[slot].label, sizeof(g_repo->staged[slot].label), argv[3]);
        cs_strcpy(g_repo->staged[slot].comment, sizeof(g_repo->staged[slot].comment), comment);
    }

    g_api->printf_color(COL_GREEN, ANSI_GREEN,
                        "[SYNC] Staged & applied tag @ 0x%08llx: bookmark='%s' | comment=\"%s\" (%d staged)\n",
                        static_cast<unsigned long long>(vaddr), argv[3], comment, g_repo->staged_count);
    return 0;
}

int handle_sync_commit(int argc, char **argv) {
    if (!g_api->has_target()) {
        g_api->printf_color(COL_RED, ANSI_RED, "[SYNC] No target binary loaded to commit.\n");
        return 1;
    }
    if (argc < 3 || !argv[2] || argv[2][0] == '\0') {
        g_api->printf_color(COL_AMBER, ANSI_AMBER, "Usage: sync commit <tag> [note...]\n");
        return 1;
    }
    ensure_target_baseline();

    const char *tag = argv[2];
    char note[72];
    note[0] = '\0';
    if (argc >= 4) {
        for (int i = 3; i < argc; ++i) {
            if (i > 3) cs_strcat(note, sizeof(note), " ");
            cs_strcat(note, sizeof(note), argv[i]);
        }
    } else {
        cs_strcpy(note, sizeof(note), "Incremental analyst intelligence snapshot");
    }

    CollabCommit *cm = alloc_commit_slot(tag);
    cs_zero(cm, sizeof(*cm));
    cm->active = true;
    cm->seq_no = ++g_repo->next_seq;
    cs_strcpy(cm->tag, sizeof(cm->tag), tag);
    cs_strcpy(cm->target_name, sizeof(cm->target_name), g_api->target_name());
    cs_strcpy(cm->note, sizeof(cm->note), note);

    size_t live_sz = 0;
    uint64_t live_fnv  = compute_live_raw_fnv1a(&live_sz);
    cm->pristine_fnv1a = g_repo->has_baseline ? g_repo->baseline_fnv1a : live_fnv;
    cm->snapshot_fnv1a = live_fnv;
    cm->image_size     = static_cast<uint64_t>(live_sz);

    // 1. Capture explicit analyst-staged tags
    for (int i = 0; i < g_repo->staged_count; ++i) {
        commit_add_bookmark(cm, g_repo->staged[i].vaddr, g_repo->staged[i].label);
        commit_add_comment(cm, g_repo->staged[i].vaddr, g_repo->staged[i].comment);
    }

    // 2. Capture live modified byte patches compared against pristine section baseline
    cm->patch_count = collect_live_patches(cm->patches, MAX_COMMIT_PATCHES);
    for (int i = 0; i < cm->patch_count; ++i) {
        bool contiguous_prev = (i > 0 && cm->patches[i].vaddr == cm->patches[i - 1].vaddr + 1ULL);
        if (!contiguous_prev) {
            if (!commit_has_bookmark_at(cm, cm->patches[i].vaddr)) {
                commit_add_bookmark(cm, cm->patches[i].vaddr, "SYNC_PATCH");
            }
            if (!commit_has_comment_at(cm, cm->patches[i].vaddr)) {
                char pcmt[76];
                pcmt[0] = '\0';
                cs_strcat(pcmt, sizeof(pcmt), "[");
                cs_strcat(pcmt, sizeof(pcmt), tag);
                cs_strcat(pcmt, sizeof(pcmt), "] Patched byte ");
                cs_append_hex(pcmt, sizeof(pcmt), cm->patches[i].orig_byte, true);
                cs_strcat(pcmt, sizeof(pcmt), " -> ");
                cs_append_hex(pcmt, sizeof(pcmt), cm->patches[i].new_byte, true);
                commit_add_comment(cm, cm->patches[i].vaddr, pcmt);
            }
        }
    }

    // 3. Automatically harvest key discovered functions & strings from loaded target
    harvest_target_intelligence(cm);

    // Mirror committed annotations onto active DB so local view reflects commit immediately
    for (int i = 0; i < cm->bookmark_count; ++i) {
        g_api->add_bookmark(cm->bookmarks[i].vaddr, cm->bookmarks[i].label);
    }
    for (int i = 0; i < cm->comment_count; ++i) {
        g_api->add_comment(cm->comments[i].vaddr, cm->comments[i].text);
    }

    finalize_commit_hashes(cm);

    g_api->printf_color(COL_CYAN, ANSI_CYAN,
                        "\n==============================================================================\n"
                        "  NEXUS v7.0 // COLLAB_SYNC REVISION COMMITTED ('%s')\n"
                        "==============================================================================\n",
                        cm->tag);
    g_api->printf_color(COL_PRIMARY, ANSI_WHITE,
                        "  Target Binary        : %s (%llu bytes)\n"
                        "  Image FNV-1a (64)    : 0x%016llx\n"
                        "  Commit CRC32 / FNV64 : 0x%08X / 0x%016llx\n"
                        "  Snapshot Payload     : %d comments, %d bookmarks, %d byte patches\n"
                        "  Analyst Note         : \"%s\"\n",
                        cm->target_name,
                        static_cast<unsigned long long>(cm->image_size),
                        static_cast<unsigned long long>(cm->pristine_fnv1a),
                        static_cast<unsigned>(cm->commit_crc32),
                        static_cast<unsigned long long>(cm->commit_fnv1a),
                        cm->comment_count, cm->bookmark_count, cm->patch_count,
                        cm->note);

    // JSONL .nxsync Wire Packet Preview
    g_api->printf_color(COL_MAGENTA, ANSI_MAGENTA,
                        "------------------------------------------------------------------------------\n"
                        "  JSONL .nxsync WIRE PACKET PREVIEW\n"
                        "------------------------------------------------------------------------------\n");

    char esc_tag[48], esc_tgt[96], esc_note[96];
    cs_json_escape(cm->tag, esc_tag, sizeof(esc_tag));
    cs_json_escape(cm->target_name, esc_tgt, sizeof(esc_tgt));
    cs_json_escape(cm->note, esc_note, sizeof(esc_note));

    g_api->printf_color(COL_GREEN, ANSI_GREEN,
                        "  {\"schema\":\"nxsync/7.0\",\"op\":\"commit\",\"tag\":\"%s\",\"target\":\"%s\","
                        "\"fnv1a\":\"0x%016llx\",\"crc32\":\"0x%08X\",\"comments\":%d,\"bookmarks\":%d,\"patches\":%d,\"note\":\"%s\"}\n",
                        esc_tag, esc_tgt,
                        static_cast<unsigned long long>(cm->pristine_fnv1a),
                        static_cast<unsigned>(cm->commit_crc32),
                        cm->comment_count, cm->bookmark_count, cm->patch_count, esc_note);

    int bm_show = (cm->bookmark_count < 2) ? cm->bookmark_count : 2;
    for (int i = 0; i < bm_show; ++i) {
        char esc_lbl[64];
        cs_json_escape(cm->bookmarks[i].label, esc_lbl, sizeof(esc_lbl));
        g_api->printf_color(COL_DIM, ANSI_DIM,
                            "  {\"op\":\"bookmark\",\"vaddr\":\"0x%08llx\",\"label\":\"%s\"}\n",
                            static_cast<unsigned long long>(cm->bookmarks[i].vaddr), esc_lbl);
    }

    int cm_show = (cm->comment_count < 2) ? cm->comment_count : 2;
    for (int i = 0; i < cm_show; ++i) {
        char esc_txt[112];
        cs_json_escape(cm->comments[i].text, esc_txt, sizeof(esc_txt));
        g_api->printf_color(COL_DIM, ANSI_DIM,
                            "  {\"op\":\"comment\",\"vaddr\":\"0x%08llx\",\"text\":\"%s\"}\n",
                            static_cast<unsigned long long>(cm->comments[i].vaddr), esc_txt);
    }

    int pt_show = (cm->patch_count < 3) ? cm->patch_count : 3;
    for (int i = 0; i < pt_show; ++i) {
        g_api->printf_color(COL_AMBER, ANSI_AMBER,
                            "  {\"op\":\"patch\",\"vaddr\":\"0x%08llx\",\"orig\":\"0x%02X\",\"new\":\"0x%02X\"}\n",
                            static_cast<unsigned long long>(cm->patches[i].vaddr),
                            static_cast<unsigned>(cm->patches[i].orig_byte),
                            static_cast<unsigned>(cm->patches[i].new_byte));
    }

    g_api->printf_color(COL_CYAN, ANSI_CYAN,
                        "==============================================================================\n");
    g_api->ui_notify("Collab Sync: Revision Committed");
    return 0;
}

int handle_sync_pull(int argc, char **argv) {
    if (!g_api->has_target()) {
        g_api->printf_color(COL_RED, ANSI_RED, "[SYNC] Load a target binary before running 'sync pull'.\n");
        return 1;
    }
    if (argc < 3 || !argv[2] || argv[2][0] == '\0') {
        g_api->printf_color(COL_AMBER, ANSI_AMBER, "Usage: sync pull <tag>\n");
        return 1;
    }
    ensure_target_baseline();

    CollabCommit *cm = find_commit_by_tag(argv[2]);
    if (!cm) {
        g_api->printf_color(COL_RED, ANSI_RED,
                            "[SYNC] Revision tag '%s' not found in Collaboration Repository. Run 'sync log'.\n",
                            argv[2]);
        return 1;
    }

    size_t cur_sz = 0;
    uint64_t cur_fnv  = compute_live_raw_fnv1a(&cur_sz);
    uint64_t base_fnv = g_repo->has_baseline ? g_repo->baseline_fnv1a : cur_fnv;

    g_api->printf_color(COL_CYAN, ANSI_CYAN,
                        "\n==============================================================================\n"
                        "  NEXUS v7.0 // COLLAB_SYNC PULL & INCREMENTAL REPLAY ('%s')\n"
                        "==============================================================================\n",
                        cm->tag);

    bool fp_match = (base_fnv == cm->pristine_fnv1a) ||
                    (cur_fnv == cm->pristine_fnv1a) ||
                    (cur_fnv == cm->snapshot_fnv1a);

    if (fp_match) {
        g_api->printf_color(COL_GREEN, ANSI_GREEN,
                            "  [VERIFY] Binary FNV-1a Fingerprint MATCH (0x%016llx) on '%s'\n",
                            static_cast<unsigned long long>(cm->pristine_fnv1a),
                            g_api->target_name());
    } else {
        g_api->printf_color(COL_AMBER, ANSI_AMBER,
                            "  [WARN] Binary FNV-1a Fingerprint MISMATCH!\n"
                            "         Commit '%s' expects '%s' (0x%016llx), loaded '%s' (0x%016llx).\n"
                            "         Proceeding with best-effort mapped address replay...\n",
                            cm->tag, cm->target_name,
                            static_cast<unsigned long long>(cm->pristine_fnv1a),
                            g_api->target_name(),
                            static_cast<unsigned long long>(cur_fnv));
    }

    int merged_bookmarks = 0;
    for (int i = 0; i < cm->bookmark_count; ++i) {
        uint8_t probe = 0;
        if (g_api->read_mem(cm->bookmarks[i].vaddr, &probe, 1)) {
            g_api->add_bookmark(cm->bookmarks[i].vaddr, cm->bookmarks[i].label);
            ++merged_bookmarks;
        }
    }

    int merged_comments = 0;
    for (int i = 0; i < cm->comment_count; ++i) {
        uint8_t probe = 0;
        if (g_api->read_mem(cm->comments[i].vaddr, &probe, 1)) {
            g_api->add_comment(cm->comments[i].vaddr, cm->comments[i].text);
            ++merged_comments;
        }
    }

    int merged_patches = 0;
    for (int i = 0; i < cm->patch_count; ++i) {
        if (g_api->write_mem(cm->patches[i].vaddr, &cm->patches[i].new_byte, 1)) {
            ++merged_patches;
        }
    }

    // Preserve explicit pulled non-harvested tags in workspace staging for cumulative commits
    for (int i = 0; i < cm->bookmark_count && g_repo->staged_count < MAX_STAGED_TAGS; ++i) {
        bool already = false;
        for (int s = 0; s < g_repo->staged_count; ++s) {
            if (g_repo->staged[s].vaddr == cm->bookmarks[i].vaddr) {
                already = true;
                break;
            }
        }
        if (!already) {
            StagedTag &st = g_repo->staged[g_repo->staged_count++];
            st.vaddr = cm->bookmarks[i].vaddr;
            cs_strcpy(st.label, sizeof(st.label), cm->bookmarks[i].label);
            st.comment[0] = '\0';
            for (int c = 0; c < cm->comment_count; ++c) {
                if (cm->comments[c].vaddr == st.vaddr) {
                    cs_strcpy(st.comment, sizeof(st.comment), cm->comments[c].text);
                    break;
                }
            }
        }
    }

    g_api->printf_color(COL_GREEN, ANSI_GREEN,
                        "  Merged %d comments, %d bookmarks, %d patches from '%s'\n",
                        merged_comments, merged_bookmarks, merged_patches, cm->tag);
    g_api->printf_color(COL_DIM, ANSI_DIM,
                        "  Commit Hash: CRC32=0x%08X | Note: \"%s\"\n"
                        "==============================================================================\n",
                        static_cast<unsigned>(cm->commit_crc32), cm->note);
    g_api->ui_notify("Collab Sync: Revision Pulled");
    return 0;
}

int handle_sync_log() {
    g_api->printf_color(COL_CYAN, ANSI_CYAN,
                        "\n==============================================================================\n"
                        "  NEXUS v7.0 // COLLAB_SYNC REVISION LOG\n"
                        "==============================================================================\n"
                        "  TAG              | TARGET                 | HASH       | ITEMS (C/B/P) | NOTE\n"
                        "------------------------------------------------------------------------------\n");

    // Sort active indices by seq_no ascending
    int order[MAX_COMMITS];
    int count = 0;
    for (int i = 0; i < MAX_COMMITS; ++i) {
        if (g_repo->commits[i].active) {
            order[count++] = i;
        }
    }
    for (int i = 1; i < count; ++i) {
        int key = order[i];
        int j = i - 1;
        while (j >= 0 && g_repo->commits[order[j]].seq_no > g_repo->commits[key].seq_no) {
            order[j + 1] = order[j];
            --j;
        }
        order[j + 1] = key;
    }

    if (count == 0) {
        g_api->printf_color(COL_AMBER, ANSI_AMBER,
                            "  (repository empty — create a snapshot with 'sync commit <tag> [note]')\n"
                            "==============================================================================\n");
        return 0;
    }

    for (int k = 0; k < count; ++k) {
        const CollabCommit &cm = g_repo->commits[order[k]];
        char items_str[20];
        items_str[0] = '\0';
        // Format C/B/P
        auto app_u = [&](int v) {
            char d[12];
            int n = 0;
            if (v <= 0) d[n++] = '0';
            else {
                int tmp = v;
                char r[12];
                int rn = 0;
                while (tmp > 0 && rn < 10) { r[rn++] = static_cast<char>('0' + (tmp % 10)); tmp /= 10; }
                for (int q = 0; q < rn; ++q) d[n++] = r[rn - 1 - q];
            }
            d[n] = '\0';
            cs_strcat(items_str, sizeof(items_str), d);
        };
        app_u(cm.comment_count);
        cs_strcat(items_str, sizeof(items_str), "/");
        app_u(cm.bookmark_count);
        cs_strcat(items_str, sizeof(items_str), "/");
        app_u(cm.patch_count);

        g_api->printf_color(COL_GREEN, ANSI_GREEN,
                            "  %-16.16s | %-22.22s | 0x%08X | %-13s | %s\n",
                            cm.tag, cm.target_name,
                            static_cast<unsigned>(cm.commit_crc32),
                            items_str, cm.note);
    }

    g_api->printf_color(COL_CYAN, ANSI_CYAN,
                        "==============================================================================\n");
    return 0;
}

int handle_sync_diff(int argc, char **argv) {
    if (!g_api->has_target()) {
        g_api->printf_color(COL_RED, ANSI_RED, "[SYNC] Load a target binary before running 'sync diff'.\n");
        return 1;
    }
    if (argc < 3 || !argv[2] || argv[2][0] == '\0') {
        g_api->printf_color(COL_AMBER, ANSI_AMBER, "Usage: sync diff <tag>\n");
        return 1;
    }
    ensure_target_baseline();

    CollabCommit *cm = find_commit_by_tag(argv[2]);
    if (!cm) {
        g_api->printf_color(COL_RED, ANSI_RED, "[SYNC] Revision tag '%s' not found.\n", argv[2]);
        return 1;
    }

    size_t cur_sz = 0;
    uint64_t cur_fnv = compute_live_raw_fnv1a(&cur_sz);

    g_api->printf_color(COL_CYAN, ANSI_CYAN,
                        "\n==============================================================================\n"
                        "  NEXUS v7.0 // COLLAB_SYNC ADDITIVE DIFF: '%s' vs LIVE TARGET\n"
                        "==============================================================================\n",
                        cm->tag);
    g_api->printf_color(COL_PRIMARY, ANSI_WHITE,
                        "  Commit Target / FNV  : %s (0x%016llx)\n"
                        "  Live Target   / FNV  : %s (0x%016llx)\n",
                        cm->target_name, static_cast<unsigned long long>(cm->pristine_fnv1a),
                        g_api->target_name(), static_cast<unsigned long long>(cur_fnv));

    g_api->printf_color(COL_MAGENTA, ANSI_MAGENTA,
                        "  Additive Annotations : +%d comments, +%d bookmarks staged in '%s'\n",
                        cm->comment_count, cm->bookmark_count, cm->tag);

    int show_bm = (cm->bookmark_count < 6) ? cm->bookmark_count : 6;
    for (int i = 0; i < show_bm; ++i) {
        g_api->printf_color(COL_GREEN, ANSI_GREEN,
                            "    + [BOOKMARK] 0x%08llx : %s\n",
                            static_cast<unsigned long long>(cm->bookmarks[i].vaddr),
                            cm->bookmarks[i].label);
    }

    int show_cm = (cm->comment_count < 6) ? cm->comment_count : 6;
    for (int i = 0; i < show_cm; ++i) {
        g_api->printf_color(COL_PRIMARY, ANSI_WHITE,
                            "    + [COMMENT ] 0x%08llx : %s\n",
                            static_cast<unsigned long long>(cm->comments[i].vaddr),
                            cm->comments[i].text);
    }

    int pending_patches = 0;
    int synced_patches  = 0;
    for (int i = 0; i < cm->patch_count; ++i) {
        uint8_t cur_b = 0;
        bool ok = g_api->read_mem(cm->patches[i].vaddr, &cur_b, 1);
        const char *status = "UNMAPPED";
        uint32_t col = COL_RED;
        const char *ansi = ANSI_RED;
        if (ok) {
            if (cur_b == cm->patches[i].new_byte) {
                status = "IN_SYNC";
                col = COL_DIM;
                ansi = ANSI_DIM;
                ++synced_patches;
            } else {
                status = "WILL_PATCH";
                col = COL_AMBER;
                ansi = ANSI_AMBER;
                ++pending_patches;
            }
        }
        if (i < 12) {
            g_api->printf_color(col, ansi,
                                "    ~ [PATCH   ] 0x%08llx : live=0x%02X -> rev=0x%02X (orig=0x%02X) [%s]\n",
                                static_cast<unsigned long long>(cm->patches[i].vaddr),
                                static_cast<unsigned>(cur_b),
                                static_cast<unsigned>(cm->patches[i].new_byte),
                                static_cast<unsigned>(cm->patches[i].orig_byte),
                                status);
        }
    }

    SyncPatch local_only[MAX_COMMIT_PATCHES];
    int n_local = collect_live_patches(local_only, MAX_COMMIT_PATCHES);
    int untracked_local = 0;
    for (int i = 0; i < n_local; ++i) {
        bool in_cm = false;
        for (int j = 0; j < cm->patch_count; ++j) {
            if (cm->patches[j].vaddr == local_only[i].vaddr) {
                in_cm = true;
                break;
            }
        }
        if (!in_cm) ++untracked_local;
    }

    g_api->printf_color(COL_CYAN, ANSI_CYAN,
                        "------------------------------------------------------------------------------\n"
                        "  Patch Delta Summary  : %d pending apply | %d already in sync | %d local uncommitted\n"
                        "==============================================================================\n",
                        pending_patches, synced_patches, untracked_local);
    return 0;
}

int cmd_sync(int argc, char **argv) {
    if (!g_repo) {
        g_api->printf_color(COL_RED, ANSI_RED, "[SYNC] Collaboration Repository not initialized.\n");
        return 1;
    }

    if (argc < 2 || cs_strcasecmp(argv[1], "status") == 0) {
        return handle_sync_status();
    }
    if (cs_strcasecmp(argv[1], "tag") == 0) {
        return handle_sync_tag(argc, argv);
    }
    if (cs_strcasecmp(argv[1], "commit") == 0) {
        return handle_sync_commit(argc, argv);
    }
    if (cs_strcasecmp(argv[1], "pull") == 0) {
        return handle_sync_pull(argc, argv);
    }
    if (cs_strcasecmp(argv[1], "log") == 0) {
        return handle_sync_log();
    }
    if (cs_strcasecmp(argv[1], "diff") == 0) {
        return handle_sync_diff(argc, argv);
    }

    g_api->printf_color(COL_AMBER, ANSI_AMBER,
                        "Usage:\n"
                        "  sync status                         - Show fingerprint, staged tags & repo status\n"
                        "  sync tag <addr_or_sym> <lbl> [cmt]  - Stage & apply explicit shared annotation\n"
                        "  sync commit <tag> [note]            - Commit binary annotations & patches to <tag>\n"
                        "  sync pull <tag>                     - Replay bookmarks, comments & patches from <tag>\n"
                        "  sync log                            - View multi-analyst commit history\n"
                        "  sync diff <tag>                     - Diff <tag> against currently loaded target\n");
    return 1;
}

// ============================================================================
// Plugin Lifecycle Entrypoints
// ============================================================================

int on_load(int plugin_id, const nexus_api_t *api) {
    if (!api || api->abi_version != NEXUS_PLUGIN_ABI_VERSION) {
        return -1;
    }
    g_api       = api;
    g_plugin_id = plugin_id;

    g_repo = static_cast<CollabRepo *>(g_api->malloc(sizeof(CollabRepo)));
    if (!g_repo) {
        return -1;
    }
    cs_zero(g_repo, sizeof(*g_repo));

    g_api->register_analyzer(plugin_id, "collab_baseline", &on_target_analyze);
    g_api->register_cmd(
        plugin_id,
        "sync",
        "sync <commit|pull|tag|log|status|diff> [args]",
        "Lumina/BinSync multi-analyst incremental annotation & patch sync",
        &cmd_sync);

    if (g_api->has_target()) {
        capture_target_baseline();
    }

    return 0;
}

void on_unload(int plugin_id) {
    (void)plugin_id;
    if (g_repo && g_api) {
        free_baseline_buffer();
        g_api->free(g_repo);
    }
    g_repo      = nullptr;
    g_api       = nullptr;
    g_plugin_id = 0;
}

} // namespace

NEXUS_DECLARE_PLUGIN(
    "collab_sync",
    "7.0.0",
    "NEXUS Enterprise Collaboration",
    "Lumina / BinSync-Style Multi-Analyst Incremental Annotation & Patch Sync",
    &on_load,
    &on_unload);
