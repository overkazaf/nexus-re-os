#include <nexus_plugin.h>

namespace {

constexpr uint32_t COL_CYAN    = 0xFF00F0FFU;
constexpr uint32_t COL_GREEN   = 0xFF00FF9CU;
constexpr uint32_t COL_AMBER   = 0xFFFFB000U;
constexpr uint32_t COL_MAGENTA = 0xFFFF2A85U;
constexpr uint32_t COL_PRIMARY = 0xFFD8E4F0U;
constexpr uint32_t COL_DIM     = 0xFF637B96U;
constexpr uint32_t COL_RED     = 0xFFFF3B3BU;

const nexus_api_t *g_api = nullptr;

struct crypto_sig_t {
    const char    *short_tag;
    const char    *comment;
    const uint8_t *pattern;
    size_t         len;
};

constexpr uint8_t PAT_AES_SBOX[8]     = { 0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5 };
constexpr uint8_t PAT_AES_INV_SBOX[8] = { 0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38 };
constexpr uint8_t PAT_SHA256_K0[4]    = { 0x98, 0x2f, 0x8a, 0x42 }; // 0x428A2F98 LE
constexpr uint8_t PAT_SHA256_IV[8]    = { 0x67, 0xe6, 0x09, 0x6a, 0x85, 0xae, 0x67, 0xbb };
constexpr uint8_t PAT_CHACHA20[16]    = {
    'e','x','p','a','n','d',' ','3','2','-','b','y','t','e',' ','k'
};
constexpr uint8_t PAT_SALSA20_16[16]  = {
    'e','x','p','a','n','d',' ','1','6','-','b','y','t','e',' ','k'
};
constexpr uint8_t PAT_TEA_DELTA[4]    = { 0xb9, 0x79, 0x37, 0x9e }; // 0x9E3779B9 LE
constexpr uint8_t PAT_TEA_NEG_D[4]    = { 0x47, 0x86, 0xc8, 0x61 }; // -0x9E3779B9 (0x61C88647 LE, GCC sub opt)
constexpr uint8_t PAT_CRC32_POLY[4]   = { 0x20, 0x83, 0xb8, 0xed }; // 0xEDB88320 LE
constexpr uint8_t PAT_MD5_T1[4]       = { 0x78, 0xa4, 0x6a, 0xd7 }; // 0xD76AA478 LE

const crypto_sig_t g_sigs[] = {
    { "AES-SBOX",     "[CRYPTO] AES Forward S-Box",              PAT_AES_SBOX,     sizeof(PAT_AES_SBOX) },
    { "AES-INVSBOX",  "[CRYPTO] AES Inverse S-Box",              PAT_AES_INV_SBOX, sizeof(PAT_AES_INV_SBOX) },
    { "CHACHA20",     "[CRYPTO] ChaCha20/Salsa20 Sigma (256b)",  PAT_CHACHA20,     sizeof(PAT_CHACHA20) },
    { "SALSA20-128",  "[CRYPTO] Salsa20/ChaCha20 Tau (128b)",    PAT_SALSA20_16,   sizeof(PAT_SALSA20_16) },
    { "SHA256-IV",    "[CRYPTO] SHA-256 Initial State H0..H1",   PAT_SHA256_IV,    sizeof(PAT_SHA256_IV) },
    { "SHA256-K0",    "[CRYPTO] SHA-256 Round K0 (0x428A2F98)",  PAT_SHA256_K0,    sizeof(PAT_SHA256_K0) },
    { "TEA-DELTA",    "[CRYPTO] TEA/XTEA Delta (0x9E3779B9)",    PAT_TEA_DELTA,    sizeof(PAT_TEA_DELTA) },
    { "TEA-DELTA-N",  "[CRYPTO] TEA/XTEA -Delta (0x61C88647)",   PAT_TEA_NEG_D,    sizeof(PAT_TEA_NEG_D) },
    { "CRC32-IEEE",   "[CRYPTO] CRC32 Polynomial (0xEDB88320)",  PAT_CRC32_POLY,   sizeof(PAT_CRC32_POLY) },
    { "MD5-T1",       "[CRYPTO] MD5 Sine Table T1 (0xD76AA478)", PAT_MD5_T1,       sizeof(PAT_MD5_T1) }
};

constexpr size_t NUM_SIGS   = sizeof(g_sigs) / sizeof(g_sigs[0]);
constexpr size_t CHUNK_SIZE = 512;
constexpr size_t MAX_PAT    = 16;

uint8_t g_scan_buf[CHUNK_SIZE + MAX_PAT];

bool bytes_eq(const uint8_t *a, const uint8_t *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (a[i] != b[i]) return false;
    }
    return true;
}

void format_hex_preview(const uint8_t *data, size_t len, char *out, size_t out_cap) {
    static const char HEX[] = "0123456789abcdef";
    const size_t show = (len > 6) ? 6 : len;
    size_t pos = 0;
    for (size_t i = 0; i < show && pos + 4 < out_cap; i++) {
        if (i > 0) out[pos++] = ' ';
        out[pos++] = HEX[(data[i] >> 4) & 0xF];
        out[pos++] = HEX[data[i] & 0xF];
    }
    if (len > show && pos + 4 < out_cap) {
        out[pos++] = '.';
        out[pos++] = '.';
    }
    out[pos] = '\0';
}

int run_crypto_scan(bool verbose) {
    if (!g_api || !g_api->has_target()) {
        if (verbose && g_api) {
            g_api->printf_color(COL_RED, "\x1b[91m", "[cryptscan] No target ELF loaded.\n");
        }
        return -1;
    }

    const int sec_count = g_api->section_count();
    if (verbose) {
        g_api->printf_color(COL_CYAN, "\x1b[96m",
            "=== [ CRYPTO_FIND // Cryptographic Signature Scanner ] ===\n");
        g_api->printf_color(COL_DIM, "\x1b[90m",
            "VADDR          SECTION      SYMBOL+DELTA          BYTES               SIGNATURE\n");
        g_api->printf_color(COL_DIM, "\x1b[90m",
            "--------------------------------------------------------------------------------------------\n");
    }

    int total_hits = 0;

    for (int s = 0; s < sec_count; s++) {
        nexus_section_info_t sec;
        if (!g_api->section_get(s, &sec)) continue;
        if (sec.size < 4 || sec.vaddr == 0) continue;

        uint64_t offset = 0;
        while (offset < sec.size) {
            uint64_t rem = sec.size - offset;
            size_t read_len = (rem > (CHUNK_SIZE + MAX_PAT - 1))
                ? (CHUNK_SIZE + MAX_PAT - 1)
                : (size_t)rem;

            if (!g_api->read_mem(sec.vaddr + offset, g_scan_buf, read_len)) {
                break;
            }

            // Only start matches within the primary CHUNK_SIZE window (except on final chunk)
            const size_t start_limit = (rem > CHUNK_SIZE) ? CHUNK_SIZE : read_len;

            for (size_t pos = 0; pos < start_limit; pos++) {
                for (size_t k = 0; k < NUM_SIGS; k++) {
                    const crypto_sig_t &sig = g_sigs[k];
                    if (pos + sig.len > read_len) continue;

                    if (bytes_eq(&g_scan_buf[pos], sig.pattern, sig.len)) {
                        const uint64_t hit_vaddr = sec.vaddr + offset + (uint64_t)pos;
                        g_api->add_comment(hit_vaddr, sig.comment);
                        g_api->add_bookmark(hit_vaddr, "CRYPTO_SIG");
                        total_hits++;

                        if (verbose) {
                            char sym_name[32];
                            sym_name[0] = '\0';
                            uint64_t delta = 0;
                            char sym_col[44];

                            if (g_api->symbol_at(hit_vaddr, sym_name, sizeof(sym_name), &delta) && sym_name[0]) {
                                // Format "<sym+0x..>" manually without snprintf dependency
                                size_t p = 0;
                                for (size_t c = 0; sym_name[c] && p < 14; c++) sym_col[p++] = sym_name[c];
                                if (delta > 0) {
                                    static const char HX[] = "0123456789abcdef";
                                    sym_col[p++] = '+';
                                    sym_col[p++] = '0';
                                    sym_col[p++] = 'x';
                                    char rev[16];
                                    int rn = 0;
                                    uint64_t tmp = delta;
                                    while (tmp > 0 && rn < 15) {
                                        rev[rn++] = HX[tmp & 0xF];
                                        tmp >>= 4;
                                    }
                                    while (rn > 0) sym_col[p++] = rev[--rn];
                                }
                                sym_col[p] = '\0';
                            } else {
                                sym_col[0] = '-';
                                sym_col[1] = '\0';
                            }

                            char hex_prev[28];
                            format_hex_preview(&g_scan_buf[pos], sig.len, hex_prev, sizeof(hex_prev));

                            g_api->printf_color(COL_GREEN, "\x1b[92m",
                                "0x%010llx   %-10s   %-20s  %-18s  %s\n",
                                (unsigned long long)hit_vaddr,
                                sec.name[0] ? sec.name : "<sec>",
                                sym_col,
                                hex_prev,
                                sig.comment);
                        }
                    }
                }
            }

            offset += CHUNK_SIZE;
        }
    }

    if (verbose) {
        if (total_hits == 0) {
            g_api->printf_color(COL_AMBER, "\x1b[93m",
                "[cryptscan] 0 known cryptographic constants matched in target.\n");
        } else {
            g_api->printf_color(COL_MAGENTA, "\x1b[95m",
                "[cryptscan] Annotated %d cryptographic signature(s) with comments & CRYPTO_SIG bookmarks.\n",
                total_hits);
            g_api->ui_notify("crypto_find: cryptographic signatures annotated!");
        }
    }

    return total_hits;
}

extern "C" int cmd_cryptscan(int argc, char **argv) {
    (void)argc;
    (void)argv;
    run_crypto_scan(true);
    return 0;
}

extern "C" void analyze_crypto(uint64_t base_vaddr, size_t image_size) {
    (void)base_vaddr;
    (void)image_size;
    run_crypto_scan(false);
}

extern "C" int plugin_on_load(int plugin_id, const nexus_api_t *api) {
    if (!api || api->abi_version != NEXUS_PLUGIN_ABI_VERSION) return -1;
    g_api = api;

    g_api->register_cmd(plugin_id,
                        "cryptscan",
                        "cryptscan",
                        "Scan sections for AES, SHA-256, ChaCha20, TEA, CRC32 & MD5 constants",
                        &cmd_cryptscan);
    g_api->register_analyzer(plugin_id, "crypto_constants", &analyze_crypto);
    return 0;
}

extern "C" void plugin_on_unload(int plugin_id) {
    (void)plugin_id;
    g_api = nullptr;
}

} // namespace

NEXUS_DECLARE_PLUGIN(
    "crypto_find",
    "1.0.0",
    "NEXUS Ring-0 Labs",
    "Cryptographic S-Box, hash IV & stream-cipher constant scanner",
    &plugin_on_load,
    &plugin_on_unload
);
