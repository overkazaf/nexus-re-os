/*
 * NEXUS-RE OS v3.0 APEX // Windows x64 PE32+ Reverse Engineering Target
 * Native AMD64 PE32+ executable (ImageBase 0x140000000, rebased into Ring-3 Sandbox)
 *
 * Showcase workflows:
 *   - `open samples/win64_vault.exe` -> PE32+ loader, .reloc rebasing, IAT thunk synthesis
 *   - `info` / `imports` / `sec` / `sym` / `deobf` (auto-recovers XOR-0x42 token!)
 *   - `pdc check_win64_token` / `pdc WinMainCRTStartup` (Hex-Lift MS-x64 ABI Pseudo-C!)
 *   - `run wrong_key` -> MessageBoxA("ACCESS DENIED...") + ExitProcess(1)
 *   - `run WIN64{pe32plus_r1ng3_iat}` -> MessageBoxA("ACCESS GRANTED...") + ExitProcess(0)
 */

#include <windows.h>
#include <stdint.h>

typedef struct __attribute__((packed)) {
    unsigned char pre_guard[4];
    unsigned char enc_token[26];
    unsigned char post_guard[4];
} win64_xor_blob_t;

/*
 * Secret token: "WIN64{pe32plus_r1ng3_iat}" ^ 0x42 (25 chars + 0x42 encrypted NUL)
 * Surrounded by 0xFF guard bytes so NEXUS `deobf` plugin cleanly bounds & recovers it.
 */
static win64_xor_blob_t __attribute__((section(".data"), used)) g_win64_secret = {
    { 0xFF, 0xFF, 0xFF, 0xFF },
    {
        0x15, 0x0B, 0x0C, 0x74, 0x76, 0x39, 0x32, 0x27,
        0x71, 0x70, 0x32, 0x2E, 0x37, 0x31, 0x1D, 0x30,
        0x73, 0x2C, 0x25, 0x71, 0x1D, 0x2B, 0x23, 0x36,
        0x3F, 0x42
    },
    { 0xFF, 0xFF, 0xFF, 0xFF }
};

typedef struct {
    const char          *caption;
    const char          *msg_granted;
    const char          *msg_denied;
    const char          *msg_dbg;
    const unsigned char *cipher_token;
} win64_vault_config_t;

/*
 * Global pointer descriptor in .data forces DIR64 base-relocation entries in .reloc,
 * exercising PE32+ base relocation rebasing from 0x140000000 -> Ring-3 sandbox!
 */
static volatile win64_vault_config_t __attribute__((used)) g_vault_cfg = {
    "NEXUS Win64 Security",
    "ACCESS GRANTED! Win64 PE32+ Vault Unlocked!",
    "ACCESS DENIED: Invalid Win64 Token.",
    "Debugger detected!",
    g_win64_secret.enc_token
};

static __attribute__((noinline)) int ends_with_exe_ci(const char *start, const char *end) {
    if ((end - start) < 4) {
        return 0;
    }
    const char *ext = end - 4;
    if (ext[0] != '.') return 0;
    if (ext[1] != 'e' && ext[1] != 'E') return 0;
    if (ext[2] != 'x' && ext[2] != 'X') return 0;
    if (ext[3] != 'e' && ext[3] != 'E') return 0;
    return 1;
}

__attribute__((noinline)) const char *extract_cmdline_token(const char *cmdline) {
    if (cmdline == NULL) {
        return "";
    }

    const char *p = cmdline;
    while (*p == ' ' || *p == '\t') {
        ++p;
    }
    if (*p == '\0') {
        return p;
    }

    /* Skip program name ("win64_vault.exe" or quoted "\"...win64_vault.exe\"") */
    if (*p == '"') {
        ++p;
        while (*p != '\0' && *p != '"') {
            ++p;
        }
        if (*p == '"') {
            ++p;
        }
        while (*p == ' ' || *p == '\t') {
            ++p;
        }
        return p;
    }

    const char *tok_start = p;
    while (*p != '\0' && *p != ' ' && *p != '\t') {
        ++p;
    }

    if (*p == ' ' || *p == '\t') {
        while (*p == ' ' || *p == '\t') {
            ++p;
        }
        return p;
    }

    /* Single token with no spaces: if it's the .exe name itself, no arg was supplied */
    if (ends_with_exe_ci(tok_start, p)) {
        return p;
    }
    return tok_start;
}

__attribute__((noinline)) int check_win64_token(const char *candidate) {
    if (candidate == NULL || candidate[0] == '\0') {
        return 0;
    }

    for (unsigned int i = 0; i < sizeof(g_win64_secret.enc_token); ++i) {
        unsigned char expected = (unsigned char)(g_win64_secret.enc_token[i] ^ 0x42U);
        unsigned char actual   = (unsigned char)candidate[i];

        if (actual <= 0x20U) {
            actual = 0;
        }
        if (actual != expected) {
            return 0;
        }
        if (expected == '\0') {
            return 1;
        }
    }
    return 0;
}

__attribute__((noinline)) void unlock_win64_vault(void) {
    OutputDebugStringA("[WIN64] Token verified! Unlocking PE32+ Vault...");
    MessageBoxA(NULL,
                "ACCESS GRANTED! Win64 PE32+ Vault Unlocked!",
                "NEXUS Win64 Security",
                MB_OK);
    ExitProcess(0);
}

__attribute__((noinline)) void WinMainCRTStartup(void) {
    if (IsDebuggerPresent()) {
        OutputDebugStringA("Debugger detected!");
        ExitProcess(99);
    }

    if (g_vault_cfg.cipher_token == NULL) {
        ExitProcess(98);
    }

    OutputDebugStringA("[WIN64] NEXUS Win64 PE32+ Vault challenge active.");

    const char *raw_cmd = GetCommandLineA();
    const char *arg_tok = extract_cmdline_token(raw_cmd);

    if (check_win64_token(arg_tok)) {
        unlock_win64_vault();
    } else {
        MessageBoxA(NULL,
                    "ACCESS DENIED: Invalid Win64 Token.",
                    "NEXUS Win64 Security",
                    MB_OK);
        ExitProcess(1);
    }
}
