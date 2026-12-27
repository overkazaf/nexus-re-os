/*
 * NEXUS-RE OS v8.1 ENTERPRISE // Clean-Room Windows x64 PE32+ Commercial DLL Target
 * =================================================================================
 * Target : `samples/win64_crypto_sdk.dll` (Native AMD64 PE32+ DLL, ImageBase 0x180000000)
 * Built  : `x86_64-w64-mingw32-gcc -shared -O1 -mno-sse -fno-stack-protector -nostdlib`
 *
 * Showcase workflows (100% Automated via AI RE-OS Agent or `.nx` Playbook):
 *   1) `open samples/win64_crypto_sdk.dll` -> PE32+ rebasing (0x180000000 -> 0x04100000),
 *      `IMAGE_EXPORT_DIRECTORY` symbol recovery, `.pdata` RUNTIME_FUNCTION unwind,
 *      `KERNEL32.dll` IAT synthesis, and UTF-16LE wide-string extraction (`wstrings`).
 *   2) `exports` / `modgraph` / `wstrings` / `pdc ComputeLicenseMac`
 *   3) `trace func ComputeLicenseMac 0xcafebabe` (Microsoft x64 `RCX` ABI micro-emulator!)
 *   4) `angr solve ComputeLicenseMac --ret <mac_hex>` (`Claripy` BV64 bijection inversion
 *      over Microsoft x64 `arg0_rcx` recovers `0xcafebabe`!)
 *   5) `bundle pack disk/win64_dll_bundle.tar ComputeLicenseMac` -> outputs clean `.dll`,
 *      C SDK header (`win64_dll_sdk.h`), reconstructed C99 (`win64_dll_reconstructed.c`),
 *      and standalone runnable Python 3 reproduction script (`win64_dll_repro.py`)!
 */

#include <windows.h>
#include <stdint.h>

/* UTF-16LE wide-string watermark for `wstrings` + XREF recovery */
__attribute__((used))
static const wchar_t g_dll_wide_product[] = L"NEXUS_WIN64_DLL_SDK_v8.1";

__attribute__((used))
static const char g_dll_ascii_banner[] = "NEXUS Enterprise Win64 Crypto & License DLL v8.1";

/* XOR-0x3C encoded token: "WIN64{dll_auto_re_ok}" ^ 0x3C */
typedef struct __attribute__((packed)) {
    unsigned char pre[4];
    unsigned char enc[22];
    unsigned char post[4];
} dll_secret_blob_t;

__attribute__((section(".data"), used))
static dll_secret_blob_t g_dll_secret = {
    { 0xFF, 0xFF, 0xFF, 0xFF },
    {
        0x6B, 0x75, 0x72, 0x0A, 0x08, 0x47, 0x58, 0x50,
        0x50, 0x63, 0x5D, 0x49, 0x48, 0x53, 0x63, 0x4E,
        0x59, 0x63, 0x53, 0x57, 0x41, 0x3C
    },
    { 0xFF, 0xFF, 0xFF, 0xFF }
};

/*
 * Export #1: 64-bit Reversible Hardware-ID License MAC (`__ms_fastcall`: hw_id in RCX)
 * Bijection steps:
 *   h = hw_id ^ 0x57494E3634444C4CULL ("WIN64DLL")
 *   h = (h * 0x100000001B3ULL) ^ (h >> 19)
 *   h = (h + 0x9E3779B97F4A7C15ULL) ^ (h >> 29)
 */
__declspec(dllexport) __attribute__((noinline))
uint64_t ComputeLicenseMac(uint64_t hw_id) {
    uint64_t h = hw_id ^ 0x57494E3634444C4CULL;
    h = (h * 0x100000001B3ULL) ^ (h >> 19);
    h = (h + 0x9E3779B97F4A7C15ULL) ^ (h >> 29);
    return h;
}

/* Export #2: Verify XOR-encoded enterprise serial token */
__declspec(dllexport) __attribute__((noinline))
int VerifyEnterpriseSerial(const char *candidate) {
    if (!candidate) {
        return 0;
    }
    const unsigned char *enc = g_dll_secret.enc;
    for (int i = 0; i < 22; ++i) {
        unsigned char expected = (unsigned char)(enc[i] ^ 0x3CU);
        unsigned char got      = (unsigned char)candidate[i];
        if (got != expected) {
            return 0;
        }
        if (expected == 0U) {
            return 1;
        }
    }
    return 0;
}

/* Export #3: Query SDK banner & touch KERNEL32 import + UTF-16LE wide string XREF */
__declspec(dllexport) __attribute__((noinline))
const void *GetSdkWideIdentity(uint32_t *out_pid_opt) {
    if (out_pid_opt) {
        *out_pid_opt = (uint32_t)GetCurrentProcessId();
    }
    return (const void *)g_dll_wide_product;
}

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    (void)hinstDLL;
    (void)lpvReserved;
    if (fdwReason == DLL_PROCESS_ATTACH) {
        volatile const char *b = g_dll_ascii_banner;
        (void)b;
    }
    return TRUE;
}
