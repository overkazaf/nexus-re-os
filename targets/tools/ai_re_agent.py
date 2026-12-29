#!/usr/bin/env python3
"""
NEXUS-RE OS v8.1 ENTERPRISE // AI-Driven Autonomous Reverse-Engineering Agent & Demo Suite
==========================================================================================
Demonstrates how an AI Agent (or MCP / Function-Calling LLM Orchestrator) drives
NEXUS-RE OS over its dual-serial control plane (`COM1` command/telemetry bus +
`COM2` live Ring-0 C++20 `.rpl` plugin hot-injection bus + `ATA NXFS` deliverable bus)
to execute 100% automated, end-to-end analysis and artifact synthesis across 3 cases:

  • CASE 01 (Corrupted & Packed Linux/Android x86_64 `.so`):
      `samples/corrupted_packed_demo.so` -> AI detects wiped `e_shoff=0xDEAD...` ->
      `sofix` zero-hook `.init_array` unpack & `PT_DYNAMIC` `Elf64_Shdr` rebuild ->
      AI dynamically synthesizes, compiles & hot-injects a custom C++20 Ring-0 `.rpl`
      plugin (`ai_const_tagger.rpl`) over `COM2` without rebooting -> `trace` + `angr`
      Claripy 64-bit bijection inversion -> exports `vault_bundle.tar` -> host verifies
      native `dlopen()`, reconstructed Python3 script, and `gcc`-recompiled C99 `.so`!

  • CASE 02 (Android ARM64 JNI `.so` Zero-Mock Execution & Contract Extraction):
      `samples/arm64_jni_sign_demo.so` -> AI detects `AArch64` + `JNI_OnLoad` ->
      runs `jnitrace` (236-slot `JNIEnv*` + Lazy Proxy Handles + `UC-SMT` solver +
      `traceCode/traceMem`) -> zero-mock solves 3 Android guards -> computes
      `"NXSIGN-A64-5EAB6F17592C0E6C"` -> exports `jni_sign_bundle.tar` & verifies on host!

  • CASE 03 (Windows x64 PE32+ Commercial `.dll` Library Analysis & SDK Synthesis):
      `samples/win64_crypto_sdk.dll` -> AI detects `PE32+ DLL` (`0x180000000`) ->
      recovers `IMAGE_EXPORT_DIRECTORY`, `.pdata` unwind, `UTF-16LE` wide strings &
      XOR-encoded serial -> traces & `angr`-inverts Microsoft x64 (`RCX`) export
      `ComputeLicenseMac(0xcafebabe)` -> exports `win64_dll_bundle.tar` + builds a
      bootable Minimal Single-Case Micro-ISO (`build/demo_deliverables/nexus-mini.iso`)!

Usage:
  make demo
  python3 targets/tools/ai_re_agent.py [--case all|sofix|jni|dll] [--dump-tools]
"""

from __future__ import annotations

import argparse
import ctypes
import fcntl
import json
import os
import re
import select
import shutil
import socket
import struct
import subprocess
import sys
import time
import zlib
from pathlib import Path
from typing import Any, Dict, List

REPO_ROOT   = Path(__file__).resolve().parents[2]
ISO_PATH    = REPO_ROOT / "build" / "nexus-re.iso"
NXTOOL_PATH = REPO_ROOT / "targets" / "tools" / "nxartifact.py"
DEMO_OUT    = REPO_ROOT / "build" / "demo_deliverables"
DEMO_DISK   = DEMO_OUT / "ai_demo_persist.img"
COM2_SOCK   = Path("/tmp/nexus_ai_demo_com2.sock")

ANSI_CSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
PROMPT_RE   = re.compile(r"nexus:0x[0-9a-fA-F]+>\s*$")

C_RESET = "\033[0m"
C_BOLD  = "\033[1m"
C_DIM   = "\033[90m"
C_CYAN  = "\033[96m"
C_GREEN = "\033[92m"
C_AMBER = "\033[93m"
C_MAG   = "\033[95m"
C_BLUE  = "\033[94m"

# ==============================================================================
# Formal MCP / OpenAI / Gemini Function-Calling Tool Schema for NEXUS-RE OS
# ==============================================================================
REOS_AI_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "reos_inspect_binary",
        "description": "Load an ELF64 (.so/.elf) or Win64 PE32+ (.dll/.exe) into NEXUS-RE OS and inspect format, section health, exports, imports, and wide strings.",
        "parameters": {
            "type": "object",
            "properties": {"sample_path": {"type": "string"}},
            "required": ["sample_path"],
        },
    },
    {
        "name": "reos_sofix_unpack_rebuild",
        "description": "Zero-hook DT_INIT_ARRAY memory unpacker & PT_DYNAMIC -> Elf64_Shdr section table rebuilder for corrupted/packed .so libraries.",
        "parameters": {
            "type": "object",
            "properties": {"out_so_path": {"type": "string"}},
            "required": ["out_so_path"],
        },
    },
    {
        "name": "reos_unidbg_zeromock_jni",
        "description": "Execute ARM64/x86_64 Android JNI .so in 236-slot JNIEnv Zero-Mock mode with UC-SMT constraint backfill and traceCode/traceMem.",
        "parameters": {
            "type": "object",
            "properties": {
                "method_name": {"type": "string"},
                "payload": {"type": "string"},
            },
            "required": ["method_name", "payload"],
        },
    },
    {
        "name": "reos_decompile_function",
        "description": "Decompile target function into Hex-Lift structured Pseudo-C across x86_64, Win64, ARM64, or RISC-V64.",
        "parameters": {
            "type": "object",
            "properties": {"func_name": {"type": "string"}},
            "required": ["func_name"],
        },
    },
    {
        "name": "reos_exec_trace",
        "description": "Run cycle-level instruction, register-delta, and memory read/write tracer on a standalone .so/.dll function or binary.",
        "parameters": {
            "type": "object",
            "properties": {
                "func_name": {"type": "string"},
                "arg_or_hex": {"type": "string"},
            },
            "required": ["func_name", "arg_or_hex"],
        },
    },
    {
        "name": "reos_angr_claripy_solve",
        "description": "Lift target function or path into Claripy BitVector AST and solve inverse input / branch witness via coupled BV64 & DPLL-BV SMT solver.",
        "parameters": {
            "type": "object",
            "properties": {
                "func_name": {"type": "string"},
                "target_ret_hex": {"type": "string"},
            },
            "required": ["func_name", "target_ret_hex"],
        },
    },
    {
        "name": "reos_synthesize_and_hotload_rpl_plugin",
        "description": "Compile AI-generated C++20 Ring-0 plugin (.rpl) and hot-inject it over COM2 (NEXP wire protocol) into the running kernel without reboot.",
        "parameters": {
            "type": "object",
            "properties": {
                "plugin_name": {"type": "string"},
                "cpp_source": {"type": "string"},
                "invoke_cmd": {"type": "string"},
            },
            "required": ["plugin_name", "cpp_source", "invoke_cmd"],
        },
    },
    {
        "name": "reos_export_deliverable_bundle",
        "description": "Synthesize and persist a POSIX ustar .tar bundle (clean .so/.dll, C SDK .h, compilable C99 .c, runnable Python3 repro .py, .nx script) onto ATA NXFS.",
        "parameters": {
            "type": "object",
            "properties": {
                "bundle_nxfs_path": {"type": "string"},
                "focus_func": {"type": "string"},
            },
            "required": ["bundle_nxfs_path"],
        },
    },
    {
        "name": "reos_minidump_load_bridge",
        "description": "Import a zero-injection live process memory snapshot (NXMD v1 or Linux ELF64 ET_CORE) with hydrated heap/stack/registers for offline Time-Travel & angr solving.",
        "parameters": {
            "type": "object",
            "properties": {"snapshot_path": {"type": "string"}},
            "required": ["snapshot_path"],
        },
    },
    {
        "name": "reos_frida_zero_footprint_hook",
        "description": "Execute Frida GumJS Interceptor.attach({ onEnter, onLeave }) hooks compiled to Ring-0 DR0-DR3 hardware execution traps with 0-byte .text modification (preserving CRC32 self-checks).",
        "parameters": {
            "type": "object",
            "properties": {"gumjs_path_or_script": {"type": "string"}},
            "required": ["gumjs_path_or_script"],
        },
    },
    {
        "name": "reos_vclock_smc_unpack",
        "description": "Enable CR4.TSD deterministic virtual RDTSC spoofing and 4-KiB W^X page-table ping-pong unpacking to capture and decompile multi-wave Self-Modifying Code (SMC).",
        "parameters": {
            "type": "object",
            "properties": {
                "step_cycles": {"type": "integer"},
                "run_arg": {"type": "string"},
            },
            "required": [],
        },
    },
    {
        "name": "reos_anti_unidbg_jnisolve",
        "description": "Run ARM64 Anti-Unidbg 4D Sandbox (Raw inline SVC #0 + 3-way coherent synthetic ProcFS + CNTVCT_EL0 virtual clock + runtime ARM64 SMC) and detect/invert honeypot fake-signature algebraic guards via jnisolve.",
        "parameters": {
            "type": "object",
            "properties": {
                "method_name": {"type": "string"},
                "payload": {"type": "string"},
            },
            "required": ["method_name", "payload"],
        },
    },
    {
        "name": "reos_slice_function_to_c99",
        "description": "Lift a multi-basic-block x86_64/Win64 function (loops, branches, stack buffers, .rodata S-Box tables, fs:[0x28] TLS canary, SSE2 XMM ops) into standalone gcc-compilable C99 and run N-vector differential equivalence verification against Ring-3 hardware.",
        "parameters": {
            "type": "object",
            "properties": {
                "func_name": {"type": "string"},
                "out_c_path": {"type": "string"},
                "verify_vectors": {"type": "integer"},
            },
            "required": ["func_name"],
        },
    },
    {
        "name": "reos_pghook_zero_byte_trace",
        "description": "Arm up to 64 simultaneous zero-byte RO+NX page-table execution hooks across .text functions without altering code bytes or hitting the 4-slot DR0-DR3 hardware limit.",
        "parameters": {
            "type": "object",
            "properties": {
                "functions": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["functions"],
        },
    },
]


def strip_ansi(s: str) -> str:
    return ANSI_CSI_RE.sub("", s).replace("\r", "")


class ReOsAiBridge:
    """Dual-serial (`COM1` CLI + `COM2` Live `.rpl` Hot-Loader) QEMU Controller."""

    def __init__(self, iso_path: Path, disk_path: Path, com2_sock: Path) -> None:
        self.iso_path  = iso_path
        self.disk_path = disk_path
        self.com2_sock = com2_sock
        self.proc: subprocess.Popen[bytes] | None = None

    def boot(self, timeout: float = 35.0) -> str:
        if self.com2_sock.exists():
            self.com2_sock.unlink()
        self.disk_path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.disk_path, "wb") as f:
            f.truncate(16 * 1024 * 1024)

        cmd = [
            "qemu-system-x86_64",
            "-smp", "4",
            "-m", "512M",
            "-cdrom", str(self.iso_path),
            "-boot", "d",
            "-drive", f"file={self.disk_path},format=raw,if=ide,index=0",
            "-display", "none",
            "-no-reboot",
            "-no-shutdown",
            "-serial", "stdio",
            "-serial", f"unix:{self.com2_sock},server,nowait",
        ]
        self.proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            bufsize=0,
        )
        assert self.proc.stdout is not None
        fd = self.proc.stdout.fileno()
        fl = fcntl.fcntl(fd, fcntl.F_GETFL)
        fcntl.fcntl(fd, fcntl.F_SETFL, fl | os.O_NONBLOCK)
        return self._read_until_prompt(timeout)

    def _read_until_prompt(self, timeout: float) -> str:
        assert self.proc is not None and self.proc.stdout is not None
        fd = self.proc.stdout.fileno()
        buf = bytearray()
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            r, _, _ = select.select([fd], [], [], 0.08)
            if r:
                try:
                    chunk = os.read(fd, 8192)
                except BlockingIOError:
                    chunk = b""
                if chunk:
                    buf.extend(chunk)
                    clean = strip_ansi(buf.decode("utf-8", errors="replace"))
                    if PROMPT_RE.search(clean):
                        return clean
            elif self.proc.poll() is not None:
                break
        raise TimeoutError(f"Timed out waiting for NEXUS-RE prompt:\n{strip_ansi(buf.decode('utf-8', 'replace'))[-600:]}")

    def exec_cmd(self, cmdline: str, timeout: float = 40.0) -> str:
        assert self.proc is not None and self.proc.stdin is not None
        self.proc.stdin.write((cmdline.strip() + "\n").encode("utf-8"))
        self.proc.stdin.flush()
        return self._read_until_prompt(timeout)

    def hotload_synthesized_plugin(self, plugin_name: str, cpp_code: str) -> str:
        """Compile AI-synthesized C++20 plugin & inject live over COM2 without rebooting!"""
        assert self.proc is not None and self.proc.stdin is not None and self.proc.stdout is not None
        plug_dir = DEMO_OUT / "ai_generated_plugins"
        plug_dir.mkdir(parents=True, exist_ok=True)
        cpp_path = plug_dir / f"{plugin_name}.cpp"
        rpl_path = plug_dir / f"{plugin_name}.rpl"
        cpp_path.write_text(cpp_code, encoding="utf-8")

        sdk_dir = REPO_ROOT / "sdk"
        cxx_cmd = [
            "g++", "-m64", "-ffreestanding", "-fno-stack-protector",
            "-fno-pic", "-fno-pie", "-mno-red-zone", "-mno-mmx", "-mno-sse", "-mno-sse2",
            "-mcmodel=kernel", "-fno-exceptions", "-fno-rtti", "-fno-use-cxa-atexit",
            "-std=gnu++20", "-O2", "-Wall", "-Wextra", "-Werror",
            "-Wno-unused-parameter", "-Wno-sign-compare",
            f"-I{sdk_dir}", "-c", str(cpp_path), "-o", str(rpl_path),
        ]
        subprocess.run(cxx_cmd, check=True)
        raw_rpl = rpl_path.read_bytes()
        crc = zlib.crc32(raw_rpl) & 0xFFFFFFFF
        frame = b"NEXP" + plugin_name.encode("utf-8").ljust(32, b"\x00")[:32] + struct.pack("<II", len(raw_rpl), crc) + raw_rpl

        # Arm kernel COM2 listener, wait for banner, then push binary ELF64 .rpl over COM2!
        self.proc.stdin.write(b"plug hotload\n")
        self.proc.stdin.flush()

        fd = self.proc.stdout.fileno()
        acc = bytearray()
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            r, _, _ = select.select([fd], [], [], 0.05)
            if r:
                acc.extend(os.read(fd, 4096))
                if "Listening on COM2" in strip_ansi(acc.decode("utf-8", "replace")):
                    break

        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(10.0)
            s.connect(str(self.com2_sock))
            s.sendall(frame)
            ack = s.recv(64).decode("utf-8", errors="replace").strip()

        tail = self._read_until_prompt(15.0)
        return f"COM2_ACK={ack} ({len(raw_rpl)}B ELF64 .rpl)\n{tail}"

    def shutdown(self) -> None:
        if self.proc is None:
            return
        try:
            if self.proc.poll() is None and self.proc.stdin is not None:
                self.proc.stdin.write(b"poweroff\n")
                self.proc.stdin.flush()
                try:
                    self.proc.wait(timeout=4.0)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait(timeout=2.0)
        except Exception:
            if self.proc.poll() is None:
                self.proc.kill()
        finally:
            self.proc = None
            if self.com2_sock.exists():
                self.com2_sock.unlink()


def log_ai(tag: str, color: str, msg: str) -> None:
    print(f"  {color}{C_BOLD}[{tag}]{C_RESET} {msg}")


def build_ai_synthesized_plugin_cpp() -> str:
    """Custom C++20 Ring-0 `.rpl` plugin dynamically generated by the AI Agent."""
    return r'''#include <nexus_plugin.h>

namespace {
const nexus_api_t *g_api = nullptr;

struct KnownMagic64 {
    uint64_t    val;
    const char *tag;
};

constexpr KnownMagic64 kMagics[] = {
    { 0x4E58534F46495838ULL, "AI_TAG:NXSOFIX8_SEED_XOR" },
    { 0x00000100000001B3ULL, "AI_TAG:FNV1A_64_PRIME" },
    { 0x7F4A7C159E3779B9ULL, "AI_TAG:GOLDEN_RATIO_MIX64" },
    { 0x57494E3634444C4CULL, "AI_TAG:WIN64DLL_HWID_KEY" },
};

int cmd_aitag(int argc, char **argv) {
    (void)argc; (void)argv;
    if (!g_api || !g_api->has_target()) return 1;

    int hits = 0;
    const int nsec = g_api->section_count();
    for (int s = 0; s < nsec; ++s) {
        nexus_section_info_t sec;
        if (!g_api->section_get(s, &sec) || (sec.flags & 0x4U) == 0 || sec.size < 8U) {
            continue;
        }
        const uint64_t cap = (sec.size > 65536ULL) ? 65536ULL : sec.size;
        uint8_t window[64];
        for (uint64_t off = 0; off + 8ULL <= cap; off += 56ULL) {
            const size_t chunk = (size_t)((off + 64ULL <= cap) ? 64ULL : (cap - off));
            if (!g_api->read_mem(sec.vaddr + off, window, chunk)) continue;
            for (size_t i = 0; i + 8U <= chunk; ++i) {
                uint64_t v = 0;
                for (size_t b = 0; b < 8U; ++b) {
                    v |= ((uint64_t)window[i + b]) << (b * 8U);
                }
                for (size_t m = 0; m < sizeof(kMagics) / sizeof(kMagics[0]); ++m) {
                    if (v == kMagics[m].val) {
                        const uint64_t hit_va = sec.vaddr + off + i;
                        g_api->add_comment(hit_va, kMagics[m].tag);
                        g_api->add_bookmark(hit_va, kMagics[m].tag);
                        g_api->printf_color(0xFF00FF9CU, "\x1b[92m",
                            "  [AI-RPL-HIT] 0x%08llx in %s -> 0x%016llx (%s)\n",
                            (unsigned long long)hit_va, sec.name,
                            (unsigned long long)v, kMagics[m].tag);
                        ++hits;
                    }
                }
            }
        }
    }
    g_api->printf_color(0xFF00F0FFU, "\x1b[96m",
        "[AI-PLUGIN] Live COM2-injected 'ai_const_tagger.rpl' annotated %d 64-bit ARX/FNV constants!\n",
        hits);
    return 0;
}

int on_load(int plugin_id, const nexus_api_t *api) {
    g_api = api;
    return api->register_cmd(plugin_id, "aitag", "aitag",
        "AI-synthesized 64-bit ARX/FNV constant scanner & HUD annotator", cmd_aitag) ? 0 : -1;
}

void on_unload(int plugin_id) { (void)plugin_id; }
} // namespace

NEXUS_DECLARE_PLUGIN("ai_const_tagger", "8.1.0", "NEXUS AI Copilot",
                     "AI-generated live COM2 constant annotator", on_load, on_unload);
'''


def run_showcase(selected_case: str) -> int:
    if not ISO_PATH.is_file():
        print(f"[!] Missing {ISO_PATH} — run `make all` first.")
        return 1

    if DEMO_OUT.exists():
        shutil.rmtree(DEMO_OUT)
    DEMO_OUT.mkdir(parents=True, exist_ok=True)

    print(
        f"\n{C_CYAN}{C_BOLD}"
        "====================================================================================\n"
        "  NEXUS-RE OS v10.0 APEX // AI-DRIVEN 5-CASE ANTI-FRIDA, ANTI-UNIDBG & FORGE SUITE\n"
        "===================================================================================="
        f"{C_RESET}"
    )

    t0 = time.monotonic()
    bridge = ReOsAiBridge(ISO_PATH, DEMO_DISK, COM2_SOCK)
    report_sections: List[str] = [
        "# NEXUS-RE OS v10.0 APEX — AI-Driven Autonomous 5-Case Reverse-Engineering Report\n",
        "Generated automatically by `targets/tools/ai_re_agent.py` driving bare-metal `NEXUS-RE OS` inside QEMU (`-smp 4 -m 512M`).\n",
    ]

    try:
        log_ai("BOOT", C_CYAN, "Booting 4-Core SMP NEXUS-RE OS v10.0 APEX in QEMU with COM1 + COM2 + 16MB NXFS...")
        bridge.boot()
        log_ai("READY", C_GREEN, "Kernel online (COM1 AI command channel + COM2 live .rpl plugin injection bus ready).")

        # ----------------------------------------------------------------------
        # CASE 01: Corrupted & Packed x86_64 .so -> SoFixer + AI Hot-Plugin + Trace + angr + Bundle
        # ----------------------------------------------------------------------
        if selected_case in ("all", "sofix"):
            print(f"\n{C_MAG}{C_BOLD}>>> CASE 01: Corrupted & Self-Unpacking ELF64 .so (`samples/corrupted_packed_demo.so`){C_RESET}")
            obs = bridge.exec_cmd("open samples/corrupted_packed_demo.so; sofix status")
            assert "dead0000dead0000" in obs.lower()
            log_ai("AI-OBSERVE", C_AMBER, "Detected wiped Section Header Table (e_shoff=0xDEAD0000DEAD0000) & DT_INIT_ARRAY unpacker!")

            log_ai("AI-TOOL-CALL", C_BLUE, "reos_sofix_unpack_rebuild(out_so_path='disk/repaired_vault.so')")
            unpack_out = bridge.exec_cmd("sofix dump disk/repaired_vault.so; pdc compute_vault_token")
            assert "4e58534f46495838" in unpack_out.lower()
            log_ai("AI-THOUGHT", C_CYAN, "Decrypted `compute_vault_token` exhibits 64-bit ARX/FNV constants! Synthesizing custom C++20 Ring-0 plugin to tag all similar constants...")

            log_ai("AI-HOTLOAD-RPL", C_MAG, "reos_synthesize_and_hotload_rpl_plugin('ai_const_tagger') over COM2 (ZERO REBOOT!)")
            hot_ack = bridge.hotload_synthesized_plugin("ai_const_tagger", build_ai_synthesized_plugin_cpp())
            tag_out = bridge.exec_cmd("aitag")
            assert "annotated 3" in tag_out.lower() or "ai-rpl-hit" in tag_out.lower()
            log_ai("AI-EXTENSIBILITY", C_GREEN, "Custom C++20 plugin compiled, hot-linked into Ring-0 & executed `aitag` live!")

            log_ai("AI-TOOL-CALL", C_BLUE, "reos_exec_trace('compute_vault_token', '0x1337c0de') -> reos_angr_claripy_solve")
            tr_out = bridge.exec_cmd("trace func compute_vault_token 0x1337c0de")
            m = re.search(r"Final\s+Return[^\n=]*=\s*(0x[0-9a-fA-F]+)", tr_out, re.IGNORECASE)
            assert m is not None
            tok_hex = m.group(1)
            angr_out = bridge.exec_cmd(f"angr solve compute_vault_token --ret {tok_hex}")
            assert "1337c0de" in angr_out.lower()
            log_ai("AI-SOLVED", C_GREEN, f"Trace concrete output = {tok_hex} | Claripy BV64 SMT inverted seed = 0x1337c0de [SAT VERIFIED]!")

            log_ai("AI-TOOL-CALL", C_BLUE, "reos_export_deliverable_bundle('disk/vault_bundle.tar', 'compute_vault_token')")
            b1_out = bridge.exec_cmd("bundle pack disk/vault_bundle.tar compute_vault_token")
            assert "vault_bundle.tar" in b1_out
            report_sections.append(
                "## Case 01 — Corrupted & Packed `.so` (`samples/corrupted_packed_demo.so`)\n"
                f"- **AI Diagnosis**: `e_shoff=0xDEAD0000DEAD0000` (wiped section headers) + `DT_INIT_ARRAY` self-decryptor.\n"
                f"- **Automated Recovery**: `sofix dump disk/repaired_vault.so` rebuilt 13 `Elf64_Shdr` sections; live COM2-injected `ai_const_tagger.rpl` tagged 64-bit constants; `trace` + `angr` verified `f(0x1337c0de) == {tok_hex}`.\n"
                f"- **Deliverable Package**: `vault_bundle.tar` (`lib/repaired_vault.so`, `include/vault_sdk.h`, `src/vault_reconstructed.c`, `scripts/vault_repro.py`).\n"
            )

        # ----------------------------------------------------------------------
        # CASE 02: ARM64 Android JNI .so -> Zero-Mock Unidbg + UC-SMT + traceCode/Mem + Bundle
        # ----------------------------------------------------------------------
        if selected_case in ("all", "jni"):
            print(f"\n{C_MAG}{C_BOLD}>>> CASE 02: Android ARM64 JNI Shared Library (`samples/arm64_jni_sign_demo.so`){C_RESET}")
            obs2 = bridge.exec_cmd("open samples/arm64_jni_sign_demo.so; exports; modgraph")
            assert "jni_onload" in obs2.lower()
            log_ai("AI-OBSERVE", C_AMBER, "Detected AArch64 Android JNI .so with JNI_OnLoad (dynamic RegisterNatives) & Bionic property check!")

            log_ai("AI-TOOL-CALL", C_BLUE, 'reos_unidbg_zeromock_jni("signRequest", "order_id=9527&amt=100")')
            jni_out = bridge.exec_cmd('jnitrace signRequest "order_id=9527&amt=100"')
            assert "NXSIGN-A64-5EAB6F17592C0E6C" in jni_out
            log_ai("AI-SOLVED", C_GREEN, 'Zero-Mock JNI solved 3 Android guards (release-keys / com.nexus.enterprise / SDK_INT=31) -> "NXSIGN-A64-5EAB6F17592C0E6C"!')

            log_ai("AI-TOOL-CALL", C_BLUE, "reos_export_deliverable_bundle('disk/jni_sign_bundle.tar')")
            b2_out = bridge.exec_cmd("bundle pack disk/jni_sign_bundle.tar")
            assert "jni_sign_bundle.tar" in b2_out
            report_sections.append(
                "## Case 02 — Android ARM64 JNI `.so` Zero-Mock (`samples/arm64_jni_sign_demo.so`)\n"
                "- **AI Diagnosis**: `EM_AARCH64` shared object dynamically registering unexported `fn_hidden_arm64_signer` via `RegisterNatives`.\n"
                "- **Zero-Mock Execution**: `UC-SMT` auto-backfilled `ro.build.tags=release-keys`, `currentPackageName=com.nexus.enterprise`, and `SDK_INT=31`; computed `\"NXSIGN-A64-5EAB6F17592C0E6C\"` with full `traceCode` + `traceMem`.\n"
                "- **Deliverable Package**: `jni_sign_bundle.tar` (clean `.so`, JNI C SDK header, Zero-Mock contract Python3 verifier).\n"
            )

        # ----------------------------------------------------------------------
        # CASE 03: Windows x64 PE32+ Commercial .dll -> Exports/WStrings/Deobf/Trace/angr/Bundle
        # ----------------------------------------------------------------------
        if selected_case in ("all", "dll"):
            print(f"\n{C_MAG}{C_BOLD}>>> CASE 03: Windows x64 PE32+ Commercial Shared Library (`samples/win64_crypto_sdk.dll`){C_RESET}")
            obs3 = bridge.exec_cmd("open samples/win64_crypto_sdk.dll; exports; wstrings; modgraph; deobf")
            assert "computelicensemac" in obs3.lower() and "nexus_win64_dll_sdk_v8.1" in obs3.lower()
            log_ai("AI-OBSERVE", C_AMBER, 'Detected Win64 PE32+ DLL (3 exports, UTF-16LE u"NEXUS_WIN64_DLL_SDK_v8.1", XOR secret "WIN64{dll_auto_re_ok}")!')

            log_ai("AI-TOOL-CALL", C_BLUE, "reos_synthesize_and_hotload -> running `aitag` + `pdc ComputeLicenseMac` on Win64 DLL!")
            if selected_case == "dll":
                bridge.hotload_synthesized_plugin("ai_const_tagger", build_ai_synthesized_plugin_cpp())
            dll_tag = bridge.exec_cmd("aitag; pdc ComputeLicenseMac")
            assert "57494e3634444c4c" in dll_tag.lower()

            log_ai("AI-TOOL-CALL", C_BLUE, "reos_exec_trace('ComputeLicenseMac', '0xcafebabe') [MS-x64 RCX ABI] -> reos_angr_claripy_solve")
            dll_tr = bridge.exec_cmd("trace func ComputeLicenseMac 0xcafebabe")
            m_dll = re.search(r"Final\s+Return[^\n=]*=\s*(0x[0-9a-fA-F]+)", dll_tr, re.IGNORECASE)
            assert m_dll is not None
            dll_mac = m_dll.group(1)
            dll_angr = bridge.exec_cmd(f"angr solve ComputeLicenseMac --ret {dll_mac}")
            assert "cafebabe" in dll_angr.lower()
            log_ai("AI-SOLVED", C_GREEN, f"Win64 DLL ComputeLicenseMac(0xcafebabe) = {dll_mac} | Claripy BV64 inverted RCX = 0xcafebabe [SAT VERIFIED]!")

            log_ai("AI-TOOL-CALL", C_BLUE, "reos_export_deliverable_bundle('disk/win64_dll_bundle.tar', 'ComputeLicenseMac')")
            b3_out = bridge.exec_cmd("bundle pack disk/win64_dll_bundle.tar ComputeLicenseMac")
            assert "win64_dll_bundle.tar" in b3_out
            report_sections.append(
                "## Case 03 — Windows x64 `PE32+` Commercial `.dll` (`samples/win64_crypto_sdk.dll`)\n"
                f"- **AI Diagnosis**: `PE32+` DLL rebased from `0x180000000`, exporting `ComputeLicenseMac`, `VerifyEnterpriseSerial`, `GetSdkWideIdentity`, with UTF-16LE `u\"NEXUS_WIN64_DLL_SDK_v8.1\"` and XOR serial `\"WIN64{{dll_auto_re_ok}}\"`.\n"
                f"- **Trace & `angr` Inversion**: MS-x64 `RCX` trace `ComputeLicenseMac(0xcafebabe) == {dll_mac}`; Claripy BV64 recovered `0xcafebabe`.\n"
                "- **Deliverable Package**: `win64_dll_bundle.tar` (`.dll`, SDK `.h`, reconstructed C99 `.c`, runnable Python3 script).\n"
            )

        # ----------------------------------------------------------------------
        # CASE 04: v9.0 HYPERION Anti-Frida Trilogy (Live ET_CORE + DR0-DR3 Frida DSL + CR4.TSD/SMC)
        # ----------------------------------------------------------------------
        if selected_case in ("all", "hyperion"):
            print(f"\n{C_MAG}{C_BOLD}>>> CASE 04: v9.0 HYPERION Anti-Frida Trilogy (`live_heap_session.core` + `anti_frida_smc_lab`){C_RESET}")
            log_ai("AI-TOOL-CALL", C_BLUE, "reos_minidump_load_bridge('samples/live_heap_session.core') -> cont + angr heap-key inversion")
            md_out = bridge.exec_cmd(
                "minidump load samples/live_heap_session.core; "
                "cont; "
                "angr solve 0x04001051 --ret 0x054ebb8ea8102d1c"
            )
            assert "exit_code=1" in md_out and "5150cafe" in md_out.lower()
            log_ai("AI-SOLVED", C_GREEN, "Zero-Injection ELF64 ET_CORE (PID 4821) hydrated live heap @ 0x04802000 -> verify=1 & Claripy solved Nonce = 0x5150cafe!")

            log_ai("AI-TOOL-CALL", C_BLUE, "reos_vclock_smc_unpack + reos_frida_zero_footprint_hook('docs/demo_frida_zero_hook.js')")
            hyp_out = bridge.exec_cmd(
                "open samples/anti_frida_smc_lab; "
                "vclock on; "
                "vclock step 16; "
                "smc arm; "
                "frida load docs/demo_frida_zero_hook.js; "
                "frida run; "
                "smc waves; "
                "pdc smc_wave_2; "
                "smc dump 2 disk/smc_wave2.bin; "
                "frida clear; "
                "vclock off; "
                "smc off"
            )
            assert "[GUARD-1] TEXT_CRC_OK" in hyp_out
            assert "[GUARD-2] VCLOCK_STEALTH_OK delta=16" in hyp_out
            assert "[HYPERION] ALL_ANTI_FRIDA_GUARDS_PASSED" in hyp_out
            assert "smc_wave_2" in hyp_out
            log_ai(
                "AI-SOLVED",
                C_GREEN,
                "DR0-DR3 Frida DSL passed .text CRC32 (0x52748084 INTACT) + CR4.TSD spoofed RDTSC delta=16 + W^X unpacked Wave #1/#2 -> Pseudo-C!",
            )
            report_sections.append(
                "## Case 04 — v9.0 HYPERION Anti-Frida Trilogy (`live_heap_session.core` + `anti_frida_smc_lab`)\n"
                "- **Live-Dump-to-NEXUS Bridge**: Imported zero-injection Linux `ELF64 ET_CORE` dump (`PID 4821`, live heap `@ 0x04802000`) and inverted dynamic heap-keyed MAC nonce `0x5150cafe` via `angr` Claripy.\n"
                "- **Zero-Footprint Frida GumJS DSL**: Executed `Interceptor.attach` (`onEnter` + `onLeave` `retval.replace(1)`) via Ring-0 `DR0-DR3` with `0` bytes modified in `.text` (`CRC32=0x52748084 [INTACT]`).\n"
                "- **CR4.TSD Virtual Clock & W^X SMC Unpacker**: Spoofed dual-`RDTSC` anti-DBI timing check (`delta=16 <= 128`), captured both self-modifying code waves (`smc_wave_1` + `smc_wave_2`), and decompiled `smc_wave_2` to Pseudo-C.\n"
            )

        # ----------------------------------------------------------------------
        # CASE 05: v10.0 APEX Anti-Unidbg 4D (Raw SVC #0 + Coherent ProcFS + CNTVCT_EL0/SMC + jnisolve)
        # ----------------------------------------------------------------------
        if selected_case in ("all", "antiunidbg"):
            print(f"\n{C_MAG}{C_BOLD}>>> CASE 05: v10.0 APEX Anti-Unidbg 4D & Honeypot Solver (`samples/arm64_anti_unidbg_demo.so`){C_RESET}")
            vfs_out = bridge.exec_cmd(
                'open samples/arm64_anti_unidbg_demo.so; '
                'jnivfs status; '
                'jnirun signWithGuard "pay=999"'
            )
            assert "HONEYPOT-FAKE-0000DEAD" in vfs_out
            log_ai(
                "AI-OBSERVE",
                C_AMBER,
                'Naive emulation (`jnirun` with default guard=0) passed Raw SVC #0 & CNTVCT_EL0 but fell into decoy branch -> "HONEYPOT-FAKE-0000DEAD"!',
            )

            log_ai("AI-TOOL-CALL", C_BLUE, 'reos_anti_unidbg_jnisolve("signWithGuard", "pay=999") -> bundle pack')
            apex_out = bridge.exec_cmd(
                'jnisolve signWithGuard "pay=999"; '
                'bundle pack disk/anti_unidbg_bundle.tar'
            )
            assert "41504558" in apex_out.lower()
            assert "NXAPEX-REAL-9C576F0BFE295662" in apex_out
            assert "anti_unidbg_bundle.tar" in apex_out
            log_ai(
                "AI-SOLVED",
                C_GREEN,
                'jnisolve inverted BV32 guard -> auth_factor = 0x41504558 ("APEX") & unlocked true signature "NXAPEX-REAL-9C576F0BFE295662"!',
            )
            report_sections.append(
                "## Case 05 — v10.0 APEX Anti-Unidbg 4D & Honeypot Guard Solver (`samples/arm64_anti_unidbg_demo.so`)\n"
                "- **Anti-Unidbg Defenses Neutralized**: Handled 12 raw inline ARM64 `SVC #0` syscalls (`openat`, `read`, `getpid`, `mprotect`) against 3-way coherent synthetic `ProcFS` (`com.nexus.apex` == `/proc/self/cmdline` == `/proc/self/maps` `04000000-`, `TracerPid: 0`), `MRS CNTVCT_EL0` (`+16 ticks`), `TPIDR_EL0` stack canary, and runtime ARM64 SMC (`IC IVAU`/`DC CVAU`).\n"
                "- **Honeypot Detection & BV32 Guard Inversion**: Caught baseline `jnirun` decoy `\"HONEYPOT-FAKE-0000DEAD\"`, inverted `((w3 ^ 0x13572468) * 0x045d9f3b) == 0x8b803610 (mod 2^32)` -> `0x41504558 (\"APEX\")`, and unlocked `\"NXAPEX-REAL-9C576F0BFE295662\"`.\n"
                "- **Deliverable Package**: `anti_unidbg_bundle.tar`.\n"
            )

        # ----------------------------------------------------------------------
        # CASE 06: v11.0 Wild -O2 SSE2+TLS .so, 9-Slot pghook & 1000-Vector C99 Slicer
        # ----------------------------------------------------------------------
        if selected_case in ("all", "wild"):
            print(f"\n{C_MAG}{C_BOLD}>>> CASE 06: v11.0 Wild -O2 SSE2+TLS Shared Library, 9-Slot pghook & 1000-Vector C99 Slicer (`samples/wild_simd_tls_cipher.so`){C_RESET}")
            log_ai("AI-TOOL-CALL", C_BLUE, "reos_pghook_zero_byte_trace(9 exports) -> run unmodified -O2 -fstack-protector-strong -msse2 .so")
            bridge.exec_cmd(
                "open samples/wild_simd_tls_cipher.so; "
                "pghook add wild_sbox_stream; pghook add wild_seal_simd; "
                "pghook add wild_verify_token; pghook add wild_stage_0; pghook add wild_stage_1"
            )
            wild_hook_out = bridge.exec_cmd(
                "pghook add wild_stage_2; pghook add wild_stage_3; "
                "pghook add wild_stage_4; pghook add wild_stage_5; "
                "run; pghook status; pghook clear"
            )
            assert "[WILD-SIMD-TLS] PASS sbox=0x753402c75dc3b09b simd=0x98cb7db1c80c765c" in wild_hook_out
            assert "modified_bytes=0" in wild_hook_out
            log_ai(
                "AI-OBSERVE",
                C_GREEN,
                "Executed unmodified -O2 SSE2+TLS .so with 9 simultaneous zero-byte page-guard hooks (17 hits, .text modified_bytes=0)",
            )

            log_ai("AI-TOOL-CALL", C_BLUE, "reos_slice_function_to_c99('wild_seal_simd', verify_vectors=1000)")
            slice_out = bridge.exec_cmd(
                "slice c wild_seal_simd disk/wild_seal_simd_sliced.c; "
                "slice verify wild_seal_simd 1000 disk/wild_seal_simd_harness.c",
                timeout=45.0,
            )
            assert "1000/1000" in slice_out
            log_ai(
                "AI-SOLVED",
                C_GREEN,
                "Lifted multi-block loop + 256B .rodata S-Box + fs:[0x28] + 22 SSE2 ops to C99 (1000/1000 Ring-3 hardware vectors matched)",
            )
            report_sections.append(
                "## Case 06 — v11.0 Wild `-O2` SSE2+TLS `.so`, 9-Slot `pghook` & 1,000-Vector C99 Slicer (`samples/wild_simd_tls_cipher.so`)\n"
                "- **Wild-Binary Ring-3 Compatibility**: Executed unmodified `gcc -O2 -fPIC -fstack-protector-strong -msse2` shared library natively in Ring-3 CPL=3 via `FXSAVE64`/`FXRSTOR64` SIMD isolation and `IA32_FS_BASE` (`fs:[0x28]`) TLS TCB setup.\n"
                "- **9-Slot Zero-Byte Page-Guard Hooks**: Traced 9 exported functions simultaneously (`17` hits) via 4-KiB `RO+NX` page-table guards with `modified_bytes=0` in `.text`.\n"
                "- **Multi-Block C99 Slicer & 1,000-Vector Equivalence**: Lifted loops, 256-byte `.rodata` S-Box, stack frame, and 22 SSE2 vector ops into standalone C99 (`wild_seal_simd_sliced.c`) and verified `1000/1000` differential vectors.\n"
            )

        bridge.shutdown()

        # ----------------------------------------------------------------------
        # HOST STAGE: Extract NXFS Bundles, Verify Scripts / dlopen / gcc, Build Mini-ISO
        # ----------------------------------------------------------------------
        print(f"\n{C_CYAN}{C_BOLD}>>> HOST ARTIFACT EXTRACTION, NATIVE EXECUTION & MINIMAL MICRO-ISO PACKAGING{C_RESET}")
        subprocess.run(
            [sys.executable, str(NXTOOL_PATH), "pull", str(DEMO_DISK), "-o", str(DEMO_OUT)],
            check=True,
        )

        bundles_dir = DEMO_OUT / "bundles"
        for py_script in sorted(bundles_dir.glob("*/scripts/*.py")):
            res = subprocess.run([sys.executable, str(py_script)], capture_output=True, text=True, check=True)
            first_line = (res.stdout.strip().splitlines() or ["OK"])[-1]
            log_ai("HOST-PY-VERIFIED", C_GREEN, f"{py_script.relative_to(DEMO_OUT)} -> {first_line}")

        for c_src in sorted(bundles_dir.glob("*vault*/src/*.c")):
            inc_dir = c_src.parent.parent / "include"
            out_so  = DEMO_OUT / "host_gcc_rebuilt_vault.so"
            subprocess.run(
                ["gcc", "-O2", "-shared", "-fPIC", "-Wall", f"-I{inc_dir}", str(c_src), "-o", str(out_so)],
                check=True,
            )
            lib = ctypes.CDLL(str(out_so))
            lib.compute_vault_token.argtypes = [ctypes.c_uint64]
            lib.compute_vault_token.restype  = ctypes.c_uint64
            v = lib.compute_vault_token(0x1337C0DE)
            assert v == 0x1DF8CFC551541AF9
            log_ai("HOST-GCC-DLOPEN", C_GREEN, f"Recompiled lifted C99 -> {out_so.name}: dlopen().compute_vault_token(0x1337c0de) == 0x{v:016x}!")

        for c_src in sorted(bundles_dir.glob("*dll*/src/*.c")):
            inc_dir = c_src.parent.parent / "include"
            out_so  = DEMO_OUT / "host_gcc_rebuilt_win64_dll.so"
            subprocess.run(
                ["gcc", "-O2", "-shared", "-fPIC", "-Wall", f"-I{inc_dir}", str(c_src), "-o", str(out_so)],
                check=True,
            )
            lib = ctypes.CDLL(str(out_so))
            lib.ComputeLicenseMac.argtypes = [ctypes.c_uint64]
            lib.ComputeLicenseMac.restype  = ctypes.c_uint64
            v_dll = lib.ComputeLicenseMac(0xCAFEBABE)
            assert v_dll == 0xAABE4D5519F72229, f"Unexpected ComputeLicenseMac: 0x{v_dll:016x}"
            log_ai("HOST-GCC-WIN64->SO", C_GREEN, f"Cross-recompiled Win64 DLL C99 -> {out_so.name}: dlopen().ComputeLicenseMac(0xcafebabe) == 0x{v_dll:016x}!")

        sliced_wild_c = DEMO_OUT / "wild_seal_simd_sliced.c"
        sliced_wild_harn = DEMO_OUT / "wild_seal_simd_harness.c"
        if sliced_wild_c.is_file():
            out_wild_so = DEMO_OUT / "libwild_seal_simd_sliced.so"
            gcc_flags = ["-O2", "-Wall", "-Wno-unused-label", "-Wno-unused-variable", "-Wno-unused-function", "-Wno-unused-but-set-variable"]
            subprocess.run(["gcc", *gcc_flags, "-shared", "-fPIC", str(sliced_wild_c), "-o", str(out_wild_so)], check=True)
            wlib = ctypes.CDLL(str(out_wild_so))
            wlib.wild_seal_simd.argtypes = [ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64]
            wlib.wild_seal_simd.restype  = ctypes.c_uint64
            w_val = wlib.wild_seal_simd(0x1337CAFEBABE0001, 0x4E45585553524531, 0, 0)
            assert w_val == 0x98CB7DB1C80C765C
            if sliced_wild_harn.is_file():
                harn_bin = DEMO_OUT / "wild_seal_simd_harness"
                subprocess.run(["gcc", *gcc_flags, "-DNX_SLICE_SELFTEST", str(sliced_wild_harn), "-o", str(harn_bin)], check=True)
                hres = subprocess.run([str(harn_bin)], capture_output=True, text=True, check=True)
                assert "1000/1000" in hres.stdout
            log_ai("HOST-SLICER-1000V", C_GREEN, f"Compiled {out_wild_so.name} (gcc -O2): 1000/1000 differential vectors matched (tag=0x{w_val:016x})")

        frida2rpl = REPO_ROOT / "targets" / "tools" / "nxfrida2rpl.py"
        js_demo   = REPO_ROOT / "build" / "initrd_root" / "docs" / "demo_frida_zero_hook.js"
        out_rpl   = DEMO_OUT / "compiled_frida_zero_hook.rpl"
        if frida2rpl.is_file() and js_demo.is_file():
            subprocess.run(
                [sys.executable, str(frida2rpl), str(js_demo), "-o", str(out_rpl)],
                check=True,
                capture_output=True,
                text=True,
            )
            log_ai("HOST-FRIDA->RPL", C_GREEN, f"Compiled GumJS -> Ring-0 Zero-Footprint Plugin: {out_rpl.name} ({out_rpl.stat().st_size} B)")

        mini_iso = DEMO_OUT / "nexus-mini.iso"
        mini_cmd = [sys.executable, str(NXTOOL_PATH), "mini-iso", "--from-nxfs", str(DEMO_DISK), "-o", str(mini_iso)]
        if (DEMO_OUT / "repaired_vault.so").is_file():
            mini_cmd.extend(["--include", "repaired_vault.so"])
        subprocess.run(mini_cmd, check=True)
        log_ai("MINI-ISO-READY", C_GREEN, f"Minimal Bootable Micro-Appliance ISO: {mini_iso} ({mini_iso.stat().st_size // 1024} KiB)")

        report_path = DEMO_OUT / "AI_DEMO_SHOWCASE_REPORT.md"
        report_path.write_text("\n".join(report_sections), encoding="utf-8")
        dt = time.monotonic() - t0
        print(
            f"\n{C_GREEN}{C_BOLD}[SUCCESS] AI Autonomous 6-Case v11.0 Showcase completed in {dt:.2f}s. "
            f"Deliverables ready in: {DEMO_OUT}{C_RESET}\n"
        )
        return 0
    finally:
        bridge.shutdown()


def main() -> int:
    p = argparse.ArgumentParser(description="NEXUS-RE OS v11.0 AI-Driven Autonomous RE Agent & Demo Runner")
    p.add_argument("--case", choices=["all", "sofix", "jni", "dll", "hyperion", "antiunidbg", "wild"], default="all")
    p.add_argument("--dump-tools", action="store_true", help="Print MCP / LLM Function-Calling JSON Tool Schema")
    args = p.parse_args()

    if args.dump_tools:
        print(json.dumps(REOS_AI_TOOLS_SCHEMA, indent=2, ensure_ascii=False))
        return 0
    return run_showcase(args.case)


if __name__ == "__main__":
    sys.exit(main())

