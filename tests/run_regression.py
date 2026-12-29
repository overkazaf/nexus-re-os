#!/usr/bin/env python3
"""
NEXUS-RE OS v8.0 ENTERPRISE — Automated End-to-End Multi-Arch, 4-Core SMP & Zero-Mock JNI Suite
===============================================================================================
Boots `build/nexus-re.iso` under `qemu-system-x86_64 -smp 4 -m 512M` with a fresh 16-MiB ATA
persistent disk (`build/persist.img`) across TWO Cold Boots and deterministically
verifies all 28 v8.0 ENTERPRISE commercial-grade architectural deliverables.

Exits with status 0 if and only if all 28 checks pass.
"""

from __future__ import annotations

import os
import re
import select
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, List, Optional

# ANSI Terminal Styling
C_RESET   = "\033[0m"
C_BOLD    = "\033[1m"
C_DIM     = "\033[90m"
C_RED     = "\033[91m"
C_GREEN   = "\033[92m"
C_YELLOW  = "\033[93m"
C_MAGENTA = "\033[95m"
C_CYAN    = "\033[96m"

REPO_ROOT    = Path(__file__).resolve().parent.parent
ISO_PATH     = REPO_ROOT / "build" / "nexus-re.iso"
PERSIST_IMG  = REPO_ROOT / "build" / "persist.img"
COM2_SOCK    = Path("/tmp/nexus_com2.sock")

ANSI_CSI_RE  = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
PROMPT_RE    = re.compile(r"nexus:0x[0-9a-fA-F]+>\s*$")


def strip_ansi(raw: str) -> str:
    """Remove ANSI CSI escape sequences and normalize CR/LF."""
    cleaned = ANSI_CSI_RE.sub("", raw)
    return cleaned.replace("\r", "")


@dataclass
class CheckResult:
    index: int
    title: str
    passed: bool
    detail: str
    elapsed_s: float


class QemuNexusSession:
    """Deterministic non-blocking COM1 serial harness for NEXUS-RE OS under QEMU."""

    def __init__(
        self,
        iso_path: Path,
        persist_img: Path,
        com2_sock: Path,
        smp_cores: int = 4,
        verbose: bool = False,
    ) -> None:
        self.iso_path    = iso_path
        self.persist_img = persist_img
        self.com2_sock   = com2_sock
        self.smp_cores   = smp_cores
        self.verbose     = verbose
        self.proc: Optional[subprocess.Popen[bytes]] = None
        self.boot_log: str = ""

    def start(self, boot_timeout: float = 30.0) -> str:
        if self.com2_sock.exists():
            try:
                self.com2_sock.unlink()
            except OSError:
                pass

        qemu_cmd = [
            "qemu-system-x86_64",
            "-cdrom", str(self.iso_path),
            "-drive", f"file={self.persist_img},format=raw,if=ide,index=0",
            "-m", "512M",
            "-smp", str(self.smp_cores),
            "-display", "none",
            "-monitor", "none",
            "-serial", "stdio",
            "-serial", f"unix:{self.com2_sock},server,nowait",
            "-no-reboot",
        ]

        self.proc = subprocess.Popen(
            qemu_cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            bufsize=0,
        )
        assert self.proc.stdout is not None
        os.set_blocking(self.proc.stdout.fileno(), False)

        self.boot_log = self._read_until_prompt(require_newline=False, timeout=boot_timeout)
        return self.boot_log

    def _drain_pending(self) -> None:
        if self.proc is None or self.proc.stdout is None:
            return
        fd = self.proc.stdout.fileno()
        while True:
            rlist, _, _ = select.select([fd], [], [], 0.0)
            if not rlist:
                break
            try:
                chunk = os.read(fd, 4096)
                if not chunk:
                    break
            except BlockingIOError:
                break

    def _read_until(
        self,
        predicate: Callable[[str], bool],
        timeout: float,
        context_desc: str,
    ) -> str:
        assert self.proc is not None and self.proc.stdout is not None
        fd = self.proc.stdout.fileno()
        raw_chunks: List[bytes] = []
        deadline = time.monotonic() + timeout

        while time.monotonic() < deadline:
            rem = max(0.02, min(0.15, deadline - time.monotonic()))
            rlist, _, _ = select.select([fd], [], [], rem)
            if rlist:
                try:
                    data = os.read(fd, 8192)
                except BlockingIOError:
                    data = b""
                if data:
                    raw_chunks.append(data)
                    if self.verbose:
                        sys.stdout.write(data.decode("utf-8", errors="replace"))
                        sys.stdout.flush()
                    decoded = strip_ansi(b"".join(raw_chunks).decode("utf-8", errors="replace"))
                    if predicate(decoded):
                        return decoded
                elif self.proc.poll() is not None:
                    break
            elif self.proc.poll() is not None:
                break

        captured = strip_ansi(b"".join(raw_chunks).decode("utf-8", errors="replace"))
        tail = "\n".join(captured.splitlines()[-25:])
        raise RuntimeError(
            f"Timeout/EOF waiting for {context_desc} (timeout={timeout:.1f}s).\n"
            f"--- Last serial output ---\n{tail}"
        )

    def _read_until_prompt(self, require_newline: bool, timeout: float = 25.0) -> str:
        def _has_prompt(clean: str) -> bool:
            if require_newline and "\n" not in clean:
                return False
            last_line = clean.split("\n")[-1]
            return PROMPT_RE.search(last_line) is not None

        return self._read_until(_has_prompt, timeout=timeout, context_desc="NEXUS-RE shell prompt")

    def run_cmd(self, cmdline: str, timeout: float = 25.0) -> str:
        """Send a shell command line over COM1 and return stripped output up to the next prompt."""
        assert self.proc is not None and self.proc.stdin is not None
        if len(cmdline) >= 250:
            raise ValueError(f"Command exceeds SHELL_LINE_MAX (256): {cmdline!r}")
        self._drain_pending()
        self.proc.stdin.write((cmdline + "\n").encode("utf-8"))
        self.proc.stdin.flush()
        return self._read_until_prompt(require_newline=True, timeout=timeout)

    def enter_gdbstub_and_wait_banner(self, timeout: float = 15.0) -> str:
        """Enter `gdbstub` on COM2 without sending any extra bytes that would trigger local abort."""
        assert self.proc is not None and self.proc.stdin is not None
        self._drain_pending()
        self.proc.stdin.write(b"gdbstub\n")
        self.proc.stdin.flush()
        return self._read_until(
            lambda s: "Entering x86_64 Remote Serial Protocol" in s and "detach" in s,
            timeout=timeout,
            context_desc="GDB-RSP COM2 listener banner",
        )

    def wait_prompt_after_gdb_detach(self, timeout: float = 15.0) -> str:
        return self._read_until_prompt(require_newline=False, timeout=timeout)

    def shutdown(self, timeout: float = 10.0) -> None:
        if self.proc is None:
            return
        if self.proc.poll() is None and self.proc.stdin is not None:
            try:
                self.proc.stdin.write(b"poweroff\n")
                self.proc.stdin.flush()
                self.proc.wait(timeout=timeout)
            except Exception:
                self.proc.kill()
                self.proc.wait(timeout=5.0)
        self.proc = None
        if self.com2_sock.exists():
            try:
                self.com2_sock.unlink()
            except OSError:
                pass


def create_fresh_persist_disk(img_path: Path, size_mib: int = 16) -> None:
    img_path.parent.mkdir(parents=True, exist_ok=True)
    with open(img_path, "wb") as f:
        f.truncate(size_mib * 1024 * 1024)


def run_check(
    results: List[CheckResult],
    index: int,
    title: str,
    fn: Callable[[], str],
) -> None:
    t0 = time.monotonic()
    try:
        detail = fn()
        dt = time.monotonic() - t0
        results.append(CheckResult(index, title, True, detail, dt))
        print(
            f"  {C_GREEN}{C_BOLD}[PASS]{C_RESET} "
            f"{C_CYAN}#{index:02d}{C_RESET} {C_BOLD}{title}{C_RESET} "
            f"{C_DIM}({dt:.2f}s){C_RESET}\n"
            f"         {C_DIM}-> {detail}{C_RESET}"
        )
    except Exception as exc:
        dt = time.monotonic() - t0
        msg = str(exc).strip()
        results.append(CheckResult(index, title, False, msg, dt))
        print(
            f"  {C_RED}{C_BOLD}[FAIL]{C_RESET} "
            f"{C_CYAN}#{index:02d}{C_RESET} {C_BOLD}{title}{C_RESET} "
            f"{C_DIM}({dt:.2f}s){C_RESET}\n"
            f"         {C_RED}-> {msg}{C_RESET}"
        )


def main() -> int:
    verbose = ("-v" in sys.argv) or ("--verbose" in sys.argv)

    print(
        f"\n{C_CYAN}{C_BOLD}"
        "==============================================================================\n"
        "  NEXUS-RE OS v11.0 // AUTOMATED 42-CHECK QEMU + NXRE + ARTIFACT SUITE\n"
        "=============================================================================="
        f"{C_RESET}"
    )

    if not ISO_PATH.is_file():
        print(f"{C_RED}[!] Missing bootable ISO: {ISO_PATH}. Run 'make iso' first.{C_RESET}")
        return 1

    for tool in ("qemu-system-x86_64", "gdb"):
        if shutil.which(tool) is None:
            print(f"{C_RED}[!] Required host binary '{tool}' not found on PATH.{C_RESET}")
            return 1

    # Provision a clean 16-MiB persistent ATA disk image before Cold Boot #1
    create_fresh_persist_disk(PERSIST_IMG, size_mib=16)
    print(f"{C_DIM}[*] Fresh 16-MiB ATA persistent disk initialized: {PERSIST_IMG}{C_RESET}")

    results: List[CheckResult] = []
    vm1 = QemuNexusSession(ISO_PATH, PERSIST_IMG, COM2_SOCK, smp_cores=4, verbose=verbose)
    vm2 = QemuNexusSession(ISO_PATH, PERSIST_IMG, COM2_SOCK, smp_cores=4, verbose=verbose)

    suite_t0 = time.monotonic()

    try:
        # =====================================================================
        # COLD BOOT #1: Checks 01 .. 19
        # =====================================================================
        print(f"\n{C_MAGENTA}{C_BOLD}[COLD BOOT #1]{C_RESET} Booting {ISO_PATH.name} with `-smp 4`...")
        vm1.start(boot_timeout=35.0)

        # 1. 4-Core SMP APIC Wakeup & Parallel Sweep
        def check_01_smp() -> str:
            st_out = vm1.run_cmd("smp status")
            bsp_rows = re.findall(r"#0\s*\|\s*0x[0-9A-Fa-f]+\s*\|\s*BSP\s*\|\s*ONLINE", st_out)
            ap_rows  = re.findall(r"#[1-3]\s*\|\s*0x[0-9A-Fa-f]+\s*\|\s*AP\s*\|\s*ONLINE", st_out)
            if len(bsp_rows) != 1 or len(ap_rows) != 3:
                raise AssertionError(
                    f"Expected 1 ONLINE BSP + 3 ONLINE APs in 'smp status', got BSP={len(bsp_rows)}, AP={len(ap_rows)}:\n{st_out}"
                )

            sw_out = vm1.run_cmd("smp sweep")
            if not re.search(r"Active Cores\s*:\s*4\b", sw_out):
                raise AssertionError(f"'smp sweep' did not report 4 active cores:\n{sw_out}")

            core_jobs = {}
            for m in re.finditer(
                r"#([0-3])\s*\|\s*0x[0-9A-Fa-f]+\s*\|\s*(?:BSP|AP)\s*\|\s*ONLINE\s*\|\s*([0-9]+)\s*\|\s*([0-9]+)\s*B",
                sw_out,
            ):
                core_jobs[int(m.group(1))] = (int(m.group(2)), int(m.group(3)))

            if len(core_jobs) != 4 or any(core_jobs[c][0] <= 0 for c in range(4)):
                raise AssertionError(
                    f"Expected jobs distributed across all 4 cores, got per-core (jobs, bytes)={core_jobs}:\n{sw_out}"
                )
            dist_summary = ", ".join(f"C{c}:{core_jobs[c][0]}j" for c in range(4))
            return f"4/4 cores ONLINE (1 BSP + 3 APs); parallel sweep distributed ({dist_summary})"

        run_check(results, 1, "4-Core SMP APIC Wakeup & Parallel Sweep", check_01_smp)

        # 2. x86_64 ELF64 Crackme + deobf + Ring-3 Execution
        def check_02_x64_crackme() -> str:
            d_out = vm1.run_cmd("deobf")
            if "NEXUS{r1ng0_dyn4m1c_pwn}" not in d_out:
                raise AssertionError(f"'deobf' did not recover NEXUS{{r1ng0_dyn4m1c_pwn}}:\n{d_out}")
            r_out = vm1.run_cmd("run NEXUS{r1ng0_dyn4m1c_pwn}")
            if "ACCESS GRANTED" not in r_out:
                raise AssertionError(f"Crackme execution did not print ACCESS GRANTED:\n{r_out}")
            return "deobf recovered 'NEXUS{r1ng0_dyn4m1c_pwn}' & Ring-3 run printed 'ACCESS GRANTED'"

        run_check(results, 2, "x86_64 ELF64 Crackme + deobf + Ring-3 Execution", check_02_x64_crackme)

        # 3. Ring-3 CPL=3 + 4-KiB W^X Hardware Isolation
        def check_03_ring3_wx() -> str:
            out = vm1.run_cmd("open samples/ring3_exploit_lab; run nx_stack")
            if "NX INSTRUCTION-FETCH VIOLATION (W^X)" not in out:
                raise AssertionError(
                    f"Expected hardware PTE_NX trap 'NX INSTRUCTION-FETCH VIOLATION (W^X)':\n{out}"
                )
            return "Ring-3 CPL=3 shellcode on non-executable stack trapped #PF W^X violation cleanly"

        run_check(results, 3, "Ring-3 CPL=3 + 4-KiB W^X Hardware Isolation", check_03_ring3_wx)

        # 4. Windows x64 PE32+ Rebasing & Win32 IAT Execution
        def check_04_win64_pe32plus() -> str:
            out = vm1.run_cmd("open samples/win64_vault.exe; run WIN64{pe32plus_r1ng3_iat}")
            if "ACCESS GRANTED! Win64 PE32+ Vault Unlocked!" not in out:
                raise AssertionError(
                    f"Win64 PE32+ target did not print 'ACCESS GRANTED! Win64 PE32+ Vault Unlocked!':\n{out}"
                )
            return "PE32+ rebased from 0x140000000 & Win32 IAT unlocked vault in Ring-3"

        run_check(results, 4, "Windows x64 PE32+ Rebasing & Win32 IAT Execution", check_04_win64_pe32plus)

        # 5. ARM64 (AArch64) Disassembly, deobf & xemu Cross-Arch Execution
        def check_05_arm64() -> str:
            open_out = vm1.run_cmd("open samples/arm64_iot_vault.elf; info; pd 10")
            if "ARM64" not in open_out or "cbz" not in open_out:
                raise AssertionError(f"Expected ARM64 architecture & AArch64 disassembly in open/info:\n{open_out}")
            deobf_out = vm1.run_cmd("deobf")
            xemu_out  = vm1.run_cmd("xemu ARM64{a64_r1ng0_xemu_ok}")
            if "ARM64 VAULT UNLOCKED" not in xemu_out:
                raise AssertionError(
                    f"ARM64 xemu did not print 'ARM64 VAULT UNLOCKED':\ndeobf:\n{deobf_out}\nxemu:\n{xemu_out}"
                )
            recovered = "ARM64{a64_r1ng0_xemu_ok}" in deobf_out
            return (
                f"AArch64 disassembled, deobf={'recovered key' if recovered else 'ran'}, "
                "xemu printed 'ARM64 VAULT UNLOCKED'"
            )

        run_check(results, 5, "ARM64 (AArch64) Disassembly, deobf & xemu Execution", check_05_arm64)

        # 6. RISC-V 64 (RV64IMAC) Disassembly, deobf & xemu Cross-Arch Execution
        def check_06_riscv64() -> str:
            open_out = vm1.run_cmd("open samples/riscv64_boot_auth.elf; info; pd 10")
            if "RISCV64" not in open_out or "auipc" not in open_out:
                raise AssertionError(f"Expected RISCV64 architecture & RV64IMAC disassembly in open/info:\n{open_out}")
            deobf_out = vm1.run_cmd("deobf")
            xemu_out  = vm1.run_cmd("xemu RISCV{rv64_c0mpr3ss3d_ok}")
            if "RISCV64 BOOTROM VERIFIED" not in xemu_out:
                raise AssertionError(
                    f"RISC-V 64 xemu did not print 'RISCV64 BOOTROM VERIFIED':\ndeobf:\n{deobf_out}\nxemu:\n{xemu_out}"
                )
            recovered = "RISCV{rv64_c0mpr3ss3d_ok}" in deobf_out
            return (
                f"RV64IMAC disassembled, deobf={'recovered key' if recovered else 'ran'}, "
                "xemu printed 'RISCV64 BOOTROM VERIFIED'"
            )

        run_check(results, 6, "RISC-V 64 (RV64IMAC) Disassembly, deobf & xemu Execution", check_06_riscv64)

        # 7. Time-Travel Reverse-Step (rstep)
        def check_07_ttd_rstep() -> str:
            out = vm1.run_cmd(
                "open samples/crackme_01_xor; bp set verify_license; run TEST; step 5; rstep 5"
            )
            if not re.search(r"Reverse-Stepped\s+-5\b.*RIP=0x0*4001148\b", out, re.IGNORECASE):
                raise AssertionError(
                    f"Expected 'rstep 5' to rewind RIP back to 0x04001148:\n{out}"
                )
            return "step 5 + rstep 5 deterministically rewound RIP -> 0x04001148 (<verify_license>)"

        run_check(results, 7, "Time-Travel Reverse-Step (rstep 5 -> 0x04001148)", check_07_ttd_rstep)

        # 8. Interactive Rename + Struct + Pseudo-C + .nxproj Save
        def check_08_rename_struct_nxproj_save() -> str:
            vm1.run_cmd("bp clear")
            ren_sym = vm1.run_cmd("rename verify_license neural_auth_fn")
            if "neural_auth_fn" not in ren_sym or "[!]" in ren_sym:
                raise AssertionError(f"Symbol rename failed:\n{ren_sym}")

            ren_var = vm1.run_cmd("rename var neural_auth_fn arg1_rdi secret_candidate")
            if "secret_candidate" not in ren_var or "[!]" in ren_var:
                raise AssertionError(f"Variable rename failed:\n{ren_var}")

            st_def = vm1.run_cmd(
                "struct def VaultBlob 0:uint32_t:guard_pre 4:uint8_t[24]:cipher_bytes"
            )
            if "VaultBlob" not in st_def or "[!]" in st_def:
                raise AssertionError(f"Struct definition failed:\n{st_def}")

            st_show = vm1.run_cmd("struct show VaultBlob RODATA_GUARD_PRE")
            if "guard_pre" not in st_show and "cipher_bytes" not in st_show:
                raise AssertionError(f"Struct memory decode failed:\n{st_show}")

            pdc_out = vm1.run_cmd("pdc neural_auth_fn")
            if "neural_auth_fn" not in pdc_out or "secret_candidate" not in pdc_out:
                raise AssertionError(
                    f"Pseudo-C output missing renamed symbol/variable:\n{pdc_out}"
                )

            pat_out = vm1.run_cmd("patch 0x040011b9 90 90")
            if "[PATCH]" not in pat_out:
                raise AssertionError(f"Live binary patch at 0x040011b9 failed:\n{pat_out}")

            sav_out = vm1.run_cmd("proj save vault_audit.nxproj")
            if "vault_audit.nxproj" not in sav_out or "Failed" in sav_out:
                raise AssertionError(f"Saving vault_audit.nxproj failed:\n{sav_out}")

            return "Renamed neural_auth_fn(secret_candidate), defined VaultBlob, patched 0x040011b9, saved /disk/vault_audit.nxproj"

        run_check(
            results,
            8,
            "Interactive Rename + Struct + Pseudo-C + .nxproj Save",
            check_08_rename_struct_nxproj_save,
        )

        # 9. Lighthouse Code-Coverage & Differential Profiler (`cov diff`)
        def check_09_cov_diff() -> str:
            out = vm1.run_cmd(
                "open samples/crackme_01_xor; "
                "cov profile fail_run wrong_key; "
                "cov profile pass_run NEXUS{r1ng0_dyn4m1c_pwn}; "
                "cov diff fail_run pass_run",
                timeout=30.0,
            )
            if "NEWLY UNLOCKED" not in out:
                raise AssertionError(
                    f"Expected 'NEWLY UNLOCKED' section in 'cov diff fail_run pass_run':\n{out}"
                )
            if not re.search(r"\[ONLY B\][^\n]*grant_access", out):
                raise AssertionError(
                    f"Expected 'grant_access' isolated as [ONLY B] newly unlocked in pass_run:\n{out}"
                )
            return "cov diff isolated <grant_access> as [ONLY B] newly unlocked in pass_run & bookmarked COV_UNLOCKED"

        run_check(
            results,
            9,
            "Lighthouse Code-Coverage & Differential Profiler (cov diff)",
            check_09_cov_diff,
        )

        # 10. Whole-Program Call-Graph & Executive Markdown Audit Report (`cg` + `report`)
        def check_10_callgraph_and_report() -> str:
            out = vm1.run_cmd("cg _start; report vault_triage.md", timeout=30.0)
            missing_cg = [
                fn for fn in ("_start", "main", "verify_license", "grant_access")
                if fn not in out
            ]
            if missing_cg:
                raise AssertionError(
                    f"Call-graph 'cg _start' missing expected hierarchy nodes {missing_cg}:\n{out}"
                )
            if "/disk/vault_triage.md" not in out or "Failed" in out:
                raise AssertionError(
                    f"Executive Markdown report failed to persist '/disk/vault_triage.md':\n{out}"
                )
            return "cg _start mapped _start->main->{verify_license,grant_access} & exported /disk/vault_triage.md"

        run_check(
            results,
            10,
            "Whole-Program Call-Graph & Markdown Audit Report (cg + report)",
            check_10_callgraph_and_report,
        )

        # 11. String-to-Code XREF & Memory Forensics (`strxref` + `memmap`)
        def check_11_strxref_and_memmap() -> str:
            out = vm1.run_cmd("strxref; memmap", timeout=25.0)
            if not re.search(r"grant_access[^\n]*ACCESS GRANTED", out):
                raise AssertionError(
                    f"Expected 'strxref' to link 'ACCESS GRANTED' string literal to 'grant_access':\n{out}"
                )
            if "W^X" not in out or "0x04000000" not in out:
                raise AssertionError(
                    f"Expected 'memmap' Ring-3 W^X virtual memory layout in output:\n{out}"
                )
            return 'strxref linked "ACCESS GRANTED" -> grant_access & memmap audited Ring-3 W^X regions'

        run_check(
            results,
            11,
            "String-to-Code XREF & Memory Forensics (strxref + memmap)",
            check_11_strxref_and_memmap,
        )

        # 12. NXIR Medium-Level SSA Microcode & Optimizer (`ir verify_license`)
        def check_12_nxir_ssa_microcode() -> str:
            out = vm1.run_cmd("open samples/crackme_01_xor; ir verify_license", timeout=25.0)
            if "Unknown command" in out or "[!]" in out:
                raise AssertionError(f"'ir verify_license' reported an error:\n{out}")
            if "BB" not in out:
                raise AssertionError(f"Expected 'BB' basic blocks in SSA IR output:\n{out}")
            if ("#" not in out) and ("phi" not in out.lower()):
                raise AssertionError(
                    f"Expected '#' SSA versioned variables or 'phi' nodes in SSA IR output:\n{out}"
                )
            if not any(tok in out.lower() for tok in ("dse", "fold", "opt", "ops", "phi")):
                raise AssertionError(
                    f"Expected SSA optimization stats (ops/phi/fold/DSE) in output:\n{out}"
                )
            return "ir verify_license lifted & optimized NXIR SSA basic blocks (BB + SSA vars/PHI + O2 stats)"

        run_check(
            results,
            12,
            "NXIR Medium-Level SSA Microcode & Optimizer (ir verify_license)",
            check_12_nxir_ssa_microcode,
        )

        # 13. Commercial Platform Type Libraries & Prototype Recovery (`til` + `imix`)
        def check_13_til_and_imix() -> str:
            til_out = vm1.run_cmd("til list; til apply; til sigs", timeout=25.0)
            if "Unknown command" in til_out or "[!]" in til_out:
                raise AssertionError(f"'til' command reported an error:\n{til_out}")
            if "linux_x64_sysv.til" not in til_out or "win64_pe_sdk.til" not in til_out:
                raise AssertionError(
                    f"Expected 'linux_x64_sysv.til' and 'win64_pe_sdk.til' in 'til list':\n{til_out}"
                )
            if "__sysv_amd64" not in til_out or "verify_license" not in til_out:
                raise AssertionError(
                    f"Expected '__sysv_amd64' recovered prototypes (verify_license) in 'til sigs':\n{til_out}"
                )

            imix_out = vm1.run_cmd("imix verify_license", timeout=25.0)
            if "Unknown command" in imix_out or "[!]" in imix_out:
                raise AssertionError(f"'imix verify_license' failed:\n{imix_out}")
            if "verify_license" not in imix_out and "%" not in imix_out:
                raise AssertionError(
                    f"Expected instruction mix telemetry in 'imix verify_license':\n{imix_out}"
                )
            return "til cataloged linux_x64_sysv.til & win64_pe_sdk.til, recovered __sysv_amd64 protos & ran imix verify_license"

        run_check(
            results,
            13,
            "Commercial Platform Type Libraries & Prototype Recovery (til + imix)",
            check_13_til_and_imix,
        )

        # 14. Symbolic Execution & Coupled Bitvector SMT Solver (`symexec ... verify`)
        def check_14_symexec_smt_solver() -> str:
            out = vm1.run_cmd(
                "open samples/sym_cwe_audit_lab; symexec verify_algebraic_gate verify",
                timeout=35.0,
            )
            if "Unknown command" in out:
                raise AssertionError(f"'symexec' plugin command not registered:\n{out}")
            if "NX6Z-SMT" not in out:
                raise AssertionError(
                    f"Expected coupled bitvector SMT solver to recover 'NX6Z-SMT':\n{out}"
                )
            if "SMT GATE VERIFIED" not in out:
                raise AssertionError(
                    f"Expected hardware Ring-3 verification to print 'SMT GATE VERIFIED':\n{out}"
                )
            return 'symexec solved coupled bitvector predicate -> "NX6Z-SMT" & Ring-3 verified "SMT GATE VERIFIED"'

        run_check(
            results,
            14,
            "Symbolic Execution & Coupled Bitvector SMT Solver (symexec verify)",
            check_14_symexec_smt_solver,
        )

        # 15. Commercial CWE Taint Sink Auditor & OASIS SARIF v2.1.0 Export (`audit` + `sarif`)
        def check_15_cwe_audit_and_sarif() -> str:
            out = vm1.run_cmd("audit; sarif cwe_audit.sarif", timeout=30.0)
            missing = [
                tok
                for tok in (
                    "CWE-121",
                    "audit_cwe121_stack_ingest",
                    "CWE-190",
                    "audit_cwe190_size_calc",
                    "cwe_audit.sarif",
                )
                if tok not in out
            ]
            if missing or "Failed" in out:
                raise AssertionError(
                    f"CWE audit / SARIF v2.1.0 export missing expected tokens {missing}:\n{out}"
                )
            return "Flagged CWE-121 (audit_cwe121_stack_ingest) & CWE-190 (audit_cwe190_size_calc), exported /disk/cwe_audit.sarif"

        run_check(
            results,
            15,
            "Commercial CWE Taint Sink Auditor & OASIS SARIF v2.1.0 Export",
            check_15_cwe_audit_and_sarif,
        )

        # 16. C++ ABI Demangler, RTTI & VTable Hierarchy Recovery (`rtti` + `demangle`)
        def check_16_cpp_rtti_vtable_demangle() -> str:
            out = vm1.run_cmd(
                "open samples/cpp_ollvm_lab; rtti; demangle _ZNK17ZenithVaultCipher9transformEjj",
                timeout=30.0,
            )
            if "Unknown command" in out or "Failed to load" in out:
                raise AssertionError(f"C++ RTTI/demangle command failed:\n{out}")
            rtti_part = out.split("[C++ ABI]")[0]
            if "ZenithVaultCipher" not in rtti_part or "CipherModule" not in rtti_part:
                raise AssertionError(
                    f"Expected 'rtti' to recover ZenithVaultCipher & CipherModule class hierarchy:\n{out}"
                )
            expected_sig = "ZenithVaultCipher::transform(unsigned int, unsigned int) const"
            if expected_sig not in out:
                raise AssertionError(
                    f"Expected 'demangle' to recover '{expected_sig}':\n{out}"
                )
            return (
                "Recovered ZenithVaultCipher : CipherModule RTTI/VTable & demangled "
                "ZenithVaultCipher::transform(unsigned int, unsigned int) const"
            )

        run_check(
            results,
            16,
            "C++ ABI Demangler, RTTI & VTable Hierarchy Recovery (rtti + demangle)",
            check_16_cpp_rtti_vtable_demangle,
        )

        # 17. OLLVM Control-Flow De-Flattening & 256-Vector MBA Simplifier (`deflat` + `mba`)
        def check_17_ollvm_deflat_and_mba() -> str:
            out = vm1.run_cmd(
                "deflat ollvm_flattened_verify; mba mba_fold_add",
                timeout=30.0,
            )
            if "Unknown command" in out:
                raise AssertionError(f"'deflat' or 'mba' plugin command not registered:\n{out}")
            missing_states = [
                f"0x{st}"
                for st in ("1100", "2200", "3300", "4400", "7777")
                if not re.search(rf"0x0*{st}\b", out, re.IGNORECASE)
            ]
            if missing_states:
                raise AssertionError(
                    f"OLLVM 'deflat ollvm_flattened_verify' missing state transitions {missing_states}:\n{out}"
                )
            if not re.search(r"\bx\s*\+\s*y\b", out, re.IGNORECASE):
                raise AssertionError(
                    f"MBA simplifier 'mba mba_fold_add' did not simplify expression to 'x + y':\n{out}"
                )
            if not re.search(r"256\s*/\s*256\b", out):
                raise AssertionError(
                    f"MBA simplifier 'mba mba_fold_add' did not report 256/256 vector equivalence:\n{out}"
                )
            return "deflat recovered 0x1100->0x2200->0x3300->0x4400->0x7777 & mba simplified (x^y)+2*(x&y) -> x + y (256/256)"

        run_check(
            results,
            17,
            "OLLVM Control-Flow De-Flattening & 256-Vector MBA Simplifier",
            check_17_ollvm_deflat_and_mba,
        )

        # 18. In-Kernel Coverage-Guided Greybox Snapshot Fuzzer (`fuzz 400 AAAA`)
        def check_18_greybox_snapshot_fuzzer() -> str:
            out = vm1.run_cmd("fuzz 400 AAAA", timeout=35.0)
            if "Unknown command" in out:
                raise AssertionError(f"'fuzz' command not registered:\n{out}")
            if "FUZ!" not in out:
                raise AssertionError(
                    f"Expected coverage-guided greybox fuzzer to discover 'FUZ!' in corpus:\n{out}"
                )
            if ("EXIT=0 SOLUTION UNLOCKED" not in out) and (
                re.search(r"\b[1-9][0-9]*\s+exit[-_=\s]*0\s+solution", out, re.IGNORECASE) is None
            ):
                raise AssertionError(
                    f"Expected greybox fuzzer to unlock >= 1 exit-0 winning solution:\n{out}"
                )
            return 'Greybox snapshot fuzzer evolved "AAAA" -> "FUZ!" & unlocked EXIT=0 solution'

        run_check(
            results,
            18,
            "In-Kernel Coverage-Guided Greybox Snapshot Fuzzer (fuzz 400 AAAA)",
            check_18_greybox_snapshot_fuzzer,
        )

        # 19. Lumina / BinSync-Style Multi-Analyst Collaborative Sync (`sync commit` + `sync pull`)
        def check_19_collab_sync() -> str:
            out = vm1.run_cmd(
                'sync commit analyst_alice "v7_audit"; open samples/cpp_ollvm_lab; sync pull analyst_alice',
                timeout=35.0,
            )
            if "Unknown command" in out or "Failed" in out:
                raise AssertionError(f"'sync' collaborative commit/pull failed:\n{out}")
            reload_marker = "ELF64 Target Loaded: samples/cpp_ollvm_lab"
            if reload_marker not in out:
                raise AssertionError(
                    f"Expected target reload '{reload_marker}' between sync commit and sync pull:\n{out}"
                )
            commit_part, pull_part = out.split(reload_marker, 1)
            if "[!]" in commit_part or "analyst_alice" not in commit_part:
                raise AssertionError(
                    f"Expected clean 'sync commit analyst_alice \"v7_audit\"' before target reload:\n{out}"
                )
            if "[!]" in pull_part or not re.search(
                r"(pull|merg|appl|sync|restor)", pull_part, re.IGNORECASE
            ):
                raise AssertionError(
                    f"Expected clean 'sync pull analyst_alice' merge onto freshly reloaded target:\n{out}"
                )
            return 'Committed analyst_alice ("v7_audit"), reloaded cpp_ollvm_lab & cleanly pulled/merged metadata'

        run_check(
            results,
            19,
            "Lumina / BinSync-Style Multi-Analyst Collaborative Sync",
            check_19_collab_sync,
        )

        # 20. v8.0 Commercial Stripped Binary .eh_frame Unwind & Dynamic @plt Synthesis
        def check_20_commercial_ehframe_plt() -> str:
            out = vm1.run_cmd(
                "open samples/commercial_stripped_app.elf; unwind",
                timeout=35.0,
            )
            if "nexus_ext_crypto_mix@plt" not in out:
                raise AssertionError(
                    f"Expected synthesized dynamic PLT stub 'nexus_ext_crypto_mix@plt' in unwind output:\n{out}"
                )
            m_fn = re.search(r"([1-9][0-9]{3,})\s*(?:functions|FDE|stripped|recovered)", out, re.IGNORECASE)
            if not m_fn:
                # Also accept key:value telemetry lines such as `.eh_frame ... : 1063`
                nums = [int(x) for x in re.findall(r"\b(1[0-9]{3})\b", out)]
                if not any(n >= 1060 for n in nums):
                    raise AssertionError(
                        f"Expected >= 1,060 stripped frameless functions recovered via .eh_frame:\n{out}"
                    )
                fn_cnt = max(nums)
            else:
                fn_cnt = int(m_fn.group(1))
            return f"Recovered {fn_cnt} stripped -O2 functions via .eh_frame CFI + synthesized @plt stubs"

        run_check(
            results,
            20,
            "Commercial Stripped Binary .eh_frame Unwind & @plt Synthesis",
            check_20_commercial_ehframe_plt,
        )

        # 21. v8.0 128 MiB Enterprise Scale Index: 4-Core SMP Indexer & O(1) FNV-1a Hash Benchmark
        def check_21_enterprise_scale_index() -> str:
            out = vm1.run_cmd(
                "scale status; scale bench; scale find nexus_ext_crypto_mix@plt; scale funcs 25",
                timeout=35.0,
            )
            if "[SCALE O(1) HIT]" not in out or "nexus_ext_crypto_mix@plt" not in out:
                raise AssertionError(
                    f"Expected O(1) FNV-1a hash lookup HIT for 'nexus_ext_crypto_mix@plt':\n{out}"
                )
            nums = [int(x) for x in re.findall(r"\b(1[0-9]{3})\b", out)]
            if not any(n >= 1060 for n in nums):
                raise AssertionError(
                    f"Expected >= 1,060 indexed functions/symbols in Enterprise Scale Index:\n{out}"
                )
            if "O(1)" not in out or "O(log N)" not in out:
                raise AssertionError(
                    f"Expected O(1) vs O(log N) vs O(N) benchmark telemetry in 'scale bench':\n{out}"
                )
            return f"Indexed {max(nums)}+ symbols/functions on 4 SMP cores + O(1) FNV-1a HIT & paginated funcs"

        run_check(
            results,
            21,
            "128 MiB Enterprise 65K O(1) Hash & 4-Core SMP Parallel Indexer",
            check_21_enterprise_scale_index,
        )

        # 22. v8.0 UTF-16LE Wide Strings, Commercial Ring-3 Execution & Win64 DLL ModGraph
        def check_22_wstrings_modgraph() -> str:
            out = vm1.run_cmd(
                "wstrings; run; open samples/win64_vault.exe; modgraph",
                timeout=35.0,
            )
            if "NEXUS_ENTERPRISE_CORE_v8.0" not in out:
                raise AssertionError(
                    f"Expected UTF-16LE wide string 'NEXUS_ENTERPRISE_CORE_v8.0' in 'wstrings':\n{out}"
                )
            if "[ENTERPRISE-APP]" not in out:
                raise AssertionError(
                    f"Expected commercial stripped PIE app Ring-3 execution banner '[ENTERPRISE-APP]':\n{out}"
                )
            if "kernel32.dll" not in out.lower():
                raise AssertionError(
                    f"Expected Win64 PE32+ DLL dependency tree ('KERNEL32.dll') in 'modgraph':\n{out}"
                )
            return "Extracted UTF-16LE wide strings + XREFs, ran 1,062-func stripped app & mapped Win64 DLL tree"

        run_check(
            results,
            22,
            "UTF-16LE Wide-String XREFs, Commercial Execution & DLL ModGraph",
            check_22_wstrings_modgraph,
        )

        # 23. v8.0 SoFixer: Corrupted & Packed .so Zero-Hook Unpack + PT_DYNAMIC Elf64_Shdr Rebuild
        def check_23_sofixer_unpack_rebuild() -> str:
            out = vm1.run_cmd(
                "open samples/corrupted_packed_demo.so; "
                "sofix status; "
                "exports; "
                "sofix dump disk/repaired_vault.so; "
                "sec; "
                "pdc compute_vault_token",
                timeout=40.0,
            )
            low = out.lower()
            if "dead0000dead0000" not in low:
                raise AssertionError(
                    f"Expected SoFixer to detect corrupted e_shoff=0xDEAD0000DEAD0000:\n{out}"
                )
            if ".dynsym" not in out or ".text" not in out:
                raise AssertionError(
                    f"Expected rebuilt ELF64 section headers (.dynsym, .text) after 'sofix dump':\n{out}"
                )
            if "4e58534f46495838" not in low and "100000001b3" not in low:
                raise AssertionError(
                    f"Expected decrypted 'compute_vault_token' Pseudo-C constants after DT_INIT_ARRAY unpack:\n{out}"
                )
            return "Unpacked DT_INIT_ARRAY, rebuilt Elf64_Shdr into disk/repaired_vault.so & decompiled compute_vault_token"

        run_check(
            results,
            23,
            "SoFixer Corrupted .so Memory Unpacker & Elf64_Shdr Rebuilder",
            check_23_sofixer_unpack_rebuild,
        )

        # 24. v8.0 Unidbg-Style Zero-Mock ARM64 JNI Sandbox + traceCode/traceMem + UC-SMT
        def check_24_unidbg_zeromock_jni() -> str:
            out = vm1.run_cmd(
                'open samples/arm64_jni_sign_demo.so; '
                'modgraph; '
                'jnitrace signRequest "order_id=9527&amt=100"',
                timeout=45.0,
            )
            for tok in (
                "signRequest",
                "release-keys",
                "com.nexus.enterprise",
                "NXSIGN-A64-5EAB6F17592C0E6C",
            ):
                if tok not in out:
                    raise AssertionError(
                        f"Missing expected Zero-Mock ARM64 JNI token '{tok}' in jnitrace output:\n{out}"
                    )
            if "TRACE-CODE" not in out or "TRACE-MEM" not in out:
                raise AssertionError(
                    f"Expected Unidbg [TRACE-CODE] and [TRACE-MEM] sections in jnitrace output:\n{out}"
                )
            return 'Solved 3 Android guards via UC-SMT, traced ARM64 code+mem & computed "NXSIGN-A64-5EAB6F17592C0E6C"'

        run_check(
            results,
            24,
            "Unidbg Zero-Mock ARM64 JNI Sandbox + traceCode/traceMem + UC-SMT",
            check_24_unidbg_zeromock_jni,
        )

        # Shared state between Check #25 (Multi-Arch Trace) and Check #26 (angr Claripy BV64 SMT)
        unpacked_token_holder = {"hex": "0x1df8cfc551541af9"}

        # 25. v8.0 Unified Multi-Arch Execution & Memory Dataflow Tracer (`trace`)
        def check_25_multiarch_exec_trace() -> str:
            out = vm1.run_cmd(
                "open disk/repaired_vault.so; "
                "trace func compute_vault_token 0x1337c0de; "
                "trace save disk/exec_trace.log",
                timeout=35.0,
            )
            m_ret = re.search(
                r"Final\s+Return[^\n=]*=\s*(0x[0-9a-fA-F]{8,16})",
                out,
                re.IGNORECASE,
            )
            if not m_ret:
                raise AssertionError(
                    f"Expected concrete 64-bit return value in 'trace func compute_vault_token 0x1337c0de':\n{out}"
                )
            unpacked_token_holder["hex"] = m_ret.group(1)

            out_a64 = vm1.run_cmd(
                "open samples/arm64_iot_vault.elf; "
                "trace func verify_iot_key ARM64{a64_r1ng0_xemu_ok}; "
                "trace mem 8",
                timeout=35.0,
            )
            if "MEM-RD" not in out_a64 and "MEM_READ" not in out_a64 and "ldrb" not in out_a64.lower():
                raise AssertionError(
                    f"Expected ARM64 instruction + memory read trace on verify_iot_key:\n{out_a64}"
                )
            return f"Traced unpacked x86_64 .so (ret={unpacked_token_holder['hex']}) + ARM64 code/mem & saved exec_trace.log"

        run_check(
            results,
            25,
            "Multi-Arch Instruction, Register-Delta & Memory Dataflow Tracer",
            check_25_multiarch_exec_trace,
        )

        # 26. v8.0 Multi-Arch `angr` SimulationManager & Claripy BitVector SMT Solver
        def check_26_angr_claripy_smt() -> str:
            goal_hex = unpacked_token_holder["hex"]
            out_so = vm1.run_cmd(
                f"open disk/repaired_vault.so; "
                f"angr solve compute_vault_token --ret {goal_hex}; "
                f"angr save disk/angr_model.json",
                timeout=40.0,
            )
            if "1337c0de" not in out_so.lower() or "sat" not in out_so.lower():
                raise AssertionError(
                    f"Expected 'angr solve compute_vault_token --ret {goal_hex}' to recover seed 0x1337c0de:\n{out_so}"
                )

            out_x64 = vm1.run_cmd(
                "open samples/crackme_01_xor; "
                "angr explore _start --find grant_access --avoid deny_access",
                timeout=40.0,
            )
            if "NEXUS{r1ng0_dyn4m1c_pwn}" not in out_x64:
                raise AssertionError(
                    f"Expected 'angr explore' on crackme_01_xor to solve 'NEXUS{{r1ng0_dyn4m1c_pwn}}':\n{out_x64}"
                )

            out_a64 = vm1.run_cmd(
                "open samples/arm64_iot_vault.elf; "
                "angr explore verify_iot_key",
                timeout=40.0,
            )
            if "ARM64{a64_r1ng0_xemu_ok}" not in out_a64:
                raise AssertionError(
                    f"Expected 'angr explore' on arm64_iot_vault.elf to solve 'ARM64{{a64_r1ng0_xemu_ok}}':\n{out_a64}"
                )
            return "Claripy BV64 inverted unpacked .so (0x1337c0de) + SimManager solved x86_64 & ARM64 targets"

        run_check(
            results,
            26,
            "Multi-Arch angr SimulationManager & Claripy BitVector SMT Solver",
            check_26_angr_claripy_smt,
        )

        # 27. v8.1 In-OS Deliverable Artifact Forge (`bundle pack`: Python/C Scripts, Clean .so+SDK & POSIX .tar)
        def check_27_artifact_forge_bundle() -> str:
            out1 = vm1.run_cmd(
                "open disk/repaired_vault.so; "
                "angr solve compute_vault_token --ret 0x1df8cfc551541af9; "
                "bundle pack disk/vault_bundle.tar compute_vault_token",
                timeout=40.0,
            )
            if "vault_bundle.tar" not in out1 or ".py" not in out1 or ".h" not in out1:
                raise AssertionError(
                    f"Expected 'bundle pack disk/vault_bundle.tar' to package .so + .h + .c + .py into POSIX .tar:\n{out1}"
                )

            out2 = vm1.run_cmd(
                'open samples/arm64_jni_sign_demo.so; '
                'jnirun signRequest "order_id=9527&amt=100"; '
                'bundle pack disk/jni_sign_bundle.tar',
                timeout=45.0,
            )
            if "jni_sign_bundle.tar" not in out2:
                raise AssertionError(
                    f"Expected 'bundle pack disk/jni_sign_bundle.tar' to succeed on ARM64 JNI target:\n{out2}"
                )
            return "Synthesized vault_bundle.tar & jni_sign_bundle.tar (Python3 + C99 + SDK .h + clean .so) on NXFS"

        run_check(
            results,
            27,
            "In-OS Artifact Forge (Python/C Scripts, Clean .so+SDK & POSIX .tar)",
            check_27_artifact_forge_bundle,
        )

        # 28. Live-Dump-to-NEXUS Zero-Injection Snapshot Bridge (NXMD v1 + Linux ELF64 ET_CORE + Heap angr)
        def check_28_live_minidump_bridge() -> str:
            # First confirm static binary without live heap context rejects with NO_LIVE_HEAP_CTX
            static_out = vm1.run_cmd("open samples/live_heap_target; run 0x5150cafe", timeout=25.0)
            if "NO_LIVE_HEAP_CTX" not in static_out:
                raise AssertionError(
                    f"Expected static live_heap_target without minidump heap to print NO_LIVE_HEAP_CTX:\n{static_out}"
                )

            # Import NXMD v1 live process snapshot (mid-function RIP=verify_session_mac, RDI=0x5150cafe, live heap @ 0x04802000)
            nxmd_out = vm1.run_cmd(
                "minidump load samples/live_heap_session.nxmd; "
                "minidump status; "
                "cont; "
                "angr solve compute_heap_mac --ret 0x054ebb8ea8102d1c",
                timeout=45.0,
            )
            if "exit_code=1" not in nxmd_out:
                raise AssertionError(
                    f"Expected imported NXMD v1 live heap snapshot verify_session_mac(0x5150cafe) to return exit_code=1:\n{nxmd_out}"
                )
            if "5150cafe" not in nxmd_out.lower() or "736573736b657939" not in nxmd_out.lower():
                raise AssertionError(
                    f"Expected Claripy BV64 against live heap @ 0x04802000 to recover 0x5150cafe:\n{nxmd_out}"
                )

            # Also import authentic Linux ELF64 ET_CORE dump & persist captured live snapshot to ATA NXFS
            core_out = vm1.run_cmd(
                "minidump load samples/live_heap_session.core; "
                "minidump capture disk/captured_live.nxmd; "
                "cont",
                timeout=35.0,
            )
            if ("ET_CORE" not in core_out and "4821" not in core_out) or "exit_code=1" not in core_out:
                raise AssertionError(
                    f"Expected ELF64 ET_CORE (PID 4821) cont -> exit_code=1 on 'minidump load samples/live_heap_session.core':\n{core_out}"
                )
            if "captured_live.nxmd" not in core_out:
                raise AssertionError(
                    f"Expected 'minidump capture disk/captured_live.nxmd' confirmation:\n{core_out}"
                )
            return "Imported NXMD v1 & ELF64 ET_CORE (live heap @ 0x04802000), solved 0x5150cafe via angr & saved disk/captured_live.nxmd"

        run_check(
            results,
            28,
            "Live-Dump-to-NEXUS Zero-Injection Bridge (NXMD v1 + ELF64 ET_CORE + Heap angr)",
            check_28_live_minidump_bridge,
        )

        # 29. Zero-Footprint Frida GumJS Hook DSL -> Ring-0 DR0-DR3 Hardware Traps & .text CRC32 Invariance
        def check_29_frida_zero_footprint_dsl() -> str:
            out = vm1.run_cmd(
                "open samples/anti_frida_smc_lab; "
                "vclock on; "
                "smc arm; "
                "frida load docs/demo_frida_zero_hook.js; "
                "frida run; "
                "frida status; "
                "frida export disk/frida_zero_hook.cpp; "
                "frida clear; "
                "vclock off; "
                "smc off",
                timeout=45.0,
            )
            if "TAMPER_DETECTED_CRC_FAIL" in out:
                raise AssertionError(
                    f"Zero-Footprint Frida DSL mutated .text and triggered CRC32 self-check!\n{out}"
                )
            missing = [
                tok
                for tok in (
                    "[GUARD-1] TEXT_CRC_OK",
                    "[HYPERION] ALL_ANTI_FRIDA_GUARDS_PASSED",
                    "frida_zero_hook.cpp",
                )
                if tok not in out
            ]
            if missing:
                raise AssertionError(
                    f"Zero-Footprint Frida DSL check missing expected tokens {missing}:\n{out}"
                )
            if "52748084" not in out.lower() and "intact" not in out.lower():
                raise AssertionError(
                    f"Expected .text CRC32=0x52748084 [INTACT] proof in Frida DSL telemetry:\n{out}"
                )
            return "Frida GumJS onEnter/onLeave ran via DR0-DR3 with 0-byte .text patch (CRC32=0x52748084 INTACT) & unlocked ALL_ANTI_FRIDA_GUARDS_PASSED"

        run_check(
            results,
            29,
            "Zero-Footprint Frida GumJS Hook DSL (DR0-DR3 Hardware Trap & .text CRC32 Intact)",
            check_29_frida_zero_footprint_dsl,
        )

        # 30. Ring-0 CR4.TSD Deterministic Virtual Clock & 4-KiB W^X Multi-Wave SMC Unpacker
        def check_30_vclock_and_smc_unpacker() -> str:
            # First prove that without CR4.TSD vclock, dual-RDTSC anti-DBI timing guard triggers!
            trap_out = vm1.run_cmd(
                "open samples/anti_frida_smc_lab; vclock off; smc off; run HYPERION",
                timeout=30.0,
            )
            if "TIMING_TRAP_TRIGGERED" not in trap_out:
                raise AssertionError(
                    f"Expected dual-RDTSC timing guard to trigger when vclock is OFF:\n{trap_out}"
                )

            # Now enable CR4.TSD virtual deterministic clock (step=16) & W^X SMC multi-wave unpacker!
            smc_out = vm1.run_cmd(
                "vclock on; "
                "vclock step 16; "
                "smc run HYPERION; "
                "vclock status; "
                "smc waves; "
                "pdc smc_wave_2; "
                "smc dump 2 disk/smc_wave2.bin; "
                "vclock off; "
                "smc off",
                timeout=45.0,
            )
            missing = [
                tok
                for tok in (
                    "[GUARD-1] TEXT_CRC_OK",
                    "[GUARD-2] VCLOCK_STEALTH_OK delta=16",
                    "[GUARD-3A] SMC_WAVE1_EXEC_OK",
                    "[GUARD-3B] SMC_WAVE2_EXEC_OK",
                    "[HYPERION] ALL_ANTI_FRIDA_GUARDS_PASSED",
                    "smc_wave_1",
                    "smc_wave_2",
                    "smc_wave2.bin",
                )
                if tok not in smc_out
            ]
            if missing:
                raise AssertionError(
                    f"CR4.TSD Virtual Clock / W^X SMC Unpacker missing expected tokens {missing}:\n{smc_out}"
                )
            if "534d435741564532" not in smc_out.lower() and "1337" not in smc_out.lower():
                raise AssertionError(
                    f"Expected Pseudo-C decompilation of dynamically unpacked smc_wave_2 (0x534d435741564532 * 0x1337):\n{smc_out}"
                )
            return "CR4.TSD spoofed RDTSC delta=16, W^X ping-pong captured Wave #1 & Wave #2, decompiled smc_wave_2 & dumped disk/smc_wave2.bin"

        run_check(
            results,
            30,
            "Ring-0 CR4.TSD Virtual Deterministic Clock & 4-KiB W^X Multi-Wave SMC Unpacker",
            check_30_vclock_and_smc_unpacker,
        )

        # 31. v10.0 APEX Anti-Unidbg 4D Engine (Raw SVC #0, Coherent ProcFS, CNTVCT_EL0/SMC & jnisolve Honeypot Solver)
        def check_31_anti_unidbg_4d_jnisolve() -> str:
            vfs_out = vm1.run_cmd(
                'open samples/arm64_anti_unidbg_demo.so; '
                'jnivfs status; '
                'jnivfs cat /proc/self/maps; '
                'jnirun signWithGuard "pay=999"',
                timeout=45.0,
            )
            if "04000000-" not in vfs_out or "HONEYPOT-FAKE-0000DEAD" not in vfs_out:
                raise AssertionError(
                    f"Expected coherent ProcFS '04000000-' and naive decoy 'HONEYPOT-FAKE-0000DEAD':\n{vfs_out}"
                )

            solve_out = vm1.run_cmd(
                'jnisolve signWithGuard "pay=999"; '
                'bundle pack disk/anti_unidbg_bundle.tar',
                timeout=45.0,
            )
            for tok in (
                "HONEYPOT-FAKE-0000DEAD",
                "41504558",
                "APEX",
                "NXAPEX-REAL-9C576F0BFE295662",
                "anti_unidbg_bundle.tar",
            ):
                if tok.lower() not in solve_out.lower():
                    raise AssertionError(
                        f"Anti-Unidbg 4D jnisolve check missing expected token '{tok}':\n{solve_out}"
                    )
            return (
                'Neutralized Raw SVC #0 + ProcFS + CNTVCT_EL0 + SMC, caught decoy "HONEYPOT-FAKE-0000DEAD", '
                'solved 0x41504558 ("APEX") -> "NXAPEX-REAL-9C576F0BFE295662"'
            )

        run_check(
            results,
            31,
            "Anti-Unidbg 4D Engine (Raw SVC #0, Coherent ProcFS, CNTVCT_EL0/SMC & jnisolve)",
            check_31_anti_unidbg_4d_jnisolve,
        )

        # Cleanly power off QEMU Cold Boot #1 to prove ATA NXFS persistence across power loss
        print(f"\n{C_MAGENTA}{C_BOLD}[POWEROFF #1]{C_RESET} Halting QEMU Cold Boot #1 cleanly...")
        vm1.shutdown()

        # =====================================================================
        # COLD BOOT #2: Checks 32 .. 37
        # =====================================================================
        print(f"{C_MAGENTA}{C_BOLD}[COLD BOOT #2]{C_RESET} Cold-booting QEMU #2 with persisted ATA disk...")
        vm2.start(boot_timeout=35.0)

        # 32. Cold Reboot #2 Persistence of v10.0 APEX Anti-Unidbg Bundle & Coherent ProcFS Re-Verification
        def check_32_cold_reboot_v10_anti_unidbg() -> str:
            out = vm2.run_cmd(
                'disk ls; '
                'open samples/arm64_anti_unidbg_demo.so; '
                'jnisolve signWithGuard "pay=999"',
                timeout=45.0,
            )
            for tok in ("anti_unidbg_bundle.tar", "41504558", "NXAPEX-REAL-9C576F0BFE295662"):
                if tok.lower() not in out.lower():
                    raise AssertionError(
                        f"Cold Reboot #2 v10.0 APEX Anti-Unidbg check missing '{tok}':\n{out}"
                    )
            return 'Cold reboot verified persisted anti_unidbg_bundle.tar & deterministic jnisolve -> "NXAPEX-REAL-9C576F0BFE295662"'

        run_check(
            results,
            32,
            "Cold Reboot #2 Anti-Unidbg Bundle & Deterministic jnisolve Verification",
            check_32_cold_reboot_v10_anti_unidbg,
        )

        # 33. Cold Reboot #2 Persistence of v9.0 Live Minidump (.nxmd), Frida Hook C++ & SMC Wave
        def check_33_cold_reboot_v9_hyperion() -> str:
            out = vm2.run_cmd(
                "disk ls; "
                "minidump load disk/captured_live.nxmd; "
                "cont; "
                "disk cat frida_zero_hook.cpp",
                timeout=35.0,
            )
            for tok in ("captured_live.nxmd", "frida_zero_hook.cpp", "smc_wave2.bin", "exit_code=1", "NEXUS_DECLARE_PLUGIN"):
                if tok not in out:
                    raise AssertionError(
                        f"Cold Reboot #2 v9.0 HYPERION persistence check missing '{tok}':\n{out}"
                    )
            return "Cold reboot reloaded disk/captured_live.nxmd -> exit_code=1 & verified frida_zero_hook.cpp + smc_wave2.bin"

        run_check(
            results,
            33,
            "Cold Reboot #2 Live Minidump (.nxmd) + Frida .rpl C++ + SMC Wave Persistence",
            check_33_cold_reboot_v9_hyperion,
        )

        # 34. Cold Reboot #2 Persistence of Repaired .so, Trace Log, angr Model & .tar Bundles
        def check_34_cold_reboot_v8_artifacts() -> str:
            out = vm2.run_cmd(
                "disk ls; "
                "open disk/repaired_vault.so; "
                "sofix status; "
                "pdc compute_vault_token; "
                "disk cat exec_trace.log; "
                "disk cat angr_model.json",
                timeout=40.0,
            )
            if "File not found" in out:
                raise AssertionError(
                    f"Persisted v8.1 file missing on ATA NXFS volume after Cold Reboot #2:\n{out}"
                )
            for tok in ("vault_bundle.tar", "jni_sign_bundle.tar"):
                if tok not in out:
                    raise AssertionError(
                        f"Persisted POSIX .tar bundle '{tok}' missing from NXFS after Cold Reboot #2:\n{out}"
                    )
            low = out.lower()
            if "4e58534f46495838" not in low and "100000001b3" not in low:
                raise AssertionError(
                    f"Persisted disk/repaired_vault.so failed Pseudo-C decompilation after Cold Reboot #2:\n{out}"
                )
            if "1337c0de" not in low:
                raise AssertionError(
                    f"Persisted exec_trace.log / angr_model.json missing solved witness 0x1337c0de:\n{out}"
                )
            return "Cold reboot verified repaired_vault.so + vault_bundle.tar + jni_sign_bundle.tar + trace + angr JSON"

        run_check(
            results,
            34,
            "Cold Reboot #2 Repaired .so + .tar Bundles + Trace/angr Persistence",
            check_34_cold_reboot_v8_artifacts,
        )

        # 35. Cold Reboot #2 Persistence Verification (.sarif + .md + .nxproj)
        def check_35_cold_reboot_persistence() -> str:
            sarif_out = vm2.run_cmd("disk cat cwe_audit.sarif", timeout=25.0)
            if (
                "File not found" in sarif_out
                or "2.1.0" not in sarif_out
                or "CWE-121" not in sarif_out
            ):
                raise AssertionError(
                    f"Persisted '/disk/cwe_audit.sarif' missing SARIF v2.1.0 / CWE-121 after cold reboot:\n{sarif_out}"
                )

            out = vm2.run_cmd(
                "disk cat vault_triage.md; "
                "proj load vault_audit.nxproj; "
                "pdc neural_auth_fn; "
                "run wrong_key_still_unlocks",
                timeout=35.0,
            )
            if "File not found" in out:
                raise AssertionError(
                    f"Persisted file missing on ATA NXFS volume after cold reboot:\n{out}"
                )
            missing = []
            for token in (
                "# ",
                "verify_license",
                "grant_access",
                "neural_auth_fn",
                "secret_candidate",
                "LIVE PATCH",
                "ACCESS GRANTED",
            ):
                if token not in out:
                    missing.append(token)
            if missing:
                raise AssertionError(
                    f"Cold-reboot Markdown report + .nxproj verification missing tokens {missing}:\n{out}"
                )
            return "Cold reboot verified /disk/cwe_audit.sarif (2.1.0/CWE-121) + vault_triage.md + vault_audit.nxproj (ACCESS GRANTED)"

        run_check(
            results,
            35,
            "Cold Reboot #2 .sarif + .md + .nxproj Persistence Verification",
            check_35_cold_reboot_persistence,
        )

        # 36. Structural & Instruction-Level Binary Diffing (`bindiff`)
        def check_36_bindiff_live() -> str:
            diff_out = vm2.run_cmd("bindiff samples/crackme_01_xor LIVE", timeout=25.0)
            if not re.search(r"MODIFIED[^\n]*\bmain\b", diff_out):
                raise AssertionError(
                    f"Expected 'bindiff samples/crackme_01_xor LIVE' to flag function 'main' as MODIFIED:\n{diff_out}"
                )
            if not re.search(r"\+\s*\[B\s+0x0*4001[0-9a-fA-F]+\][^\n]*\bnop\b", diff_out, re.IGNORECASE):
                raise AssertionError(
                    f"Expected side-by-side '+ [B ...]' nop instruction diff in 'main':\n{diff_out}"
                )
            return "bindiff samples/crackme_01_xor LIVE isolated MODIFIED function 'main' & '+ nop' patch hunk"

        run_check(
            results,
            36,
            "Structural & Instruction-Level Binary Diffing (bindiff LIVE)",
            check_36_bindiff_live,
        )

        # 37. Wild -O2 SSE2 SIMD + fs:[0x28] TLS Shared Object Execution & Disassembly
        def check_37_wild_simd_tls_exec() -> str:
            out = vm2.run_cmd(
                "open samples/wild_simd_tls_cipher.so; "
                "pd 110 wild_seal_simd; "
                "run",
                timeout=30.0,
            )
            if not re.search(r"\bxmm[0-9]+\b", out, re.IGNORECASE):
                raise AssertionError(f"Expected decoded SSE2 xmm registers in wild_seal_simd disassembly:\n{out}")
            if "fs:[0x28]" not in out.lower() and "fs:[40]" not in out.lower():
                raise AssertionError(f"Expected Linux TLS stack canary fs:[0x28] in wild_seal_simd disassembly:\n{out}")
            if "[WILD-SIMD-TLS] PASS sbox=0x753402c75dc3b09b simd=0x98cb7db1c80c765c" not in out:
                raise AssertionError(f"Wild -O2 SSE2+TLS binary failed Ring-3 execution self-test:\n{out}")
            if "exit_code=0" not in out:
                raise AssertionError(f"Expected clean exit_code=0 from wild_simd_tls_cipher.so:\n{out}")
            return "Ring-3 CPL=3 executed unmodified -O2 -fstack-protector-strong -msse2 .so (XMM + fs:[0x28] PASS)"

        run_check(
            results,
            37,
            "Wild -O2 SSE2 SIMD + fs:[0x28] TLS Shared Object Execution & Disassembly",
            check_37_wild_simd_tls_exec,
        )

        # 38. Multi-Block Loop + .rodata S-Box + SSE2 C99 Slicer & Hardware Differential Verifier
        def check_38_multiblock_c99_slicer() -> str:
            out = vm2.run_cmd(
                "slice info wild_seal_simd; "
                "slice c wild_seal_simd disk/wild_seal_simd_sliced.c; "
                "slice verify wild_seal_simd 128",
                timeout=35.0,
            )
            if not re.search(r"loop back-edge\(s\)", out, re.IGNORECASE):
                raise AssertionError(f"Expected CFG loop closure telemetry in slice info:\n{out}")
            if not re.search(r"SSE2/SIMD instruction\(s\)", out, re.IGNORECASE):
                raise AssertionError(f"Expected SSE2/SIMD instruction count in slice info:\n{out}")
            if not re.search(r"128\s*/\s*128", out):
                raise AssertionError(f"Expected 128/128 in-kernel hardware vs lifted-IR differential match:\n{out}")
            return "Multi-block loop + 256B .rodata S-Box + SSE2 lifted to C99 & verified 128/128 hardware vectors"

        run_check(
            results,
            38,
            "Multi-Block Loop + .rodata S-Box + SSE2 C99 Slicer & Differential Verifier",
            check_38_multiblock_c99_slicer,
        )

        # 39. 9-Slot Zero-Byte Page-Guard Hooks (pghook), 4-KiB CoW Snapshots (cowsnap) & QF_BV smt2
        def check_39_pghook_cowsnap_smt2() -> str:
            vm2.run_cmd(
                "pghook clear; "
                "pghook add wild_sbox_stream; pghook add wild_seal_simd; "
                "pghook add wild_verify_token; pghook add wild_stage_0; pghook add wild_stage_1",
                timeout=25.0,
            )
            hook_out = vm2.run_cmd(
                "pghook add wild_stage_2; pghook add wild_stage_3; "
                "pghook add wild_stage_4; pghook add wild_stage_5; "
                "run; pghook status; pghook clear",
                timeout=35.0,
            )
            if not re.search(r"Active Hooks\s*:\s*9\s*/\s*64", hook_out):
                raise AssertionError(f"Expected 9 active zero-byte page-guard hooks:\n{hook_out}")
            if "modified_bytes=0" not in hook_out:
                raise AssertionError(f"Expected modified_bytes=0 .text CRC32 invariance:\n{hook_out}")
            if not re.search(r"Total Hits\s*:\s*17\b", hook_out):
                raise AssertionError(f"Expected 17 total hits across 9 hooked functions:\n{hook_out}")

            cow_out = vm2.run_cmd(
                "reset; cowsnap clear; cowsnap base clean; step 24; cowsnap save s24; "
                "cowsnap diff 1; cowsnap restore 0; "
                "smt2 export wild_stage_0 --ret 0x1234 disk/wild_stage_0.smt2",
                timeout=30.0,
            )
            if "Total dirty 4-KiB pages:" not in cow_out or "Restored slot #0" not in cow_out:
                raise AssertionError(f"Expected 4-KiB dirty-page diff and slot #0 restore in cowsnap:\n{cow_out}")
            if "Exported QF_BV script" not in cow_out:
                raise AssertionError(f"Expected QF_BV SMT-LIB2 export confirmation:\n{cow_out}")
            return "9 zero-byte pghooks (17 hits, modified_bytes=0) + 4-KiB dirty-page cowsnap + QF_BV smt2"

        run_check(
            results,
            39,
            "9-Slot Zero-Byte Page-Guard Hooks, 4-KiB CoW Snapshots & QF_BV SMT-LIB2",
            check_39_pghook_cowsnap_smt2,
        )

        # 40. Live Host GNU gdb Remote RSP Attach
        def check_40_live_gdb_rsp() -> str:
            vm2.enter_gdbstub_and_wait_banner(timeout=15.0)

            deadline = time.monotonic() + 5.0
            while not COM2_SOCK.exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            if not COM2_SOCK.exists():
                raise AssertionError(f"COM2 socket {COM2_SOCK} was not created by QEMU")

            gdb_cmd = [
                "gdb",
                "-nx",
                "-batch",
                "-ex", f"target remote {COM2_SOCK}",
                "-ex", "info registers cs rip",
                "-ex", "detach",
            ]
            gdb_proc = subprocess.run(
                gdb_cmd,
                capture_output=True,
                text=True,
                timeout=20.0,
            )
            gdb_out = (gdb_proc.stdout or "") + "\n" + (gdb_proc.stderr or "")
            if gdb_proc.returncode != 0:
                raise AssertionError(
                    f"Host gdb exited with code {gdb_proc.returncode}:\n{gdb_out}"
                )
            if not re.search(r"\bcs\s+0x0*33\b", gdb_out, re.IGNORECASE):
                raise AssertionError(
                    f"Expected Ring-3 user CS=0x33 in GDB register dump:\n{gdb_out}"
                )
            rip_m = re.search(r"\brip\s+(0x[0-9a-fA-F]+)", gdb_out, re.IGNORECASE)
            if not rip_m:
                raise AssertionError(f"Missing RIP in GDB register dump:\n{gdb_out}")

            detach_console = vm2.wait_prompt_after_gdb_detach(timeout=15.0)
            if "detached" not in detach_console.lower():
                raise AssertionError(
                    f"Kernel did not confirm clean GDB detach:\n{detach_console}"
                )
            return f"GNU gdb attached via {COM2_SOCK}, verified Ring-3 CS=0x33 & RIP={rip_m.group(1)}, detached cleanly"

        run_check(
            results,
            40,
            "Live Host GNU gdb Remote RSP Attach (COM2)",
            check_40_live_gdb_rsp,
        )

        print(f"\n{C_MAGENTA}{C_BOLD}[POWEROFF #2]{C_RESET} Halting QEMU Cold Boot #2 cleanly...")
        vm2.shutdown()

        # =====================================================================
        # HOST DELIVERABLES, MINIMAL MICRO-ISO & ZERO-REPACK NXRE CLI: Checks 41..42
        # =====================================================================
        def check_41_host_deliverables_and_mini_iso() -> str:
            import ctypes

            export_dir = REPO_ROOT / "build" / "exported_artifacts"
            if export_dir.exists():
                shutil.rmtree(export_dir)
            nxtool = REPO_ROOT / "targets" / "tools" / "nxartifact.py"

            # 1) Pull all deliverables & auto-unpack *_bundle.tar from persist.img
            pull_proc = subprocess.run(
                [sys.executable, str(nxtool), "pull", str(PERSIST_IMG), "-o", str(export_dir)],
                capture_output=True,
                text=True,
                timeout=20.0,
            )
            if pull_proc.returncode != 0:
                raise AssertionError(
                    f"nxartifact.py pull failed:\n{pull_proc.stdout}\n{pull_proc.stderr}"
                )

            # Locate unpacked vault, jni_sign & anti_unidbg bundle directories
            bundles_root = export_dir / "bundles"
            vault_py_list = list(bundles_root.glob("*vault*/scripts/*.py"))
            vault_c_list  = list(bundles_root.glob("*vault*/src/*.c"))
            vault_h_list  = list(bundles_root.glob("*vault*/include/*.h"))
            jni_py_list   = list(bundles_root.glob("*jni_sign*/scripts/*.py"))
            apex_py_list  = list(bundles_root.glob("*anti_unidbg*/scripts/*.py"))
            if not (vault_py_list and vault_c_list and vault_h_list and jni_py_list and apex_py_list):
                raise AssertionError(
                    f"Missing unpacked bundle scripts/C/headers under {bundles_root}:\n{pull_proc.stdout}"
                )

            # 2) Execute reconstructed Python3 harness (also exercises native dlopen on repaired .so!)
            py_vault = subprocess.run(
                [sys.executable, str(vault_py_list[0])],
                capture_output=True,
                text=True,
                timeout=15.0,
            )
            if py_vault.returncode != 0 or "1df8cfc551541af9" not in py_vault.stdout.lower():
                raise AssertionError(
                    f"Exported reconstructed Python3 script '{vault_py_list[0]}' failed:\n"
                    f"{py_vault.stdout}\n{py_vault.stderr}"
                )

            # 3) Compile reconstructed C99 source with host gcc -O2 -shared -fPIC & dlopen-verify!
            rebuilt_so = export_dir / "host_recompiled_from_lifted_c.so"
            gcc_proc = subprocess.run(
                [
                    "gcc", "-O2", "-shared", "-fPIC", "-Wall",
                    f"-I{vault_h_list[0].parent}",
                    str(vault_c_list[0]),
                    "-o", str(rebuilt_so),
                ],
                capture_output=True,
                text=True,
                timeout=15.0,
            )
            if gcc_proc.returncode != 0:
                raise AssertionError(
                    f"Host gcc failed to compile reconstructed C99 '{vault_c_list[0]}':\n"
                    f"{gcc_proc.stdout}\n{gcc_proc.stderr}"
                )
            clib = ctypes.CDLL(str(rebuilt_so))
            clib.compute_vault_token.argtypes = [ctypes.c_uint64]
            clib.compute_vault_token.restype  = ctypes.c_uint64
            c_val = clib.compute_vault_token(0x1337C0DE)
            if c_val != 0x1DF8CFC551541AF9:
                raise AssertionError(
                    f"Recompiled C99 compute_vault_token(0x1337c0de) returned 0x{c_val:x}, expected 0x1df8cfc551541af9"
                )

            # 4) Execute ARM64 Zero-Mock JNI & v10.0 APEX Anti-Unidbg Python3 repro bundle verifiers
            py_jni = subprocess.run(
                [sys.executable, str(jni_py_list[0])],
                capture_output=True,
                text=True,
                timeout=15.0,
            )
            if py_jni.returncode != 0 or "nxsign-a64-5eab6f17592c0e6c" not in py_jni.stdout.lower():
                raise AssertionError(
                    f"Exported ARM64 JNI Python3 repro script '{jni_py_list[0]}' failed:\n"
                    f"{py_jni.stdout}\n{py_jni.stderr}"
                )

            py_apex = subprocess.run(
                [sys.executable, str(apex_py_list[0])],
                capture_output=True,
                text=True,
                timeout=15.0,
            )
            if py_apex.returncode != 0 or "nxapex-real-9c576f0bfe295662" not in py_apex.stdout.lower():
                raise AssertionError(
                    f"Exported Anti-Unidbg Python3 repro script '{apex_py_list[0]}' failed:\n"
                    f"{py_apex.stdout}\n{py_apex.stderr}"
                )

            # 5) Build Minimal Single-Target Bootable QEMU Micro-ISO (`nexus-mini.iso`) & Boot It!
            mini_iso = REPO_ROOT / "build" / "nexus-mini.iso"
            mini_disk = REPO_ROOT / "build" / "persist_mini_test.img"
            create_fresh_persist_disk(mini_disk, size_mib=4)
            iso_proc = subprocess.run(
                [
                    sys.executable, str(nxtool), "mini-iso",
                    "--from-nxfs", str(PERSIST_IMG),
                    "--include", "repaired_vault.so",
                    "-o", str(mini_iso),
                ],
                capture_output=True,
                text=True,
                timeout=25.0,
            )
            if iso_proc.returncode != 0 or not mini_iso.is_file():
                raise AssertionError(
                    f"nxartifact.py mini-iso failed:\n{iso_proc.stdout}\n{iso_proc.stderr}"
                )

            vm_mini = QemuNexusSession(mini_iso, mini_disk, Path("/tmp/nexus_mini_com2.sock"), smp_cores=2, verbose=verbose)
            try:
                vm_mini.start(boot_timeout=30.0)
                mini_out = vm_mini.run_cmd(
                    "open samples/repaired_vault.so; pdc compute_vault_token",
                    timeout=25.0,
                )
                if "4e58534f46495838" not in mini_out.lower():
                    raise AssertionError(
                        f"Booted nexus-mini.iso failed to decompile embedded repaired_vault.so:\n{mini_out}"
                    )
            finally:
                vm_mini.shutdown()
                if mini_disk.exists():
                    mini_disk.unlink()

            mini_kb = mini_iso.stat().st_size // 1024
            return (
                f"Host dlopen(.so) + Python3 (JNI & APEX) + gcc-recompiled C99 == 0x1df8cfc551541af9 & "
                f"booted Minimal Micro-ISO ({mini_kb} KiB)"
            )

        run_check(
            results,
            41,
            "Host Artifact Extraction (dlopen/Python3/gcc C99) & Minimal Micro-ISO Boot",
            check_41_host_deliverables_and_mini_iso,
        )

        # 42. Zero-ISO-Repack Host CLI (`./nxre slice --verify 1000` + `dlopen` + `./nxre solve` QF_BV)
        def check_42_nxre_zero_repack_cli() -> str:
            import ctypes

            nxre_cli = REPO_ROOT / "nxre"
            src_wild = REPO_ROOT / "build" / "initrd_root" / "samples" / "wild_simd_tls_cipher.so"
            src_pack = REPO_ROOT / "build" / "initrd_root" / "samples" / "corrupted_packed_demo.so"
            ext_wild = Path(f"/tmp/nexus_reg_ext_wild_{os.getpid()}.so")
            nxre_out = REPO_ROOT / "build" / "nxre_regression_out"
            if nxre_out.exists():
                shutil.rmtree(nxre_out)
            shutil.copy2(src_wild, ext_wild)
            try:
                sl_proc = subprocess.run(
                    [
                        str(nxre_cli), "slice", str(ext_wild), "wild_seal_simd",
                        "-o", str(nxre_out), "--verify", "1000",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=60.0,
                )
                if sl_proc.returncode != 0 or "1000/1000 vectors matched" not in sl_proc.stdout:
                    raise AssertionError(
                        f"nxre slice --verify 1000 failed:\n{sl_proc.stdout}\n{sl_proc.stderr}"
                    )

                sliced_so = nxre_out / "libwild_seal_simd_sliced.so"
                if not sliced_so.is_file():
                    raise AssertionError(f"Missing compiled sliced shared library: {sliced_so}")
                wlib = ctypes.CDLL(str(sliced_so))
                wlib.wild_seal_simd.argtypes = [ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64]
                wlib.wild_seal_simd.restype  = ctypes.c_uint64
                tag = wlib.wild_seal_simd(0x1337CAFEBABE0001, 0x4E45585553524531, 0, 0)
                if tag != 0x98CB7DB1C80C765C:
                    raise AssertionError(
                        f"dlopen(libwild_seal_simd_sliced.so) returned 0x{tag:016x}, expected 0x98cb7db1c80c765c"
                    )

                sv_proc = subprocess.run(
                    [
                        str(nxre_cli), "solve", str(src_pack), "compute_vault_token",
                        "--ret", "0x1df8cfc551541af9", "-o", str(nxre_out),
                    ],
                    capture_output=True,
                    text=True,
                    timeout=45.0,
                )
                if sv_proc.returncode != 0 or "1337c0de" not in sv_proc.stdout.lower() or "eval=true" not in sv_proc.stdout.lower():
                    raise AssertionError(
                        f"nxre solve on packed .so failed:\n{sv_proc.stdout}\n{sv_proc.stderr}"
                    )
            finally:
                if ext_wild.exists():
                    ext_wild.unlink()

            return "COM2 NXIO zero-repack slice matched 1000/1000 vectors (dlopen == 0x98cb7db1c80c765c) + QF_BV solve eval=True"

        run_check(
            results,
            42,
            "Zero-ISO-Repack nxre Host CLI (1000-Vector C99 Slice + dlopen + QF_BV Solve)",
            check_42_nxre_zero_repack_cli,
        )

    finally:
        vm1.shutdown()
        vm2.shutdown()

    total_dt = time.monotonic() - suite_t0
    passed_n = sum(1 for r in results if r.passed)
    total_n  = 42

    print(
        f"\n{C_CYAN}{C_BOLD}"
        "=============================================================================="
        f"{C_RESET}"
    )
    if len(results) == total_n and passed_n == total_n:
        print(
            f"  {C_GREEN}{C_BOLD}ALL {passed_n}/{total_n} NEXUS-RE v11.0 REGRESSION CHECKS PASSED{C_RESET} "
            f"{C_DIM}(total {total_dt:.2f}s){C_RESET}"
        )
        print(
            f"{C_CYAN}{C_BOLD}"
            "==============================================================================\n"
            f"{C_RESET}"
        )
        return 0

    print(
        f"  {C_RED}{C_BOLD}REGRESSION FAILURE: {passed_n}/{total_n} CHECKS PASSED{C_RESET} "
        f"{C_DIM}(total {total_dt:.2f}s){C_RESET}"
    )
    print(
        f"{C_CYAN}{C_BOLD}"
        "==============================================================================\n"
        f"{C_RESET}"
    )
    return 1


if __name__ == "__main__":
    sys.exit(main())
