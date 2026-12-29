#!/usr/bin/env python3
"""
NEXUS-RE OS v11.0 // Unified Host Reverse-Engineering CLI (nxre)
================================================================
Streams arbitrary host ELF64 (.elf / .so), Win64 PE32+ (.exe / .dll), ARM64,
or RISC-V64 binaries directly into a headless 4-core SMP NEXUS-RE OS instance
over the COM2 NXIO chunked serial bus without repacking build/nexus-re.iso.

Subcommands:
  1) ./nxre inspect <host_binary> [--json]
  2) ./nxre slice   <host_binary> <func_name_or_addr> [-o <out_dir>] [--verify <N>]
  3) ./nxre solve   <host_binary> <func_name> [--ret <hex>] [--arg <str>] [-o <out_dir>]
  4) ./nxre hook    <host_binary> <func1,func2,...> [--arg <str>]
  5) ./nxre cmd     <host_binary> "<cmd1>; <cmd2>; ..."
"""

from __future__ import annotations

import argparse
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
from typing import Any, Dict, List, Optional, Tuple

REPO_ROOT       = Path(__file__).resolve().parents[2]
DEFAULT_ISO     = REPO_ROOT / "build" / "nexus-re.iso"
DEFAULT_OUT_DIR = REPO_ROOT / "build" / "nxre_out"

ANSI_CSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
PROMPT_RE   = re.compile(r"nexus:0x[0-9a-fA-F]+>\s*$")

NXIO_MAX_SIZE   = 16 * 1024 * 1024
NXIO_CHUNK_SIZE = 4096

_SESSION_SEQ = 0


def strip_ansi(text: str) -> str:
    return ANSI_CSI_RE.sub("", text).replace("\r", "")


def sanitize_ident(raw: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_]", "_", raw.strip())
    cleaned = re.sub(r"_+", "_", cleaned).strip("_")
    return cleaned if cleaned else "func"


def detect_binary_kind(data: bytes, filename: str) -> Dict[str, Any]:
    lower = filename.lower()
    info: Dict[str, Any] = {
        "format": "raw",
        "is_pe": False,
        "is_elf": False,
        "elf_machine": 0,
        "arch": "unknown",
    }
    if len(data) >= 64 and data[:2] == b"MZ":
        info["format"] = "PE32+"
        info["is_pe"] = True
        info["arch"] = "x86_64-win64"
        return info
    if len(data) >= 20 and data[:4] == b"\x7fELF":
        e_machine = struct.unpack_from("<H", data, 18)[0]
        info["format"] = "ELF64"
        info["is_elf"] = True
        info["elf_machine"] = e_machine
        if e_machine == 62:
            info["arch"] = "x86_64"
        elif e_machine == 183:
            info["arch"] = "arm64"
        elif e_machine == 243:
            info["arch"] = "riscv64"
        else:
            info["arch"] = f"elf_machine_{e_machine}"
        return info
    if lower.endswith((".dll", ".exe")):
        info["format"] = "PE32+"
        info["is_pe"] = True
    return info


def split_shell_commands(cmd_str: str) -> List[str]:
    parts: List[str] = []
    cur: List[str] = []
    quote: Optional[str] = None
    esc = False
    for ch in cmd_str:
        if esc:
            cur.append(ch)
            esc = False
            continue
        if ch == "\\":
            cur.append(ch)
            esc = True
            continue
        if quote is not None:
            cur.append(ch)
            if ch == quote:
                quote = None
            continue
        if ch in ("'", '"'):
            quote = ch
            cur.append(ch)
            continue
        if ch == ";":
            seg = "".join(cur).strip()
            if seg:
                parts.append(seg)
            cur = []
            continue
        cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        parts.append(tail)
    return parts


def clean_cmd_output(raw_out: str, sent_cmd: str) -> str:
    lines = raw_out.splitlines()
    cleaned: List[str] = []
    for idx, ln in enumerate(lines):
        s = ln.strip()
        if idx == 0 and (s == sent_cmd.strip() or s.endswith(sent_cmd.strip())):
            continue
        if PROMPT_RE.search(ln):
            prefix = PROMPT_RE.sub("", ln).rstrip()
            if prefix:
                cleaned.append(prefix)
            continue
        cleaned.append(ln)
    return "\n".join(cleaned).strip()


# ==============================================================================
# SMT-LIB2 (QF_BV) Validator and Optional Pure-Python 64-Bit Witness Evaluator
# ==============================================================================

def tokenize_sexpr(src: str) -> List[str]:
    no_comments = "\n".join(line.split(";", 1)[0] for line in src.splitlines())
    tokens: List[str] = []
    i = 0
    n = len(no_comments)
    while i < n:
        ch = no_comments[i]
        if ch.isspace():
            i += 1
            continue
        if ch in ("(", ")"):
            tokens.append(ch)
            i += 1
            continue
        j = i
        while j < n and (not no_comments[j].isspace()) and no_comments[j] not in ("(", ")"):
            j += 1
        tokens.append(no_comments[i:j])
        i = j
    return tokens


def parse_sexprs(src: str) -> List[Any]:
    tokens = tokenize_sexpr(src)
    pos = 0

    def parse_one() -> Any:
        nonlocal pos
        if pos >= len(tokens):
            raise ValueError("Unexpected EOF while parsing SMT-LIB2 s-expression")
        tok = tokens[pos]
        pos += 1
        if tok == "(":
            items: List[Any] = []
            while pos < len(tokens) and tokens[pos] != ")":
                items.append(parse_one())
            if pos >= len(tokens) or tokens[pos] != ")":
                raise ValueError("Unclosed '(' in SMT-LIB2 script")
            pos += 1
            return items
        if tok == ")":
            raise ValueError("Unmatched ')' in SMT-LIB2 script")
        return tok

    forms: List[Any] = []
    while pos < len(tokens):
        forms.append(parse_one())
    return forms


def validate_and_eval_smt2(smt_text: str, witness_env: Optional[Dict[str, int]] = None) -> Dict[str, Any]:
    forms = parse_sexprs(smt_text)
    has_logic = False
    decls: List[str] = []
    defs: Dict[str, Any] = {}
    asserts: List[Any] = []
    has_check_sat = False

    for f in forms:
        if not isinstance(f, list) or not f:
            continue
        head = f[0]
        if head == "set-logic" and len(f) == 2 and f[1] == "QF_BV":
            has_logic = True
        elif head == "declare-const" and len(f) == 3:
            decls.append(str(f[1]))
        elif head == "define-fun" and len(f) == 5:
            defs[str(f[1])] = f[4]
        elif head == "assert" and len(f) == 2:
            asserts.append(f[1])
        elif head == "check-sat":
            has_check_sat = True

    valid_struct = has_logic and len(decls) >= 1 and len(asserts) >= 1 and has_check_sat

    eval_ok: Optional[bool] = None
    if valid_struct and witness_env:
        env: Dict[str, Tuple[int, int]] = {k: (v & 0xFFFFFFFFFFFFFFFF, 64) for k, v in witness_env.items()}
        for d in decls:
            if d not in env:
                env[d] = (0, 64)

        def eval_node(node: Any) -> Any:
            if isinstance(node, str):
                if node == "true":
                    return True
                if node == "false":
                    return False
                if node.startswith("#x"):
                    hex_body = node[2:]
                    return (int(hex_body, 16), len(hex_body) * 4)
                if node.startswith("#b"):
                    bin_body = node[2:]
                    return (int(bin_body, 2), len(bin_body))
                if node in env:
                    return env[node]
                if node in defs:
                    val = eval_node(defs[node])
                    env[node] = val
                    return val
                raise KeyError(f"Unknown SMT symbol: {node}")

            if not isinstance(node, list) or not node:
                raise ValueError("Empty SMT expression list")

            op = node[0]
            if isinstance(op, list) and len(op) >= 3 and op[0] == "_":
                kind = op[1]
                v, w = eval_node(node[1])
                if kind == "extract":
                    hi, lo = int(op[2]), int(op[3])
                    nw = hi - lo + 1
                    return ((v >> lo) & ((1 << nw) - 1), nw)
                if kind == "zero_extend":
                    pad = int(op[2])
                    return (v & ((1 << w) - 1), w + pad)
                if kind == "sign_extend":
                    pad = int(op[2])
                    sign_bit = 1 << (w - 1)
                    sv = (v - (1 << w)) if (v & sign_bit) else v
                    nw = w + pad
                    return (sv & ((1 << nw) - 1), nw)
                if kind == "rotate_left":
                    k = int(op[2]) % w
                    mask = (1 << w) - 1
                    return (((v << k) | (v >> (w - k) if k else 0)) & mask, w)
                if kind == "rotate_right":
                    k = int(op[2]) % w
                    mask = (1 << w) - 1
                    return (((v >> k) | (v << (w - k) if k else 0)) & mask, w)

            if op == "not":
                return not bool(eval_node(node[1]))
            if op == "=":
                a = eval_node(node[1])
                b = eval_node(node[2])
                return a[0] == b[0]
            if op == "ite":
                cond = bool(eval_node(node[1]))
                return eval_node(node[2]) if cond else eval_node(node[3])
            if op == "concat":
                acc_v = 0
                acc_w = 0
                for sub in node[1:]:
                    sv, sw = eval_node(sub)
                    acc_v = (acc_v << sw) | (sv & ((1 << sw) - 1))
                    acc_w += sw
                return (acc_v, acc_w)

            if op in ("bvnot", "bvneg"):
                v, w = eval_node(node[1])
                mask = (1 << w) - 1
                return ((~v) & mask, w) if op == "bvnot" else ((-v) & mask, w)

            a_v, w = eval_node(node[1])
            b_v, _ = eval_node(node[2])
            mask = (1 << w) - 1

            def to_signed(x: int) -> int:
                sb = 1 << (w - 1)
                return (x - (1 << w)) if (x & sb) else x

            if op == "bvadd":
                return ((a_v + b_v) & mask, w)
            if op == "bvsub":
                return ((a_v - b_v) & mask, w)
            if op == "bvmul":
                return ((a_v * b_v) & mask, w)
            if op == "bvxor":
                return ((a_v ^ b_v) & mask, w)
            if op == "bvand":
                return ((a_v & b_v) & mask, w)
            if op == "bvor":
                return ((a_v | b_v) & mask, w)
            if op == "bvshl":
                return (0 if b_v >= w else ((a_v << b_v) & mask), w)
            if op == "bvlshr":
                return (0 if b_v >= w else ((a_v >> b_v) & mask), w)
            if op == "bvashr":
                sa = to_signed(a_v)
                sh = (w - 1) if b_v >= w else b_v
                return ((sa >> sh) & mask, w)
            if op == "bvult":
                return a_v < b_v
            if op == "bvule":
                return a_v <= b_v
            if op == "bvugt":
                return a_v > b_v
            if op == "bvuge":
                return a_v >= b_v
            if op == "bvslt":
                return to_signed(a_v) < to_signed(b_v)
            if op == "bvsle":
                return to_signed(a_v) <= to_signed(b_v)
            if op == "bvsgt":
                return to_signed(a_v) > to_signed(b_v)
            if op == "bvsge":
                return to_signed(a_v) >= to_signed(b_v)
            raise ValueError(f"Unsupported SMT operator in evaluator: {op}")

        try:
            for dname, dexpr in defs.items():
                env[dname] = eval_node(dexpr)
            eval_ok = all(bool(eval_node(a)) for a in asserts)
        except Exception:
            eval_ok = None

    return {
        "valid": valid_struct,
        "forms_count": len(forms),
        "decls": decls,
        "ssa_defs": len(defs),
        "asserts": len(asserts),
        "witness_verified": eval_ok,
    }


# ==============================================================================
# Headless QEMU Dual-Serial Controller (COM1 Shell + COM2 NXIO Chunked Bus)
# ==============================================================================

class NexusHeadlessSession:
    def __init__(self, iso_path: Path) -> None:
        global _SESSION_SEQ
        _SESSION_SEQ += 1
        pid = os.getpid()
        self.iso_path  = iso_path
        self.sock_path = Path(f"/tmp/nexus_nxre_{pid}_{_SESSION_SEQ}.sock")
        self.disk_path = Path(f"/tmp/nexus_nxre_disk_{pid}_{_SESSION_SEQ}.img")
        self.proc: Optional[subprocess.Popen[bytes]] = None
        self.com2: Optional[socket.socket] = None

    def __enter__(self) -> "NexusHeadlessSession":
        self.boot()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def boot(self, timeout: float = 35.0) -> str:
        if not self.iso_path.is_file():
            raise FileNotFoundError(
                f"Bootable ISO not found at {self.iso_path}; build the OS image first"
            )
        if self.sock_path.exists():
            self.sock_path.unlink()
        with open(self.disk_path, "wb") as df:
            df.truncate(16 * 1024 * 1024)

        cmd = [
            "qemu-system-x86_64",
            "-m", "512M",
            "-smp", "4",
            "-cdrom", str(self.iso_path),
            "-boot", "d",
            "-drive", f"file={self.disk_path},format=raw,if=ide,index=0",
            "-display", "none",
            "-monitor", "none",
            "-serial", "stdio",
            "-serial", f"unix:{self.sock_path},server,nowait",
            "-no-reboot",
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

        banner = self._read_com1_until_prompt(timeout)

        # Connect persistent COM2 UNIX domain socket once QEMU server socket is live
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(5.0)
        sock.connect(str(self.sock_path))
        self.com2 = sock
        return banner

    def _read_com1_until_prompt(self, timeout: float) -> str:
        assert self.proc is not None and self.proc.stdout is not None
        fd = self.proc.stdout.fileno()
        buf = bytearray()
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            r, _, _ = select.select([fd], [], [], 0.05)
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
        tail = strip_ansi(buf.decode("utf-8", errors="replace"))[-600:]
        raise TimeoutError(f"Timed out waiting for NEXUS-RE shell prompt on COM1:\n{tail}")

    def run_cmd(self, cmdline: str, timeout: float = 45.0) -> str:
        assert self.proc is not None and self.proc.stdin is not None
        sent = cmdline.strip()
        self.proc.stdin.write((sent + "\n").encode("utf-8"))
        self.proc.stdin.flush()
        raw = self._read_com1_until_prompt(timeout)
        return clean_cmd_output(raw, sent)

    def _drain_com2(self) -> None:
        assert self.com2 is not None
        self.com2.setblocking(False)
        try:
            while True:
                data = self.com2.recv(4096)
                if not data:
                    break
        except BlockingIOError:
            pass
        finally:
            self.com2.settimeout(20.0)

    def _com2_read_exact(self, nbytes: int, timeout: float = 20.0) -> bytes:
        assert self.com2 is not None
        self.com2.settimeout(timeout)
        out = bytearray()
        while len(out) < nbytes:
            chunk = self.com2.recv(nbytes - len(out))
            if not chunk:
                raise ConnectionError("COM2 socket closed prematurely during NXIO transfer")
            out.extend(chunk)
        return bytes(out)

    def _com2_read_line(self, timeout: float = 20.0) -> str:
        assert self.com2 is not None
        self.com2.settimeout(timeout)
        out = bytearray()
        while len(out) < 512:
            b = self.com2.recv(1)
            if not b:
                break
            out.extend(b)
            if b == b"\n":
                break
        return out.decode("utf-8", errors="replace").strip()

    def nxio_push(self, host_path: Path, guest_vfs_path: str, timeout: float = 30.0) -> Tuple[int, int, float]:
        assert self.proc is not None and self.proc.stdin is not None and self.com2 is not None
        payload = host_path.read_bytes()
        if len(payload) > NXIO_MAX_SIZE:
            raise ValueError(f"File exceeds 16-MiB NXIO limit ({len(payload)} bytes): {host_path}")

        crc32 = zlib.crc32(payload) & 0xFFFFFFFF
        path_bytes = guest_vfs_path.encode("utf-8")[:91].ljust(92, b"\x00")
        hdr = struct.pack("<4sIII92s", b"NXIO", 1, len(payload), crc32, path_bytes)
        assert len(hdr) == 108

        self._drain_com2()
        t0 = time.perf_counter()

        self.proc.stdin.write(f"hostio push {guest_vfs_path}\n".encode("utf-8"))
        self.proc.stdin.flush()

        rdy = self._com2_read_line(timeout)
        if "NXIO_RDY" not in rdy:
            raise RuntimeError(f"Unexpected COM2 NXIO push handshake: {repr(rdy)}")

        self.com2.sendall(hdr)
        hack = self._com2_read_exact(1, timeout)
        if hack != b"H":
            rest = self._com2_read_line(2.0)
            raise RuntimeError(f"Kernel rejected NXIO header: {repr(hack.decode('latin1') + rest)}")

        offset = 0
        total = len(payload)
        while offset < total:
            chunk = payload[offset : offset + NXIO_CHUNK_SIZE]
            self.com2.sendall(chunk)
            kack = self._com2_read_exact(1, timeout)
            if kack != b"K":
                raise RuntimeError(f"Missing chunk ACK at byte {offset}: got {repr(kack)}")
            offset += len(chunk)

        done_line = self._com2_read_line(timeout)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        self._read_com1_until_prompt(timeout)

        if "NXIO_OK" not in done_line:
            raise RuntimeError(f"Kernel reported NXIO push error: {repr(done_line)}")

        return len(payload), crc32, elapsed_ms

    def nxio_pull(self, guest_vfs_path: str, timeout: float = 30.0) -> bytes:
        assert self.proc is not None and self.proc.stdin is not None and self.com2 is not None
        self._drain_com2()

        self.proc.stdin.write(f"hostio pull {guest_vfs_path}\n".encode("utf-8"))
        self.proc.stdin.flush()

        hdr_line = self._com2_read_line(timeout)
        if not hdr_line.startswith("NXIO_PULL "):
            self._read_com1_until_prompt(timeout)
            raise FileNotFoundError(f"Guest NXIO pull failed for '{guest_vfs_path}': {hdr_line}")

        parts = hdr_line.split()
        if len(parts) != 3:
            self._read_com1_until_prompt(timeout)
            raise RuntimeError(f"Malformed NXIO_PULL header: {repr(hdr_line)}")

        expected_size = int(parts[1], 10)
        expected_crc  = int(parts[2], 16)

        self.com2.sendall(b"R")
        out = bytearray()
        while len(out) < expected_size:
            want = min(NXIO_CHUNK_SIZE, expected_size - len(out))
            chunk = self._com2_read_exact(want, timeout)
            out.extend(chunk)
            self.com2.sendall(b"K")

        done_line = self._com2_read_line(timeout)
        self._read_com1_until_prompt(timeout)

        if "NXIO_DONE" not in done_line:
            raise RuntimeError(f"Incomplete NXIO pull termination: {repr(done_line)}")

        actual_crc = zlib.crc32(out) & 0xFFFFFFFF
        if actual_crc != expected_crc:
            raise RuntimeError(
                f"CRC32 mismatch pulling '{guest_vfs_path}': got 0x{actual_crc:08x}, expected 0x{expected_crc:08x}"
            )
        return bytes(out)

    def close(self) -> None:
        if self.com2 is not None:
            try:
                self.com2.close()
            except Exception:
                pass
            self.com2 = None

        if self.proc is not None:
            try:
                if self.proc.poll() is None and self.proc.stdin is not None:
                    self.proc.stdin.write(b"poweroff\n")
                    self.proc.stdin.flush()
                    try:
                        self.proc.wait(timeout=3.5)
                    except subprocess.TimeoutExpired:
                        self.proc.kill()
                        self.proc.wait(timeout=2.0)
            except Exception:
                if self.proc.poll() is None:
                    self.proc.kill()
            finally:
                self.proc = None

        for p in (self.sock_path, self.disk_path):
            try:
                if p.exists():
                    p.unlink()
            except Exception:
                pass


# ==============================================================================
# CLI Subcommand Implementations
# ==============================================================================

def subcmd_inspect(args: argparse.Namespace) -> int:
    bin_path = Path(args.binary).resolve()
    if not bin_path.is_file():
        print(f"[nxre] error: host binary not found: {bin_path}", file=sys.stderr)
        return 1

    raw_head = bin_path.read_bytes()[:64]
    binfo = detect_binary_kind(raw_head, bin_path.name)
    guest_path = f"host/{bin_path.name}"

    with NexusHeadlessSession(Path(args.iso).resolve()) as sess:
        nbytes, crc32, ms = sess.nxio_push(bin_path, guest_path)
        open_out = sess.run_cmd(f"open {guest_path}")
        hdr_cmd  = "pe" if binfo["is_pe"] else "elf"
        hdr_out  = sess.run_cmd(hdr_cmd)
        sec_out  = sess.run_cmd("sec")
        exp_out  = sess.run_cmd("exports")
        fn_out   = sess.run_cmd("functions")

    if args.json:
        payload = {
            "host_path": str(bin_path),
            "guest_path": guest_path,
            "size_bytes": nbytes,
            "crc32": f"0x{crc32:08x}",
            "stream_ms": round(ms, 2),
            "detected": binfo,
            "open": open_out,
            "header": hdr_out,
            "sections": sec_out,
            "exports": exp_out,
            "functions": fn_out,
        }
        print(json.dumps(payload, indent=2))
        return 0

    print(f"[nxre] Streamed {bin_path.name} ({nbytes} B, crc32=0x{crc32:08x}) over COM2 NXIO in {ms:.1f} ms (zero ISO repack)")
    print(f"[nxre] Target format: {binfo['format']} ({binfo['arch']})")
    for title, block in (
        ("LOADER SUMMARY", open_out),
        ("BINARY HEADER", hdr_out),
        ("SECTIONS", sec_out),
        ("EXPORTS", exp_out),
        ("FUNCTIONS", fn_out),
    ):
        if block:
            print(f"--- {title} ---")
            print(block)
    return 0


def _synthesize_harness_from_json(json_text: str, func_ident: str, sliced_header_inc: str, c_src: str) -> str:
    data = json.loads(json_text)
    vecs = data.get("vectors", data) if isinstance(data, dict) else data
    # Detect sliced function symbol name and parameter arity from C99 source
    fn_name = func_ident
    arity = 2
    sig_re = re.compile(r"\buint64_t\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)\s*\{")
    for m in sig_re.finditer(c_src):
        cand = m.group(1)
        if not cand.startswith("nx_"):
            fn_name = cand
            params = [p.strip() for p in m.group(2).split(",") if p.strip() and p.strip() != "void"]
            arity = len(params)
            break

    rows: List[str] = []
    for item in vecs:
        a0 = int(str(item.get("arg0", 0)), 0) & 0xFFFFFFFFFFFFFFFF
        a1 = int(str(item.get("arg1", 0)), 0) & 0xFFFFFFFFFFFFFFFF
        a2 = int(str(item.get("arg2", 0)), 0) & 0xFFFFFFFFFFFFFFFF
        a3 = int(str(item.get("arg3", 0)), 0) & 0xFFFFFFFFFFFFFFFF
        er = int(str(item.get("ret", item.get("expected", 0))), 0) & 0xFFFFFFFFFFFFFFFF
        rows.append(f"    {{ 0x{a0:016x}ULL, 0x{a1:016x}ULL, 0x{a2:016x}ULL, 0x{a3:016x}ULL, 0x{er:016x}ULL }},")

    call_args = ", ".join(["v.a0", "v.a1", "v.a2", "v.a3"][: max(0, min(arity, 4))])
    if arity > 4:
        call_args = ", ".join(["v.a0", "v.a1", "v.a2", "v.a3"] + ["0ULL"] * (arity - 4))

    lines = [
        "#include <stdint.h>",
        "#include <stdio.h>",
        f'#include "{sliced_header_inc}"',
        "",
        "typedef struct { uint64_t a0, a1, a2, a3, exp; } nx_vec_t;",
        "static const nx_vec_t kVecs[] = {",
        *rows,
        "};",
        "",
        "int main(void) {",
        "    size_t passed = 0;",
        "    const size_t total = sizeof(kVecs) / sizeof(kVecs[0]);",
        "    for (size_t i = 0; i < total; ++i) {",
        "        const nx_vec_t v = kVecs[i];",
        f"        const uint64_t got = (uint64_t){fn_name}({call_args});",
        "        if (got == v.exp) { ++passed; }",
        "    }",
        '    printf("%zu/%zu\\n", passed, total);',
        "    return (passed == total) ? 0 : 1;",
        "}",
        "",
    ]
    return "\n".join(lines)


def subcmd_slice(args: argparse.Namespace) -> int:
    bin_path = Path(args.binary).resolve()
    if not bin_path.is_file():
        print(f"[nxre] error: host binary not found: {bin_path}", file=sys.stderr)
        return 1

    out_dir = Path(args.output).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    func_spec  = args.func
    safe_func  = sanitize_ident(func_spec)
    guest_bin  = f"host/{bin_path.name}"
    guest_c    = f"host/{safe_func}_sliced.c"
    guest_harn = f"host/{safe_func}_harness.c"

    verify_n = int(args.verify)

    with NexusHeadlessSession(Path(args.iso).resolve()) as sess:
        nbytes, _crc, ms = sess.nxio_push(bin_path, guest_bin)
        sess.run_cmd(f"open {guest_bin}")

        slice_out = sess.run_cmd(f"slice c {func_spec} {guest_c}")
        try:
            c_bytes = sess.nxio_pull(guest_c)
        except FileNotFoundError:
            # Attempt corrupted .so rebuild fallback if function was packed/unindexed
            sess.run_cmd("sofix dump host/_repaired_target.so")
            sess.run_cmd("open host/_repaired_target.so")
            slice_out = sess.run_cmd(f"slice c {func_spec} {guest_c}")
            try:
                c_bytes = sess.nxio_pull(guest_c)
            except FileNotFoundError:
                print(f"[nxre] error: kernel slice command did not produce {guest_c}:\n{slice_out}", file=sys.stderr)
                return 1

        verify_out = ""
        harness_bytes: Optional[bytes] = None
        if verify_n > 0:
            verify_out = sess.run_cmd(f"slice verify {func_spec} {verify_n} {guest_harn}", timeout=90.0)
            try:
                harness_bytes = sess.nxio_pull(guest_harn)
            except FileNotFoundError:
                harness_bytes = None

    sliced_c_path = out_dir / f"{safe_func}_sliced.c"
    sliced_so_path = out_dir / f"lib{safe_func}_sliced.so"
    sliced_c_path.write_bytes(c_bytes)

    gcc_warn = [
        "-O2",
        "-Wall",
        "-Wno-unused-label",
        "-Wno-unused-variable",
        "-Wno-unused-function",
        "-Wno-unused-but-set-variable",
    ]
    so_cmd = ["gcc", *gcc_warn, "-shared", "-fPIC", str(sliced_c_path), "-o", str(sliced_so_path)]
    so_res = subprocess.run(so_cmd, capture_output=True, text=True)
    if so_res.returncode != 0:
        print(f"[nxre] error: gcc failed compiling shared library:\n{so_res.stderr}", file=sys.stderr)
        return 1

    print(f"[nxre] Streamed {bin_path.name} ({nbytes} B) over COM2 NXIO in {ms:.1f} ms (zero ISO repack)")
    print(f"[nxre] Sliced C99 source: {sliced_c_path}")
    print(f"[nxre] Compiled shared library: {sliced_so_path}")

    if verify_n <= 0:
        return 0

    passed = 0
    total  = verify_n
    if harness_bytes is not None:
        h_text = harness_bytes.decode("utf-8", errors="replace").lstrip()
        harness_c_path = out_dir / f"{safe_func}_harness.c"
        harness_bin    = out_dir / f"{safe_func}_harness"

        if h_text.startswith("{") or h_text.startswith("["):
            synth_c = _synthesize_harness_from_json(
                h_text, safe_func, sliced_c_path.name, c_bytes.decode("utf-8", errors="replace")
            )
            harness_c_path.write_text(synth_c, encoding="utf-8")
        else:
            # Rewrite any guest VFS relative include ("host/..." or "disk/...") to local filename
            rewritten = re.sub(
                r'#include\s+"(?:host|disk)/([^"]+)"',
                r'#include "\1"',
                h_text,
            )
            harness_c_path.write_text(rewritten, encoding="utf-8")

        comp1 = subprocess.run(
            ["gcc", *gcc_warn, f"-I{out_dir}", str(harness_c_path), "-o", str(harness_bin)],
            capture_output=True,
            text=True,
        )
        if comp1.returncode != 0:
            comp2 = subprocess.run(
                ["gcc", *gcc_warn, f"-I{out_dir}", str(harness_c_path), str(sliced_c_path), "-o", str(harness_bin)],
                capture_output=True,
                text=True,
            )
            if comp2.returncode != 0:
                print(f"[nxre] error: gcc failed compiling differential harness:\n{comp2.stderr}", file=sys.stderr)
                return 1

        run_res = subprocess.run([str(harness_bin)], capture_output=True, text=True, timeout=30.0)
        m = re.search(r"(\d+)\s*/\s*(\d+)", run_res.stdout)
        if m:
            passed = int(m.group(1))
            total  = int(m.group(2))
        elif run_res.returncode == 0:
            passed = verify_n
            total  = verify_n
        else:
            print(f"[nxre] error: differential harness failed:\n{run_res.stdout}\n{run_res.stderr}", file=sys.stderr)
            return 1
    else:
        m = re.search(r"(\d+)\s*/\s*(\d+)", verify_out)
        if m:
            passed = int(m.group(1))
            total  = int(m.group(2))

    print(f"[nxre] Differential verification: {passed}/{total} vectors matched (Ring-3 hardware == gcc -O2 C99)")
    return 0 if (passed == total and total > 0) else 1


def subcmd_solve(args: argparse.Namespace) -> int:
    bin_path = Path(args.binary).resolve()
    if not bin_path.is_file():
        print(f"[nxre] error: host binary not found: {bin_path}", file=sys.stderr)
        return 1

    out_dir = Path(args.output).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    binfo = detect_binary_kind(bin_path.read_bytes()[:64], bin_path.name)
    func_spec  = args.func
    safe_func  = sanitize_ident(func_spec)
    guest_bin  = f"host/{bin_path.name}"
    guest_smt2 = f"host/{safe_func}.smt2"

    is_arm64_jni = (binfo["arch"] == "arm64" and bin_path.name.endswith(".so") and args.arg is not None)

    with NexusHeadlessSession(Path(args.iso).resolve()) as sess:
        nbytes, _crc, ms = sess.nxio_push(bin_path, guest_bin)
        sess.run_cmd(f"open {guest_bin}")

        if is_arm64_jni:
            vfs_out   = sess.run_cmd("jnivfs status")
            solve_out = sess.run_cmd(f'jnisolve {func_spec} "{args.arg}"', timeout=60.0)
            print(f"[nxre] Streamed {bin_path.name} ({nbytes} B) over COM2 NXIO in {ms:.1f} ms (zero ISO repack)")
            print("[nxre] Mode: ARM64 JNI 4D Coherent Sandbox & Honeypot Solver")
            if vfs_out:
                print(vfs_out)
            if solve_out:
                print(solve_out)
            return 0

        ret_clause = f" --ret {args.ret}" if args.ret else ""
        angr_out = sess.run_cmd(f"angr solve {func_spec}{ret_clause}", timeout=60.0)
        if ("Cannot resolve" in angr_out or "not found" in angr_out.lower() or "UNSAT" in angr_out) and bin_path.name.endswith(".so"):
            sess.run_cmd("sofix dump host/_repaired_solve.so")
            sess.run_cmd("open host/_repaired_solve.so")
            angr_out = sess.run_cmd(f"angr solve {func_spec}{ret_clause}", timeout=60.0)

        smt_cmd_out = sess.run_cmd(f"smt2 export {func_spec}{ret_clause} {guest_smt2}")
        smt_bytes   = sess.nxio_pull(guest_smt2)

    local_smt2 = out_dir / f"{safe_func}.smt2"
    local_smt2.write_bytes(smt_bytes)
    smt_text = smt_bytes.decode("utf-8", errors="replace")

    # Extract in-kernel Claripy witness arg0 if present in angr output or SMT header
    claripy_arg0: Optional[int] = None
    m_hdr = re.search(r"Claripy\s*:\s*sat=true\s+arg0=(0x[0-9a-fA-F]+)", smt_text)
    if m_hdr:
        claripy_arg0 = int(m_hdr.group(1), 16)
    else:
        m_out = re.search(r"arg0\s*=\s*(0x[0-9a-fA-F]+)", angr_out)
        if m_out:
            claripy_arg0 = int(m_out.group(1), 16)

    print(f"[nxre] Streamed {bin_path.name} ({nbytes} B) over COM2 NXIO in {ms:.1f} ms (zero ISO repack)")
    if angr_out:
        print(angr_out)
    if smt_cmd_out:
        print(smt_cmd_out)
    print(f"[nxre] Exported SMT-LIB2 (QF_BV) script: {local_smt2} ({len(smt_bytes)} B)")

    z3_bin = shutil.which("z3")
    if z3_bin:
        z3_res = subprocess.run([z3_bin, "-smt2", str(local_smt2)], capture_output=True, text=True, timeout=30.0)
        print(f"[nxre] External Z3 cross-check ({z3_bin}):")
        print(z3_res.stdout.strip() if z3_res.stdout.strip() else z3_res.stderr.strip())
        return 0 if "sat" in z3_res.stdout else 1

    witness_env = {"arg0": claripy_arg0, "arg1": 0} if claripy_arg0 is not None else None
    vinfo = validate_and_eval_smt2(smt_text, witness_env=witness_env)
    if not vinfo["valid"]:
        print("[nxre] error: exported SMT-LIB2 script failed structural validation", file=sys.stderr)
        return 1

    witness_note = (
        f", Claripy witness arg0=0x{claripy_arg0:016x} QF_BV eval={vinfo['witness_verified']}"
        if claripy_arg0 is not None
        else ""
    )
    print(
        f"[nxre] SMT-LIB2 QF_BV validation: OK (forms={vinfo['forms_count']}, "
        f"ssa_defs={vinfo['ssa_defs']}, asserts={vinfo['asserts']}{witness_note})"
    )
    return 0


def subcmd_hook(args: argparse.Namespace) -> int:
    bin_path = Path(args.binary).resolve()
    if not bin_path.is_file():
        print(f"[nxre] error: host binary not found: {bin_path}", file=sys.stderr)
        return 1

    raw_items: List[str] = []
    for token in args.funcs:
        for sub in token.split(","):
            s = sub.strip()
            if s:
                raw_items.append(s)
    if not raw_items:
        print("[nxre] error: specify at least one function name or address to hook", file=sys.stderr)
        return 1

    guest_bin = f"host/{bin_path.name}"
    with NexusHeadlessSession(Path(args.iso).resolve()) as sess:
        nbytes, _crc, ms = sess.nxio_push(bin_path, guest_bin)
        sess.run_cmd(f"open {guest_bin}")

        add_logs: List[str] = []
        for item in raw_items:
            if ":ret=" in item:
                sym, rval = item.split(":ret=", 1)
                add_logs.append(sess.run_cmd(f"pghook add {sym.strip()} ret {rval.strip()}"))
            else:
                add_logs.append(sess.run_cmd(f"pghook add {item}"))

        pre_list = sess.run_cmd("pghook list")
        run_arg  = f' "{args.arg}"' if args.arg else ""
        run_out  = sess.run_cmd(f"run{run_arg}", timeout=60.0)
        post_st  = sess.run_cmd("pghook status")

    print(f"[nxre] Streamed {bin_path.name} ({nbytes} B) over COM2 NXIO in {ms:.1f} ms (zero ISO repack)")
    for lg in add_logs:
        if lg:
            print(lg)
    if pre_list:
        print("--- PRE-EXECUTION PGHOOK TABLE ---")
        print(pre_list)
    if run_out:
        print("--- SANDBOX EXECUTION ---")
        print(run_out)
    if post_st:
        print("--- POST-EXECUTION PGHOOK TELEMETRY & .TEXT CRC32 INVARIANCE ---")
        print(post_st)
    return 0


def subcmd_cmd(args: argparse.Namespace) -> int:
    bin_path = Path(args.binary).resolve()
    if not bin_path.is_file():
        print(f"[nxre] error: host binary not found: {bin_path}", file=sys.stderr)
        return 1

    commands = split_shell_commands(" ".join(args.commands))
    guest_bin = f"host/{bin_path.name}"

    with NexusHeadlessSession(Path(args.iso).resolve()) as sess:
        nbytes, _crc, ms = sess.nxio_push(bin_path, guest_bin)
        open_out = sess.run_cmd(f"open {guest_bin}")
        print(f"[nxre] Streamed {bin_path.name} ({nbytes} B) over COM2 NXIO in {ms:.1f} ms (zero ISO repack)")
        if open_out:
            print(open_out)
        for c in commands:
            out = sess.run_cmd(c, timeout=60.0)
            print(f"nexus> {c}")
            if out:
                print(out)
    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="nxre",
        description="NEXUS-RE OS v11.0 zero-repack host CLI over COM2 NXIO serial VFS streaming.",
    )
    p.add_argument(
        "--iso",
        default=os.environ.get("NXRE_ISO", str(DEFAULT_ISO)),
        help=f"Path to bootable NEXUS-RE ISO image (default: {DEFAULT_ISO})",
    )
    sub = p.add_subparsers(dest="subcmd", required=True)

    p_ins = sub.add_parser("inspect", help="Stream binary and inspect headers, sections, exports, and functions")
    p_ins.add_argument("binary", help="Path to host ELF64 or PE32+ binary")
    p_ins.add_argument("--json", action="store_true", help="Emit machine-readable JSON summary")
    p_ins.set_defaults(handler=subcmd_inspect)

    p_slc = sub.add_parser("slice", help="Slice target function into standalone C99 + shared library and verify")
    p_slc.add_argument("binary", help="Path to host ELF64 or PE32+ binary")
    p_slc.add_argument("func", help="Function symbol name or virtual address")
    p_slc.add_argument("-o", "--output", default=str(DEFAULT_OUT_DIR), help="Output directory for C99 and .so")
    p_slc.add_argument("--verify", type=int, default=64, help="Number of differential hardware vectors (e.g. 1000)")
    p_slc.set_defaults(handler=subcmd_slice)

    p_slv = sub.add_parser("solve", help="Solve function witness via Claripy / jnisolve and export QF_BV .smt2")
    p_slv.add_argument("binary", help="Path to host binary")
    p_slv.add_argument("func", help="Function symbol name or virtual address")
    p_slv.add_argument("--ret", default=None, help="Target 64-bit return value in hex or decimal")
    p_slv.add_argument("--arg", default=None, help="Input payload string for ARM64 JNI jnisolve")
    p_slv.add_argument("-o", "--output", default=str(DEFAULT_OUT_DIR), help="Output directory for exported .smt2")
    p_slv.set_defaults(handler=subcmd_solve)

    p_hk = sub.add_parser("hook", help="Install zero-byte page-guard execution hooks across functions and run")
    p_hk.add_argument("binary", help="Path to host binary")
    p_hk.add_argument("funcs", nargs="+", help="Comma-separated function names/addresses (optional :ret=<val>)")
    p_hk.add_argument("--arg", default=None, help="Optional target command-line/stdin argument for run")
    p_hk.set_defaults(handler=subcmd_hook)

    p_cmd = sub.add_parser("cmd", help="Stream binary, open it, and run semicolon-separated NEXUS-RE commands")
    p_cmd.add_argument("binary", help="Path to host binary")
    p_cmd.add_argument("commands", nargs="+", help="Semicolon-separated NEXUS-RE shell commands")
    p_cmd.set_defaults(handler=subcmd_cmd)

    return p


def main() -> int:
    parser = build_arg_parser()
    args = parser.parse_args()
    try:
        return int(args.handler(args))
    except Exception as exc:
        print(f"[nxre] error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
