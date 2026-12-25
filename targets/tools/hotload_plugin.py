#!/usr/bin/env python3
"""
NEXUS-RE OS // Live Ring-0 Plugin Compiler & QEMU COM2 Hot-Loader
Usage:
    python3 targets/tools/hotload_plugin.py targets/tools/vuln_hunter.cpp [--sock /tmp/nexus_com2.sock]

Wire Protocol (COM2 / 0x2F8):
    Magic "NEXP" (4B) + Name[32] (NUL-padded) + Size (uint32 LE) + CRC32 (uint32 LE) + Raw ELF64 .rpl bytes
"""

import argparse
import os
import socket
import struct
import subprocess
import sys
import zlib
from pathlib import Path


DEFAULT_SOCK = "/tmp/nexus_com2.sock"
ELF_MAGIC = b"\x7fELF"


def resolve_sdk_dir() -> Path:
    repo_sdk = Path(__file__).resolve().parents[2] / "sdk"
    if (repo_sdk / "nexus_plugin.h").is_file():
        return repo_sdk
    fallback = Path("/home/antigravity/nexus-re-os/sdk")
    return fallback


def compile_plugin_cpp(cpp_path: Path, out_rpl: Path, cxx: str = "g++") -> None:
    sdk_dir = resolve_sdk_dir()
    plugin_cxxflags = [
        "-m64",
        "-ffreestanding",
        "-fno-stack-protector",
        "-fno-pic",
        "-fno-pie",
        "-mno-red-zone",
        "-mno-mmx",
        "-mno-sse",
        "-mno-sse2",
        "-mcmodel=kernel",
        "-fno-exceptions",
        "-fno-rtti",
        "-fno-use-cxa-atexit",
        "-std=gnu++20",
        "-O2",
        "-Wall",
        "-Wextra",
        "-Wno-unused-parameter",
        "-Wno-sign-compare",
        f"-I{sdk_dir}",
    ]
    cmd = [cxx, *plugin_cxxflags, "-c", str(cpp_path), "-o", str(out_rpl)]
    print(f"[*] Compiling C++20 plugin: {cpp_path} -> {out_rpl}")
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.stdout:
        sys.stdout.write(res.stdout)
    if res.stderr:
        sys.stderr.write(res.stderr)
    if res.returncode != 0:
        raise RuntimeError(f"g++ compilation failed with exit code {res.returncode}")


def build_hotload_frame(name: str, data: bytes) -> tuple[bytes, int]:
    if len(data) < 64 or data[:4] != ELF_MAGIC:
        raise ValueError("Compiled payload is not a valid ELF64 relocatable (.rpl) object")
    crc32 = zlib.crc32(data) & 0xFFFFFFFF
    padded_name = name.encode("utf-8").ljust(32, b"\x00")[:32]
    frame = b"NEXP" + padded_name + struct.pack("<II", len(data), crc32) + data
    return frame, crc32


def send_frame_over_com2(sock_path: str, frame: bytes, timeout: float) -> str:
    if not os.path.exists(sock_path):
        raise FileNotFoundError(
            f"QEMU COM2 socket '{sock_path}' not found (start NEXUS-RE OS with `make run` first)"
        )

    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect(sock_path)
        sock.sendall(frame)

        resp = bytearray()
        while len(resp) < 256:
            try:
                chunk = sock.recv(64)
            except socket.timeout:
                if resp:
                    break
                raise TimeoutError(
                    f"Timed out after {timeout:.1f}s waiting for kernel ACK on {sock_path} "
                    "(ensure NEXUS-RE shell is running or run `plug hotload` in guest)"
                )
            if not chunk:
                break
            resp.extend(chunk)
            if b"\n" in resp:
                break
            # Switch to short drain timeout once initial bytes arrive
            sock.settimeout(0.25)

    return resp.decode("utf-8", errors="replace").strip()


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Compile and hot-inject a C++20 NEXUS-RE (.rpl) plugin over QEMU COM2."
    )
    parser.add_argument(
        "source",
        help="Path to plugin .cpp source file (or precompiled .rpl object)",
    )
    parser.add_argument(
        "--sock",
        default=DEFAULT_SOCK,
        help=f"Path to QEMU COM2 UNIX domain socket (default: {DEFAULT_SOCK})",
    )
    parser.add_argument(
        "--name",
        default=None,
        help="Override 32-byte plugin name in NEXP header (defaults to source stem)",
    )
    parser.add_argument(
        "--cxx",
        default=os.environ.get("CXX", "g++"),
        help="C++20 compiler binary (default: g++)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=8.0,
        help="Socket response timeout in seconds (default: 8.0)",
    )
    parser.add_argument(
        "--compile-only",
        action="store_true",
        help="Compile to /tmp/<name>.rpl and verify NEXP frame without connecting to QEMU socket",
    )
    args = parser.parse_args()

    src_path = Path(args.source).resolve()
    if not src_path.is_file():
        print(f"[-] Source file not found: {src_path}", file=sys.stderr)
        return 1

    plugin_name = args.name if args.name else src_path.stem

    if src_path.suffix == ".rpl":
        rpl_path = src_path
    else:
        rpl_path = Path("/tmp") / f"{plugin_name}.rpl"
        try:
            compile_plugin_cpp(src_path, rpl_path, cxx=args.cxx)
        except Exception as exc:
            print(f"[-] Build error: {exc}", file=sys.stderr)
            return 1

    data = rpl_path.read_bytes()
    try:
        frame, crc32 = build_hotload_frame(plugin_name, data)
    except Exception as exc:
        print(f"[-] Frame pack error: {exc}", file=sys.stderr)
        return 1

    print(
        f"[+] Packed NEXP frame: name='{plugin_name}' size={len(data)} B "
        f"crc32=0x{crc32:08X} total_wire={len(frame)} B"
    )

    if args.compile_only:
        print(f"[+] Compile-only verification succeeded: {rpl_path}")
        return 0

    print(f"[*] Streaming hotload frame to QEMU COM2 socket: {args.sock} ...")
    try:
        reply = send_frame_over_com2(args.sock, frame, timeout=args.timeout)
    except Exception as exc:
        print(f"[-] Hotload transport failed: {exc}", file=sys.stderr)
        return 1

    if "OK" in reply:
        print(f"[+] Kernel COM2 ACK: '{reply}' — plugin '{plugin_name}' hot-loaded live!")
        return 0

    print(f"[-] Kernel rejected hotload (COM2 reply: '{reply}')", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
