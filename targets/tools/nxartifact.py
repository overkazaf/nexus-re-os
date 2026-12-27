#!/usr/bin/env python3
"""
NEXUS-RE OS v8.1 ENTERPRISE // Host Deliverable Extractor & Minimal Micro-ISO Packager
======================================================================================
Extracts reverse-engineering deliverables (repaired `.so` shared libraries,
reconstructed Python3/C99 scripts, C/JNI SDK headers, POSIX `.tar` repro bundles,
SARIF reports, execution traces, and `angr` SMT models) directly from the bare-metal
ATA NXFS persistent disk (`build/persist.img`), and optionally builds a minimal
single-target bootable QEMU Micro-OS ISO (`build/nexus-mini.iso`).

Subcommands:
  1) List persisted NXFS deliverables & verify IEEE CRC32 checksums:
       python3 targets/tools/nxartifact.py list [build/persist.img]

  2) Pull all deliverables to host & auto-unpack `*_bundle.tar` packages:
       python3 targets/tools/nxartifact.py pull [build/persist.img] -o build/exported_artifacts

  3) Build a Minimal Single-Sample Bootable Micro-OS Image (`nexus-mini.iso`):
       python3 targets/tools/nxartifact.py mini-iso \
           --from-nxfs build/persist.img --include repaired_vault.so \
           -o build/nexus-mini.iso
"""

from __future__ import annotations

import argparse
import io
import os
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional

NXFS_MAGIC       = 0x33534658  # "XFS3"
NXFS_MAX_FILES   = 32
NXFS_SECTOR_SIZE = 512

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_PERSIST_IMG = REPO_ROOT / "build" / "persist.img"
DEFAULT_EXPORT_DIR  = REPO_ROOT / "build" / "exported_artifacts"
DEFAULT_MINI_ISO    = REPO_ROOT / "build" / "nexus-mini.iso"


@dataclass
class NxfsEntry:
    slot: int
    name: str
    start_lba: int
    sector_count: int
    size_bytes: int
    crc32: int
    crc_ok: bool
    data: bytes


def parse_nxfs_image(img_path: Path) -> List[NxfsEntry]:
    if not img_path.is_file():
        raise FileNotFoundError(f"NXFS disk image not found: {img_path}")

    raw = img_path.read_bytes()
    if len(raw) < 9 * NXFS_SECTOR_SIZE:
        raise ValueError(f"Image too small to hold NXFS superblock + directory: {img_path}")

    magic, version, total_sectors, next_free_lba, file_count, super_crc = struct.unpack_from(
        "<IIIIII", raw, 0
    )
    if magic != NXFS_MAGIC:
        raise ValueError(
            f"Invalid NXFS superblock magic 0x{magic:08x} in {img_path} "
            "(has NEXUS-RE OS formatted or written to this disk yet?)"
        )

    calc_scrc = zlib.crc32(raw[:20]) & 0xFFFFFFFF
    if super_crc != 0 and calc_scrc != super_crc:
        raise ValueError(
            f"NXFS superblock CRC32 mismatch: got 0x{calc_scrc:08x}, expected 0x{super_crc:08x}"
        )

    entries: List[NxfsEntry] = []
    dir_base = NXFS_SECTOR_SIZE
    for slot in range(NXFS_MAX_FILES):
        off = dir_base + slot * 72
        used, _res, raw_name, start_lba, sec_cnt, size_b, expected_crc = struct.unpack_from(
            "<B3s52sIIII", raw, off
        )
        if not used:
            continue
        name = raw_name.split(b"\x00", 1)[0].decode("utf-8", errors="replace").strip()
        if not name:
            continue
        byte_start = start_lba * NXFS_SECTOR_SIZE
        byte_end   = byte_start + size_b
        if size_b == 0:
            payload = b""
        elif byte_end <= len(raw):
            payload = raw[byte_start:byte_end]
        else:
            raise ValueError(f"NXFS entry '{name}' extends past disk image ({byte_end} > {len(raw)})")

        actual_crc = zlib.crc32(payload) & 0xFFFFFFFF
        entries.append(
            NxfsEntry(
                slot=slot,
                name=name,
                start_lba=start_lba,
                sector_count=sec_cnt,
                size_bytes=size_b,
                crc32=expected_crc,
                crc_ok=(actual_crc == expected_crc),
                data=payload,
            )
        )
    return entries


def safe_extract_tar_bytes(tar_bytes: bytes, dest_dir: Path) -> List[str]:
    dest_dir.mkdir(parents=True, exist_ok=True)
    extracted: List[str] = []
    dest_resolved = dest_dir.resolve()

    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:*") as tf:
        for member in tf.getmembers():
            if not member.name or member.name.startswith("/") or ".." in Path(member.name).parts:
                raise ValueError(f"Refusing unsafe tar member path: {member.name}")
            out_path = (dest_dir / member.name).resolve()
            if dest_resolved not in out_path.parents and out_path != dest_resolved:
                raise ValueError(f"Tar member escapes destination: {member.name}")
            if member.isdir():
                out_path.mkdir(parents=True, exist_ok=True)
            elif member.isfile():
                out_path.parent.mkdir(parents=True, exist_ok=True)
                fobj = tf.extractfile(member)
                data = fobj.read() if fobj is not None else b""
                out_path.write_bytes(data)
                if member.mode & 0o111:
                    out_path.chmod(0o755)
                extracted.append(member.name)
    return extracted


def cmd_list(args: argparse.Namespace) -> int:
    img_path = Path(args.image).resolve()
    entries = parse_nxfs_image(img_path)
    print(f"=== [NXARTIFACT] Persisted NXFS Deliverables in {img_path} ({len(entries)} files) ===")
    print(f" {'SLOT':<4} | {'FILENAME':<30} | {'SIZE (B)':>10} | {'LBA':>6} | {'CRC32':<10} | STATUS")
    print("-" * 82)
    bad = 0
    for e in entries:
        st = "OK" if e.crc_ok else "CRC-FAIL"
        if not e.crc_ok:
            bad += 1
        print(
            f" #{e.slot:02d}  | {e.name:<30} | {e.size_bytes:>10} | {e.start_lba:>6} | "
            f"0x{e.crc32:08x} | {st}"
        )
    return 1 if bad else 0


def cmd_pull(args: argparse.Namespace) -> int:
    img_path = Path(args.image).resolve()
    out_dir  = Path(args.output).resolve()
    entries  = parse_nxfs_image(img_path)

    out_dir.mkdir(parents=True, exist_ok=True)
    bundles_dir = out_dir / "bundles"

    print(f"[+] Pulling {len(entries)} persisted artifact(s) from {img_path} -> {out_dir}")
    for e in entries:
        if not e.crc_ok:
            raise RuntimeError(f"CRC32 verification failed for NXFS file '{e.name}'")
        rel_clean = Path(e.name)
        if rel_clean.is_absolute() or ".." in rel_clean.parts:
            raise RuntimeError(f"Unsafe NXFS filename: {e.name}")
        dst_file = out_dir / rel_clean
        dst_file.parent.mkdir(parents=True, exist_ok=True)
        dst_file.write_bytes(e.data)
        if dst_file.suffix in (".so", ".elf", ".py"):
            dst_file.chmod(0o755)
        print(f"  [FILE] {dst_file.relative_to(out_dir)} ({e.size_bytes} bytes, CRC32=0x{e.crc32:08x})")

        if e.name.endswith(".tar") and not args.no_unpack_tar:
            members = safe_extract_tar_bytes(e.data, bundles_dir)
            print(f"  [TAR ] Unpacked '{e.name}' -> bundles/ ({len(members)} member files)")

    return 0


def cmd_mini_iso(args: argparse.Namespace) -> int:
    kernel_elf = Path(args.kernel).resolve()
    grub_cfg   = Path(args.grub_cfg).resolve()
    plugins_in = Path(args.plugins_dir).resolve()
    out_iso    = Path(args.output).resolve()

    if not kernel_elf.is_file():
        raise FileNotFoundError(f"Kernel ELF missing: {kernel_elf} (run `make all` first)")
    if not grub_cfg.is_file():
        raise FileNotFoundError(f"GRUB config missing: {grub_cfg}")
    if shutil.which("grub-mkrescue") is None:
        raise RuntimeError("`grub-mkrescue` not found on PATH")

    selected_plugins: Optional[set[str]] = None
    if args.plugins:
        selected_plugins = {
            p if p.endswith(".rpl") else f"{p}.rpl"
            for p in args.plugins.split(",")
            if p.strip()
        }

    with tempfile.TemporaryDirectory(prefix="nexus_mini_iso_") as tmp_s:
        tmp = Path(tmp_s)
        initrd_root = tmp / "initrd_root"
        (initrd_root / "plugins").mkdir(parents=True)
        (initrd_root / "samples").mkdir(parents=True)
        (initrd_root / "docs").mkdir(parents=True)

        # 1. Copy selected (or core minimal) .rpl plugins
        plugin_cnt = 0
        if plugins_in.is_dir():
            for rpl in sorted(plugins_in.glob("*.rpl")):
                if selected_plugins is not None and rpl.name not in selected_plugins:
                    continue
                shutil.copy2(rpl, initrd_root / "plugins" / rpl.name)
                plugin_cnt += 1

        # 2. Include requested files from NXFS persistent disk (if provided)
        included_targets: List[str] = []
        if args.from_nxfs:
            nxfs_path = Path(args.from_nxfs).resolve()
            if nxfs_path.is_file():
                entries = parse_nxfs_image(nxfs_path)
                want_set = set(args.include or [])
                for e in entries:
                    if want_set and e.name not in want_set:
                        continue
                    # Stage binaries/libraries under samples/ for immediate `open samples/<name>`
                    base_name = Path(e.name).name
                    if base_name.endswith((".so", ".elf", ".exe")):
                        (initrd_root / "samples" / base_name).write_bytes(e.data)
                        included_targets.append(f"samples/{base_name}")
                    else:
                        (initrd_root / "docs" / base_name).write_bytes(e.data)
                        included_targets.append(f"docs/{base_name}")

        # 3. Include explicit host target file(s)
        for host_t in (args.target or []):
            hp = Path(host_t).resolve()
            if not hp.is_file():
                raise FileNotFoundError(f"Host target file not found: {hp}")
            shutil.copy2(hp, initrd_root / "samples" / hp.name)
            included_targets.append(f"samples/{hp.name}")

        # 4. Include optional `.nx` replay playbook
        if args.playbook:
            pb = Path(args.playbook).resolve()
            if not pb.is_file():
                raise FileNotFoundError(f"Playbook file not found: {pb}")
            shutil.copy2(pb, initrd_root / "docs" / pb.name)
            included_targets.append(f"docs/{pb.name}")

        # Write minimal manifest banner inside docs/MINI_APPLIANCE.txt
        manifest_txt = (
            "NEXUS-RE OS v8.1 // Minimal Single-Target Repro Micro-Appliance\n"
            f"Bundled Plugins : {plugin_cnt}\n"
            f"Bundled Targets : {', '.join(included_targets) if included_targets else '(kernel-only)'}\n"
        )
        (initrd_root / "docs" / "MINI_APPLIANCE.txt").write_text(manifest_txt, encoding="utf-8")

        # 5. Build USTAR initrd.tar + bootable GRUB2 ISO
        initrd_tar = tmp / "initrd.tar"
        subprocess.run(
            ["tar", "--format=ustar", "-cf", str(initrd_tar), "-C", str(initrd_root),
             "plugins", "samples", "docs"],
            check=True,
        )

        isodir = tmp / "isodir"
        (isodir / "boot" / "grub").mkdir(parents=True)
        shutil.copy2(kernel_elf, isodir / "boot" / "nexus-kernel.elf")
        shutil.copy2(initrd_tar, isodir / "boot" / "initrd.tar")
        shutil.copy2(grub_cfg, isodir / "boot" / "grub" / "grub.cfg")

        out_iso.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            ["grub-mkrescue", "-o", str(out_iso), str(isodir)],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        initrd_kb = initrd_tar.stat().st_size // 1024
        iso_kb    = out_iso.stat().st_size // 1024
        print(
            f"[+] Built Minimal Bootable Micro-ISO: {out_iso} "
            f"({iso_kb} KiB ISO | {initrd_kb} KiB initrd | {plugin_cnt} plugins | "
            f"targets: {included_targets})"
        )
    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="NEXUS-RE OS Host Artifact Extractor & Minimal Micro-ISO Packager"
    )
    sub = p.add_subparsers(dest="subcmd", required=True)

    p_ls = sub.add_parser("list", help="List persisted deliverables in NXFS disk image")
    p_ls.add_argument("image", nargs="?", default=str(DEFAULT_PERSIST_IMG))

    p_pull = sub.add_parser("pull", help="Extract all deliverables & unpack *_bundle.tar packages")
    p_pull.add_argument("image", nargs="?", default=str(DEFAULT_PERSIST_IMG))
    p_pull.add_argument("-o", "--output", default=str(DEFAULT_EXPORT_DIR))
    p_pull.add_argument("--no-unpack-tar", action="store_true")

    p_iso = sub.add_parser("mini-iso", help="Build a minimal single-target bootable QEMU Micro-ISO")
    p_iso.add_argument("--from-nxfs", default="", help="Optional NXFS persist.img to pull targets from")
    p_iso.add_argument("--include", action="append", default=[], help="NXFS filename(s) to embed")
    p_iso.add_argument("--target", action="append", default=[], help="Host binary/library file(s) to embed")
    p_iso.add_argument("--playbook", default="", help="Optional .nx script to embed")
    p_iso.add_argument(
        "--plugins",
        default="unidbg_jni,enterprise_loader,deobf_xor,cross_emu",
        help="Comma-separated minimal .rpl plugin subset (empty for all)",
    )
    p_iso.add_argument("--kernel", default=str(REPO_ROOT / "build" / "nexus-kernel.elf"))
    p_iso.add_argument("--plugins-dir", default=str(REPO_ROOT / "build" / "initrd_root" / "plugins"))
    p_iso.add_argument("--grub-cfg", default=str(REPO_ROOT / "grub" / "grub.cfg"))
    p_iso.add_argument("-o", "--output", default=str(DEFAULT_MINI_ISO))
    return p


def main() -> int:
    parser = build_arg_parser()
    args = parser.parse_args()
    if args.subcmd == "list":
        return cmd_list(args)
    if args.subcmd == "pull":
        return cmd_pull(args)
    if args.subcmd == "mini-iso":
        return cmd_mini_iso(args)
    return 1


if __name__ == "__main__":
    sys.exit(main())
