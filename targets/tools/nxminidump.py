#!/usr/bin/env python3
"""
NEXUS-RE OS v9.0 HYPERION // Live-Dump-to-NEXUS Zero-Injection Snapshot Packager
================================================================================
Generates bit-exact `NXMD v1` (`0x444D584E` / `"NXMD"`) live memory snapshots AND
standards-compliant Linux x86_64 `ELF64 ET_CORE` (`e_type=4`, `e_machine=62`) core
dumps from compiled ELF64 targets with pre-populated live heap & stack state.

Live `SessionVaultCtx` Heap Struct Layout (`--demo-fixture`, mapped @ `0x04802000`):
------------------------------------------------------------------------------------
    struct SessionVaultCtx {
        /* +0x00 */ uint64_t magic;        // 0x4e58484541505639ULL ("NXHEAPV9")
        /* +0x08 */ uint64_t session_key;  // 0x736573736b657939ULL ("sesskey9")
        /* +0x10 */ uint64_t expected_tag; // (((nonce ^ session_key) * 0x100000001b3ULL) ^ magic)
                                           // evaluated at nonce = 0x5150cafeULL
                                           // -> 0x054ebb8ea8102d1cULL
        /* +0x18 */ uint64_t fnv_prime;    // 0x00000100000001b3ULL (64-bit FNV-1 prime salt)
        /* +0x20 */ uint64_t active_nonce; // 0x000000005150cafeULL (captured challenge nonce)
        /* +0x28 */ uint64_t status_flags; // 0x0000000000000001ULL (LIVE_SESSION_AUTHENTICATED)
        /* +0x30 */ char     banner[32];   // "LIVE_DUMP_SESSION_OK\\0"
    };

Algebraic Verification Contract (`verify_session_mac(uint64_t nonce)`):
  - `expected_tag = (((0x5150cafeULL ^ 0x736573736b657939ULL) & 0xFFFFFFFFFFFFFFFFULL)`
                    `* 0x100000001b3ULL ^ 0x4e58484541505639ULL) & 0xFFFFFFFFFFFFFFFFULL`
  - When `g_live_session_ptr` is present in the ELF symbol table (`.data` or `.bss`),
    `--demo-fixture` patches `*(uint64_t *)&g_live_session_ptr = 0x04802000ULL` directly
    in the materialized writable segment of the dump so BOTH `_start` and mid-function
    `verify_session_mac(0x5150cafeULL)` locate the live heap struct at `0x04802000`
    with zero runtime injection, returning `1` and printing `"LIVE_DUMP_SESSION_OK"`.

CLI Subcommands:
  1) Pack an ELF64 with custom live heap, stack, and register state:
       python3 targets/tools/nxminidump.py pack-elf \\
           --elf build/initrd_root/samples/live_heap_vault \\
           --out build/initrd_root/samples/live_vault.nxmd \\
           --core-out build/initrd_root/samples/live_vault.core \\
           --entry-sym verify_session_mac --rdi 0x5150cafe \\
           --heap-va 0x04802000 --heap-hex session_vault

  2) Makefile Demo Fixture Convenience Generator:
       python3 targets/tools/nxminidump.py --demo-fixture \\
           --elf <live_heap_elf> --nxmd-out <path.nxmd> --core-out <path.core>

  3) Inspect & Verify `NXMD v1` or `ELF64 ET_CORE` Snapshots:
       python3 targets/tools/nxminidump.py inspect <file.nxmd|file.core>
"""

from __future__ import annotations

import argparse
import struct
import sys
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

# ============================================================================
# NXMD v1 & ELF64 Wire Constants
# ============================================================================

NXMD_MAGIC       = 0x444D584E  # "NXMD" little-endian
NXMD_VERSION     = 1
NXMD_MAX_REGIONS = 16
NXMD_MAX_SYMBOLS = 64

NXMD_PROT_EXEC   = 0x1
NXMD_PROT_WRITE  = 0x2
NXMD_PROT_READ   = 0x4

NXMD_REGION_CODE   = 1
NXMD_REGION_RODATA = 2
NXMD_REGION_DATA   = 3
NXMD_REGION_HEAP   = 4
NXMD_REGION_STACK  = 5
NXMD_REGION_TLS    = 6

REGION_KIND_NAMES = {
    NXMD_REGION_CODE:   "CODE",
    NXMD_REGION_RODATA: "RODATA",
    NXMD_REGION_DATA:   "DATA",
    NXMD_REGION_HEAP:   "HEAP",
    NXMD_REGION_STACK:  "STACK",
    NXMD_REGION_TLS:    "TLS",
}

# Packed C wire formats matching include/minidump_loader.h:
#   nxmd_regs_t   = 20 * uint64_t = 160 bytes
#   nxmd_region_t = QQIIHHI32s    = 64 bytes
#   nxmd_symbol_t = QQBBH44s      = 64 bytes
#   nxmd_header_t = IHHIIHHIIIIIQQ48s + 20Q = 260 bytes
NXMD_REGS_FMT   = "<20Q"
NXMD_REGION_FMT = "<QQIIHHI32s"
NXMD_SYMBOL_FMT = "<QQBBH44s"
NXMD_HDR_PREFIX = "<IHHIIHHIIIIQQ48s"
NXMD_HEADER_FMT = NXMD_HDR_PREFIX + "20Q"

assert struct.calcsize(NXMD_REGS_FMT) == 160
assert struct.calcsize(NXMD_REGION_FMT) == 64
assert struct.calcsize(NXMD_SYMBOL_FMT) == 64
assert struct.calcsize(NXMD_HEADER_FMT) == 260

# ELF64 structures
ELF64_EHDR_FMT = "<16sHHIQQQIHHHHHH"
ELF64_PHDR_FMT = "<IIQQQQQQ"
ELF64_SHDR_FMT = "<IIQQQQIIQQ"
ELF64_SYM_FMT  = "<IBBHQQ"
ELF64_NHDR_FMT = "<III"

assert struct.calcsize(ELF64_EHDR_FMT) == 64
assert struct.calcsize(ELF64_PHDR_FMT) == 56
assert struct.calcsize(ELF64_SHDR_FMT) == 64
assert struct.calcsize(ELF64_SYM_FMT) == 24
assert struct.calcsize(ELF64_NHDR_FMT) == 12

ET_EXEC      = 2
ET_DYN       = 3
ET_CORE      = 4
EM_X86_64    = 62
PT_LOAD      = 1
PT_NOTE      = 4
SHT_SYMTAB   = 2
SHT_DYNSYM   = 11
SHF_ALLOC    = 0x2
SHN_UNDEF    = 0
SHN_ABS      = 0xFFF1
STT_NOTYPE   = 0
STT_OBJECT   = 1
STT_FUNC     = 2
STT_SECTION  = 3
STT_FILE     = 4
NT_PRSTATUS  = 1
NT_PRPSINFO  = 3

NEXUS_SANDBOX_BASE   = 0x04000000
DEFAULT_HEAP_VA      = 0x04802000
DEFAULT_STACK_BASE   = 0x05FEC000
DEFAULT_STACK_SIZE   = 0x00004000  # 16 KiB: 0x05FEC000 .. 0x05FF0000
DEFAULT_STACK_RSP    = 0x05FEFF00
DEFAULT_STACK_RBP    = 0x05FEFF40
EXIT_TRAMPOLINE_VA   = 0x05FF8F00

# Canonical Demo Fixture Constants (`SessionVaultCtx` @ 0x04802000)
DEMO_HEAP_VA         = 0x04802000
DEMO_MAGIC           = 0x4E58484541505639  # "NXHEAPV9"
DEMO_SESSION_KEY     = 0x736573736B657939  # "sesskey9"
DEMO_DYNAMIC_KEY_ALT = 0x7A65726F696E6A6B  # "zeroinjk" auxiliary metadata slot
DEMO_FNV_PRIME       = 0x00000100000001B3
DEMO_NONCE           = 0x000000005150CAFE
DEMO_EXPECTED_TAG    = (
    (((DEMO_NONCE ^ DEMO_SESSION_KEY) & 0xFFFFFFFFFFFFFFFF) * DEMO_FNV_PRIME) ^ DEMO_MAGIC
) & 0xFFFFFFFFFFFFFFFF
DEMO_PID             = 4821
DEMO_PROC_NAME       = "com.enterprise.vaultd (live-pid-4821)"
DEMO_PTR_SYMBOL      = "g_live_session_ptr"
DEMO_ENTRY_SYMBOL    = "verify_session_mac"


# ============================================================================
# Data Models
# ============================================================================

@dataclass
class RegState:
    rax: int = 0
    rbx: int = 0
    rcx: int = 0
    rdx: int = 0
    rsi: int = 0
    rdi: int = 0
    rbp: int = 0
    rsp: int = 0
    r8: int = 0
    r9: int = 0
    r10: int = 0
    r11: int = 0
    r12: int = 0
    r13: int = 0
    r14: int = 0
    r15: int = 0
    rip: int = 0
    rflags: int = 0x202
    fs_base: int = 0
    gs_base: int = 0

    def to_tuple(self) -> Tuple[int, ...]:
        return (
            self.rax & 0xFFFFFFFFFFFFFFFF,
            self.rbx & 0xFFFFFFFFFFFFFFFF,
            self.rcx & 0xFFFFFFFFFFFFFFFF,
            self.rdx & 0xFFFFFFFFFFFFFFFF,
            self.rsi & 0xFFFFFFFFFFFFFFFF,
            self.rdi & 0xFFFFFFFFFFFFFFFF,
            self.rbp & 0xFFFFFFFFFFFFFFFF,
            self.rsp & 0xFFFFFFFFFFFFFFFF,
            self.r8 & 0xFFFFFFFFFFFFFFFF,
            self.r9 & 0xFFFFFFFFFFFFFFFF,
            self.r10 & 0xFFFFFFFFFFFFFFFF,
            self.r11 & 0xFFFFFFFFFFFFFFFF,
            self.r12 & 0xFFFFFFFFFFFFFFFF,
            self.r13 & 0xFFFFFFFFFFFFFFFF,
            self.r14 & 0xFFFFFFFFFFFFFFFF,
            self.r15 & 0xFFFFFFFFFFFFFFFF,
            self.rip & 0xFFFFFFFFFFFFFFFF,
            self.rflags & 0xFFFFFFFFFFFFFFFF,
            self.fs_base & 0xFFFFFFFFFFFFFFFF,
            self.gs_base & 0xFFFFFFFFFFFFFFFF,
        )

    @classmethod
    def from_tuple(cls, vals: Tuple[int, ...]) -> "RegState":
        return cls(*vals[:20])


@dataclass
class DumpRegion:
    vaddr: int
    memsz: int
    data: bytearray
    prot_flags: int
    region_kind: int
    name: str
    data_offset: int = 0
    crc32: int = 0


@dataclass
class DumpSymbol:
    name: str
    vaddr: int
    size: int
    sym_type: int
    sym_bind: int


@dataclass
class ParsedElfImage:
    e_type: int
    e_machine: int
    entry_vaddr: int
    load_bias: int
    regions: List[DumpRegion] = field(default_factory=list)
    symbols: List[DumpSymbol] = field(default_factory=list)
    sym_by_name: Dict[str, DumpSymbol] = field(default_factory=dict)


# ============================================================================
# Helpers
# ============================================================================

def crc32_ieee(payload: bytes) -> int:
    return zlib.crc32(payload) & 0xFFFFFFFF


def align_up(val: int, align: int) -> int:
    return (val + align - 1) & ~(align - 1)


def parse_int_auto(val: Optional[str], default: int = 0) -> int:
    if val is None:
        return default
    s = val.strip()
    if not s:
        return default
    return int(s, 0) & 0xFFFFFFFFFFFFFFFF


def encode_cstr_fixed(text: str, cap: int) -> bytes:
    raw = text.encode("utf-8", errors="replace")[: max(0, cap - 1)]
    return raw + b"\x00" * (cap - len(raw))


def decode_cstr(raw: bytes) -> str:
    return raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace")


def format_rwx(prot: int) -> str:
    return (
        ("R" if (prot & NXMD_PROT_READ) else "-")
        + ("W" if (prot & NXMD_PROT_WRITE) else "-")
        + ("X" if (prot & NXMD_PROT_EXEC) else "-")
    )


def read_cstr_at(blob: bytes, off: int) -> str:
    if off < 0 or off >= len(blob):
        return ""
    end = blob.find(b"\x00", off)
    if end == -1:
        end = len(blob)
    return blob[off:end].decode("utf-8", errors="replace")


def build_demo_session_vault_bytes() -> bytes:
    """
    Constructs the deterministic 4-KiB heap page containing `SessionVaultCtx` at +0x00.
    """
    buf = bytearray(0x1000)
    struct.pack_into(
        "<QQQQQQ",
        buf,
        0x00,
        DEMO_MAGIC,
        DEMO_SESSION_KEY,
        DEMO_EXPECTED_TAG,
        DEMO_FNV_PRIME,
        DEMO_NONCE,
        1,
    )
    banner = b"LIVE_DUMP_SESSION_OK\x00"
    buf[0x30 : 0x30 + len(banner)] = banner
    struct.pack_into("<Q", buf, 0x50, DEMO_DYNAMIC_KEY_ALT)
    return bytes(buf)


def parse_heap_spec(spec: str) -> bytes:
    """
    Accepts:
      - 'session_vault' or 'demo' -> canonical SessionVaultCtx 4-KiB heap image
      - '@path/to/file.bin'       -> raw binary file contents
      - 'qwords:0x...,0x...' or comma-separated '0x...,0x...' -> packed little-endian uint64s
      - hex byte string ('4e584845...' or '4e 58 48 45' or '0x4e58...') -> raw bytes
    """
    s = spec.strip()
    if s.lower() in ("session_vault", "demo", "sessionvaultctx"):
        return build_demo_session_vault_bytes()
    if s.startswith("@"):
        return Path(s[1:]).read_bytes()
    if s.lower().startswith("qwords:"):
        parts = [p.strip() for p in s[7:].split(",") if p.strip()]
        return b"".join(struct.pack("<Q", int(p, 0) & 0xFFFFFFFFFFFFFFFF) for p in parts)
    if "," in s:
        parts = [p.strip() for p in s.split(",") if p.strip()]
        return b"".join(struct.pack("<Q", int(p, 0) & 0xFFFFFFFFFFFFFFFF) for p in parts)

    cleaned = s
    if cleaned.lower().startswith("0x") and " " not in cleaned and ":" not in cleaned:
        cleaned = cleaned[2:]
    cleaned = (
        cleaned.replace(" ", "")
        .replace("_", "")
        .replace(":", "")
        .replace("\n", "")
        .replace("\t", "")
    )
    if len(cleaned) % 2 != 0:
        cleaned = "0" + cleaned
    return bytes.fromhex(cleaned)


# ============================================================================
# ELF64 Input Parser
# ============================================================================

def parse_elf64_target(elf_path: Path) -> ParsedElfImage:
    raw = elf_path.read_bytes()
    if len(raw) < struct.calcsize(ELF64_EHDR_FMT):
        raise ValueError(f"File too small for ELF64 header: {elf_path}")

    (
        e_ident,
        e_type,
        e_machine,
        _e_version,
        e_entry,
        e_phoff,
        e_shoff,
        _e_flags,
        _e_ehsize,
        e_phentsize,
        e_phnum,
        e_shentsize,
        e_shnum,
        e_shstrndx,
    ) = struct.unpack_from(ELF64_EHDR_FMT, raw, 0)

    if e_ident[:4] != b"\x7fELF" or e_ident[4] != 2 or e_ident[5] != 1:
        raise ValueError(f"Expected 64-bit little-endian ELF64 binary: {elf_path}")

    # Parse sections first so we can label PT_LOAD regions accurately and read .symtab/.dynsym
    shdrs = []
    if e_shoff > 0 and e_shnum > 0 and e_shentsize >= struct.calcsize(ELF64_SHDR_FMT):
        for i in range(e_shnum):
            off = e_shoff + i * e_shentsize
            if off + struct.calcsize(ELF64_SHDR_FMT) <= len(raw):
                shdrs.append(struct.unpack_from(ELF64_SHDR_FMT, raw, off))

    shstrtab = b""
    if 0 <= e_shstrndx < len(shdrs):
        sh_off = shdrs[e_shstrndx][4]
        sh_sz  = shdrs[e_shstrndx][5]
        if sh_off + sh_sz <= len(raw):
            shstrtab = raw[sh_off : sh_off + sh_sz]

    alloc_sections: List[Tuple[int, int, str]] = []
    for sh in shdrs:
        sh_name_off, _sh_type, sh_flags, sh_addr, _sh_off, sh_size = sh[:6]
        if (sh_flags & SHF_ALLOC) and sh_size > 0:
            sname = read_cstr_at(shstrtab, sh_name_off)
            if sname:
                alloc_sections.append((sh_addr, sh_size, sname))

    # Parse PT_LOAD headers
    phdrs = []
    lowest_vaddr: Optional[int] = None
    if e_phoff > 0 and e_phnum > 0 and e_phentsize >= struct.calcsize(ELF64_PHDR_FMT):
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            if off + struct.calcsize(ELF64_PHDR_FMT) > len(raw):
                break
            ph = struct.unpack_from(ELF64_PHDR_FMT, raw, off)
            phdrs.append(ph)
            p_type, _p_flags, _p_off, p_vaddr, _p_paddr, _p_filesz, p_memsz, _p_align = ph
            if p_type == PT_LOAD and p_memsz > 0:
                if lowest_vaddr is None or p_vaddr < lowest_vaddr:
                    lowest_vaddr = p_vaddr

    load_bias = 0
    if e_type == ET_DYN or lowest_vaddr is None or lowest_vaddr < 0x00400000:
        load_bias = NEXUS_SANDBOX_BASE

    regions: List[DumpRegion] = []
    for ph in phdrs:
        p_type, p_flags, p_off, p_vaddr, _p_paddr, p_filesz, p_memsz, _p_align = ph
        if p_type != PT_LOAD or p_memsz == 0:
            continue

        mapped_va = p_vaddr + load_bias
        copy_sz   = min(p_filesz, p_memsz, max(0, len(raw) - p_off))
        # Materialize .bss in memory snapshot when reasonably sized (<= 256 KiB tail)
        mat_sz    = p_memsz if (p_memsz - copy_sz) <= 0x40000 else copy_sz
        buf       = bytearray(mat_sz)
        if copy_sz > 0:
            buf[:copy_sz] = raw[p_off : p_off + copy_sz]

        prot = p_flags & 0x7
        if prot == 0:
            prot = NXMD_PROT_READ

        if prot & NXMD_PROT_EXEC:
            kind = NXMD_REGION_CODE
            default_name = ".text"
        elif prot & NXMD_PROT_WRITE:
            kind = NXMD_REGION_DATA
            default_name = ".data"
        else:
            kind = NXMD_REGION_RODATA
            default_name = ".rodata"

        sec_name = ""
        for sh_addr, _sh_sz, sname in alloc_sections:
            if p_vaddr <= sh_addr < (p_vaddr + p_memsz):
                sec_name = sname
                break
        if not sec_name:
            sec_name = default_name

        regions.append(
            DumpRegion(
                vaddr=mapped_va,
                memsz=p_memsz,
                data=buf,
                prot_flags=prot,
                region_kind=kind,
                name=sec_name[:31],
            )
        )

    # Parse symbol tables (.symtab & .dynsym)
    symbols: List[DumpSymbol] = []
    seen_syms = set()
    sym_by_name: Dict[str, DumpSymbol] = {}

    for sh in shdrs:
        _sh_name, sh_type, _sh_flags, _sh_addr, sh_off, sh_size, sh_link, _sh_info, _align, sh_entsz = sh
        if sh_type not in (SHT_SYMTAB, SHT_DYNSYM):
            continue
        if sh_link >= len(shdrs) or sh_off + sh_size > len(raw):
            continue
        str_off = shdrs[sh_link][4]
        str_sz  = shdrs[sh_link][5]
        if str_off + str_sz > len(raw):
            continue
        strtab = raw[str_off : str_off + str_sz]
        entsz  = sh_entsz if sh_entsz >= struct.calcsize(ELF64_SYM_FMT) else struct.calcsize(ELF64_SYM_FMT)
        count  = sh_size // entsz

        for k in range(1, count):
            st_name, st_info, _st_other, st_shndx, st_value, st_size = struct.unpack_from(
                ELF64_SYM_FMT, raw, sh_off + k * entsz
            )
            st_type = st_info & 0x0F
            st_bind = (st_info >> 4) & 0x0F
            if st_type in (STT_SECTION, STT_FILE):
                continue
            if st_shndx == SHN_UNDEF and st_value == 0:
                continue
            name = read_cstr_at(strtab, st_name)
            if not name or name.startswith("$"):
                continue

            sym_va = st_value if (st_shndx == SHN_ABS or st_shndx == SHN_UNDEF) else (st_value + load_bias)
            if sym_va == 0:
                continue

            key = (sym_va, name)
            if key in seen_syms:
                continue
            seen_syms.add(key)

            ds = DumpSymbol(
                name=name,
                vaddr=sym_va,
                size=st_size,
                sym_type=st_type,
                sym_bind=st_bind,
            )
            symbols.append(ds)
            if name not in sym_by_name or (sym_by_name[name].size == 0 and st_size > 0):
                sym_by_name[name] = ds

    symbols.sort(key=lambda s: (s.vaddr, 0 if s.sym_type == STT_FUNC else 1, s.name))
    entry_va = (e_entry + load_bias) if e_entry != 0 else (regions[0].vaddr if regions else NEXUS_SANDBOX_BASE)

    return ParsedElfImage(
        e_type=e_type,
        e_machine=e_machine if e_machine != 0 else EM_X86_64,
        entry_vaddr=entry_va,
        load_bias=load_bias,
        regions=regions,
        symbols=symbols,
        sym_by_name=sym_by_name,
    )


def patch_pointer_symbol_in_regions(
    img: ParsedElfImage, sym_name: str, ptr_value: int
) -> Optional[int]:
    """
    Patches `*(uint64_t *)sym_vaddr = ptr_value` inside the matching PT_LOAD region buffer
    (expanding materialized `.bss` bytes if the symbol resides in `.bss`).
    """
    sym = img.sym_by_name.get(sym_name)
    if sym is None:
        return None

    for reg in img.regions:
        if reg.vaddr <= sym.vaddr and (sym.vaddr + 8) <= (reg.vaddr + reg.memsz):
            rel = sym.vaddr - reg.vaddr
            needed = rel + 8
            if len(reg.data) < needed:
                reg.data.extend(b"\x00" * (needed - len(reg.data)))
            struct.pack_into("<Q", reg.data, rel, ptr_value & 0xFFFFFFFFFFFFFFFF)
            # Ensure region carries write permission in snapshot metadata if it holds mutable globals
            reg.prot_flags |= NXMD_PROT_READ | NXMD_PROT_WRITE
            return sym.vaddr
    return None


def select_symbols_for_nxmd(
    all_syms: List[DumpSymbol], priority_names: List[str]
) -> List[DumpSymbol]:
    if len(all_syms) <= NXMD_MAX_SYMBOLS:
        return list(all_syms)

    chosen: List[DumpSymbol] = []
    chosen_ids = set()
    prio_set = set(priority_names)

    for s in all_syms:
        if s.name in prio_set:
            chosen.append(s)
            chosen_ids.add((s.vaddr, s.name))

    for s in all_syms:
        if len(chosen) >= NXMD_MAX_SYMBOLS:
            break
        if (s.vaddr, s.name) in chosen_ids:
            continue
        if s.sym_type in (STT_FUNC, STT_OBJECT):
            chosen.append(s)
            chosen_ids.add((s.vaddr, s.name))

    for s in all_syms:
        if len(chosen) >= NXMD_MAX_SYMBOLS:
            break
        if (s.vaddr, s.name) not in chosen_ids:
            chosen.append(s)
            chosen_ids.add((s.vaddr, s.name))

    chosen.sort(key=lambda s: (s.vaddr, 0 if s.sym_type == STT_FUNC else 1, s.name))
    return chosen[:NXMD_MAX_SYMBOLS]


# ============================================================================
# NXMD v1 & Linux ELF64 ET_CORE Serializers
# ============================================================================

def build_nxmd_v1_bytes(
    elf_machine: int,
    flags: int,
    pid: int,
    entry_vaddr: int,
    heap_ctx_vaddr: int,
    proc_name: str,
    regs: RegState,
    regions: List[DumpRegion],
    symbols: List[DumpSymbol],
) -> bytes:
    if len(regions) > NXMD_MAX_REGIONS:
        raise ValueError(f"Region count {len(regions)} exceeds NXMD_MAX_REGIONS ({NXMD_MAX_REGIONS})")
    sym_list = symbols[:NXMD_MAX_SYMBOLS]

    hdr_sz      = struct.calcsize(NXMD_HEADER_FMT)
    regions_off = hdr_sz
    symbols_off = regions_off + len(regions) * struct.calcsize(NXMD_REGION_FMT)
    data_cursor = align_up(symbols_off + len(sym_list) * struct.calcsize(NXMD_SYMBOL_FMT), 16)

    reg_records = []
    payload_chunks: List[Tuple[int, bytes]] = []

    for r in regions:
        data_cursor = align_up(data_cursor, 16)
        raw_bytes   = bytes(r.data)
        fsz         = len(raw_bytes)
        msz         = max(r.memsz, fsz)
        rcrc        = crc32_ieee(raw_bytes) if fsz > 0 else 0
        r.data_offset = data_cursor
        r.crc32       = rcrc
        reg_records.append(
            struct.pack(
                NXMD_REGION_FMT,
                r.vaddr & 0xFFFFFFFFFFFFFFFF,
                msz & 0xFFFFFFFFFFFFFFFF,
                data_cursor,
                fsz,
                r.prot_flags & 0xFFFF,
                r.region_kind & 0xFFFF,
                rcrc,
                encode_cstr_fixed(r.name, 32),
            )
        )
        payload_chunks.append((data_cursor, raw_bytes))
        data_cursor += fsz

    total_bytes = data_cursor
    out = bytearray(total_bytes)

    for idx, rec in enumerate(reg_records):
        off = regions_off + idx * struct.calcsize(NXMD_REGION_FMT)
        out[off : off + len(rec)] = rec

    for idx, s in enumerate(sym_list):
        off = symbols_off + idx * struct.calcsize(NXMD_SYMBOL_FMT)
        rec = struct.pack(
            NXMD_SYMBOL_FMT,
            s.vaddr & 0xFFFFFFFFFFFFFFFF,
            s.size & 0xFFFFFFFFFFFFFFFF,
            s.sym_type & 0xFF,
            s.sym_bind & 0xFF,
            0,
            encode_cstr_fixed(s.name, 44),
        )
        out[off : off + len(rec)] = rec

    for off, chunk in payload_chunks:
        out[off : off + len(chunk)] = chunk

    payload_crc = crc32_ieee(bytes(out[hdr_sz:])) if total_bytes > hdr_sz else 0

    hdr_bytes = struct.pack(
        NXMD_HEADER_FMT,
        NXMD_MAGIC,
        NXMD_VERSION,
        elf_machine & 0xFFFF,
        flags & 0xFFFFFFFF,
        pid & 0xFFFFFFFF,
        len(regions),
        len(sym_list),
        regions_off,
        symbols_off,
        total_bytes,
        payload_crc,
        entry_vaddr & 0xFFFFFFFFFFFFFFFF,
        heap_ctx_vaddr & 0xFFFFFFFFFFFFFFFF,
        encode_cstr_fixed(proc_name, 48),
        *regs.to_tuple(),
    )
    out[:hdr_sz] = hdr_bytes
    return bytes(out)


def _pack_elf_note(name: bytes, note_type: int, desc: bytes) -> bytes:
    name_pad = align_up(len(name), 4)
    desc_pad = align_up(len(desc), 4)
    nhdr = struct.pack(ELF64_NHDR_FMT, len(name), len(desc), note_type)
    return (
        nhdr
        + name
        + (b"\x00" * (name_pad - len(name)))
        + desc
        + (b"\x00" * (desc_pad - len(desc)))
    )


def build_elf64_et_core_bytes(
    elf_machine: int,
    pid: int,
    proc_name: str,
    regs: RegState,
    regions: List[DumpRegion],
) -> bytes:
    """
    Constructs a standards-compliant Linux x86_64 ELF64 ET_CORE file containing:
      - PT_NOTE with authentic 336-byte `elf_prstatus` (NT_PRSTATUS=1, `pr_pid` @ +32,
        27-qword `user_regs_struct` @ +112) + 136-byte `elf_prpsinfo` (NT_PRPSINFO=3)
      - PT_LOAD segments for every code/rodata/data/heap/stack region.
    """
    # 1. Build 336-byte Linux x86_64 elf_prstatus descriptor
    prstatus = bytearray(336)
    struct.pack_into("<iiii", prstatus, 32, pid, 1, pid, pid)  # pr_pid, pr_ppid, pr_pgrp, pr_sid
    gregs27 = (
        regs.r15 & 0xFFFFFFFFFFFFFFFF,
        regs.r14 & 0xFFFFFFFFFFFFFFFF,
        regs.r13 & 0xFFFFFFFFFFFFFFFF,
        regs.r12 & 0xFFFFFFFFFFFFFFFF,
        regs.rbp & 0xFFFFFFFFFFFFFFFF,
        regs.rbx & 0xFFFFFFFFFFFFFFFF,
        regs.r11 & 0xFFFFFFFFFFFFFFFF,
        regs.r10 & 0xFFFFFFFFFFFFFFFF,
        regs.r9 & 0xFFFFFFFFFFFFFFFF,
        regs.r8 & 0xFFFFFFFFFFFFFFFF,
        regs.rax & 0xFFFFFFFFFFFFFFFF,
        regs.rcx & 0xFFFFFFFFFFFFFFFF,
        regs.rdx & 0xFFFFFFFFFFFFFFFF,
        regs.rsi & 0xFFFFFFFFFFFFFFFF,
        regs.rdi & 0xFFFFFFFFFFFFFFFF,
        regs.rax & 0xFFFFFFFFFFFFFFFF,  # orig_rax
        regs.rip & 0xFFFFFFFFFFFFFFFF,
        0x33,                           # user CS
        regs.rflags & 0xFFFFFFFFFFFFFFFF,
        regs.rsp & 0xFFFFFFFFFFFFFFFF,
        0x2B,                           # user SS
        regs.fs_base & 0xFFFFFFFFFFFFFFFF,
        regs.gs_base & 0xFFFFFFFFFFFFFFFF,
        0,
        0,
        0,
        0,
    )
    struct.pack_into("<27Q", prstatus, 112, *gregs27)

    # 2. Build 136-byte Linux x86_64 elf_prpsinfo descriptor
    prpsinfo = bytearray(136)
    prpsinfo[1] = ord("R")
    struct.pack_into("<IIiiii", prpsinfo, 16, 1000, 1000, pid, 1, pid, pid)
    short_name = proc_name.split(" ", 1)[0]
    prpsinfo[40:56]  = encode_cstr_fixed(short_name, 16)
    prpsinfo[56:136] = encode_cstr_fixed(proc_name, 80)

    notes_blob = _pack_elf_note(b"CORE\x00", NT_PRSTATUS, bytes(prstatus)) + _pack_elf_note(
        b"CORE\x00", NT_PRPSINFO, bytes(prpsinfo)
    )

    ehdr_sz = struct.calcsize(ELF64_EHDR_FMT)
    phdr_sz = struct.calcsize(ELF64_PHDR_FMT)
    phnum   = 1 + len(regions)
    note_off = align_up(ehdr_sz + phnum * phdr_sz, 16)
    cursor   = note_off + len(notes_blob)

    phdr_blobs: List[bytes] = []
    # PT_NOTE program header
    phdr_blobs.append(
        struct.pack(
            ELF64_PHDR_FMT,
            PT_NOTE,
            0,
            note_off,
            0,
            0,
            len(notes_blob),
            0,
            4,
        )
    )

    seg_writes: List[Tuple[int, bytes]] = []
    for r in regions:
        cursor = align_up(cursor, 0x1000) + (r.vaddr & 0xFFF)
        raw_seg = bytes(r.data)
        fsz     = len(raw_seg)
        msz     = max(r.memsz, fsz)
        phdr_blobs.append(
            struct.pack(
                ELF64_PHDR_FMT,
                PT_LOAD,
                r.prot_flags & 0x7,
                cursor,
                r.vaddr & 0xFFFFFFFFFFFFFFFF,
                r.vaddr & 0xFFFFFFFFFFFFFFFF,
                fsz,
                msz,
                0x1000,
            )
        )
        seg_writes.append((cursor, raw_seg))
        cursor += fsz

    out = bytearray(cursor)
    e_ident = b"\x7fELF\x02\x01\x01\x00" + (b"\x00" * 8)
    struct.pack_into(
        ELF64_EHDR_FMT,
        out,
        0,
        e_ident,
        ET_CORE,
        elf_machine & 0xFFFF,
        1,
        0,
        ehdr_sz,
        0,
        0,
        ehdr_sz,
        phdr_sz,
        phnum,
        0,
        0,
        0,
    )

    for idx, phb in enumerate(phdr_blobs):
        off = ehdr_sz + idx * phdr_sz
        out[off : off + phdr_sz] = phb

    out[note_off : note_off + len(notes_blob)] = notes_blob
    for off, seg_data in seg_writes:
        out[off : off + len(seg_data)] = seg_data

    return bytes(out)


# ============================================================================
# Snapshot Packaging Pipeline (`pack-elf` & `--demo-fixture`)
# ============================================================================

def package_snapshot(
    elf_path: Path,
    nxmd_out: Optional[Path],
    core_out: Optional[Path],
    entry_sym: Optional[str],
    rdi_val: Optional[int],
    rsi_val: Optional[int],
    rdx_val: Optional[int],
    rcx_val: Optional[int],
    heap_va: Optional[int],
    heap_bytes: Optional[bytes],
    heap_label: str,
    patch_ptr_sym: Optional[str],
    pid: int,
    proc_name: str,
) -> None:
    img = parse_elf64_target(elf_path)

    # Resolve target RIP (`--entry-sym` if present, else ELF entry / `_start`)
    resolved_sym_name = ""
    target_rip = img.entry_vaddr
    is_mid_function = False

    if entry_sym:
        if entry_sym in img.sym_by_name:
            target_rip = img.sym_by_name[entry_sym].vaddr
            resolved_sym_name = entry_sym
            is_mid_function = (entry_sym != "_start")
        elif entry_sym.lower().startswith("0x"):
            target_rip = int(entry_sym, 16)
            resolved_sym_name = entry_sym
            is_mid_function = True
        else:
            # Fallback to _start / e_entry when --demo-fixture runs against an ELF without verify_session_mac
            if "_start" in img.sym_by_name:
                target_rip = img.sym_by_name["_start"].vaddr
                resolved_sym_name = "_start"
            else:
                resolved_sym_name = "<e_entry>"
            is_mid_function = False
    else:
        if "_start" in img.sym_by_name:
            target_rip = img.sym_by_name["_start"].vaddr
            resolved_sym_name = "_start"
        is_mid_function = False

    # Optional global pointer patching in .data/.bss (e.g. `g_live_session_ptr = 0x04802000`)
    patched_ptr_va: Optional[int] = None
    if patch_ptr_sym and heap_va is not None and heap_va != 0:
        patched_ptr_va = patch_pointer_symbol_in_regions(img, patch_ptr_sym, heap_va)

    regions: List[DumpRegion] = list(img.regions)

    # Inject live heap region if requested
    heap_ctx_vaddr = 0
    if heap_va is not None and heap_va != 0 and heap_bytes is not None:
        if len(regions) >= NXMD_MAX_REGIONS - 1:
            raise ValueError("Too many ELF PT_LOAD segments to inject live heap + stack regions")
        heap_memsz = max(0x1000, align_up(len(heap_bytes), 0x1000))
        hbuf = bytearray(heap_memsz)
        hbuf[: len(heap_bytes)] = heap_bytes
        regions.append(
            DumpRegion(
                vaddr=heap_va,
                memsz=heap_memsz,
                data=hbuf,
                prot_flags=NXMD_PROT_READ | NXMD_PROT_WRITE,
                region_kind=NXMD_REGION_HEAP,
                name=heap_label[:31],
            )
        )
        heap_ctx_vaddr = heap_va

    # Inject live 16-KiB stack region @ 0x05FEC000..0x05FF0000 with RSP = 0x05FEFF00
    stack_buf = bytearray(DEFAULT_STACK_SIZE)
    rsp_off   = DEFAULT_STACK_RSP - DEFAULT_STACK_BASE
    rbp_off   = DEFAULT_STACK_RBP - DEFAULT_STACK_BASE

    if is_mid_function:
        # Clean function-entry stack frame: [RSP] = 0 (auto-armed to 0x05FF8F00 SYS_exit(rax) trampoline)
        struct.pack_into("<Q", stack_buf, rsp_off, 0)
        struct.pack_into("<QQ", stack_buf, rbp_off, 0, EXIT_TRAMPOLINE_VA)
    else:
        # Valid Linux SysV `_start` frame (argc=1, argv[0]=&proc_name_str, envp=NULL)
        argv0_va  = DEFAULT_STACK_BASE + 0x3F80
        argv0_off = 0x3F80
        argv0_bytes = encode_cstr_fixed(proc_name.split(" ", 1)[0], 64)
        stack_buf[argv0_off : argv0_off + len(argv0_bytes)] = argv0_bytes
        struct.pack_into("<QQQQQ", stack_buf, rsp_off, 1, argv0_va, 0, 0, 0)

    regions.append(
        DumpRegion(
            vaddr=DEFAULT_STACK_BASE,
            memsz=DEFAULT_STACK_SIZE,
            data=stack_buf,
            prot_flags=NXMD_PROT_READ | NXMD_PROT_WRITE,
            region_kind=NXMD_REGION_STACK,
            name="[stack]",
        )
    )

    regs = RegState(
        rdi=rdi_val if rdi_val is not None else (0 if is_mid_function else 1),
        rsi=rsi_val if rsi_val is not None else (heap_ctx_vaddr if is_mid_function else (DEFAULT_STACK_RSP + 8)),
        rdx=rdx_val if rdx_val is not None else 0,
        rcx=rcx_val if rcx_val is not None else 0,
        rbp=DEFAULT_STACK_RBP if is_mid_function else 0,
        rsp=DEFAULT_STACK_RSP,
        rip=target_rip,
        rflags=0x202,
    )

    prio_syms = [
        s
        for s in (entry_sym, patch_ptr_sym, DEMO_ENTRY_SYMBOL, DEMO_PTR_SYMBOL, "_start", "main")
        if s
    ]
    nxmd_syms = select_symbols_for_nxmd(img.symbols, prio_syms)
    flags = 0x2 if heap_ctx_vaddr != 0 else 0x0

    if nxmd_out is not None:
        nxmd_bytes = build_nxmd_v1_bytes(
            elf_machine=img.e_machine,
            flags=flags,
            pid=pid,
            entry_vaddr=target_rip,
            heap_ctx_vaddr=heap_ctx_vaddr,
            proc_name=proc_name,
            regs=regs,
            regions=regions,
            symbols=nxmd_syms,
        )
        nxmd_out.parent.mkdir(parents=True, exist_ok=True)
        nxmd_out.write_bytes(nxmd_bytes)
        print(
            f"[nxminidump] Wrote NXMD v1 snapshot: {nxmd_out} "
            f"({len(nxmd_bytes)} bytes, regions={len(regions)}, syms={len(nxmd_syms)}, "
            f"entry={resolved_sym_name or 'rip'}@0x{target_rip:08x}, RDI=0x{regs.rdi:x}, "
            f"HEAP_CTX=0x{heap_ctx_vaddr:08x}"
            + (f", patched {patch_ptr_sym}@0x{patched_ptr_va:08x}" if patched_ptr_va else "")
            + ")"
        )

    if core_out is not None:
        core_bytes = build_elf64_et_core_bytes(
            elf_machine=img.e_machine,
            pid=pid,
            proc_name=proc_name,
            regs=regs,
            regions=regions,
        )
        core_out.parent.mkdir(parents=True, exist_ok=True)
        core_out.write_bytes(core_bytes)
        print(
            f"[nxminidump] Wrote ELF64 ET_CORE dump: {core_out} "
            f"({len(core_bytes)} bytes, PT_LOAD={len(regions)}, pid={pid}, "
            f"RIP=0x{regs.rip:08x}, RSP=0x{regs.rsp:08x})"
        )


# ============================================================================
# Snapshot Inspector & Verifier (`inspect`)
# ============================================================================

def inspect_nxmd(path: Path, raw: bytes) -> int:
    hdr_sz = struct.calcsize(NXMD_HEADER_FMT)
    if len(raw) < hdr_sz:
        print(f"[ERROR] {path}: truncated NXMD header ({len(raw)} < {hdr_sz})", file=sys.stderr)
        return 1

    unpacked = struct.unpack_from(NXMD_HEADER_FMT, raw, 0)
    (
        magic,
        version,
        elf_machine,
        flags,
        pid,
        reg_cnt,
        sym_cnt,
        reg_off,
        sym_off,
        total_bytes,
        payload_crc,
        entry_va,
        heap_ctx_va,
        proc_raw,
    ) = unpacked[:14]
    regs = RegState.from_tuple(unpacked[14:])
    proc_name = decode_cstr(proc_raw)

    if magic != NXMD_MAGIC or version != NXMD_VERSION:
        print(
            f"[ERROR] {path}: invalid NXMD magic/version (0x{magic:08x} v{version})",
            file=sys.stderr,
        )
        return 1

    effective_total = total_bytes if total_bytes != 0 else len(raw)
    if effective_total < hdr_sz or effective_total > len(raw):
        print(
            f"[ERROR] {path}: total_bytes {effective_total} out of range for file size {len(raw)}",
            file=sys.stderr,
        )
        return 1

    calc_crc = crc32_ieee(raw[hdr_sz:effective_total]) if effective_total > hdr_sz else 0
    crc_ok   = (payload_crc == 0) or (calc_crc == payload_crc)

    print(f"=== NXMD v1 Snapshot Inspection: {path} ===")
    print(f"  Process      : {proc_name} (PID {pid}, machine={elf_machine}, flags=0x{flags:x})")
    print(f"  Total Bytes  : {effective_total} (file={len(raw)})")
    print(
        f"  Payload CRC32: expected=0x{payload_crc:08x} actual=0x{calc_crc:08x} "
        f"[{'OK' if crc_ok else 'MISMATCH'}]"
    )
    print(
        f"  Entry / Heap : entry=0x{entry_va:016x}  heap_ctx=0x{heap_ctx_va:016x}"
    )
    print(
        f"  Registers    : RIP=0x{regs.rip:016x}  RSP=0x{regs.rsp:016x}  "
        f"RBP=0x{regs.rbp:016x}  RFLAGS=0x{regs.rflags:08x}"
    )
    print(
        f"                 RDI=0x{regs.rdi:016x}  RSI=0x{regs.rsi:016x}  "
        f"RAX=0x{regs.rax:016x}  RDX=0x{regs.rdx:016x}"
    )

    if not crc_ok:
        return 1

    print(f"  Regions ({reg_cnt}):")
    reg_sz = struct.calcsize(NXMD_REGION_FMT)
    for i in range(reg_cnt):
        off = reg_off + i * reg_sz
        if off + reg_sz > effective_total:
            print(f"    [ERROR] Region #{i} descriptor out of bounds", file=sys.stderr)
            return 1
        va, msz, doff, fsz, prot, kind, rcrc, rname_raw = struct.unpack_from(
            NXMD_REGION_FMT, raw, off
        )
        rname = decode_cstr(rname_raw)
        if fsz > 0 and doff + fsz > effective_total:
            print(f"    [ERROR] Region #{i} ('{rname}') payload out of bounds", file=sys.stderr)
            return 1
        actual_rcrc = crc32_ieee(raw[doff : doff + fsz]) if fsz > 0 else 0
        rcrc_ok = (rcrc == 0) or (actual_rcrc == rcrc)
        print(
            f"    [{i:2d}] {rname:<22s} {REGION_KIND_NAMES.get(kind, 'MEM'):<6s} {format_rwx(prot)}  "
            f"0x{va:08x}..0x{va + msz:08x}  filesz=0x{fsz:05x} memsz=0x{msz:05x}  "
            f"crc32=0x{rcrc:08x} [{'OK' if rcrc_ok else 'BAD'}]"
        )
        if not rcrc_ok:
            return 1

    print(f"  Symbols ({sym_cnt}):")
    sym_sz = struct.calcsize(NXMD_SYMBOL_FMT)
    for k in range(sym_cnt):
        off = sym_off + k * sym_sz
        if off + sym_sz > effective_total:
            print(f"    [ERROR] Symbol #{k} descriptor out of bounds", file=sys.stderr)
            return 1
        sva, ssz, stype, sbind, _res, sname_raw = struct.unpack_from(NXMD_SYMBOL_FMT, raw, off)
        sname = decode_cstr(sname_raw)
        tlabel = "FUNC" if stype == STT_FUNC else ("OBJ" if stype == STT_OBJECT else f"T{stype}")
        blabel = "GLOB" if sbind == 1 else "LOC"
        if k < 16 or sname in (DEMO_ENTRY_SYMBOL, DEMO_PTR_SYMBOL, "_start", "main"):
            print(f"    0x{sva:016x}  size={ssz:4d}  {tlabel:<4s} {blabel:<4s}  {sname}")
    if sym_cnt > 16:
        print(f"    ... ({sym_cnt} total symbols verified)")

    return 0


def inspect_et_core(path: Path, raw: bytes) -> int:
    ehdr_sz = struct.calcsize(ELF64_EHDR_FMT)
    if len(raw) < ehdr_sz:
        print(f"[ERROR] {path}: truncated ELF64 header", file=sys.stderr)
        return 1

    (
        e_ident,
        e_type,
        e_machine,
        _e_ver,
        _e_entry,
        e_phoff,
        _e_shoff,
        _e_flags,
        _e_ehsize,
        e_phentsize,
        e_phnum,
        _e_shentsize,
        _e_shnum,
        _e_shstrndx,
    ) = struct.unpack_from(ELF64_EHDR_FMT, raw, 0)

    if e_ident[:4] != b"\x7fELF" or e_ident[4] != 2 or e_ident[5] != 1 or e_type != ET_CORE:
        print(f"[ERROR] {path}: not a little-endian ELF64 ET_CORE file", file=sys.stderr)
        return 1

    found_prstatus = False
    pid = 0
    proc_name = path.name
    regs = RegState()
    loads = []

    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        if off + struct.calcsize(ELF64_PHDR_FMT) > len(raw):
            print(f"[ERROR] {path}: truncated Elf64_Phdr #{i}", file=sys.stderr)
            return 1
        p_type, p_flags, p_off, p_vaddr, _p_paddr, p_filesz, p_memsz, _p_align = struct.unpack_from(
            ELF64_PHDR_FMT, raw, off
        )
        if p_filesz > 0 and p_off + p_filesz > len(raw):
            print(f"[ERROR] {path}: Phdr #{i} payload exceeds file size", file=sys.stderr)
            return 1

        if p_type == PT_LOAD:
            loads.append((p_vaddr, p_memsz, p_off, p_filesz, p_flags))
        elif p_type == PT_NOTE:
            cur = p_off
            end = p_off + p_filesz
            while cur + 12 <= end:
                namesz, descsz, ntype = struct.unpack_from(ELF64_NHDR_FMT, raw, cur)
                npad = align_up(namesz, 4)
                dpad = align_up(descsz, 4)
                desc_off = cur + 12 + npad
                if desc_off + descsz > end:
                    break
                desc = raw[desc_off : desc_off + descsz]
                if ntype == NT_PRSTATUS and descsz >= 336 and not found_prstatus:
                    (pid,) = struct.unpack_from("<i", desc, 32)
                    g = struct.unpack_from("<23Q", desc, 112)
                    regs = RegState(
                        r15=g[0], r14=g[1], r13=g[2], r12=g[3],
                        rbp=g[4], rbx=g[5], r11=g[6], r10=g[7],
                        r9=g[8],  r8=g[9],  rax=g[10], rcx=g[11],
                        rdx=g[12], rsi=g[13], rdi=g[14], rip=g[16],
                        rflags=g[18], rsp=g[19], fs_base=g[21], gs_base=g[22],
                    )
                    found_prstatus = True
                elif ntype == NT_PRPSINFO and descsz >= 136:
                    ps = decode_cstr(desc[56:136]) or decode_cstr(desc[40:56])
                    if ps:
                        proc_name = ps
                cur = desc_off + dpad

    print(f"=== Linux ELF64 ET_CORE Inspection: {path} ===")
    print(f"  Process    : {proc_name} (PID {pid}, e_machine={e_machine})")
    print(f"  NT_PRSTATUS: {'FOUND (336B x86_64 elf_prstatus)' if found_prstatus else 'MISSING'}")
    print(
        f"  Registers  : RIP=0x{regs.rip:016x}  RSP=0x{regs.rsp:016x}  "
        f"RBP=0x{regs.rbp:016x}  RFLAGS=0x{regs.rflags:08x}"
    )
    print(
        f"               RDI=0x{regs.rdi:016x}  RSI=0x{regs.rsi:016x}  "
        f"RAX=0x{regs.rax:016x}  RDX=0x{regs.rdx:016x}"
    )
    print(f"  PT_LOAD Segments ({len(loads)}):")
    for idx, (va, msz, poff, fsz, pf) in enumerate(loads):
        scrc = crc32_ieee(raw[poff : poff + fsz]) if fsz > 0 else 0
        print(
            f"    [{idx:2d}] {format_rwx(pf & 7)}  0x{va:08x}..0x{va + msz:08x}  "
            f"off=0x{poff:06x} filesz=0x{fsz:05x} memsz=0x{msz:05x} crc32=0x{scrc:08x}"
        )

    if not found_prstatus or not loads:
        print(f"[ERROR] {path}: missing NT_PRSTATUS or PT_LOAD segments", file=sys.stderr)
        return 1
    return 0


def cmd_inspect(target_file: Path) -> int:
    if not target_file.is_file():
        print(f"[ERROR] File not found: {target_file}", file=sys.stderr)
        return 1
    raw = target_file.read_bytes()
    if len(raw) >= 4 and struct.unpack_from("<I", raw, 0)[0] == NXMD_MAGIC:
        return inspect_nxmd(target_file, raw)
    if len(raw) >= 18 and raw[:4] == b"\x7fELF":
        return inspect_et_core(target_file, raw)
    print(
        f"[ERROR] {target_file}: unrecognized magic (expected NXMD v1 or ELF64 ET_CORE)",
        file=sys.stderr,
    )
    return 1


# ============================================================================
# CLI Entrypoint
# ============================================================================

def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="NEXUS-RE OS v9.0 HYPERION // NXMD v1 & ELF64 ET_CORE Live-Dump Packager"
    )
    p.add_argument(
        "--demo-fixture",
        action="store_true",
        help="Generate canonical SessionVaultCtx live-heap NXMD v1 + ET_CORE fixtures",
    )
    p.add_argument("--elf", type=Path, help="Input x86_64 ELF64 binary path")
    p.add_argument("--nxmd-out", "--out", dest="nxmd_out", type=Path, help="Output .nxmd path")
    p.add_argument("--core-out", type=Path, help="Optional output Linux ELF64 ET_CORE .core path")
    p.add_argument("--entry-sym", type=str, help="Target entry symbol or hex VA for captured RIP")
    p.add_argument("--rdi", type=str, help="Captured RDI register value (hex or int)")
    p.add_argument("--rsi", type=str, help="Captured RSI register value (hex or int)")
    p.add_argument("--rdx", type=str, help="Captured RDX register value (hex or int)")
    p.add_argument("--rcx", type=str, help="Captured RCX register value (hex or int)")
    p.add_argument("--heap-va", type=str, help="Injected live heap region base VA (e.g. 0x04802000)")
    p.add_argument("--heap-hex", type=str, help="Injected live heap hex bytes, qwords, @file, or 'demo'")
    p.add_argument("--patch-ptr-sym", type=str, help="Global pointer symbol to patch to --heap-va")
    p.add_argument("--pid", type=int, default=None, help="Captured live process PID")
    p.add_argument("--proc-name", type=str, default=None, help="Captured live process name")

    sub = p.add_subparsers(dest="subcmd")

    sp_pack = sub.add_parser("pack-elf", help="Pack ELF64 + live heap/stack into NXMD v1 / ET_CORE")
    sp_pack.add_argument("--elf", type=Path, required=True, help="Input x86_64 ELF64 binary")
    sp_pack.add_argument("--out", "--nxmd-out", dest="nxmd_out", type=Path, required=True)
    sp_pack.add_argument("--core-out", type=Path, default=None)
    sp_pack.add_argument("--entry-sym", type=str, default=None)
    sp_pack.add_argument("--rdi", type=str, default=None)
    sp_pack.add_argument("--rsi", type=str, default=None)
    sp_pack.add_argument("--rdx", type=str, default=None)
    sp_pack.add_argument("--rcx", type=str, default=None)
    sp_pack.add_argument("--heap-va", type=str, default=None)
    sp_pack.add_argument("--heap-hex", type=str, default=None)
    sp_pack.add_argument("--patch-ptr-sym", type=str, default=DEMO_PTR_SYMBOL)
    sp_pack.add_argument("--pid", type=int, default=4242)
    sp_pack.add_argument("--proc-name", type=str, default=None)

    sp_demo = sub.add_parser("demo-fixture", help="Alias for --demo-fixture")
    sp_demo.add_argument("--elf", type=Path, required=True)
    sp_demo.add_argument("--nxmd-out", "--out", dest="nxmd_out", type=Path, required=True)
    sp_demo.add_argument("--core-out", type=Path, default=None)
    sp_demo.add_argument("--entry-sym", type=str, default=None)
    sp_demo.add_argument("--rdi", type=str, default=None)
    sp_demo.add_argument("--pid", type=int, default=DEMO_PID)
    sp_demo.add_argument("--proc-name", type=str, default=DEMO_PROC_NAME)

    sp_insp = sub.add_parser("inspect", help="Inspect & validate NXMD v1 or ELF64 ET_CORE file")
    sp_insp.add_argument("target", type=Path, help="Path to .nxmd or .core snapshot")

    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_arg_parser()
    args   = parser.parse_args(argv)

    if args.subcmd == "inspect":
        return cmd_inspect(args.target)

    if args.demo_fixture or args.subcmd == "demo-fixture":
        if not args.elf or not args.nxmd_out:
            parser.error("--demo-fixture requires --elf <elf_path> and --nxmd-out <path.nxmd>")
        pid = args.pid if args.pid is not None else DEMO_PID
        proc_name = args.proc_name if args.proc_name else DEMO_PROC_NAME
        entry_sym = args.entry_sym if args.entry_sym else DEMO_ENTRY_SYMBOL
        rdi_val   = parse_int_auto(args.rdi, DEMO_NONCE) if args.rdi is not None else DEMO_NONCE

        package_snapshot(
            elf_path=args.elf,
            nxmd_out=args.nxmd_out,
            core_out=args.core_out,
            entry_sym=entry_sym,
            rdi_val=rdi_val,
            rsi_val=DEMO_HEAP_VA,
            rdx_val=0,
            rcx_val=0,
            heap_va=DEMO_HEAP_VA,
            heap_bytes=build_demo_session_vault_bytes(),
            heap_label="[heap:SessionVault]",
            patch_ptr_sym=DEMO_PTR_SYMBOL,
            pid=pid,
            proc_name=proc_name,
        )
        return 0

    if args.subcmd == "pack-elf":
        heap_va: Optional[int] = None
        heap_bytes: Optional[bytes] = None
        if args.heap_va:
            heap_va = parse_int_auto(args.heap_va, DEFAULT_HEAP_VA)
            heap_bytes = (
                parse_heap_spec(args.heap_hex)
                if args.heap_hex
                else build_demo_session_vault_bytes()
            )
        pid = args.pid if args.pid is not None else 4242
        proc_name = args.proc_name if args.proc_name else f"{args.elf.name} (live-pid-{pid})"
        package_snapshot(
            elf_path=args.elf,
            nxmd_out=args.nxmd_out,
            core_out=args.core_out,
            entry_sym=args.entry_sym,
            rdi_val=parse_int_auto(args.rdi) if args.rdi is not None else None,
            rsi_val=parse_int_auto(args.rsi) if args.rsi is not None else None,
            rdx_val=parse_int_auto(args.rdx) if args.rdx is not None else None,
            rcx_val=parse_int_auto(args.rcx) if args.rcx is not None else None,
            heap_va=heap_va,
            heap_bytes=heap_bytes,
            heap_label="[heap:SessionVault]" if args.heap_hex in ("demo", "session_vault") else "[heap]",
            patch_ptr_sym=args.patch_ptr_sym,
            pid=pid,
            proc_name=proc_name,
        )
        return 0

    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
