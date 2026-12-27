#!/usr/bin/env python3
"""
Post-link packer & Section-Header corruptor for `corrupted_packed_demo.so`:
1. Locates `compute_vault_token` and `compute_vault_token_end_marker` in `.symtab`/`.dynsym`
2. Marks the PT_LOAD segment containing `.upxtext` as `PF_R | PF_W | PF_X` (just like
   packed Android/Linux `.so` segments that self-decrypt inside `DT_INIT_ARRAY`)
3. XOR-encrypts `[compute_vault_token .. compute_vault_token_end_marker)` with `(0x5A + i*7) & 0xFF`
4. Wipes `.shstrtab` & trailing Section Headers and corrupts `e_shoff = 0xDEAD0000DEAD0000`,
   `e_shnum = 0`, `e_shentsize = 0`, `e_shstrndx = 0xFFFF` so static tools without
   `PT_DYNAMIC` SoFixer reconstruction cannot parse sections or disassemble `compute_vault_token`!
"""
import struct
import sys
from pathlib import Path

in_so = Path(sys.argv[1])
out_so = Path(sys.argv[2])

buf = bytearray(in_so.read_bytes())
assert buf[:4] == b"\x7fELF" and buf[4] == 2, "Expected 64-bit ELF"

e_phoff, e_shoff = struct.unpack_from("<QQ", buf, 32)
e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHHHHH", buf, 52)

# Parse section headers before wiping them to find exact symbol offsets
shdrs = []
for i in range(e_shnum):
    off = e_shoff + i * e_shentsize
    shdrs.append(struct.unpack_from("<IIQQQQIIQQ", buf, off))

syms = {}
for sh in shdrs:
    sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_align, sh_entsize = sh
    if sh_type in (2, 11) and sh_link < len(shdrs):  # SHT_SYMTAB or SHT_DYNSYM
        str_sh = shdrs[sh_link]
        str_off, str_sz = str_sh[4], str_sh[5]
        ent_sz = sh_entsize or 24
        for k in range(sh_size // ent_sz):
            st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from(
                "<IBBHQQ", buf, sh_offset + k * ent_sz
            )
            if st_name < str_sz:
                end = buf.find(b"\x00", str_off + st_name, str_off + str_sz)
                if end != -1:
                    name = buf[str_off + st_name : end].decode("ascii", errors="ignore")
                    if name and st_value:
                        syms[name] = (st_value, st_size)

assert "compute_vault_token" in syms and "compute_vault_token_end_marker" in syms, f"Missing markers: {syms.keys()}"
v_start = syms["compute_vault_token"][0]
v_end = syms["compute_vault_token_end_marker"][0]
span = v_end - v_start
assert 8 <= span <= 512, f"Unexpected .upxtext span: {span}"

# Find PT_LOAD containing v_start, convert vaddr -> file offset, and ensure PF_R|PF_W|PF_X (0x7)
file_start = None
for i in range(e_phnum):
    poff = e_phoff + i * e_phentsize
    p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from("<IIQQQQQQ", buf, poff)
    if p_type == 1 and p_vaddr <= v_start < p_vaddr + p_filesz:
        file_start = p_offset + (v_start - p_vaddr)
        struct.pack_into("<I", buf, poff + 4, p_flags | 0x7)  # PF_R | PF_W | PF_X for self-unpacking
        break

assert file_start is not None, "Failed to locate PT_LOAD for compute_vault_token"

# 1. XOR-encrypt compute_vault_token machine code bytes on disk
for i in range(span):
    key = (0x5A + (i * 7)) & 0xFF
    buf[file_start + i] ^= key

# 2. Zero out non-ALLOC section data (.symtab, .strtab, .shstrtab) & Section Header Table
for sh in shdrs:
    sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, *_ = sh
    if (sh_flags & 0x2) == 0 and sh_type != 0 and sh_offset + sh_size <= len(buf):
        for k in range(sh_size):
            buf[sh_offset + k] = 0

if e_shoff and e_shoff < len(buf):
    sh_table_end = min(len(buf), e_shoff + e_shnum * e_shentsize)
    for k in range(e_shoff, sh_table_end):
        buf[k] = 0
    # Trim trailing zeroed section table so file size matches stripped packed .so
    buf = buf[:e_shoff]

# 3. Corrupt ELF Header Section fields (simulating anti-IDA/anti-readelf corrupted .so!)
struct.pack_into("<Q", buf, 40, 0xDEAD0000DEAD0000)  # bogus e_shoff
struct.pack_into("<HHH", buf, 58, 0, 0, 0xFFFF)      # e_shentsize=0, e_shnum=0, e_shstrndx=0xFFFF

out_so.parent.mkdir(parents=True, exist_ok=True)
out_so.write_bytes(bytes(buf))
print(f"[+] Packed & corrupted {out_so} (encrypted {span}B @ vaddr 0x{v_start:x}, e_shoff=0xDEAD0000DEAD0000)")
