#!/usr/bin/env python3
"""
NEXUS-RE OS v9.0 HYPERION // Host Frida GumJS -> Ring-0 Zero-Footprint `.rpl` Compiler
======================================================================================
Compiles standard Frida `Interceptor.attach(target, { onEnter(args), onLeave(retval) })`
JavaScript hook scripts directly into:
  1. Freestanding C++20 Ring-0 plugin source (`--emit-cpp <out.cpp>`), AND/OR
  2. Compiled ELF64 ET_REL Ring-0 `.rpl` plugin binary (`-o <out.rpl>`)

Zero-Footprint Hardware Guarantee:
  Uses x86_64 Hardware Debug Registers (`DR0-DR3` `HW_BP_EXEC`) + `RFLAGS.TF`
  multiplex fallback via `sdk/nexus_plugin.h` (`api->set_hw_bp` + `api->register_trap_hook`).
  Target `.text` receives ZERO `0xCC` INT3 and ZERO `0xE9` inline JMP bytes
  (32-byte `.text` prologue CRC32 verified at every `onEnter` / `onLeave` trap).

Usage Examples:
  python3 targets/tools/nxfrida2rpl.py hook_auth.js -o build/hook_auth.rpl
  python3 targets/tools/nxfrida2rpl.py hook_auth.js --emit-cpp build/hook_auth.cpp -o build/hook_auth.rpl
  python3 targets/tools/nxfrida2rpl.py win64_bypass.js --win64 -o build/win64_bypass.rpl
  python3 targets/tools/nxfrida2rpl.py --self-test
"""

from __future__ import annotations

import argparse
import glob
import os
import re
import struct
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional, Tuple


# Action kind constants (matching include/frida_dsl.h ABI)
FRIDA_ACT_NONE = 0
FRIDA_ACT_LOG_MSG = 1
FRIDA_ACT_LOG_ARG = 2
FRIDA_ACT_SET_ARG = 3
FRIDA_ACT_LOG_RETVAL = 4
FRIDA_ACT_SET_RETVAL = 5
FRIDA_ACT_SET_REG = 6
FRIDA_ACT_HEXDUMP_ARG = 7
FRIDA_ACT_BYPASS_RET = 8

LOG_TAG_RETVAL = 0xFE
LOG_TAG_NONE = 0xFF
LOG_TAG_REG_MASK = 0x80

REG_NAME_TO_ID = {
    "rax": 0, "eax": 0,
    "rbx": 1, "ebx": 1,
    "rcx": 2, "ecx": 2,
    "rdx": 3, "edx": 3,
    "rsi": 4, "esi": 4,
    "rdi": 5, "edi": 5,
    "rbp": 6, "ebp": 6, "fp": 6,
    "rsp": 7, "esp": 7, "sp": 7,
    "r8": 8,
    "r9": 9,
    "r10": 10,
    "r11": 11,
    "r12": 12,
    "r13": 13,
    "r14": 14,
    "r15": 15,
    "rip": 16, "pc": 16,
    "rflags": 17,
}

ELF_MAGIC = b"\x7fELF"


@dataclass
class CompiledAction:
    kind: int = FRIDA_ACT_NONE
    arg_or_reg_idx: int = 0
    dump_len: int = 0
    imm_val: int = 0
    msg: str = ""


@dataclass
class CompiledHook:
    hook_id: int
    target_sym: str
    fallback_vaddr: int
    add_offset: int = 0
    enter_actions: List[CompiledAction] = field(default_factory=list)
    leave_actions: List[CompiledAction] = field(default_factory=list)


# ============================================================================
# GumJS Lexer, Balanced Delimiter Scanner & Parser
# ============================================================================

def strip_js_comments(source: str) -> str:
    """Strip // line comments and /* ... */ block comments while preserving string literals."""
    out: List[str] = []
    i = 0
    n = len(source)
    while i < n:
        ch = source[i]
        if ch in ('"', "'", "`"):
            quote = ch
            out.append(ch)
            i += 1
            while i < n:
                sc = source[i]
                out.append(sc)
                i += 1
                if sc == "\\" and i < n:
                    out.append(source[i])
                    i += 1
                    continue
                if sc == quote:
                    break
            continue
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            i += 2
            while i < n and source[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            i += 2
            while i + 1 < n and not (source[i] == "*" and source[i + 1] == "/"):
                i += 1
            i = min(n, i + 2)
            out.append(" ")
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def find_matching_delim(text: str, pos: int, open_ch: str, close_ch: str) -> int:
    """Return index of matching closing delimiter starting from open_ch at text[pos], or -1."""
    if pos < 0 or pos >= len(text) or text[pos] != open_ch:
        return -1
    depth = 0
    i = pos
    n = len(text)
    while i < n:
        ch = text[i]
        if ch in ('"', "'", "`"):
            q = ch
            i += 1
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if text[i] == q:
                    i += 1
                    break
                i += 1
            continue
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def split_top_level_comma(inner: str) -> Optional[Tuple[str, str]]:
    """Split inner args of Interceptor.attach(<target>, <callbacks>) on first top-level comma."""
    paren_d = 0
    brace_d = 0
    bracket_d = 0
    i = 0
    n = len(inner)
    while i < n:
        ch = inner[i]
        if ch in ('"', "'", "`"):
            q = ch
            i += 1
            while i < n:
                if inner[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if inner[i] == q:
                    i += 1
                    break
                i += 1
            continue
        if ch == "(":
            paren_d += 1
        elif ch == ")" and paren_d > 0:
            paren_d -= 1
        elif ch == "{":
            brace_d += 1
        elif ch == "}" and brace_d > 0:
            brace_d -= 1
        elif ch == "[":
            bracket_d += 1
        elif ch == "]" and bracket_d > 0:
            bracket_d -= 1
        elif ch == "," and paren_d == 0 and brace_d == 0 and bracket_d == 0:
            return inner[:i].strip(), inner[i + 1 :].strip()
        i += 1
    return None


def parse_u64_literal(raw: str) -> Optional[int]:
    """Parse hex/decimal/boolean/null/ptr(...) immediate into unsigned 64-bit integer."""
    s = raw.strip().rstrip(";").strip()
    if not s:
        return None

    # Unwrap ptr(...), new NativePointer(...), NativePointer(...), uint64(...), int64(...)
    m = re.match(
        r"^(?:new\s+NativePointer|NativePointer|ptr|uint64|int64)\s*\((.*)\)$",
        s,
        flags=re.DOTALL,
    )
    if m:
        s = m.group(1).strip()

    if len(s) >= 2 and ((s[0] == '"' and s[-1] == '"') or (s[0] == "'" and s[-1] == "'")):
        s = s[1:-1].strip()

    low = s.lower()
    if low == "true":
        return 1
    if low in ("false", "null"):
        return 0

    s_num = re.sub(r"[uUlLn]+$", "", s).strip()
    try:
        val = int(s_num, 0)
        return val & 0xFFFFFFFFFFFFFFFF
    except ValueError:
        return None


def unescape_js_str(lit: str) -> str:
    out: List[str] = []
    i = 0
    n = len(lit)
    while i < n:
        if lit[i] == "\\" and i + 1 < n:
            esc = lit[i + 1]
            i += 2
            if esc == "n":
                out.append("\n")
            elif esc == "t":
                out.append("\t")
            elif esc == "r":
                out.append("\r")
            else:
                out.append(esc)
        else:
            out.append(lit[i])
            i += 1
    return "".join(out)


def extract_quoted_strings(expr: str) -> List[str]:
    """Extract all quoted string literals (stopping before `${` inside template backticks)."""
    results: List[str] = []
    i = 0
    n = len(expr)
    while i < n:
        ch = expr[i]
        if ch in ('"', "'", "`"):
            q = ch
            i += 1
            buf: List[str] = []
            stopped_interp = False
            while i < n and expr[i] != q:
                if q == "`" and expr[i] == "$" and i + 1 < n and expr[i + 1] == "{":
                    stopped_interp = True
                    break
                if expr[i] == "\\" and i + 1 < n:
                    buf.append(expr[i])
                    buf.append(expr[i + 1])
                    i += 2
                    continue
                buf.append(expr[i])
                i += 1
            results.append(unescape_js_str("".join(buf)))
            if stopped_interp:
                while i < n and expr[i] != q:
                    if expr[i] == "\\" and i + 1 < n:
                        i += 2
                    else:
                        i += 1
            if i < n and expr[i] == q:
                i += 1
            continue
        i += 1
    return results


def parse_target_expression(expr: str) -> Tuple[str, int, int]:
    """
    Parse GumJS target expression into (symbol_name, fallback_vaddr, add_offset).
    Supports:
      - Module.findExportByName(null, "sym") / Module.getExportByName(mod, "sym")
      - DebugSymbol.fromName("sym").address
      - ptr("0x4001100") / NativePointer("0x4001100") / 0x4001100
      - "sym" / bare sym / sym+0x14
      - Chained `.add(0x...)`
    """
    s = expr.strip()
    add_offset = 0

    m_add = re.search(r"\.add\s*\(\s*([^)]+)\s*\)\s*$", s)
    if m_add:
        off_val = parse_u64_literal(m_add.group(1))
        if off_val is None:
            raise ValueError(f"Invalid .add() offset in target '{expr}'")
        add_offset = off_val
        s = s[: m_add.start()].strip()

    if s.endswith(".address"):
        s = s[: -len(".address")].strip()

    if re.match(
        r"^(?:Module\.(?:findExportByName|getExportByName|findSymbolByName)|"
        r"DebugSymbol\.(?:fromName|getFunctionByName))\s*\(",
        s,
    ):
        lits = extract_quoted_strings(s)
        if not lits or not lits[-1]:
            raise ValueError(f"Could not extract symbol string from '{expr}'")
        sym_tok = lits[-1].strip()
        num_try = parse_u64_literal(sym_tok)
        if num_try is not None:
            return f"0x{num_try + add_offset:x}", (num_try + add_offset) & 0xFFFFFFFFFFFFFFFF, 0
        return sym_tok, 0, add_offset

    # ptr("0x...") / NativePointer(...) / bare numeric literal
    num_val = parse_u64_literal(s)
    if num_val is not None and num_val != 0:
        eff_va = (num_val + add_offset) & 0xFFFFFFFFFFFFFFFF
        return f"0x{eff_va:x}", eff_va, 0

    # Quoted symbol or sym+0xoffset
    if len(s) >= 2 and ((s[0] == '"' and s[-1] == '"') or (s[0] == "'" and s[-1] == "'")):
        s = s[1:-1].strip()

    if "+" in s:
        base_part, off_part = s.split("+", 1)
        off_val = parse_u64_literal(off_part)
        if off_val is not None and re.match(r"^[A-Za-z_$][A-Za-z0-9_$@.]*$", base_part.strip()):
            return base_part.strip(), 0, (add_offset + off_val) & 0xFFFFFFFFFFFFFFFF

    if re.match(r"^[A-Za-z_$][A-Za-z0-9_$@.]*$", s):
        return s, 0, add_offset

    raise ValueError(f"Unsupported Interceptor.attach target expression: '{expr}'")


def split_statements(body: str) -> List[str]:
    """Split JS block body into top-level statements by `;` or newline."""
    stmts: List[str] = []
    start = 0
    paren_d = 0
    brace_d = 0
    i = 0
    n = len(body)
    while i <= n:
        split_here = i == n
        if not split_here:
            ch = body[i]
            if ch in ('"', "'", "`"):
                q = ch
                i += 1
                while i < n:
                    if body[i] == "\\" and i + 1 < n:
                        i += 2
                        continue
                    if body[i] == q:
                        i += 1
                        break
                    i += 1
                continue
            if ch == "(":
                paren_d += 1
            elif ch == ")" and paren_d > 0:
                paren_d -= 1
            elif ch == "{":
                brace_d += 1
            elif ch == "}" and brace_d > 0:
                brace_d -= 1
            elif ch in (";", "\n") and paren_d == 0 and brace_d == 0:
                split_here = True

        if split_here:
            seg = body[start:i].strip().rstrip(";").strip()
            if seg:
                stmts.append(seg)
            start = i + 1
        i += 1
    return stmts


def strip_non_template_strings(stmt: str) -> str:
    """Blank out single/double quoted strings while preserving template `${...}` expressions."""
    out: List[str] = []
    i = 0
    n = len(stmt)
    while i < n:
        ch = stmt[i]
        if ch in ('"', "'"):
            q = ch
            out.append('""')
            i += 1
            while i < n:
                if stmt[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if stmt[i] == q:
                    i += 1
                    break
                i += 1
            continue
        if ch == "`":
            i += 1
            while i < n and stmt[i] != "`":
                if stmt[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if stmt[i] == "$" and i + 1 < n and stmt[i + 1] == "{":
                    end_b = find_matching_delim(stmt, i + 1, "{", "}")
                    if end_b > i + 2:
                        out.append(" " + stmt[i + 2 : end_b] + " ")
                        i = end_b + 1
                        continue
                i += 1
            if i < n and stmt[i] == "`":
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def compile_statement(stmt: str, is_leave: bool) -> CompiledAction:
    """Compile a single GumJS statement inside onEnter or onLeave."""
    s = stmt.strip()

    # 1. hexdump(args[N], ...) or console.log(hexdump(args[N], ...))
    m_hd = re.search(r"\bhexdump\s*\(\s*args\s*\[\s*(\d+)\s*\](?:\s*,\s*(.+))?\)\s*\)?$", s)
    if m_hd:
        arg_idx = int(m_hd.group(1))
        if not (0 <= arg_idx < 16):
            raise ValueError(f"args index out of range (0..15): {stmt}")
        dump_len = 32
        rest = m_hd.group(2)
        if rest:
            rest = rest.strip()
            if rest.endswith(")"):
                rest = rest[:-1].strip()
            m_len_obj = re.search(r"\blength\s*:\s*(0x[0-9a-fA-F]+|\d+)", rest)
            if m_len_obj:
                parsed = parse_u64_literal(m_len_obj.group(1))
                if parsed:
                    dump_len = max(1, min(128, parsed))
            else:
                m_len_num = re.match(r"^(0x[0-9a-fA-F]+|\d+)", rest)
                if m_len_num:
                    parsed = parse_u64_literal(m_len_num.group(1))
                    if parsed:
                        dump_len = max(1, min(128, parsed))
        return CompiledAction(
            kind=FRIDA_ACT_HEXDUMP_ARG,
            arg_or_reg_idx=arg_idx,
            dump_len=dump_len,
        )

    # 2. console.log(...) / send(...)
    if re.match(r"^(?:console\.log|send)\s*\(", s):
        lp = s.find("(")
        rp = find_matching_delim(s, lp, "(", ")")
        if lp < 0 or rp < 0:
            raise ValueError(f"Malformed log call: {stmt}")
        inner = s[lp + 1 : rp]
        lits = extract_quoted_strings(inner)
        msg = lits[0][:47] if lits else ""
        code_only = strip_non_template_strings(inner)

        tag = LOG_TAG_NONE
        m_arg = re.search(r"\bargs\s*\[\s*(\d+)\s*\]", code_only)
        m_reg = re.search(r"\bcontext\.([A-Za-z0-9]+)\b", code_only)
        if m_arg:
            idx = int(m_arg.group(1))
            if not (0 <= idx < 16):
                raise ValueError(f"args index out of range in: {stmt}")
            tag = idx
        elif re.search(r"\bretval\b", code_only):
            tag = LOG_TAG_RETVAL
        elif m_reg and m_reg.group(1).lower() in REG_NAME_TO_ID:
            tag = LOG_TAG_REG_MASK | REG_NAME_TO_ID[m_reg.group(1).lower()]

        return CompiledAction(
            kind=FRIDA_ACT_LOG_MSG,
            arg_or_reg_idx=tag,
            msg=msg,
        )

    # 3. bypass(0x...)
    m_byp = re.match(r"^bypass\s*(?:\((.*)\)|(.+))?$", s)
    if m_byp and (s == "bypass" or s.startswith("bypass(") or s.startswith("bypass ")):
        val_expr = (m_byp.group(1) if m_byp.group(1) is not None else m_byp.group(2)) or "0"
        val_expr = val_expr.strip()
        imm = 0 if not val_expr else parse_u64_literal(val_expr)
        if imm is None:
            raise ValueError(f"Invalid immediate in bypass(): {stmt}")
        return CompiledAction(kind=FRIDA_ACT_BYPASS_RET, imm_val=imm)

    # 4. Shorthand `log args[N]` / `log retval` / `log "..."`
    m_log = re.match(r"^log\b\s*(.+)$", s)
    if m_log:
        tail = m_log.group(1).strip()
        m_la = re.match(r"^\(?\s*args\s*\[\s*(\d+)\s*\]\s*\)?$", tail)
        if m_la:
            return CompiledAction(kind=FRIDA_ACT_LOG_ARG, arg_or_reg_idx=int(m_la.group(1)))
        if re.match(r"^\(?\s*retval\s*\)?$", tail):
            return CompiledAction(kind=FRIDA_ACT_LOG_RETVAL)
        lits = extract_quoted_strings(tail)
        if lits:
            return CompiledAction(
                kind=FRIDA_ACT_LOG_MSG,
                arg_or_reg_idx=LOG_TAG_NONE,
                msg=lits[0][:47],
            )

    # 5. retval.replace(...) or retval = ...
    m_ret_rep = re.match(r"^retval\s*\.\s*replace\s*\((.*)\)$", s)
    if m_ret_rep:
        imm = parse_u64_literal(m_ret_rep.group(1))
        if imm is None:
            raise ValueError(f"Invalid immediate in retval.replace(): {stmt}")
        return CompiledAction(kind=FRIDA_ACT_SET_RETVAL, imm_val=imm)

    m_ret_eq = re.match(r"^retval\s*=\s*(?!=)(.+)$", s)
    if m_ret_eq:
        imm = parse_u64_literal(m_ret_eq.group(1))
        if imm is None:
            raise ValueError(f"Invalid immediate in retval assignment: {stmt}")
        return CompiledAction(kind=FRIDA_ACT_SET_RETVAL, imm_val=imm)

    # 6. args[N] = ...
    m_arg_eq = re.match(r"^args\s*\[\s*(\d+)\s*\]\s*=\s*(?!=)(.+)$", s)
    if m_arg_eq:
        idx = int(m_arg_eq.group(1))
        if not (0 <= idx < 16):
            raise ValueError(f"args index out of range (0..15): {stmt}")
        imm = parse_u64_literal(m_arg_eq.group(2))
        if imm is None:
            raise ValueError(f"Invalid immediate in args[{idx}] assignment: {stmt}")
        return CompiledAction(kind=FRIDA_ACT_SET_ARG, arg_or_reg_idx=idx, imm_val=imm)

    # 7. this.context.<reg> = ... / context.<reg> = ... / <reg> = ...
    m_reg_eq = re.match(r"^(?:this\.context\.|context\.)?([A-Za-z0-9]+)\s*=\s*(?!=)(.+)$", s)
    if m_reg_eq and m_reg_eq.group(1).lower() in REG_NAME_TO_ID:
        reg_id = REG_NAME_TO_ID[m_reg_eq.group(1).lower()]
        imm = parse_u64_literal(m_reg_eq.group(2))
        if imm is None:
            raise ValueError(f"Invalid immediate in register assignment: {stmt}")
        return CompiledAction(kind=FRIDA_ACT_SET_REG, arg_or_reg_idx=reg_id, imm_val=imm)

    # 8. return <imm> in onLeave
    if is_leave and s.startswith("return "):
        imm = parse_u64_literal(s[len("return ") :])
        if imm is not None:
            return CompiledAction(kind=FRIDA_ACT_SET_RETVAL, imm_val=imm)

    raise ValueError(f"Unsupported GumJS statement in {'onLeave' if is_leave else 'onEnter'}: '{stmt}'")


def extract_callback_body(obj_body: str, cb_name: str) -> Optional[str]:
    """Find `onEnter` or `onLeave` callback block `{ ... }` inside Interceptor config object."""
    brace_d = 0
    i = 0
    n = len(obj_body)
    while i < n:
        ch = obj_body[i]
        if ch in ('"', "'", "`"):
            q = ch
            i += 1
            while i < n:
                if obj_body[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if obj_body[i] == q:
                    i += 1
                    break
                i += 1
            continue
        if ch == "{":
            brace_d += 1
            i += 1
            continue
        if ch == "}":
            brace_d = max(0, brace_d - 1)
            i += 1
            continue
        if brace_d == 0 and obj_body.startswith(cb_name, i):
            prev_ok = i == 0 or not (obj_body[i - 1].isalnum() or obj_body[i - 1] in "_$")
            end_kw = i + len(cb_name)
            next_ok = end_kw == n or not (obj_body[end_kw].isalnum() or obj_body[end_kw] in "_$")
            if prev_ok and next_ok:
                rest = obj_body[end_kw:].lstrip()
                if rest.startswith(":"):
                    rest = rest[1:].lstrip()
                    if rest.startswith("function") and (
                        len(rest) == 8 or not (rest[8].isalnum() or rest[8] in "_$")
                    ):
                        rest = rest[8:].lstrip()
                if rest.startswith("("):
                    rp = find_matching_delim(rest, 0, "(", ")")
                    if rp < 0:
                        raise ValueError(f"Unterminated parameter list in {cb_name}")
                    rest = rest[rp + 1 :].lstrip()
                else:
                    m_id = re.match(r"^[A-Za-z_$][A-Za-z0-9_$]*", rest)
                    if m_id:
                        rest = rest[m_id.end() :].lstrip()
                if rest.startswith("=>"):
                    rest = rest[2:].lstrip()
                if not rest.startswith("{"):
                    raise ValueError(f"Expected '{{' opening {cb_name} callback body")
                close_b = find_matching_delim(rest, 0, "{", "}")
                if close_b < 0:
                    raise ValueError(f"Unterminated '{{' in {cb_name} callback body")
                return rest[1:close_b]
        i += 1
    return None


def parse_frida_script(js_source: str) -> List[CompiledHook]:
    """Parse one or more `Interceptor.attach(...)` blocks from a Frida GumJS script."""
    clean = strip_js_comments(js_source)
    hooks: List[CompiledHook] = []
    pos = 0
    n = len(clean)
    next_id = 1

    while pos < n:
        while pos < n and (clean[pos].isspace() or clean[pos] == ";"):
            pos += 1
        if pos >= n:
            break

        m = re.match(r"^Interceptor\s*\.\s*(?:attach|replace)\s*\(", clean[pos:])
        if not m:
            snippet = clean[pos : pos + 48].replace("\n", " ")
            raise ValueError(f"Expected `Interceptor.attach(target, {{ ... }})` near: '{snippet}'")

        open_paren = pos + m.end() - 1
        close_paren = find_matching_delim(clean, open_paren, "(", ")")
        if close_paren < 0:
            raise ValueError("Unterminated `Interceptor.attach(` call")

        call_inner = clean[open_paren + 1 : close_paren]
        split_res = split_top_level_comma(call_inner)
        if not split_res:
            raise ValueError("Interceptor.attach requires two arguments: `(target, { onEnter, onLeave })`")

        target_expr, cb_obj = split_res
        if not cb_obj.startswith("{"):
            raise ValueError("Second argument to Interceptor.attach must be a `{ ... }` object")
        cb_close = find_matching_delim(cb_obj, 0, "{", "}")
        if cb_close < 0:
            raise ValueError("Unterminated callback object `{ ... }` in Interceptor.attach")

        sym_name, fallback_va, add_off = parse_target_expression(target_expr)
        obj_inner = cb_obj[1:cb_close]

        enter_acts: List[CompiledAction] = []
        enter_body = extract_callback_body(obj_inner, "onEnter")
        if enter_body is not None:
            for st in split_statements(enter_body)[:8]:
                enter_acts.append(compile_statement(st, is_leave=False))

        leave_acts: List[CompiledAction] = []
        leave_body = extract_callback_body(obj_inner, "onLeave")
        if leave_body is not None:
            for st in split_statements(leave_body)[:8]:
                leave_acts.append(compile_statement(st, is_leave=True))

        hooks.append(
            CompiledHook(
                hook_id=next_id,
                target_sym=sym_name,
                fallback_vaddr=fallback_va,
                add_offset=add_off,
                enter_actions=enter_acts,
                leave_actions=leave_acts,
            )
        )
        next_id += 1
        pos = close_paren + 1

    if not hooks:
        raise ValueError("No `Interceptor.attach(...)` hooks found in input script")
    if len(hooks) > 8:
        hooks = hooks[:8]
    return hooks


# ============================================================================
# Freestanding C++20 Ring-0 `.rpl` Source Code Emitter
# ============================================================================

def cpp_escape(text: str) -> str:
    out: List[str] = []
    for ch in text:
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif 32 <= ord(ch) <= 126:
            out.append(ch)
    return "".join(out)


def sanitize_plugin_name(raw_name: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_]", "_", raw_name).strip("_").lower()
    if not cleaned or cleaned[0].isdigit():
        cleaned = f"frida_{cleaned}" if cleaned else "frida_r0_hook"
    return cleaned[:28]


def emit_rpl_cpp_source(
    hooks: List[CompiledHook],
    plugin_name: str,
    abi_mode: str = "auto",
) -> str:
    """
    Synthesize zero-warning freestanding C++20 Ring-0 `.rpl` plugin source code.
    abi_mode: 'auto' (detects .exe/.dll via api->target_name()), 'win64', or 'sysv'.
    """
    pname = sanitize_plugin_name(plugin_name)
    force_win64 = "true" if abi_mode == "win64" else "false"
    force_sysv = "true" if abi_mode == "sysv" else "false"

    hook_entries: List[str] = []
    for hk in hooks:
        e_padded = list(hk.enter_actions[:8]) + [CompiledAction()] * (8 - len(hk.enter_actions[:8]))
        l_padded = list(hk.leave_actions[:8]) + [CompiledAction()] * (8 - len(hk.leave_actions[:8]))

        e_lines = ",\n".join(
            f'        {{ {a.kind}U, {a.arg_or_reg_idx}U, {a.dump_len}U, 0x{a.imm_val:016x}ULL, "{cpp_escape(a.msg)}" }}'
            for a in e_padded
        )
        l_lines = ",\n".join(
            f'        {{ {a.kind}U, {a.arg_or_reg_idx}U, {a.dump_len}U, 0x{a.imm_val:016x}ULL, "{cpp_escape(a.msg)}" }}'
            for a in l_padded
        )
        hook_entries.append(
            f'    {{ {hk.hook_id}U, "{cpp_escape(hk.target_sym)}", '
            f"0x{hk.fallback_vaddr:016x}ULL, 0x{hk.add_offset:016x}ULL, "
            f"0ULL, 0ULL, -1, -1, false, 0U, 0U, 0U, "
            f"{len(hk.enter_actions[:8])}U, {{\n{e_lines}\n    }}, "
            f"{len(hk.leave_actions[:8])}U, {{\n{l_lines}\n    }} }}"
        )

    hooks_initializer = ",\n".join(hook_entries)

    return f"""// ============================================================================
// NEXUS-RE OS v9.0 HYPERION // Host-Compiled Zero-Footprint Frida `.rpl` Plugin
// Generated by `targets/tools/nxfrida2rpl.py` (Plugin: {pname}, ABI: {abi_mode.upper()})
// Hardware DR0-DR3 (HW_BP_EXEC) + RFLAGS.TF multiplex — 0 .text bytes modified!
// ============================================================================

#include <nexus_plugin.h>

namespace {{

constexpr uint32_t COL_CYAN       = 0xFF00F0FFU;
constexpr uint32_t COL_GREEN      = 0xFF00FF9CU;
constexpr uint32_t COL_AMBER      = 0xFFFFB000U;
constexpr uint32_t COL_MAGENTA    = 0xFFFF2A85U;
constexpr uint32_t COL_DIM        = 0xFF637B96U;
constexpr uint64_t FLAG_RF        = (1ULL << 16);

constexpr bool     kForceWin64Abi = {force_win64};
constexpr bool     kForceSysvAbi  = {force_sysv};

enum ActKind : uint8_t {{
    ACT_NONE    = 0,
    ACT_LOG_MSG = 1,
    ACT_LOG_ARG = 2,
    ACT_SET_ARG = 3,
    ACT_LOG_RET = 4,
    ACT_SET_RET = 5,
    ACT_SET_REG = 6,
    ACT_HEXDUMP = 7,
    ACT_BYPASS  = 8
}};

struct HookAction {{
    uint8_t     kind;
    uint8_t     idx;
    uint16_t    dump_len;
    uint64_t    imm;
    const char *msg;
}};

struct HookSpec {{
    uint32_t    id;
    const char *sym;
    uint64_t    fallback_va;
    uint64_t    add_offset;
    uint64_t    entry_va;
    uint64_t    ret_va;
    int8_t      dr_slot;
    int8_t      ret_slot;
    bool        awaiting_leave;
    uint32_t    base_crc32;
    uint32_t    enter_hits;
    uint32_t    leave_hits;
    uint8_t     enter_cnt;
    HookAction  enter_acts[8];
    uint8_t     leave_cnt;
    HookAction  leave_acts[8];
}};

const nexus_api_t *g_api = nullptr;

// Static .bss buffers (zero stack frame pressure: all frames < 192 bytes)
uint8_t g_crc_scratch[32];
uint8_t g_dump_scratch[128];

constexpr size_t kHookCount = {len(hooks)}U;
HookSpec g_hooks[kHookCount] = {{
{hooks_initializer}
}};

char lo_char(char c) {{
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c;
}}

bool use_win64_abi() {{
    if (kForceWin64Abi) return true;
    if (kForceSysvAbi)  return false;
    if (!g_api || !g_api->has_target()) return false;
    const char *name = g_api->target_name();
    if (!name) return false;
    size_t n = 0U;
    while (name[n] != '\\0') ++n;
    if (n < 4U) return false;
    const char *ext = name + (n - 4U);
    if (ext[0] != '.') return false;
    const char c1 = lo_char(ext[1]);
    const char c2 = lo_char(ext[2]);
    const char c3 = lo_char(ext[3]);
    return (c1 == 'e' && c2 == 'x' && c3 == 'e') ||
           (c1 == 'd' && c2 == 'l' && c3 == 'l');
}}

uint32_t calc_prologue_crc32(uint64_t va) {{
    if (!g_api || va == 0ULL || !g_api->read_mem(va, g_crc_scratch, 32U)) {{
        return 0U;
    }}
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0U; i < 32U; ++i) {{
        crc ^= g_crc_scratch[i];
        for (int b = 0; b < 8; ++b) {{
            crc = (crc >> 1) ^ (0xEDB88320U & (0U - (crc & 1U)));
        }}
    }}
    return ~crc;
}}

uint64_t read_gpr(const nexus_regs_t *r, uint8_t id) {{
    switch (id) {{
        case 0:  return r->rax;
        case 1:  return r->rbx;
        case 2:  return r->rcx;
        case 3:  return r->rdx;
        case 4:  return r->rsi;
        case 5:  return r->rdi;
        case 6:  return r->rbp;
        case 7:  return r->rsp;
        case 8:  return r->r8;
        case 9:  return r->r9;
        case 10: return r->r10;
        case 11: return r->r11;
        case 12: return r->r12;
        case 13: return r->r13;
        case 14: return r->r14;
        case 15: return r->r15;
        case 16: return r->rip;
        case 17: return r->rflags;
        default: return 0ULL;
    }}
}}

void write_gpr(nexus_regs_t *r, uint8_t id, uint64_t v) {{
    switch (id) {{
        case 0:  r->rax    = v; break;
        case 1:  r->rbx    = v; break;
        case 2:  r->rcx    = v; break;
        case 3:  r->rdx    = v; break;
        case 4:  r->rsi    = v; break;
        case 5:  r->rdi    = v; break;
        case 6:  r->rbp    = v; break;
        case 7:  r->rsp    = v; break;
        case 8:  r->r8     = v; break;
        case 9:  r->r9     = v; break;
        case 10: r->r10    = v; break;
        case 11: r->r11    = v; break;
        case 12: r->r12    = v; break;
        case 13: r->r13    = v; break;
        case 14: r->r14    = v; break;
        case 15: r->r15    = v; break;
        case 16: r->rip    = v; break;
        case 17: r->rflags = v; break;
        default: break;
    }}
}}

uint64_t read_arg(const nexus_regs_t *r, uint8_t idx) {{
    if (use_win64_abi()) {{
        switch (idx) {{
            case 0: return r->rcx;
            case 1: return r->rdx;
            case 2: return r->r8;
            case 3: return r->r9;
            default: {{
                uint64_t v = 0ULL;
                if (g_api) {{
                    g_api->read_mem(r->rsp + 0x28ULL + static_cast<uint64_t>(idx - 4U) * 8ULL, &v, 8U);
                }}
                return v;
            }}
        }}
    }}
    switch (idx) {{
        case 0: return r->rdi;
        case 1: return r->rsi;
        case 2: return r->rdx;
        case 3: return r->rcx;
        case 4: return r->r8;
        case 5: return r->r9;
        default: {{
            uint64_t v = 0ULL;
            if (g_api) {{
                g_api->read_mem(r->rsp + 8ULL + static_cast<uint64_t>(idx - 6U) * 8ULL, &v, 8U);
            }}
            return v;
        }}
    }}
}}

void write_arg(nexus_regs_t *r, uint8_t idx, uint64_t v) {{
    if (use_win64_abi()) {{
        switch (idx) {{
            case 0: r->rcx = v; return;
            case 1: r->rdx = v; return;
            case 2: r->r8  = v; return;
            case 3: r->r9  = v; return;
            default: {{
                if (g_api) {{
                    g_api->write_mem(r->rsp + 0x28ULL + static_cast<uint64_t>(idx - 4U) * 8ULL, &v, 8U);
                }}
                return;
            }}
        }}
    }}
    switch (idx) {{
        case 0: r->rdi = v; return;
        case 1: r->rsi = v; return;
        case 2: r->rdx = v; return;
        case 3: r->rcx = v; return;
        case 4: r->r8  = v; return;
        case 5: r->r9  = v; return;
        default: {{
            if (g_api) {{
                g_api->write_mem(r->rsp + 8ULL + static_cast<uint64_t>(idx - 6U) * 8ULL, &v, 8U);
            }}
            return;
        }}
    }}
}}

void clear_plugin_hw_bps() {{
    if (!g_api) return;
    for (size_t i = 0U; i < kHookCount; ++i) {{
        if (g_hooks[i].dr_slot >= 0) {{
            g_api->clear_hw_bp(g_hooks[i].dr_slot);
            g_hooks[i].dr_slot = -1;
        }}
        if (g_hooks[i].ret_slot >= 0) {{
            g_api->clear_hw_bp(g_hooks[i].ret_slot);
            g_hooks[i].ret_slot = -1;
        }}
        g_hooks[i].awaiting_leave = false;
    }}
}}

void arm_all_hooks() {{
    if (!g_api || !g_api->has_target()) return;
    clear_plugin_hw_bps();

    bool any_leave = false;
    for (size_t i = 0U; i < kHookCount; ++i) {{
        if (g_hooks[i].leave_cnt > 0U) any_leave = true;
    }}
    const int max_entry_dr = any_leave ? 3 : 4;
    int next_dr = 0;

    for (size_t i = 0U; i < kHookCount; ++i) {{
        HookSpec &h = g_hooks[i];
        uint64_t va = 0ULL;
        if (h.sym && h.sym[0] != '\\0' && g_api->find_symbol(h.sym, &va) && va != 0ULL) {{
            va += h.add_offset;
        }} else {{
            va = h.fallback_va;
        }}
        h.entry_va       = va;
        h.awaiting_leave = false;
        h.ret_slot       = -1;
        h.base_crc32     = calc_prologue_crc32(va);
        if (va != 0ULL && next_dr < max_entry_dr && g_api->set_hw_bp(next_dr, va, 0, 0)) {{
            h.dr_slot = static_cast<int8_t>(next_dr++);
        }} else {{
            h.dr_slot = -1;
        }}
    }}
}}

void execute_action(const HookSpec &h,
                    const HookAction &a,
                    nexus_regs_t *regs,
                    bool is_leave,
                    bool *out_bypassed) {{
    const uint32_t cur_crc = calc_prologue_crc32(h.entry_va);
    const char *crc_tag    = (cur_crc == h.base_crc32) ? "INTACT" : "MODIFIED";
    const char *phase      = is_leave ? "onLeave" : "onEnter";

    switch (a.kind) {{
        case ACT_LOG_MSG: {{
            if (a.idx == 0xFEU) {{
                g_api->printf_color(COL_GREEN, "\\x1b[92m",
                    "[FRIDA-R0 %s %s] %s0x%llx | .text CRC32=0x%08x [%s]\\n",
                    phase, h.sym, a.msg,
                    static_cast<unsigned long long>(regs->rax),
                    static_cast<unsigned>(cur_crc), crc_tag);
            }} else if (a.idx < 16U) {{
                g_api->printf_color(COL_CYAN, "\\x1b[96m",
                    "[FRIDA-R0 %s %s] %s0x%llx | .text CRC32=0x%08x [%s]\\n",
                    phase, h.sym, a.msg,
                    static_cast<unsigned long long>(read_arg(regs, a.idx)),
                    static_cast<unsigned>(cur_crc), crc_tag);
            }} else if ((a.idx & 0x80U) != 0U) {{
                g_api->printf_color(COL_CYAN, "\\x1b[96m",
                    "[FRIDA-R0 %s %s] %s0x%llx | .text CRC32=0x%08x [%s]\\n",
                    phase, h.sym, a.msg,
                    static_cast<unsigned long long>(read_gpr(regs, static_cast<uint8_t>(a.idx & 0x7FU))),
                    static_cast<unsigned>(cur_crc), crc_tag);
            }} else {{
                g_api->printf_color(COL_CYAN, "\\x1b[96m",
                    "[FRIDA-R0 %s %s] %s | .text CRC32=0x%08x [%s]\\n",
                    phase, h.sym, a.msg,
                    static_cast<unsigned>(cur_crc), crc_tag);
            }}
            break;
        }}
        case ACT_LOG_ARG: {{
            g_api->printf_color(COL_CYAN, "\\x1b[96m",
                "[FRIDA-R0 %s %s] args[%u] = 0x%llx | .text CRC32=0x%08x [%s]\\n",
                phase, h.sym, static_cast<unsigned>(a.idx),
                static_cast<unsigned long long>(read_arg(regs, a.idx)),
                static_cast<unsigned>(cur_crc), crc_tag);
            break;
        }}
        case ACT_SET_ARG: {{
            const uint64_t prev = read_arg(regs, a.idx);
            write_arg(regs, a.idx, a.imm);
            g_api->printf_color(COL_MAGENTA, "\\x1b[95m",
                "[FRIDA-R0 %s %s] args[%u]: 0x%llx -> 0x%llx | .text CRC32=0x%08x [%s]\\n",
                phase, h.sym, static_cast<unsigned>(a.idx),
                static_cast<unsigned long long>(prev),
                static_cast<unsigned long long>(a.imm),
                static_cast<unsigned>(cur_crc), crc_tag);
            break;
        }}
        case ACT_LOG_RET: {{
            g_api->printf_color(COL_GREEN, "\\x1b[92m",
                "[FRIDA-R0 %s %s] retval (RAX) = 0x%llx | .text CRC32=0x%08x [%s]\\n",
                phase, h.sym,
                static_cast<unsigned long long>(regs->rax),
                static_cast<unsigned>(cur_crc), crc_tag);
            break;
        }}
        case ACT_SET_RET: {{
            const uint64_t prev = regs->rax;
            regs->rax = a.imm;
            g_api->printf_color(COL_MAGENTA, "\\x1b[95m",
                "[FRIDA-R0 %s %s] retval.replace: 0x%llx -> 0x%llx | .text CRC32=0x%08x [%s]\\n",
                phase, h.sym,
                static_cast<unsigned long long>(prev),
                static_cast<unsigned long long>(a.imm),
                static_cast<unsigned>(cur_crc), crc_tag);
            break;
        }}
        case ACT_SET_REG: {{
            write_gpr(regs, a.idx, a.imm);
            break;
        }}
        case ACT_HEXDUMP: {{
            const uint64_t pva = read_arg(regs, a.idx);
            size_t dlen = (a.dump_len > 0U) ? static_cast<size_t>(a.dump_len) : 32U;
            if (dlen > sizeof(g_dump_scratch)) dlen = sizeof(g_dump_scratch);
            if (g_api->read_mem(pva, g_dump_scratch, dlen)) {{
                g_api->printf_color(COL_DIM, "\\x1b[90m",
                    "  [FRIDA-R0 hexdump %s] args[%u] @ 0x%08llx (%u B): %02x %02x %02x %02x %02x %02x %02x %02x\\n",
                    h.sym, static_cast<unsigned>(a.idx),
                    static_cast<unsigned long long>(pva),
                    static_cast<unsigned>(dlen),
                    g_dump_scratch[0], g_dump_scratch[1], g_dump_scratch[2], g_dump_scratch[3],
                    g_dump_scratch[4], g_dump_scratch[5], g_dump_scratch[6], g_dump_scratch[7]);
            }}
            break;
        }}
        case ACT_BYPASS: {{
            uint64_t ret_addr = 0ULL;
            if (g_api->read_mem(regs->rsp, &ret_addr, 8U) && ret_addr != 0ULL) {{
                regs->rsp += 8ULL;
                regs->rax  = a.imm;
                regs->rip  = ret_addr;
                if (out_bypassed) *out_bypassed = true;
                g_api->printf_color(COL_MAGENTA, "\\x1b[95m",
                    "[FRIDA-R0 %s %s] BYPASS -> ret=0x%08llx RAX=0x%llx | .text CRC32=0x%08x [%s]\\n",
                    phase, h.sym,
                    static_cast<unsigned long long>(ret_addr),
                    static_cast<unsigned long long>(a.imm),
                    static_cast<unsigned>(cur_crc), crc_tag);
            }}
            break;
        }}
        default:
            break;
    }}
}}

extern "C" int on_trap_hook(int event_type, nexus_regs_t *regs, uint64_t fault_or_dr6) {{
    (void)fault_or_dr6;
    if (!g_api || !regs) return NEXUS_TRAP_PASS;
    if (event_type != NEXUS_EVENT_HW_BREAKPOINT &&
        event_type != NEXUS_EVENT_SINGLE_STEP) {{
        return NEXUS_TRAP_PASS;
    }}

    // 1. Check return-address hardware traps (`onLeave`)
    for (size_t i = 0U; i < kHookCount; ++i) {{
        HookSpec &h = g_hooks[i];
        if (h.awaiting_leave && regs->rip == h.ret_va) {{
            h.leave_hits++;
            for (uint8_t a = 0U; a < h.leave_cnt; ++a) {{
                execute_action(h, h.leave_acts[a], regs, true, nullptr);
            }}
            if (h.ret_slot >= 0) {{
                g_api->clear_hw_bp(h.ret_slot);
                h.ret_slot = -1;
            }}
            h.awaiting_leave = false;
            h.ret_va         = 0ULL;
            regs->rflags    |= FLAG_RF;
            return NEXUS_TRAP_HANDLED_CONTINUE;
        }}
    }}

    // 2. Check function-entry hardware traps (`onEnter`)
    for (size_t i = 0U; i < kHookCount; ++i) {{
        HookSpec &h = g_hooks[i];
        if (h.entry_va != 0ULL && regs->rip == h.entry_va) {{
            h.enter_hits++;
            bool bypassed = false;
            for (uint8_t a = 0U; a < h.enter_cnt; ++a) {{
                execute_action(h, h.enter_acts[a], regs, false, &bypassed);
                if (bypassed) break;
            }}
            if (h.leave_cnt > 0U && !bypassed) {{
                uint64_t ret_va = 0ULL;
                if (g_api->read_mem(regs->rsp, &ret_va, 8U) &&
                    ret_va >= 0x04000000ULL && ret_va < 0x0C000000ULL) {{
                    h.ret_va         = ret_va;
                    h.awaiting_leave = true;
                    if (g_api->set_hw_bp(3, ret_va, 0, 0)) {{
                        h.ret_slot = 3;
                    }}
                }}
            }}
            regs->rflags |= FLAG_RF;
            return NEXUS_TRAP_HANDLED_CONTINUE;
        }}
    }}

    return NEXUS_TRAP_PASS;
}}

extern "C" void on_target_analyze(uint64_t base_vaddr, size_t image_size) {{
    (void)base_vaddr;
    (void)image_size;
    arm_all_hooks();
}}

extern "C" int cmd_plugin_status(int argc, char **argv) {{
    (void)argc;
    (void)argv;
    arm_all_hooks();
    g_api->printf_color(COL_CYAN, "\\x1b[96m",
        "=== [ {pname} // Zero-Footprint DR0-DR3 Frida `.rpl` Hook (%s) ] ===\\n",
        use_win64_abi() ? "Win64 PE32+ ABI" : "SysV AMD64 ABI");
    for (size_t i = 0U; i < kHookCount; ++i) {{
        const HookSpec &h  = g_hooks[i];
        const uint32_t crc = calc_prologue_crc32(h.entry_va);
        g_api->printf_color(COL_GREEN, "\\x1b[92m",
            "  #%u %-22s @ 0x%08llx [DR=%d] enter=%u leave=%u .text CRC32=0x%08x [%s]\\n",
            static_cast<unsigned>(h.id),
            h.sym,
            static_cast<unsigned long long>(h.entry_va),
            static_cast<int>(h.dr_slot),
            static_cast<unsigned>(h.enter_hits),
            static_cast<unsigned>(h.leave_hits),
            static_cast<unsigned>(crc),
            (crc == h.base_crc32) ? "INTACT" : "DIFF");
    }}
    return 0;
}}

extern "C" int plugin_on_load(int plugin_id, const nexus_api_t *api) {{
    if (!api || api->abi_version != NEXUS_PLUGIN_ABI_VERSION) return -1;
    g_api = api;
    g_api->register_trap_hook(plugin_id, "{pname}_trap", &on_trap_hook);
    g_api->register_analyzer(plugin_id, "{pname}_analyze", &on_target_analyze);
    g_api->register_cmd(plugin_id,
                        "{pname}",
                        "{pname}",
                        "Show zero-footprint Frida DR0-DR3 hardware hook telemetry",
                        &cmd_plugin_status);
    arm_all_hooks();
    return 0;
}}

extern "C" void plugin_on_unload(int plugin_id) {{
    (void)plugin_id;
    clear_plugin_hw_bps();
    g_api = nullptr;
}}

}} // namespace

NEXUS_DECLARE_PLUGIN(
    "{pname}",
    "9.0.0",
    "NEXUS Ring-0 nxfrida2rpl",
    "Zero-Footprint Frida GumJS Hardware DR0-DR3 Hook Plugin",
    &plugin_on_load,
    &plugin_on_unload
);
"""


# ============================================================================
# g++ Ring-0 ELF64 `.rpl` Compiler & Self-Test Suite
# ============================================================================

def resolve_sdk_include_flags(explicit_sdk: Optional[str] = None) -> List[str]:
    if explicit_sdk:
        return [f"-I{explicit_sdk}"]
    cwd_sdk = Path("sdk")
    repo_sdk = Path(__file__).resolve().parents[2] / "sdk"
    flags: List[str] = []
    if (cwd_sdk / "nexus_plugin.h").is_file():
        flags.append("-Isdk")
    elif (repo_sdk / "nexus_plugin.h").is_file():
        flags.append(f"-I{repo_sdk}")
    else:
        flags.append("-Isdk")
    return flags


def compile_cpp_to_rpl(
    cpp_path: Path,
    out_rpl: Path,
    cxx: str = "g++",
    sdk_dir: Optional[str] = None,
    werror: bool = False,
) -> None:
    out_rpl.parent.mkdir(parents=True, exist_ok=True)
    cmd = [
        cxx,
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
        *resolve_sdk_include_flags(sdk_dir),
    ]
    if werror:
        cmd.extend(["-Werror", "-Wframe-larger-than=384"])
    cmd.extend(["-c", str(cpp_path), "-o", str(out_rpl)])

    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.stdout:
        sys.stdout.write(res.stdout)
    if res.stderr:
        sys.stderr.write(res.stderr)
    if res.returncode != 0:
        raise RuntimeError(f"g++ failed (exit={res.returncode}): {' '.join(cmd)}")


def verify_rpl_elf64(rpl_path: Path) -> str:
    """Verify ELF64 ET_REL header, `.nexus_plugin` section via `readelf -S`, and 0 SSE ops."""
    raw = rpl_path.read_bytes()
    if len(raw) < 64 or raw[:4] != ELF_MAGIC:
        raise RuntimeError(f"{rpl_path}: invalid ELF magic")
    ei_class, ei_data = raw[4], raw[5]
    e_type, e_machine = struct.unpack_from("<HH", raw, 16)
    if ei_class != 2 or ei_data != 1 or e_type != 1 or e_machine != 62:
        raise RuntimeError(
            f"{rpl_path}: expected ELF64 LSB ET_REL(1) EM_X86_64(62), "
            f"got class={ei_class} data={ei_data} type={e_type} machine={e_machine}"
        )

    # Verify NEXUS_PLUGIN_MAGIC ("NEXP" = 0x5058454E LE) inside compiled object
    if b"NEXP" not in raw:
        raise RuntimeError(f"{rpl_path}: missing NEXUS_PLUGIN_MAGIC ('NEXP') descriptor")

    # Verify `.nexus_plugin` section via `readelf -S`
    re_res = subprocess.run(
        ["readelf", "-W", "-S", str(rpl_path)],
        capture_output=True,
        text=True,
        check=True,
    )
    if ".nexus_plugin" not in re_res.stdout:
        raise RuntimeError(f"{rpl_path}: missing `.nexus_plugin` section in readelf -S output")

    # Verify 0 SSE/MMX vector register references via `objdump -d`
    od_res = subprocess.run(
        ["objdump", "-d", str(rpl_path)],
        capture_output=True,
        text=True,
        check=True,
    )
    bad_vec = re.search(r"%(?:xmm|ymm|zmm|mm[0-7])\b", od_res.stdout)
    if bad_vec:
        raise RuntimeError(f"{rpl_path}: forbidden FPU/SSE register '{bad_vec.group(0)}' emitted!")

    for line in re_res.stdout.splitlines():
        if ".nexus_plugin" in line:
            return line.strip()
    return ".nexus_plugin verified"


def run_self_test(cxx: str = "g++", sdk_dir: Optional[str] = None) -> int:
    selftest_js = """
    // NEXUS-RE v9.0 Zero-Footprint Frida GumJS Self-Test Script
    Interceptor.attach(Module.findExportByName(null, "check_auth_pin"), {
      onEnter(args) {
        console.log("[Frida-R0] check_auth_pin arg0=" + args[0]);
        hexdump(args[0], 32);
        args[0] = ptr("0x1337c0de");
      },
      onLeave(retval) {
        console.log("[Frida-R0] check_auth_pin ret=" + retval);
        retval.replace(1);
      }
    });
    """
    cpp_tmp = Path("/tmp/nxfrida_selftest.cpp")
    rpl_tmp = Path("/tmp/nxfrida_selftest.rpl")
    win_cpp_tmp = Path("/tmp/nxfrida_selftest_win64.cpp")
    win_rpl_tmp = Path("/tmp/nxfrida_selftest_win64.rpl")

    try:
        hooks = parse_frida_script(selftest_js)
        assert len(hooks) == 1, f"Expected 1 hook, got {len(hooks)}"
        hk = hooks[0]
        assert hk.target_sym == "check_auth_pin"
        assert len(hk.enter_actions) == 3
        assert hk.enter_actions[2].kind == FRIDA_ACT_SET_ARG
        assert hk.enter_actions[2].imm_val == 0x1337C0DE
        assert len(hk.leave_actions) == 2
        assert hk.leave_actions[1].kind == FRIDA_ACT_SET_RETVAL
        assert hk.leave_actions[1].imm_val == 1

        # 1. Auto-ABI C++20 emission & strict (-Werror -Wframe-larger-than=384) `.rpl` build
        cpp_code = emit_rpl_cpp_source(hooks, plugin_name="nxfrida_selftest", abi_mode="auto")
        cpp_tmp.write_text(cpp_code, encoding="utf-8")
        compile_cpp_to_rpl(cpp_tmp, rpl_tmp, cxx=cxx, sdk_dir=sdk_dir, werror=True)
        sec_line = verify_rpl_elf64(rpl_tmp)

        # 2. Explicit `--win64` PE32+ ABI build verification
        win_code = emit_rpl_cpp_source(hooks, plugin_name="nxfrida_win64", abi_mode="win64")
        win_cpp_tmp.write_text(win_code, encoding="utf-8")
        compile_cpp_to_rpl(win_cpp_tmp, win_rpl_tmp, cxx=cxx, sdk_dir=sdk_dir, werror=True)
        verify_rpl_elf64(win_rpl_tmp)

        rpl_sz = rpl_tmp.stat().st_size
        print(
            f"[+] nxfrida2rpl SELF-TEST PASSED: compiled '{hk.target_sym}' "
            f"(onEnter={len(hk.enter_actions)}, onLeave={len(hk.leave_actions)}) -> "
            f"ELF64 ET_REL ({rpl_sz} B, 0 warnings, 0 SSE ops)"
        )
        print(f"    readelf -S: {sec_line}")
        return 0
    except Exception as exc:
        print(f"[-] nxfrida2rpl SELF-TEST FAILED: {exc}", file=sys.stderr)
        return 1
    finally:
        for p_str in glob.glob("/tmp/nxfrida_selftest*"):
            try:
                os.remove(p_str)
            except OSError:
                pass


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Compile Frida GumJS Interceptor.attach() scripts into Ring-0 NEXUS-RE .rpl plugins."
    )
    parser.add_argument(
        "script",
        nargs="?",
        default=None,
        help="Path to input Frida .js script (use '-' for stdin)",
    )
    parser.add_argument(
        "-e",
        "--eval",
        default=None,
        help="Inline Frida GumJS script string to compile",
    )
    parser.add_argument(
        "-o",
        "--output",
        default=None,
        help="Output compiled ELF64 ET_REL Ring-0 plugin (.rpl) path",
    )
    parser.add_argument(
        "--emit-cpp",
        default=None,
        help="Emit freestanding C++20 Ring-0 plugin source (.cpp) to this path",
    )
    parser.add_argument(
        "--name",
        default=None,
        help="Plugin identifier embedded in .nexus_plugin descriptor (default: output/script stem)",
    )
    parser.add_argument(
        "--win64",
        action="store_true",
        help="Force Microsoft x64 (PE32+) calling convention (RCX, RDX, R8, R9) for args[0..3]",
    )
    parser.add_argument(
        "--sysv",
        action="store_true",
        help="Force System V AMD64 (ELF64) calling convention (RDI, RSI, RDX, RCX, R8, R9)",
    )
    parser.add_argument(
        "--cxx",
        default=os.environ.get("CXX", "g++"),
        help="C++20 compiler binary (default: g++)",
    )
    parser.add_argument(
        "--sdk",
        default=None,
        help="Path to NEXUS-RE sdk/ directory containing nexus_plugin.h",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Compile a realistic Interceptor.attach script to /tmp/nxfrida_selftest.rpl, verify ELF64 .nexus_plugin, and clean up",
    )

    args = parser.parse_args()

    if args.self_test:
        return run_self_test(cxx=args.cxx, sdk_dir=args.sdk)

    if args.eval is not None:
        js_source = args.eval
        default_stem = "frida_eval_hook"
    elif args.script is not None:
        if args.script == "-":
            js_source = sys.stdin.read()
            default_stem = "frida_stdin_hook"
        else:
            src_path = Path(args.script)
            if not src_path.is_file():
                print(f"[-] Input Frida script not found: {src_path}", file=sys.stderr)
                return 1
            js_source = src_path.read_text(encoding="utf-8")
            default_stem = src_path.stem
    else:
        parser.print_help(sys.stderr)
        return 1

    if args.win64 and args.sysv:
        print("[-] Cannot specify both --win64 and --sysv", file=sys.stderr)
        return 1
    abi_mode = "win64" if args.win64 else ("sysv" if args.sysv else "auto")

    out_rpl = Path(args.output) if args.output else None
    out_cpp = Path(args.emit_cpp) if args.emit_cpp else None
    if out_rpl is None and out_cpp is None:
        out_rpl = Path(f"{default_stem}.rpl")

    if args.name:
        plug_name = args.name
    elif out_rpl is not None:
        plug_name = out_rpl.stem
    elif out_cpp is not None:
        plug_name = out_cpp.stem
    else:
        plug_name = default_stem

    try:
        hooks = parse_frida_script(js_source)
        cpp_source = emit_rpl_cpp_source(hooks, plugin_name=plug_name, abi_mode=abi_mode)
    except Exception as exc:
        print(f"[-] Frida DSL parse error: {exc}", file=sys.stderr)
        return 1

    if out_cpp is not None:
        out_cpp.parent.mkdir(parents=True, exist_ok=True)
        out_cpp.write_text(cpp_source, encoding="utf-8")
        print(f"[+] Emitted freestanding C++20 Ring-0 plugin source: {out_cpp} ({len(hooks)} hook(s))")

    if out_rpl is not None:
        temp_cpp_path: Optional[Path] = None
        try:
            if out_cpp is not None:
                compile_src = out_cpp
            else:
                fd, tmp_name = tempfile.mkstemp(prefix="nxfrida_", suffix=".cpp", dir="/tmp")
                os.close(fd)
                temp_cpp_path = Path(tmp_name)
                temp_cpp_path.write_text(cpp_source, encoding="utf-8")
                compile_src = temp_cpp_path

            compile_cpp_to_rpl(compile_src, out_rpl, cxx=args.cxx, sdk_dir=args.sdk)
            sec_info = verify_rpl_elf64(out_rpl)
            print(
                f"[+] Compiled zero-footprint Ring-0 plugin: {out_rpl} "
                f"({out_rpl.stat().st_size} B, hooks={len(hooks)}, ABI={abi_mode.upper()})"
            )
            print(f"    ELF64 ET_REL verified: {sec_info}")
        except Exception as exc:
            print(f"[-] Ring-0 .rpl compilation failed: {exc}", file=sys.stderr)
            return 1
        finally:
            if temp_cpp_path is not None and temp_cpp_path.exists():
                try:
                    temp_cpp_path.unlink()
                except OSError:
                    pass

    return 0


if __name__ == "__main__":
    sys.exit(main())
