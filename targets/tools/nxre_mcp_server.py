#!/usr/bin/env python3
"""
NEXUS-RE OS v11.0 // Standard stdio MCP Server & Function-Calling Dispatcher
============================================================================
Zero-dependency Model Context Protocol (MCP) JSON-RPC 2.0 server over stdio.
Allows AI coding agents (Claude Code, Cursor, Cline, Windsurf, Gemini CLI) and
OpenAI/Anthropic/Ollama Python tool-calling loops to drive NEXUS-RE OS safely
inside an isolated QEMU Ring-0/Ring-3 microkernel sandbox.

Quick Registration:
  claude mcp add nxre -- python3 /path/to/nexus-re-os/targets/tools/nxre_mcp_server.py

Standalone Verification:
  python3 targets/tools/nxre_mcp_server.py --self-test
  python3 targets/tools/nxre_mcp_server.py --openai-schema
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

REPO_ROOT = Path(__file__).resolve().parents[2]
NXRE_BIN = REPO_ROOT / "nxre"
ISO_PATH = REPO_ROOT / "build" / "nexus-re.iso"

MCP_TOOLS: List[Dict[str, Any]] = [
    {
        "name": "nxre_inspect",
        "description": (
            "Stream a local ELF64 (.so/.elf), Win64 PE32+ (.dll/.exe), ARM64, or RISC-V64 "
            "binary into NEXUS-RE OS without repacking the ISO. Returns JSON with format, "
            "ISA, section table health (detects wiped e_shnum=0), exports, and functions."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary_path": {
                    "type": "string",
                    "description": "Path to the target binary on the host filesystem.",
                }
            },
            "required": ["binary_path"],
        },
    },
    {
        "name": "nxre_slice_c99",
        "description": (
            "Extract a target binary function (including loops, .rodata S-Box lookup tables, "
            "Linux fs:[0x28] TLS stack canary, and 128-bit SSE2 XMM instructions) into standalone "
            "gcc-compilable C99 source code, compile a native .so, and run N randomized hardware "
            "test vectors against the original binary to prove 0 mismatches (prevents LLM translation bugs)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary_path": {
                    "type": "string",
                    "description": "Path to the local .so / .dll / .elf file.",
                },
                "function": {
                    "type": "string",
                    "description": "Target function symbol name or hex entry address (e.g. 'wild_seal_simd' or '0x040012c0').",
                },
                "out_dir": {
                    "type": "string",
                    "description": "Optional host directory for generated .c, compiled .so, and verification harness.",
                },
                "verify_vectors": {
                    "type": "integer",
                    "description": "Number of randomized input vectors for differential verification (default: 1000).",
                },
            },
            "required": ["binary_path", "function"],
        },
    },
    {
        "name": "nxre_solve_input",
        "description": (
            "Solve for the input parameter that produces a desired return value (--ret), "
            "automatically unpacking wiped-section .so files if needed, OR detect and invert "
            "Android ARM64 JNI hidden guard parameters to bypass fake-signature decoy branches (--arg). "
            "Also exports a Z3-compatible QF_BV .smt2 script."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary_path": {
                    "type": "string",
                    "description": "Path to the local binary (.so / .dll / .elf).",
                },
                "function": {
                    "type": "string",
                    "description": "Function or JNI method name (e.g. 'compute_vault_token' or 'signWithGuard').",
                },
                "target_ret": {
                    "type": "string",
                    "description": "Desired return value in hex/decimal (e.g. '0x1df8cfc551541af9') for x86_64/Win64 solving.",
                },
                "jni_arg": {
                    "type": "string",
                    "description": "Business string payload (e.g. 'pay=999') for ARM64 JNI decoy-branch solving.",
                },
                "out_dir": {
                    "type": "string",
                    "description": "Optional host output directory for exported .smt2 constraint files.",
                },
            },
            "required": ["binary_path", "function"],
        },
    },
    {
        "name": "nxre_stealth_hook",
        "description": (
            "Attach up to 64 simultaneous Ring-0 page-table hooks (pghook) with 0 bytes modified in .text "
            "(bypasses CRC32 code self-checks and process injection scans). Supports ':ret=<val>' to override return values."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary_path": {
                    "type": "string",
                    "description": "Path to the local binary.",
                },
                "hooks": {
                    "type": "string",
                    "description": "Comma-separated function list, e.g. 'fn_a,fn_b,check_pin:ret=1'.",
                },
                "run_arg": {
                    "type": "string",
                    "description": "Optional runtime argument passed to target execution.",
                },
            },
            "required": ["binary_path", "hooks"],
        },
    },
    {
        "name": "nxre_kernel_cmd",
        "description": (
            "Run arbitrary semicolon-separated NEXUS-RE OS kernel shell commands on a local binary "
            "(e.g. 'unwind; rtti; pdc main', 'vclock on; vclock step 16; smc arm; run; smc waves', "
            "'deflat; mba; fuzz 400 AAAA', or 'audit; sarif')."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary_path": {
                    "type": "string",
                    "description": "Path to the local binary.",
                },
                "commands": {
                    "type": "string",
                    "description": "Semicolon-separated kernel commands to execute after loading the binary.",
                },
            },
            "required": ["binary_path", "commands"],
        },
    },
    {
        "name": "nxre_hotload_rpl",
        "description": (
            "Compile AI-authored C++20 plugin source (#include <nexus_plugin.h>) into a freestanding "
            "ELF64 ET_REL .rpl kernel module, hot-inject it over COM2 into a running NEXUS-RE OS instance "
            "without rebooting, and run the newly registered command on a target sample."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_sample": {
                    "type": "string",
                    "description": "Guest sample path (e.g. 'samples/corrupted_packed_demo.so') or host file path.",
                },
                "plugin_name": {
                    "type": "string",
                    "description": "Short identifier for the plugin (e.g. 'ai_const_scanner').",
                },
                "cpp_source": {
                    "type": "string",
                    "description": "Complete C++20 plugin source code including <nexus_plugin.h> and NEXUS_DECLARE_PLUGIN.",
                },
                "invoke_cmd": {
                    "type": "string",
                    "description": "Shell command registered by the plugin to execute after hot-loading.",
                },
            },
            "required": ["target_sample", "plugin_name", "cpp_source", "invoke_cmd"],
        },
    },
]


def to_openai_tools() -> List[Dict[str, Any]]:
    return [
        {
            "type": "function",
            "function": {
                "name": t["name"],
                "description": t["description"],
                "parameters": t["inputSchema"],
            },
        }
        for t in MCP_TOOLS
    ]


def _resolve_path(p: str) -> str:
    cand = Path(p)
    if cand.exists():
        return str(cand.resolve())
    rel = REPO_ROOT / p
    if rel.exists():
        return str(rel.resolve())
    initrd_rel = REPO_ROOT / "build" / "initrd_root" / p
    if initrd_rel.exists():
        return str(initrd_rel.resolve())
    return p


def _run_nxre(args: List[str], timeout: float = 90.0) -> str:
    cmd = ["python3", str(REPO_ROOT / "targets" / "tools" / "nxre.py"), *args]
    res = subprocess.run(
        cmd,
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    combined = (res.stdout or "") + (("\n" + res.stderr) if res.stderr else "")
    if res.returncode != 0:
        raise RuntimeError(f"nxre exited with code {res.returncode}:\n{combined.strip()}")
    return combined.strip()


def dispatch_tool(name: str, arguments: Dict[str, Any]) -> str:
    if name == "nxre_inspect":
        bpath = _resolve_path(arguments["binary_path"])
        return _run_nxre(["inspect", bpath, "--json"])

    if name == "nxre_slice_c99":
        bpath = _resolve_path(arguments["binary_path"])
        func = arguments["function"]
        out_dir = arguments.get("out_dir") or str(REPO_ROOT / "build" / "nxre_mcp_out")
        vecs = int(arguments.get("verify_vectors", 1000))
        report = _run_nxre(["slice", bpath, func, "-o", out_dir, "--verify", str(vecs)], timeout=120.0)
        c_files = sorted(Path(out_dir).glob("*.c"))
        if c_files:
            c_preview = c_files[0].read_text(encoding="utf-8", errors="replace")[:2400]
            return f"{report}\n\n--- Generated C99 Preview ({c_files[0]}) ---\n{c_preview}"
        return report

    if name == "nxre_solve_input":
        bpath = _resolve_path(arguments["binary_path"])
        func = arguments["function"]
        out_dir = arguments.get("out_dir") or str(REPO_ROOT / "build" / "nxre_mcp_smt")
        cli = ["solve", bpath, func, "-o", out_dir]
        if arguments.get("target_ret"):
            cli.extend(["--ret", str(arguments["target_ret"])])
        if arguments.get("jni_arg"):
            cli.extend(["--arg", str(arguments["jni_arg"])])
        return _run_nxre(cli, timeout=120.0)

    if name == "nxre_stealth_hook":
        bpath = _resolve_path(arguments["binary_path"])
        hooks = arguments["hooks"]
        cli = ["hook", bpath, hooks]
        if arguments.get("run_arg"):
            cli.extend(["--arg", str(arguments["run_arg"])])
        return _run_nxre(cli, timeout=90.0)

    if name == "nxre_kernel_cmd":
        bpath = _resolve_path(arguments["binary_path"])
        cmds = arguments["commands"]
        return _run_nxre(["cmd", bpath, cmds], timeout=120.0)

    if name == "nxre_hotload_rpl":
        sys.path.insert(0, str(REPO_ROOT / "targets" / "tools"))
        import ai_re_agent  # local import for live COM2 ReOsAiBridge

        plugin_name = arguments["plugin_name"]
        cpp_source = arguments["cpp_source"]
        invoke_cmd = arguments["invoke_cmd"]
        target_sample = arguments["target_sample"]

        with tempfile.TemporaryDirectory(prefix="nxre_mcp_rpl_") as tmpd:
            tmp_path = Path(tmpd)
            bridge = ai_re_agent.ReOsAiBridge(
                iso_path=ISO_PATH,
                disk_path=tmp_path / "persist.img",
                com2_sock=tmp_path / "com2.sock",
            )
            try:
                bridge.boot()
                guest_target = target_sample
                if not guest_target.startswith("samples/"):
                    cand = Path(guest_target)
                    maybe_sample = REPO_ROOT / "build" / "initrd_root" / "samples" / cand.name
                    if maybe_sample.exists():
                        guest_target = f"samples/{cand.name}"
                load_out = bridge.exec_cmd(f"open {guest_target}")
                hot_out = bridge.hotload_synthesized_plugin(plugin_name, cpp_source)
                run_out = bridge.exec_cmd(invoke_cmd)
                return f"{load_out}\n{hot_out}\n{run_out}"
            finally:
                bridge.shutdown()

    raise KeyError(f"Unknown tool: {name}")


def handle_rpc_request(req: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    method = req.get("method", "")
    req_id = req.get("id")
    params = req.get("params") or {}

    if method.startswith("notifications/"):
        return None

    if method == "initialize":
        client_proto = params.get("protocolVersion", "2024-11-05")
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": client_proto,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "nexus-re-os-mcp", "version": "11.0.0"},
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": MCP_TOOLS}}

    if method == "tools/call":
        tname = params.get("name", "")
        targs = params.get("arguments") or {}
        try:
            text_out = dispatch_tool(tname, targs)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": text_out}],
                    "isError": False,
                },
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": f"[nxre-mcp error] {exc}"}],
                    "isError": True,
                },
            }

    if req_id is not None:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }
    return None


def serve_stdio() -> None:
    stdin_buf = sys.stdin.buffer
    stdout_buf = sys.stdout.buffer

    while True:
        first_line = stdin_buf.readline()
        if not first_line:
            break
        stripped = first_line.strip()
        if not stripped:
            continue

        use_content_length = False
        if stripped.lower().startswith(b"content-length:"):
            use_content_length = True
            length = int(stripped.split(b":", 1)[1].strip())
            while True:
                hdr = stdin_buf.readline()
                if not hdr or hdr in (b"\r\n", b"\n"):
                    break
            body = stdin_buf.read(length)
            msg = json.loads(body.decode("utf-8"))
        else:
            msg = json.loads(stripped.decode("utf-8"))

        resp = handle_rpc_request(msg)
        if resp is not None:
            payload = json.dumps(resp, ensure_ascii=False).encode("utf-8")
            if use_content_length:
                stdout_buf.write(f"Content-Length: {len(payload)}\r\n\r\n".encode("ascii") + payload)
            else:
                stdout_buf.write(payload + b"\n")
            stdout_buf.flush()


def run_self_test() -> None:
    sample = REPO_ROOT / "build" / "initrd_root" / "samples" / "wild_simd_tls_cipher.so"
    init_resp = handle_rpc_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    list_resp = handle_rpc_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert init_resp and init_resp["result"]["serverInfo"]["name"] == "nexus-re-os-mcp"
    assert list_resp and len(list_resp["result"]["tools"]) == 6
    print(f"[MCP SELF-TEST] Registered {len(list_resp['result']['tools'])} MCP tools OK.")
    if sample.exists() and ISO_PATH.exists():
        call_resp = handle_rpc_request(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "nxre_inspect", "arguments": {"binary_path": str(sample)}},
            }
        )
        assert call_resp and not call_resp["result"]["isError"], f"Tool call failed: {call_resp}"
        parsed = json.loads(call_resp["result"]["content"][0]["text"])
        det_arch = parsed.get("detected", {}).get("arch")
        assert det_arch == "x86_64", f"Unexpected inspect JSON: {parsed}"
        print(f"[MCP SELF-TEST] Live QEMU nxre_inspect({sample.name}) -> arch={det_arch}, size={parsed.get('size_bytes')}B, stream_ms={parsed.get('stream_ms')}ms OK.")
    else:
        print("[MCP SELF-TEST] Skipped live QEMU call (build/nexus-re.iso not built yet).")


def main() -> None:
    ap = argparse.ArgumentParser(description="NEXUS-RE OS stdio MCP Server")
    ap.add_argument("--openai-schema", action="store_true", help="Print OpenAI/DeepSeek/Ollama Function-Calling JSON schema and exit")
    ap.add_argument("--self-test", action="store_true", help="Run JSON-RPC handshake & live nxre_inspect self-test")
    args = ap.parse_args()

    if args.openai_schema:
        print(json.dumps(to_openai_tools(), indent=2, ensure_ascii=False))
        return
    if args.self_test:
        run_self_test()
        return
    serve_stdio()


if __name__ == "__main__":
    main()
