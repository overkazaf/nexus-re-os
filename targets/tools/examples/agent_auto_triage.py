#!/usr/bin/env python3
"""
NEXUS-RE OS // Minimal OpenAI / DeepSeek / Ollama Function-Calling Agent Example
================================================================================
Zero third-party dependencies (uses Python stdlib urllib + nxre_mcp_server).

Modes:
  1) Live LLM Agent Mode (OpenAI, DeepSeek, Qwen, or local Ollama):
       export OPENAI_API_KEY="sk-..."
       export OPENAI_BASE_URL="https://api.openai.com/v1"   # or http://localhost:11434/v1
       export OPENAI_MODEL="gpt-4o"                         # or deepseek-chat / qwen2.5-coder
       python3 targets/tools/examples/agent_auto_triage.py \
           build/initrd_root/samples/arm64_anti_unidbg_demo.so \
           "检查 signWithGuard(\"pay=999\") 是否存在假签名分支，找出真实签名参数"

  2) Offline Deterministic Trace Mode (runs real QEMU tools without needing an API key):
       python3 targets/tools/examples/agent_auto_triage.py --offline-demo
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.request
from pathlib import Path
from typing import Any, Dict, List

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "targets" / "tools"))

import nxre_mcp_server as mcp  # noqa: E402

SYSTEM_PROMPT = (
    "You are a binary reverse-engineering assistant driving NEXUS-RE OS over MCP tools. "
    "Always inspect the binary first with nxre_inspect, then choose nxre_solve_input, "
    "nxre_slice_c99 (with verify_vectors=1000 so results are hardware-verified), "
    "nxre_stealth_hook, or nxre_kernel_cmd instead of guessing assembly behavior."
)


def call_chat_completions(
    base_url: str,
    api_key: str,
    model: str,
    messages: List[Dict[str, Any]],
    tools: List[Dict[str, Any]],
) -> Dict[str, Any]:
    url = base_url.rstrip("/") + "/chat/completions"
    body = json.dumps(
        {"model": model, "messages": messages, "tools": tools, "tool_choice": "auto"}
    ).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=120) as resp:
        return json.loads(resp.read().decode("utf-8"))


def run_live_llm_loop(binary_path: str, task_prompt: str, max_turns: int = 6) -> None:
    api_key = os.environ.get("OPENAI_API_KEY", "ollama")
    base_url = os.environ.get("OPENAI_BASE_URL", "https://api.openai.com/v1")
    model = os.environ.get("OPENAI_MODEL", "gpt-4o")
    tools = mcp.to_openai_tools()

    messages: List[Dict[str, Any]] = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {
            "role": "user",
            "content": f"Target binary: {binary_path}\nTask: {task_prompt}",
        },
    ]

    for turn in range(1, max_turns + 1):
        print(f"\n[Agent Turn {turn}] Requesting model={model} ...")
        data = call_chat_completions(base_url, api_key, model, messages, tools)
        msg = data["choices"][0]["message"]
        messages.append(msg)

        tool_calls = msg.get("tool_calls") or []
        if not tool_calls:
            print("\n=== [Agent Final Report] ===")
            print(msg.get("content", ""))
            return

        for tc in tool_calls:
            fn_name = tc["function"]["name"]
            fn_args = json.loads(tc["function"]["arguments"] or "{}")
            print(f"  -> Tool Call: {fn_name}({json.dumps(fn_args, ensure_ascii=False)})")
            result_text = mcp.dispatch_tool(fn_name, fn_args)
            preview = result_text[:500].replace("\n", "\n     ")
            print(f"  <- Kernel Result (truncated):\n     {preview}")
            messages.append(
                {
                    "role": "tool",
                    "tool_call_id": tc["id"],
                    "name": fn_name,
                    "content": result_text,
                }
            )


def run_offline_demo() -> None:
    print("=== [Offline Agent Tool-Call Trace against Live NEXUS-RE OS QEMU Kernel] ===")
    arm64_so = str(REPO_ROOT / "build" / "initrd_root" / "samples" / "arm64_anti_unidbg_demo.so")

    steps = [
        (
            "Step 1: Agent inspects unknown Android .so format & exports",
            "nxre_inspect",
            {"binary_path": arm64_so},
        ),
        (
            "Step 2: Agent detects ARM64 JNI library -> runs decoy-branch & hidden-guard solver",
            "nxre_solve_input",
            {"binary_path": arm64_so, "function": "signWithGuard", "jni_arg": "pay=999"},
        ),
    ]

    for title, tool_name, tool_args in steps:
        print(f"\n[{title}]")
        print(f"  Tool Call : {tool_name}({json.dumps(tool_args, ensure_ascii=False)})")
        out = mcp.dispatch_tool(tool_name, tool_args)
        lines = [ln for ln in out.splitlines() if ln.strip()]
        for ln in lines[-10:]:
            print(f"  Kernel Out: {ln}")


def main() -> None:
    ap = argparse.ArgumentParser(description="NEXUS-RE OS Function-Calling AI Agent Example")
    ap.add_argument("binary", nargs="?", help="Path to target .so / .dll / .elf")
    ap.add_argument("prompt", nargs="?", help="Natural-language reverse-engineering task")
    ap.add_argument("--offline-demo", action="store_true", help="Run deterministic tool-call demo against QEMU without an LLM API key")
    args = ap.parse_args()

    if args.offline_demo or not args.binary:
        run_offline_demo()
        return

    task = args.prompt or "Inspect this binary, identify key functions, and solve or slice the primary routine."
    if not os.environ.get("OPENAI_API_KEY") and "localhost" not in os.environ.get("OPENAI_BASE_URL", ""):
        print("[!] OPENAI_API_KEY is not set (and OPENAI_BASE_URL is not localhost Ollama). Running --offline-demo instead.")
        run_offline_demo()
        return

    run_live_llm_loop(args.binary, task)


if __name__ == "__main__":
    main()
