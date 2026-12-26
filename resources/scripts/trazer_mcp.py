#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
trazer_mcp.py — Zero-Dependency Native Stdio MCP Server for Trazer v2.0

Implements the Model Context Protocol (JSON-RPC 2.0 over stdio) using 100% Python 3
standard library. Auto-detects both newline-delimited JSON-RPC (MCP 2024-11-05 / 2025-03-26)
and Content-Length framed messages so it works out of the box with Claude Code, Cursor,
Codex, OpenCode, and T3 Code without installing external packages.

Usage:
  python -B trazer.py mcp
  python -B resources/scripts/trazer_mcp.py --self-test
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import bounty_pipeline  # noqa: E402
import client_surface_auditor  # noqa: E402
import diff_analyzer  # noqa: E402
import graphql_authz_matrix  # noqa: E402
import pattern_memory  # noqa: E402
import source_auditor  # noqa: E402
import systems_invariant_auditor  # noqa: E402
import taint_tracer  # noqa: E402

PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {
    "name": "trazer-mcp",
    "version": "2.2.0",
}

MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "trazer_audit_surface",
        "description": "Read-only static analysis of a local repository: maps language breakdown, unfuzzed trust boundaries, and ranked security hotspots.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo": {"type": "string", "description": "Absolute or local path to the cloned repository"},
                "top_n": {"type": "integer", "default": 15, "description": "Max hotspot files to return"},
                "category": {"type": "string", "description": "Optional category filter (e.g. MEMORY_UNSAFE_FFI, AUTHZ_GRAPHQL_TENANT)"},
                "include_tests": {"type": "boolean", "default": False},
            },
            "required": ["repo"],
        },
    },
    {
        "name": "trazer_hunt_variants",
        "description": "Automated function-level sibling variant analysis (Python AST + Rust/Go/C++/TS/Java/PHP spans). Finds functions omitting a security guard enforced by peer functions.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo": {"type": "string", "description": "Path to local repository"},
                "guard": {"type": "string", "description": "Optional guard function/macro regex; omit for automatic guard discovery"},
                "min_peers": {"type": "integer", "default": 3},
                "min_ratio": {"type": "number", "default": 0.60},
            },
            "required": ["repo"],
        },
    },
    {
        "name": "trazer_dedup_check",
        "description": "Pre-submission duplicate risk check against local git history, SECURITY.md, changelogs, and optional live GitHub GHSA/PRs/issues.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo": {"type": "string", "description": "Path to local repository"},
                "query": {"type": "string", "description": "Technical keywords describing the candidate bug"},
                "limit": {"type": "integer", "default": 100},
                "online": {"type": "boolean", "default": False, "description": "Query live GitHub GHSA, PRs, and issues via `gh`"},
                "remote": {"type": "string", "description": "Optional explicit GitHub owner/repo slug"},
            },
            "required": ["repo", "query"],
        },
    },
    {
        "name": "trazer_diff_hunt",
        "description": "Read-only scan of recent security/validation git commits and hot files for variant hunting.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo": {"type": "string", "description": "Path to local git repository"},
                "limit": {"type": "integer", "default": 25},
            },
            "required": ["repo"],
        },
    },
    {
        "name": "trazer_memory_match",
        "description": "Match observed code/API signals against verified vulnerability archetypes and mandatory false-positive traps to refute.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "signals": {"type": "string", "description": "Observed sinks, keywords, or architecture signals"},
                "language": {"type": "string", "description": "Optional language (rust, python, c_cpp, ts_js, go, java_kotlin, php_hack)"},
            },
            "required": ["signals"],
        },
    },
    {
        "name": "trazer_bounty_init",
        "description": "Initialize a fail-closed Bug Bounty SQLite WAL ledger (enforces zero aggressive scanning and isolated test accounts).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "db": {"type": "string", "description": "Path to bounty.db"},
                "program": {"type": "string", "description": "Program identifier (e.g. meta-whitehat-oss)"},
                "preset": {"type": "string", "enum": ["meta-whitehat", "google-oss-vrp", "custom"], "default": "meta-whitehat"},
                "scope": {"type": "array", "items": {"type": "string"}, "description": "List of in-scope repo names or assets"},
            },
            "required": ["db", "program", "scope"],
        },
    },
    {
        "name": "trazer_bounty_shard",
        "description": "Partition a large repository into N disjoint multi-agent hunter briefs with pre-mined hotspot and variant leads.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "db": {"type": "string"},
                "program": {"type": "string"},
                "repo": {"type": "string"},
                "workers": {"type": "integer", "default": 3},
            },
            "required": ["db", "program", "repo"],
        },
    },
    {
        "name": "trazer_bounty_propose",
        "description": "Submit a structured vulnerability hypothesis with full source-to-sink trace (Phase D step 1).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "db": {"type": "string"},
                "program": {"type": "string"},
                "proposer_agent": {"type": "string"},
                "title": {"type": "string"},
                "target_asset": {"type": "string"},
                "commit_sha": {"type": "string"},
                "violated_promise": {"type": "string"},
                "entry_source": {"type": "string"},
                "sink_file_line": {"type": "string", "description": "Exact file:line of sink"},
                "trace_steps": {"type": "array", "items": {"type": "string"}},
            },
            "required": [
                "db", "program", "proposer_agent", "title", "target_asset",
                "commit_sha", "violated_promise", "entry_source", "sink_file_line", "trace_steps",
            ],
        },
    },
    {
        "name": "trazer_bounty_challenge",
        "description": "Record an independent adversarial refutation attempt (SQLite enforces verifier_agent != proposer_agent).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "db": {"type": "string"},
                "claim_id": {"type": "string"},
                "verifier_agent": {"type": "string"},
                "upstream_guards_checked": {"type": "string"},
                "threat_model_aligned": {"type": "boolean"},
                "not_self_impact": {"type": "boolean"},
                "verdict": {"type": "string", "enum": ["SURVIVED", "REFUTED"]},
                "notes": {"type": "string", "default": ""},
            },
            "required": [
                "db", "claim_id", "verifier_agent", "upstream_guards_checked",
                "threat_model_aligned", "not_self_impact", "verdict",
            ],
        },
    },
    {
        "name": "trazer_bounty_prove",
        "description": "Attach R39 positive + negative-control execution proof (hashes must differ; claim must have SURVIVED challenge).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "db": {"type": "string"},
                "claim_id": {"type": "string"},
                "positive_test_cmd": {"type": "string"},
                "positive_output": {"type": "string"},
                "negative_control_cmd": {"type": "string"},
                "negative_output": {"type": "string"},
                "dedup_verdict": {"type": "string", "enum": ["CLEAR_LOCAL", "REVIEWED_UNIQUE"]},
                "no_third_party_data": {"type": "boolean", "default": True},
                "minimal_patch": {"type": "string"},
            },
            "required": [
                "db", "claim_id", "positive_test_cmd", "positive_output",
                "negative_control_cmd", "negative_output", "dedup_verdict", "minimal_patch",
            ],
        },
    },
    {
        "name": "trazer_bounty_report",
        "description": "Export a verified Meta Whitehat / VRP Markdown report (blocked unless claim status == PROVEN).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "db": {"type": "string"},
                "claim_id": {"type": "string"},
                "out_path": {"type": "string"},
            },
            "required": ["db", "claim_id"],
        },
    },
    {
        "name": "trazer_bounty_quickstart",
        "description": "One-command Bug Bounty workspace bootstrapper: runs all 6 static sensors (surface, variants, taint, GraphQL, client/mobile, git diffs) and writes disjoint worker shard briefs.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {"type": "string", "description": "Directory where bounty.db and briefs will be created"},
                "repo": {"type": "string", "description": "Path to cloned target repository"},
                "program": {"type": "string"},
                "preset": {"type": "string", "enum": ["meta-whitehat", "google-oss-vrp", "custom"], "default": "meta-whitehat"},
                "workers": {"type": "integer", "default": 3},
            },
            "required": ["workspace", "repo"],
        },
    },
    {
        "name": "trazer_taint_python",
        "description": "Run Python AST parameter-to-sink taint dataflow tracking across a repository.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo": {"type": "string"},
                "include_tests": {"type": "boolean", "default": False},
            },
            "required": ["repo"],
        },
    },
    {
        "name": "trazer_taint_callchain",
        "description": "Reconstruct cross-file reverse caller chains to a sink and identify upstream security guards (eliminates FP-UPSTREAM-MIDDLEWARE-03).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo": {"type": "string"},
                "sink": {"type": "string", "description": "Function name or file:line"},
                "max_depth": {"type": "integer", "default": 5},
            },
            "required": ["repo", "sink"],
        },
    },
    {
        "name": "trazer_graphql_extract",
        "description": "Extract GraphQL operations, Relay persisted doc_ids, sensitive secondary IDs, and multi-role AuthZ test plans from local bundles/schemas.",
        "inputSchema": {
            "type": "object",
            "properties": {"target": {"type": "string"}},
            "required": ["target"],
        },
    },
    {
        "name": "trazer_graphql_eval_diff",
        "description": "Evaluate Owner vs Challenger GraphQL JSON responses (solves HTTP-200 error vs partial field leak ambiguity).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "owner_payload": {"type": "object"},
                "challenger_payload": {"type": "object"},
                "nonexistent_payload": {"type": "object"},
                "operation_kind": {"type": "string", "enum": ["query", "mutation"], "default": "query"},
            },
            "required": ["owner_payload", "challenger_payload"],
        },
    },
    {
        "name": "trazer_client_audit",
        "description": "Audit AndroidManifest.xml, iOS Info.plist, WebView JS bridges, React Native/JSI modules, and postMessage origin checks.",
        "inputSchema": {
            "type": "object",
            "properties": {"repo": {"type": "string"}},
            "required": ["repo"],
        },
    },
    {
        "name": "trazer_diff_audit",
        "description": "Inspect unified git commit diffs for removed security guards, new trust sinks, unguarded endpoints, and partial-fix variant leads.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo": {"type": "string"},
                "commits": {"type": "integer", "default": 20},
                "rev_range": {"type": "string"},
            },
            "required": ["repo"],
        },
    },
    {
        "name": "trazer_systems_audit",
        "description": "Audit C/C++, Rust, and Go code for allocation arithmetic overflows, unsafe set_len/from_raw_parts invariant gaps, unbounded memcpy, and async dangling captures.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo": {"type": "string"},
                "top_n": {"type": "integer", "default": 40},
                "include_tests": {"type": "boolean", "default": False},
            },
            "required": ["repo"],
        },
    },
]


def _call_diff_hunt(repo: str, limit: int = 25) -> dict:
    trazer_cli = REPO_ROOT / "trazer.py"
    proc = subprocess.run(
        [sys.executable, "-B", str(trazer_cli), "diff-hunt", repo, "--limit", str(max(1, min(200, limit)))],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    return {"returncode": proc.returncode, "output": (proc.stdout or proc.stderr).strip()}


def dispatch_tool(name: str, args: dict[str, Any]) -> dict[str, Any]:
    if name == "trazer_audit_surface":
        return source_auditor.scan_surface(
            Path(args["repo"]),
            top_n=int(args.get("top_n", 15)),
            category_filter=args.get("category"),
            include_tests=bool(args.get("include_tests", False)),
        )
    if name == "trazer_hunt_variants":
        guard = args.get("guard")
        return source_auditor.hunt_variants(
            Path(args["repo"]),
            guard_pattern=guard,
            auto_mode=not bool(guard),
            min_peers=int(args.get("min_peers", 3)),
            min_ratio=float(args.get("min_ratio", 0.60)),
        )
    if name == "trazer_dedup_check":
        return source_auditor.check_dedup(
            Path(args["repo"]),
            query=str(args["query"]),
            limit=int(args.get("limit", 100)),
            online=bool(args.get("online", False)),
            remote_slug=args.get("remote"),
        )
    if name == "trazer_diff_hunt":
        return _call_diff_hunt(str(args["repo"]), int(args.get("limit", 25)))
    if name == "trazer_memory_match":
        return pattern_memory.match_signals(
            str(args["signals"]),
            language=args.get("language"),
        )
    if name == "trazer_bounty_init":
        return bounty_pipeline.init_program(
            Path(args["db"]),
            str(args["program"]),
            str(args.get("preset", "meta-whitehat")),
            list(args["scope"]),
        )
    if name == "trazer_bounty_shard":
        return bounty_pipeline.create_shards(
            Path(args["db"]),
            str(args["program"]),
            Path(args["repo"]),
            workers=int(args.get("workers", 3)),
        )
    if name == "trazer_bounty_propose":
        return bounty_pipeline.propose_claim(
            Path(args["db"]),
            str(args["program"]),
            str(args["proposer_agent"]),
            str(args["title"]),
            str(args["target_asset"]),
            str(args["commit_sha"]),
            str(args["violated_promise"]),
            str(args["entry_source"]),
            str(args["sink_file_line"]),
            list(args["trace_steps"]),
        )
    if name == "trazer_bounty_challenge":
        return bounty_pipeline.challenge_claim(
            Path(args["db"]),
            str(args["claim_id"]),
            str(args["verifier_agent"]),
            str(args["upstream_guards_checked"]),
            bool(args["threat_model_aligned"]),
            bool(args["not_self_impact"]),
            str(args["verdict"]),
            str(args.get("notes", "")),
        )
    if name == "trazer_bounty_prove":
        return bounty_pipeline.prove_claim(
            Path(args["db"]),
            str(args["claim_id"]),
            str(args["positive_test_cmd"]),
            str(args["positive_output"]),
            str(args["negative_control_cmd"]),
            str(args["negative_output"]),
            str(args["dedup_verdict"]),
            bool(args.get("no_third_party_data", True)),
            str(args["minimal_patch"]),
        )
    if name == "trazer_bounty_report":
        out_p = Path(args["out_path"]) if args.get("out_path") else None
        md = bounty_pipeline.export_submission_report(Path(args["db"]), str(args["claim_id"]), out_p)
        return {"claim_id": args["claim_id"], "markdown": md}
    if name == "trazer_bounty_quickstart":
        return bounty_pipeline.quickstart_workspace(
            Path(args["workspace"]),
            Path(args["repo"]),
            program_id=args.get("program"),
            preset=str(args.get("preset", "meta-whitehat")),
            workers=int(args.get("workers", 3)),
        )
    if name == "trazer_taint_python":
        return taint_tracer.scan_python_taint(Path(args["repo"]), include_tests=bool(args.get("include_tests", False)))
    if name == "trazer_taint_callchain":
        return taint_tracer.trace_callchains(Path(args["repo"]), str(args["sink"]), max_depth=int(args.get("max_depth", 5)))
    if name == "trazer_graphql_extract":
        return graphql_authz_matrix.extract_operations(Path(args["target"]))
    if name == "trazer_graphql_eval_diff":
        return graphql_authz_matrix.evaluate_graphql_diff(
            dict(args["owner_payload"]),
            dict(args["challenger_payload"]),
            args.get("nonexistent_payload"),
            operation_kind=str(args.get("operation_kind", "query")),
        )
    if name == "trazer_client_audit":
        return client_surface_auditor.audit_client_repo(Path(args["repo"]))
    if name == "trazer_diff_audit":
        return diff_analyzer.scan_repo_diffs(
            Path(args["repo"]),
            commits=int(args.get("commits", 20)),
            rev_range=args.get("rev_range"),
        )
    if name == "trazer_systems_audit":
        return systems_invariant_auditor.scan_systems_invariants(
            Path(args["repo"]),
            include_tests=bool(args.get("include_tests", False)),
            top_n=int(args.get("top_n", 40)),
        )
    raise KeyError(f"Unknown MCP tool: {name!r}")


def handle_rpc_message(msg: dict[str, Any]) -> dict[str, Any] | None:
    method = msg.get("method")
    msg_id = msg.get("id")

    # Notifications have no id and require no response
    if msg_id is None:
        return None

    if method == "initialize":
        client_ver = (msg.get("params") or {}).get("protocolVersion") or PROTOCOL_VERSION
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": client_ver,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": SERVER_INFO,
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}

    if method == "tools/list":
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {"tools": MCP_TOOLS},
        }

    if method == "tools/call":
        params = msg.get("params") or {}
        tool_name = params.get("name", "")
        tool_args = params.get("arguments") or {}
        if tool_name not in {t["name"] for t in MCP_TOOLS}:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32602, "message": f"Unknown tool: {tool_name}"},
            }
        try:
            payload = dispatch_tool(tool_name, tool_args)
            text_out = json.dumps(payload, indent=2, ensure_ascii=False)
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [{"type": "text", "text": text_out}],
                    "isError": False,
                },
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [{"type": "text", "text": f"{type(exc).__name__}: {exc}"}],
                    "isError": True,
                },
            }

    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def serve_stdio() -> int:
    stdin_buf = sys.stdin.buffer
    stdout_buf = sys.stdout.buffer

    while True:
        first_line = stdin_buf.readline()
        if not first_line:
            return 0

        stripped = first_line.strip()
        if not stripped:
            continue

        use_content_length = False
        if stripped.lower().startswith(b"content-length:"):
            use_content_length = True
            length = int(stripped.split(b":", 1)[1].strip())
            # Consume remaining headers up to blank line
            while True:
                hdr = stdin_buf.readline()
                if not hdr or hdr in (b"\r\n", b"\n"):
                    break
            raw_body = stdin_buf.read(length)
        else:
            raw_body = stripped

        try:
            msg = json.loads(raw_body.decode("utf-8"))
        except Exception as exc:
            resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
        else:
            resp = handle_rpc_message(msg)

        if resp is not None:
            encoded = json.dumps(resp, ensure_ascii=False).encode("utf-8")
            if use_content_length:
                stdout_buf.write(f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii") + encoded)
            else:
                stdout_buf.write(encoded + b"\n")
            stdout_buf.flush()


def run_self_test() -> dict:
    """Deterministic MCP protocol & tool-dispatch verification used by Guardian G14."""
    init_resp = handle_rpc_message(
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": PROTOCOL_VERSION}}
    )
    if not init_resp or init_resp["result"]["serverInfo"]["name"] != "trazer-mcp":
        raise AssertionError(f"Invalid initialize response: {init_resp}")

    notif_resp = handle_rpc_message({"jsonrpc": "2.0", "method": "notifications/initialized"})
    if notif_resp is not None:
        raise AssertionError("Notification must return None")

    list_resp = handle_rpc_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    tools = list_resp["result"]["tools"]
    if len(tools) != len(MCP_TOOLS):
        raise AssertionError(f"Expected {len(MCP_TOOLS)} tools, got {len(tools)}")

    mem_resp = handle_rpc_message(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "trazer_memory_match", "arguments": {"signals": "lzma header decompress with_capacity", "language": "go"}},
        }
    )
    if mem_resp["result"]["isError"]:
        raise AssertionError(f"trazer_memory_match failed: {mem_resp}")
    mem_data = json.loads(mem_resp["result"]["content"][0]["text"])
    if not mem_data["matched_archetypes"] or mem_data["matched_archetypes"][0]["id"] != "ARCH-SPEC-ALLOC-01":
        raise AssertionError(f"Unexpected memory match via MCP: {mem_data}")

    with tempfile.TemporaryDirectory(prefix="trazer_mcp_st_") as td:
        db = str(Path(td) / "bounty.db")
        handle_rpc_message(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "trazer_bounty_init",
                    "arguments": {"db": db, "program": "meta-test", "preset": "meta-whitehat", "scope": ["hermes"]},
                },
            }
        )
        p_resp = handle_rpc_message(
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "trazer_bounty_propose",
                    "arguments": {
                        "db": db,
                        "program": "meta-test",
                        "proposer_agent": "hunter_1",
                        "title": "Unchecked capacity multiplication in Hermes bytecode header parser",
                        "target_asset": "hermes",
                        "commit_sha": "deadbeef",
                        "violated_promise": "Bytecode parser validates buffer bounds before allocation.",
                        "entry_source": "Untrusted bytecode buffer",
                        "sink_file_line": "lib/BCGen/Decoder.cpp:88",
                        "trace_steps": ["Header count parsed", "Multiplied without overflow check before alloc"],
                    },
                },
            }
        )
        claim_id = json.loads(p_resp["result"]["content"][0]["text"])["claim_id"]

        # Self-verification via MCP must return isError=True (SQLite CHECK constraint)
        bad_chal = handle_rpc_message(
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "trazer_bounty_challenge",
                    "arguments": {
                        "db": db,
                        "claim_id": claim_id,
                        "verifier_agent": "hunter_1",
                        "upstream_guards_checked": "Checked upstream caller chain.",
                        "threat_model_aligned": True,
                        "not_self_impact": True,
                        "verdict": "SURVIVED",
                    },
                },
            }
        )
        if not bad_chal["result"]["isError"]:
            raise AssertionError("MCP failed to surface self-verification SQLite error")

    # Live child-process stdio transport verification (proves Windows/Linux binary pipes work cleanly in OpenCode)
    proc = subprocess.Popen(
        [sys.executable, "-B", str(Path(__file__).resolve())],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    wire_in = (
        json.dumps({"jsonrpc": "2.0", "id": 101, "method": "initialize", "params": {"protocolVersion": PROTOCOL_VERSION}}) + "\n"
        + json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n"
        + json.dumps({"jsonrpc": "2.0", "id": 102, "method": "tools/list"}) + "\n"
    ).encode("utf-8")
    out_bytes, err_bytes = proc.communicate(input=wire_in, timeout=10)
    if proc.returncode != 0:
        raise AssertionError(f"Live stdio MCP child exited {proc.returncode}: {err_bytes.decode('utf-8', 'replace')}")
    out_lines = [ln for ln in out_bytes.decode("utf-8").splitlines() if ln.strip()]
    if len(out_lines) != 2:
        raise AssertionError(f"Expected 2 JSON-RPC responses over live stdio pipe, got {len(out_lines)}: {out_lines}")
    live_list = json.loads(out_lines[1])
    if len(live_list["result"]["tools"]) != len(MCP_TOOLS):
        raise AssertionError("Live stdio pipe tools/list count mismatch")

    return {"status": "PASS", "tools_exposed": len(tools), "protocol": PROTOCOL_VERSION, "live_stdio_verified": True}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Trazer zero-dependency stdio MCP server")
    ap.add_argument("--self-test", action="store_true", help="Run offline MCP JSON-RPC verification")
    ap.add_argument("--json", action="store_true", help="Emit JSON output in self-test mode")
    args = ap.parse_args(argv)

    if args.self_test:
        res = run_self_test()
        if args.json:
            print(json.dumps(res, indent=2, ensure_ascii=False))
        else:
            print(f"[PASS] trazer_mcp self-test: {res['tools_exposed']} MCP tools verified ({res['protocol']})")
        return 0

    return serve_stdio()


if __name__ == "__main__":
    sys.exit(main())
