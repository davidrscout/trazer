#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Trazer (Red Hunter) v2.3 — Unified CLI & MCP Entrypoint.

Wraps Trazer's portable Python 3 tooling behind a single ergonomic command,
including v2.0's deterministic AST/variant static auditor (`audit-src`),
multi-agent adversarial bounty pipeline (`bounty`), cross-engagement pattern
memory (`memory`), and zero-dependency stdio MCP server (`mcp`).
Authorized security testing and offline verification only (see LEGAL.md).
"""

from __future__ import annotations

import os
import subprocess
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SCRIPTS = ROOT / "resources" / "scripts"

COMMANDS: dict[str, tuple[str, str]] = {
    "lint": ("doctrine_lint.py", "Verify doctrine coherence, rules, and live references"),
    "test": ("regression_harness.py", "Run the 19-guardian causal regression harness"),
    "audit-src": ("source_auditor.py", "AST/static trust-boundary surface, variant hunter & live GHSA dedup"),
    "sys-audit": ("systems_invariant_auditor.py", "C/C++, Rust & Go allocation-overflow, unsafe & async-lifetime auditor"),
    "taint": ("taint_tracer.py", "Python AST parameter-to-sink taint & cross-file call-chain dominators"),
    "graphql": ("graphql_authz_matrix.py", "Relay doc_id / GraphQL extractor & HTTP-200 AuthZ differential oracle"),
    "client-audit": ("client_surface_auditor.py", "Android/iOS manifests, WebViews, React Native/JSI & postMessage auditor"),
    "diff-audit": ("diff_analyzer.py", "Line-level git diff security regression analyzer & R39 test scaffolder"),
    "audit": ("bounty_pipeline.py", "Universal multi-agent quickstart, sharding & adversarial verification ledger"),
    "bounty": ("bounty_pipeline.py", "Alias for `audit` (supports `--preset standard|lab|restricted`)"),
    "memory": ("pattern_memory.py", "Cross-engagement bug archetypes & false-positive trap matcher"),
    "mcp": ("trazer_mcp.py", "Start zero-dependency stdio Model Context Protocol (MCP) server"),
    "vectors": ("vector_matrix.py", "Map observed service fingerprints to known attack vectors"),
    "signals": ("signal_matcher.py", "Match observed anomalies against the 106-signal library"),
    "scope": ("scope_guard.py", "Run fail-closed scope guard checks"),
    "rank": ("route_rank.py", "Manage and rank the attack-graph route backlog"),
    "runner": ("engagement_runner.py", "Manage engagement lifecycle, ROE, and scope gates"),
    "ledger": ("governance_ledger.py", "Query or update the 31-table SQLite WAL ledger"),
    "patrol": ("patrol.py", "Close an engagement round and refresh ranked backlog"),
    "hunt": ("target_hunt.py", "Rank authorized targets from resources/targets/targets.md"),
    "http": ("http_workbench.py", "Run differential HTTP probes and R39 triple-causal oracles"),
    "capsule": ("proof_capsule.py", "Seal and verify SHA-256 evidence proof capsules"),
    "metrics": ("metrics.py", "Compute denominator-backed coverage and detection metrics"),
    "gov": ("platform_gov.py", "RBAC (7 roles) and two-person approval workflows"),
    "guard": ("artifact_guard.py", "Command-level target-artifact execution guard"),
    "sanitize": ("output_sanitizer.py", "Sanitize untrusted tool output against prompt injection"),
}


def print_help() -> None:
    print("Trazer (Red Hunter) v2.3 — Universal Evidence-Driven Security & Code Auditing Engine")
    print("Authorized use only. See LEGAL.md before running active commands.\n")
    print("Usage: python -B trazer.py <command> [args...]\n")
    print("Built-in Commands:")
    print("  check      Run doctrine linter + 19-guardian causal regression harness in one step")
    print("  diff-hunt  Read-only local git security-commit & SECURITY.md audit helper")
    print("\nEngine Commands:")
    for name, (_, desc) in COMMANDS.items():
        print(f"  {name:<10} {desc}")
    print("\nExamples:")
    print("  python -B trazer.py check")
    print("  python -B trazer.py audit quickstart --workspace ./audit-ws --repo /path/to/project --workers 3")
    print("  python -B trazer.py audit-src variants /path/to/repo --auto")
    print("  python -B trazer.py taint callchain /path/to/repo --sink decode_frame")
    print("  python -B trazer.py graphql extract /path/to/bundles_or_repo")
    print("  python -B trazer.py client-audit scan /path/to/mobile_or_web_repo")
    print("  python -B trazer.py diff-audit scan /path/to/repo --commits 25")
    print("  python -B trazer.py mcp")


def run_script(script_name: str, extra_args: list[str]) -> int:
    script_path = SCRIPTS / script_name
    if not script_path.is_file():
        print(f"[trazer] Script not found: {script_path}", file=sys.stderr)
        return 1
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    proc = subprocess.run([sys.executable, "-B", str(script_path), *extra_args], env=env)
    return proc.returncode


def run_check() -> int:
    rc_lint = run_script("doctrine_lint.py", [])
    if rc_lint != 0:
        return rc_lint
    return run_script("regression_harness.py", [])


def run_diff_hunt(args: list[str]) -> int:
    if not args or args[0] in ("-h", "--help"):
        print("Usage: python -B trazer.py diff-hunt <local_git_repo> [--limit N]")
        print("Read-only local git inspection for Phase A/C source-first auditing.")
        return 0

    repo = Path(args[0]).resolve()
    limit = 25
    if "--limit" in args:
        idx = args.index("--limit")
        if idx + 1 < len(args):
            limit = max(1, min(200, int(args[idx + 1])))

    if not (repo / ".git").exists():
        print(f"[trazer] Not a local git repository: {repo}", file=sys.stderr)
        return 2

    print(f"=== TRAZER DIFF-HUNT (read-only) ===\nRepo: {repo}")
    for sec_name in ("SECURITY.md", ".github/SECURITY.md", "docs/SECURITY.md"):
        sec_file = repo / sec_name
        if sec_file.is_file():
            print(f"Security policy found: {sec_name}")
            break
    else:
        print("Security policy: (not found at standard paths)")

    git_grep = subprocess.run(
        [
            "git",
            "-C",
            str(repo),
            "log",
            f"-n{limit}",
            "--regexp-ignore-case",
            "--extended-regexp",
            "--grep=security|cve|vuln|bypass|auth|overflow|bound|validat|sanitiz|race|inject|fix",
            "--pretty=format:%h %ad %s",
            "--date=short",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    print(f"\n--- Recent security/validation commits (up to {limit}) ---")
    print(git_grep.stdout.strip() or "(no matching commits found)")

    git_files = subprocess.run(
        [
            "git",
            "-C",
            str(repo),
            "log",
            f"-n{limit}",
            "--regexp-ignore-case",
            "--extended-regexp",
            "--grep=security|cve|vuln|bypass|auth|overflow|bound|validat|sanitiz|race|inject|fix",
            "--name-only",
            "--pretty=format:",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    counts = Counter(line.strip() for line in git_files.stdout.splitlines() if line.strip())
    if counts:
        print("\n--- Hot files in recent security/validation fixes (variant-analysis candidates) ---")
        for path, n in counts.most_common(12):
            print(f"  {n:>3}x  {path}")
    return 0


def main(argv: list[str]) -> int:
    if not argv or argv[0] in ("-h", "--help", "help"):
        print_help()
        return 0

    cmd = argv[0]
    if cmd == "check":
        return run_check()
    if cmd == "diff-hunt":
        return run_diff_hunt(argv[1:])
    if cmd not in COMMANDS:
        print(f"[trazer] Unknown command: {cmd!r}\n", file=sys.stderr)
        print_help()
        return 2

    script_name, _ = COMMANDS[cmd]
    return run_script(script_name, argv[1:])


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
