#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Trazer (Red Hunter) — Unified CLI entrypoint.

Wraps Trazer's portable Python 3 tooling behind a single ergonomic command.
Authorized security testing and offline verification only (see LEGAL.md).
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SCRIPTS = ROOT / "resources" / "scripts"

COMMANDS: dict[str, tuple[str, str]] = {
    "lint": ("doctrine_lint.py", "Verify doctrine coherence, rules, and live references"),
    "test": ("regression_harness.py", "Run the 10-guardian causal regression harness"),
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
    print("Trazer (Red Hunter) — Evidence-Driven Offensive Security Engine")
    print("Authorized use only. See LEGAL.md before running active commands.\n")
    print("Usage: python -B trazer.py <command> [args...]\n")
    print("Commands:")
    for name, (_, desc) in COMMANDS.items():
        print(f"  {name:<10} {desc}")
    print("\nExamples:")
    print("  python -B trazer.py lint")
    print("  python -B trazer.py test")
    print('  python -B trazer.py vectors --obs "nginx 1.24"')


def main(argv: list[str]) -> int:
    if not argv or argv[0] in ("-h", "--help", "help"):
        print_help()
        return 0

    cmd = argv[0]
    if cmd not in COMMANDS:
        print(f"[trazer] Unknown command: {cmd!r}\n", file=sys.stderr)
        print_help()
        return 2

    script_name, _ = COMMANDS[cmd]
    script_path = SCRIPTS / script_name
    if not script_path.is_file():
        print(f"[trazer] Script not found: {script_path}", file=sys.stderr)
        return 1

    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    proc = subprocess.run([sys.executable, "-B", str(script_path), *argv[1:]], env=env)
    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
