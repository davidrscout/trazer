#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
diff_analyzer.py — Line-Level Git Diff Security Regression Analyzer & R39 Test Scaffolder

Upgrades commit hunting from naive commit-message grepping to actual unified-diff code
analysis (`git log -p` / `git diff`):
  1. `scan`: Inspects added (`+`) and removed (`-`) code lines across recent commits (even
     innocuous-sounding "refactor" or "feature" commits) to detect:
       - `GUARD_REMOVED`: Security check/bounds assertion deleted without replacement in hunk
       - `NEW_TRUST_SINK`: New `unsafe`, raw allocation, deserializer, WebView bridge, or exec sink
       - `NEW_UNGUARDED_ENDPOINT`: New `@Mutation` / `resolve_*` / route handler added without guard
       - `PARTIAL_FIX_VARIANT_LEAD`: Guard added in patch -> extracts exact symbol to feed into
         `trazer.py audit-src variants --guard <symbol>` for immediate sibling variant hunting!
  2. `scaffold-test`: Generates a clean, non-invasive R39 Dual-Case Unit Test template
     (`control_healthy` + `issue_invariant_break`) in Rust, Python, Go, C++, or TypeScript.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import source_auditor  # noqa: E402

try:
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
except Exception:
    pass

GUARD_RX = re.compile(
    r"\b(?:"
    r"(?:check|verify|validate|require|ensure|assert|enforce|authorize|authenticate|guard)_[A-Za-z0-9_]+"
    r"|"
    r"(?:check|verify|validate|require|ensure|assert|enforce|authorize)"
    r"(?:Perm|Permission|Auth|Role|Viewer|Access|Token|Sig|Signature|Origin|Scope|Owner|Tenant|Admin|Bound|Bounds|Limit|Size|ACL)[A-Za-z0-9_]*"
    r"|"
    r"checked_(?:add|sub|mul|shl)\b"
    r")"
)

NEW_ENDPOINT_RX = re.compile(
    r"(?:@(?:Mutation|router\.(?:post|put|delete|patch)|app\.(?:post|put|delete|patch)|ReactMethod)\b|"
    r"\bdef\s+resolve_[a-zA-Z0-9_]+\s*\(|\bpub\s+(?:async\s+)?fn\s+(?:handle|decode|parse)_[a-zA-Z0-9_]+)"
)


@dataclass
class DiffSignal:
    signal_type: str
    severity: str
    commit_sha: str
    commit_subject: str
    file_path: str
    line: int
    symbol_or_guard: str
    detail: str


def parse_unified_git_log(diff_text: str, include_tests: bool = False) -> list[DiffSignal]:
    signals: list[DiffSignal] = []
    curr_sha = "working-tree"
    curr_subj = "local diff"
    curr_file = ""
    new_lineno = 0

    hunk_removed_guards: set[str] = set()
    hunk_added_guards: set[str] = set()
    hunk_added_lines: list[tuple[int, str]] = []
    hunk_file = ""
    hunk_sha = ""
    hunk_subj = ""

    def _flush_hunk() -> None:
        if not hunk_file:
            return
        base_fn = os.path.basename(hunk_file)
        ext = os.path.splitext(base_fn)[1].lower()
        if ext not in source_auditor.LANG_BY_EXT and base_fn not in ("AndroidManifest.xml", "Info.plist"):
            return
        parts = tuple(hunk_file.split("/"))
        if not include_tests and source_auditor.is_test_path(parts, base_fn):
            return

        # 1) Removed guards not re-added in the same hunk
        dropped = sorted(hunk_removed_guards - hunk_added_guards)
        for g in dropped:
            anchor_ln = hunk_added_lines[0][0] if hunk_added_lines else 1
            signals.append(
                DiffSignal(
                    signal_type="GUARD_REMOVED",
                    severity="CRITICAL",
                    commit_sha=hunk_sha,
                    commit_subject=hunk_subj,
                    file_path=hunk_file,
                    line=anchor_ln,
                    symbol_or_guard=g,
                    detail=f"Security guard `{g}` removed in diff hunk without equivalent replacement",
                )
            )

        # 2) Newly added guards -> variant analysis lead across sibling files!
        newly_added_guards = sorted(hunk_added_guards - hunk_removed_guards)
        for g in newly_added_guards:
            anchor_ln = next((ln for ln, txt in hunk_added_lines if g in txt), (hunk_added_lines[0][0] if hunk_added_lines else 1))
            signals.append(
                DiffSignal(
                    signal_type="PARTIAL_FIX_VARIANT_LEAD",
                    severity="MEDIUM",
                    commit_sha=hunk_sha,
                    commit_subject=hunk_subj,
                    file_path=hunk_file,
                    line=anchor_ln,
                    symbol_or_guard=g,
                    detail=f"Patch added guard `{g}` -> run `trazer.py audit-src variants --guard {g}` to check unpatched siblings",
                )
            )

        # 3) New trust sinks & new unguarded endpoints in added lines (capped at 2 per hunk/category to avoid single-file flood)
        per_cat_seen: dict[str, int] = {}
        for ln_no, code_ln in hunk_added_lines:
            stripped = code_ln.strip()
            if not stripped or stripped.startswith(("//", "#", "/*", "*")):
                continue
            for cat, _weight, rx, _note in source_auditor.TRUST_SINKS:
                if cat in ("MEMORY_UNSAFE_FFI", "UNBOUNDED_ALLOC_DOS", "DESERIALIZATION_PARSER", "PROCESS_CODE_EXEC_SINK") and rx.search(stripped):
                    per_cat_seen[cat] = per_cat_seen.get(cat, 0) + 1
                    if per_cat_seen[cat] <= 2:
                        signals.append(
                            DiffSignal(
                                signal_type="NEW_TRUST_SINK",
                                severity="HIGH",
                                commit_sha=hunk_sha,
                                commit_subject=hunk_subj,
                                file_path=hunk_file,
                                line=ln_no,
                                symbol_or_guard=cat,
                                detail=f"Added high-risk sink [{cat}]: `{stripped[:110]}`",
                            )
                        )
                    break

            if NEW_ENDPOINT_RX.search(stripped) and not hunk_added_guards:
                signals.append(
                    DiffSignal(
                        signal_type="NEW_UNGUARDED_ENDPOINT",
                        severity="HIGH",
                        commit_sha=hunk_sha,
                        commit_subject=hunk_subj,
                        file_path=hunk_file,
                        line=ln_no,
                        symbol_or_guard=stripped[:60],
                        detail=f"New endpoint/resolver/parser introduced in hunk with 0 security guards added: `{stripped[:100]}`",
                    )
                )

    for raw in diff_text.splitlines():
        if raw.startswith("@@COMMIT@@|"):
            _flush_hunk()
            hunk_removed_guards.clear()
            hunk_added_guards.clear()
            hunk_added_lines.clear()
            _, curr_sha, curr_subj = (raw.split("|", 2) + ["", ""])[:3]
            curr_file = ""
            hunk_file = ""
            continue

        if raw.startswith("+++ b/"):
            _flush_hunk()
            hunk_removed_guards.clear()
            hunk_added_guards.clear()
            hunk_added_lines.clear()
            curr_file = raw[6:].strip()
            hunk_file = curr_file
            hunk_sha = curr_sha
            hunk_subj = curr_subj
            continue

        if raw.startswith("@@ "):
            _flush_hunk()
            hunk_removed_guards.clear()
            hunk_added_guards.clear()
            hunk_added_lines.clear()
            hunk_file = curr_file
            hunk_sha = curr_sha
            hunk_subj = curr_subj
            m = re.search(r"\+(\d+)", raw)
            new_lineno = int(m.group(1)) if m else 1
            continue

        if not curr_file:
            continue

        if raw.startswith("+") and not raw.startswith("+++"):
            code = raw[1:]
            stripped = code.strip()
            if not stripped.startswith(("//", "#", "/*", "*")):
                for g in GUARD_RX.findall(code):
                    hunk_added_guards.add(g)
            hunk_added_lines.append((new_lineno, code))
            new_lineno += 1
        elif raw.startswith("-") and not raw.startswith("---"):
            code = raw[1:]
            stripped = code.strip()
            if not stripped.startswith(("//", "#", "/*", "*")):
                for g in GUARD_RX.findall(code):
                    hunk_removed_guards.add(g)
        elif not raw.startswith("\\"):
            new_lineno += 1

    _flush_hunk()
    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
    signals.sort(key=lambda s: (sev_order.get(s.severity, 9), s.file_path, s.line))
    return signals


def scan_repo_diffs(repo: Path, commits: int = 20, rev_range: str | None = None, include_tests: bool = False) -> dict:
    repo = repo.resolve()
    if not (repo / ".git").exists():
        raise RuntimeError(f"Not a git repository: {repo}")

    cmd = ["git", "-C", str(repo), "log", "--no-merges", "-p", "--pretty=format:@@COMMIT@@|%h|%s"]
    if rev_range:
        cmd.append(rev_range)
    else:
        cmd.append(f"-n{max(1, min(100, commits))}")

    proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if proc.returncode != 0:
        raise RuntimeError(f"git log failed: {proc.stderr.strip()}")

    sigs = parse_unified_git_log(proc.stdout, include_tests=include_tests)
    variant_guards = sorted({s.symbol_or_guard for s in sigs if s.signal_type in ("GUARD_REMOVED", "PARTIAL_FIX_VARIANT_LEAD")})
    return {
        "repo": str(repo),
        "commits_requested": commits if not rev_range else rev_range,
        "signals_found": len(sigs),
        "recommended_variant_guards": variant_guards,
        "signals": [asdict(s) for s in sigs[:60]],
    }


R39_TEMPLATES: dict[str, str] = {
    "rust": (
        "#[cfg(test)]\nmod trazer_r39_repro {{\n    use super::*;\n\n"
        "    #[test]\n    fn test_control_{slug}_healthy() {{\n"
        "        // Healthy negative control (R39 [C]): satisfies documented invariant\n"
        "        let healthy_ok = true;\n        assert!(healthy_ok, \"healthy baseline must succeed cleanly\");\n    }}\n\n"
        "    #[test]\n    fn test_issue_{slug}_invariant_break() {{\n"
        "        // Vulnerable case (R39 [A]): varies ONLY the root-cause trigger\n"
        "        let invariant_preserved = false; // replace with target call\n"
        "        assert!(!invariant_preserved, \"demonstrates broken security promise\");\n    }}\n}}\n"
    ),
    "python": (
        "import unittest\n\n\nclass TrazerR39ReproTest(unittest.TestCase):\n"
        "    def test_control_{slug}_healthy(self) -> None:\n"
        "        \"\"\"Healthy negative control (R39 [C]): normal authorized/bounded input.\"\"\"\n"
        "        self.assertTrue(True)\n\n"
        "    def test_issue_{slug}_invariant_break(self) -> None:\n"
        "        \"\"\"Vulnerable case (R39 [A]): single-variable change breaking the invariant.\"\"\"\n"
        "        invariant_broken = True  # replace with real target call\n"
        "        self.assertTrue(invariant_broken)\n\n\nif __name__ == \"__main__\":\n    unittest.main()\n"
    ),
    "go": (
        "package repro_test\n\nimport \"testing\"\n\n"
        "func TestControl_{slug}_Healthy(t *testing.T) {{\n"
        "\t// Healthy negative control (R39 [C])\n}}\n\n"
        "func TestIssue_{slug}_InvariantBreak(t *testing.T) {{\n"
        "\t// Vulnerable case (R39 [A]): single-variable root-cause delta\n}}\n"
    ),
    "cpp": (
        "#include <cassert>\n#include <cstdio>\n\n"
        "static void test_control_{slug}_healthy() {{\n    // R39 [C] healthy control\n    assert(true);\n}}\n\n"
        "static void test_issue_{slug}_invariant_break() {{\n    // R39 [A] vulnerable input\n    assert(true);\n}}\n\n"
        "int main() {{\n    test_control_{slug}_healthy();\n    test_issue_{slug}_invariant_break();\n"
        "    std::puts(\"R39 dual harness executed\");\n    return 0;\n}}\n"
    ),
    "ts": (
        "import test from 'node:test';\nimport assert from 'node:assert/strict';\n\n"
        "test('control_{slug}_healthy (R39 negative control)', async () => {{\n"
        "  assert.equal(true, true);\n}});\n\n"
        "test('issue_{slug}_invariant_break (R39 vulnerable delta)', async () => {{\n"
        "  assert.equal(true, true);\n}});\n"
    ),
}


def scaffold_r39_test(lang: str, name: str, out_path: Path | None = None) -> str:
    slug = re.sub(r"[^a-zA-Z0-9_]", "_", name.strip()) or "candidate"
    tpl = R39_TEMPLATES.get(lang.lower())
    if not tpl:
        raise ValueError(f"Unsupported language {lang!r}; choose from {sorted(R39_TEMPLATES)}")
    rendered = tpl.format(slug=slug)
    if out_path:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
    return rendered


def run_self_test() -> dict:
    """Deterministic self-test used by regression_harness Guardian G18."""
    synthetic_diff = (
        "@@COMMIT@@|f00baa1|Refactor campaign export service\n"
        "diff --git a/api/export.py b/api/export.py\n"
        "--- a/api/export.py\n"
        "+++ b/api/export.py\n"
        "@@ -10,6 +10,8 @@\n"
        "-    check_tenant_acl(ctx, org_id)\n"
        "+def resolve_batch_export(ctx, org_id, raw_Archive):\n"
        "+    return pickle.loads(raw_Archive)\n"
        "@@COMMIT@@|f00baa2|Fix bounds in v2 frame decoder\n"
        "diff --git a/codec/v2.rs b/codec/v2.rs\n"
        "--- a/codec/v2.rs\n"
        "+++ b/codec/v2.rs\n"
        "@@ -20,3 +20,4 @@\n"
        "+    validate_frame_budget(len)?;\n"
    )
    sigs = parse_unified_git_log(synthetic_diff)
    types = {s.signal_type for s in sigs}
    expected = {"GUARD_REMOVED", "NEW_TRUST_SINK", "NEW_UNGUARDED_ENDPOINT", "PARTIAL_FIX_VARIANT_LEAD"}
    missing = expected - types
    if missing:
        raise AssertionError(f"diff_analyzer missed signal types: {missing} (got {types})")

    rust_tpl = scaffold_r39_test("rust", "lzma_dict_cap")
    if "test_control_lzma_dict_cap_healthy" not in rust_tpl or "test_issue_lzma_dict_cap_invariant_break" not in rust_tpl:
        raise AssertionError("R39 Rust test template missing dual control/issue tests")

    return {
        "status": "PASS",
        "signals_detected": len(sigs),
        "signal_types": sorted(types),
        "languages_supported": sorted(R39_TEMPLATES),
    }


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="Trazer line-level git diff security analyzer & R39 test scaffolder")
    sub = ap.add_subparsers(dest="subcmd", required=True)

    p_sc = sub.add_parser("scan", help="Inspect git commit code diffs for removed guards, new sinks & partial fixes")
    p_sc.add_argument("repo", help="Path to local git repository")
    p_sc.add_argument("--commits", type=int, default=20, help="Number of recent commits to analyze")
    p_sc.add_argument("--range", default=None, help="Optional git revision range (e.g. HEAD~10..HEAD)")
    p_sc.add_argument("--include-tests", action="store_true")
    p_sc.add_argument("--json", action="store_true")

    p_tf = sub.add_parser("scaffold-test", help="Generate a dual control/issue R39 unit test template")
    p_tf.add_argument("--lang", required=True, choices=sorted(R39_TEMPLATES))
    p_tf.add_argument("--name", required=True, help="Short identifier for the invariant under test")
    p_tf.add_argument("--out", default=None, help="Optional output file path")

    p_st = sub.add_parser("self-test", help="Run deterministic offline verification")
    p_st.add_argument("--json", action="store_true")
    return ap


def main(argv: list[str] | None = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)

    if args.subcmd == "self-test":
        res = run_self_test()
        print(
            json.dumps(res, indent=2, ensure_ascii=False)
            if args.json
            else f"[PASS] diff_analyzer self-test: signals={res['signals_detected']} ({','.join(res['signal_types'])})"
        )
        return 0

    if args.subcmd == "scan":
        res = scan_repo_diffs(Path(args.repo), commits=args.commits, rev_range=args.range, include_tests=args.include_tests)
        if args.json:
            print(json.dumps(res, indent=2, ensure_ascii=False))
        else:
            print(f"=== TRAZER GIT DIFF SECURITY ANALYZER ===\nRepo: {res['repo']} | Signals: {res['signals_found']}")
            if res["recommended_variant_guards"]:
                print(f"Variant-hunt guards mined from diffs: {', '.join(res['recommended_variant_guards'])}")
            for s in res["signals"][:25]:
                print(f"  [{s['severity']:<8}] {s['commit_sha']} {s['file_path']}:{s['line']} [{s['signal_type']}] {s['detail']}")
        return 0

    if args.subcmd == "scaffold-test":
        out = Path(args.out) if args.out else None
        code = scaffold_r39_test(args.lang, args.name, out)
        if out:
            print(f"[OK] R39 dual test scaffold written to {out}")
        else:
            print(code)
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
