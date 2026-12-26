#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
systems_invariant_auditor.py — C/C++, Rust & Go Memory, Arithmetic-Overflow & Lifetime Auditor

Targets the high-severity systems bug classes prevalent in large native/OSS codebases
(JS engines, bytecode decoders, zero-copy serializers, media/compression codecs, RPC/QUIC
stacks, and JSI/JNI native bridges):
  1. `ALLOC_ARITHMETIC_OVERFLOW`: Unguarded `*`, `+`, or `<<` inside/feeding capacity
     allocations (`malloc`, `realloc`, `new T[...]`, `with_capacity`, `reserve_exact`,
     `make([]T, ...)`) without `checked_mul`/`checked_add`/`saturating_*`/`__builtin_*_overflow`
     or an explicit upper-bound guard in the enclosing function.
  2. `RUST_UNSAFE_SET_LEN_GAP`: `set_len(...)` in functions with fallible early returns (`?`)
     or without prior initialization guarantees (uninitialized memory exposure / drop UB).
  3. `RUST_UNSAFE_SLICE_OR_INDEX_NO_BOUNDS`: `from_raw_parts(_mut)` or `get_unchecked(_mut)`
     inside a function lacking a dominating bounds comparison (`<`, `<=`, `assert!`, `checked_`).
  4. `RUST_RAW_PTR_SEND_SYNC`: `unsafe impl Send` / `unsafe impl Sync` on types holding raw pointers.
  5. `CPP_MEMCPY_VARIABLE_LEN_NO_BOUND`: `memcpy`/`memmove` with variable size lacking a bounds
     check or paired with signed integer length without `< 0` validation.
  6. `CPP_ASYNC_DANGLING_CAPTURE`: `[&]` or `[this]` lambda capture dispatched into async/thread
     executors (`std::thread`, `folly::via`, `co_await`, `dispatch_async`, `postTask`).

Pure Python 3 stdlib, strictly read-only static analysis.
"""
from __future__ import annotations

import argparse
import json
import os
import re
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

SYSTEMS_LANGS = {"rust", "c_cpp", "go"}

# Allocation call with arithmetic (`*`, `+`, `<<`) directly inside capacity argument
RX_ALLOC_INLINE_ARITH = re.compile(
    r"\b(?:with_capacity|reserve_exact|reserve|malloc|realloc|alloca)\s*\("
    r"[^;\n)]{0,90}?(?:\*|<<|\+)[^;\n)]{0,90}?\)"
    r"|"
    r"\bmake\s*\(\s*\[\][A-Za-z0-9_*]+\s*,\s*[^;\n)]{0,90}?(?:\*|<<|\+)[^;\n)]{0,90}?\)"
    r"|"
    r"\bnew\s+[A-Za-z0-9_:<>]+\s*\[\s*[^\]\n]{0,90}?(?:\*|<<|\+)[^\]\n]{0,90}?\]"
)

RX_SAFE_ARITH_GUARD = re.compile(
    r"\b(?:checked_mul|checked_add|checked_shl|saturating_mul|saturating_add|"
    r"overflowing_mul|overflowing_add|__builtin_mul_overflow|__builtin_add_overflow|"
    r"SafeInt|base::CheckedNumeric|folly::checked|math\.Max|MAX_|_MAX\b|cap_limit|max_size|max_len|max_cap)\b",
    re.IGNORECASE,
)

RX_BOUNDS_COMPARISON = re.compile(
    r"(?:if\s+[^{\n;]{1,100}?(?:<|<=|>|>=)\s*[^{\n;]{1,60})|"
    r"(?:\b(?:assert!|assert_le!|assert_lt!|ENSURE|CHECK_LE|CHECK_LT|DCHECK_LE|require|validate|check_bounds)\b)"
)

RX_RUST_SET_LEN = re.compile(r"\.\s*set_len\s*\(")
RX_RUST_RAW_SLICE = re.compile(r"\b(?:from_raw_parts(?:_mut)?|get_unchecked(?:_mut)?)\s*\(")
RX_RUST_SEND_SYNC = re.compile(r"\bunsafe\s+impl\b[^{\n]{0,80}?\b(?:Send|Sync)\b")

RX_CPP_MEMCPY = re.compile(r"\b(?:memcpy|memmove)\s*\(\s*[^,]+,\s*[^,]+,\s*([^)\n]+)\)")
RX_CPP_ASYNC_CAPTURE = re.compile(
    r"\b(?:std::thread|std::async|folly::via|dispatch_async|postTask|schedule|enqueue)\b"
    r"[\s\S]{0,160}?\[\s*(?:&|this\b|&,\s*this|this,\s*&)\s*\]"
)


@dataclass
class SystemsFinding:
    severity: str
    category: str
    language: str
    file_path: str
    line: int
    function: str
    snippet: str
    invariant_note: str


def _audit_function_span(sp: source_auditor.FunctionSpan, raw_lines: list[str]) -> list[SystemsFinding]:
    findings: list[SystemsFinding] = []
    body = sp.body
    has_safe_arith = bool(RX_SAFE_ARITH_GUARD.search(body))
    has_bounds_cmp = bool(RX_BOUNDS_COMPARISON.search(body))
    fn_slice = raw_lines[max(0, sp.start_line - 1) : min(len(raw_lines), sp.end_line)]

    # 1) Arithmetic overflow / shift amplification feeding memory allocation
    for offset, raw_ln in enumerate(fn_slice):
        s = raw_ln.strip()
        if not s or s.startswith(("//", "/*", "*")):
            continue
        lineno = sp.start_line + offset
        if RX_ALLOC_INLINE_ARITH.search(s) and not has_safe_arith:
            # Ignore trivial `+ 1` null-terminator allocations on fixed/checked strings only if no `*` or `<<`
            has_mul_or_shift = ("*" in s and "sizeof" in s) or ("*" in s.split("(", 1)[-1]) or ("<<" in s)
            sev = "CRITICAL" if ("<<" in s or "*" in s) else "HIGH"
            if not has_mul_or_shift and "+ 1" in s and has_bounds_cmp:
                continue
            findings.append(
                SystemsFinding(
                    severity=sev,
                    category="ALLOC_ARITHMETIC_OVERFLOW",
                    language=sp.language,
                    file_path=sp.file_path,
                    line=lineno,
                    function=sp.name,
                    snippet=s[:130],
                    invariant_note="Arithmetic/shift directly sizes allocation without checked arithmetic or explicit cap in function.",
                )
            )

        if sp.language == "rust":
            if RX_RUST_SET_LEN.search(s):
                has_try_op = "?" in body
                findings.append(
                    SystemsFinding(
                        severity="CRITICAL" if has_try_op else "HIGH",
                        category="RUST_UNSAFE_SET_LEN_GAP",
                        language="rust",
                        file_path=sp.file_path,
                        line=lineno,
                        function=sp.name,
                        snippet=s[:130],
                        invariant_note=(
                            "Vec::set_len in function with fallible `?` path risks uninitialized memory exposure / drop UB on early error."
                            if has_try_op
                            else "Vec::set_len bypasses initialization tracking; verify all elements [0..new_len] are initialized before set_len."
                        ),
                    )
                )
            if RX_RUST_RAW_SLICE.search(s) and not has_bounds_cmp:
                is_unsafe_fn_sig = bool(re.search(r"\bunsafe\s+fn\b", fn_slice[0] if fn_slice else ""))
                findings.append(
                    SystemsFinding(
                        severity="MEDIUM" if is_unsafe_fn_sig else "CRITICAL",
                        category="RUST_UNSAFE_SLICE_NO_BOUNDS",
                        language="rust",
                        file_path=sp.file_path,
                        line=lineno,
                        function=sp.name,
                        snippet=s[:130],
                        invariant_note=(
                            "Safe Rust `fn` constructs raw slice / unchecked index in `unsafe` block with 0 bounds checks (direct UB candidate)."
                            if not is_unsafe_fn_sig
                            else "Raw slice/unchecked index without local bounds check inside `unsafe fn`; verify all safe callers enforce preconditions."
                        ),
                    )
                )

        if sp.language == "c_cpp":
            m_mc = RX_CPP_MEMCPY.search(s)
            if m_mc:
                size_arg = m_mc.group(1).strip()
                is_const_sizeof = bool(re.fullmatch(r"(?:sizeof\s*\([^)]+\)|\d+)", size_arg))
                if not is_const_sizeof and not has_bounds_cmp:
                    findings.append(
                        SystemsFinding(
                            severity="HIGH",
                            category="CPP_MEMCPY_VARIABLE_LEN_NO_BOUND",
                            language="c_cpp",
                            file_path=sp.file_path,
                            line=lineno,
                            function=sp.name,
                            snippet=s[:130],
                            invariant_note=f"Variable length `{size_arg[:40]}` passed to memcpy/memmove without visible bounds check in function.",
                        )
                    )

    if sp.language == "c_cpp":
        joined_fn = "\n".join(fn_slice)
        m_cap = RX_CPP_ASYNC_CAPTURE.search(joined_fn)
        if m_cap:
            rel_off = joined_fn.count("\n", 0, m_cap.start())
            findings.append(
                SystemsFinding(
                    severity="HIGH",
                    category="CPP_ASYNC_DANGLING_CAPTURE",
                    language="c_cpp",
                    file_path=sp.file_path,
                    line=sp.start_line + rel_off,
                    function=sp.name,
                    snippet=fn_slice[min(rel_off, len(fn_slice) - 1)].strip()[:130],
                    invariant_note="Async/thread task captures `[&]` or `[this]` by raw reference; verify object/stack lifetime outlives callback.",
                )
            )

    return findings


def scan_systems_invariants(repo: Path, include_tests: bool = False, top_n: int = 50) -> dict:
    repo = repo.resolve()
    findings: list[SystemsFinding] = []
    files_scanned = 0
    functions_scanned = 0

    for abs_p, rel_p, lang in source_auditor.iter_source_files(repo, include_tests=include_tests):
        if lang not in SYSTEMS_LANGS:
            continue
        try:
            text = abs_p.read_text("utf-8", errors="replace")
        except OSError:
            continue
        files_scanned += 1
        raw_lines = text.splitlines()

        # File-level check: `unsafe impl Send / Sync` in Rust files holding raw pointers
        if lang == "rust" and ("*const " in text or "*mut " in text or "NonNull<" in text):
            for idx, ln in enumerate(raw_lines, 1):
                if RX_RUST_SEND_SYNC.search(ln):
                    findings.append(
                        SystemsFinding(
                            severity="MEDIUM",
                            category="RUST_RAW_PTR_SEND_SYNC",
                            language="rust",
                            file_path=rel_p,
                            line=idx,
                            function="<impl>",
                            snippet=ln.strip()[:130],
                            invariant_note="Manual `unsafe impl Send/Sync` in module with raw pointers; verify thread-safety & aliasing guarantees.",
                        )
                    )

        spans = source_auditor._extract_brace_functions(rel_p, lang, text)
        functions_scanned += len(spans)
        for sp in spans:
            findings.extend(_audit_function_span(sp, raw_lines))

    sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
    findings.sort(key=lambda f: (sev_rank.get(f.severity, 9), f.file_path, f.line))
    by_cat: dict[str, int] = {}
    for f in findings:
        by_cat[f.category] = by_cat.get(f.category, 0) + 1

    return {
        "repo": str(repo),
        "systems_files_scanned": files_scanned,
        "functions_scanned": functions_scanned,
        "findings_total": len(findings),
        "by_category": by_cat,
        "findings": [asdict(f) for f in findings[: max(1, top_n)]],
    }


def run_self_test() -> dict:
    """Deterministic self-test + negative control used by Guardian G19."""
    with tempfile.TemporaryDirectory(prefix="trazer_sys_") as td:
        root = Path(td)
        (root / "decoder.cpp").write_text(
            "#include <cstdlib>\n#include <cstring>\n#include <thread>\n\n"
            "void* decode_packet_vuln(size_t count, size_t stride, const char* src, size_t n) {\n"
            "    void* buf = malloc(count * stride);\n"
            "    memcpy(buf, src, n);\n"
            "    std::thread([&]() { memcpy(buf, src, 4); }).detach();\n"
            "    return buf;\n"
            "}\n\n"
            "void* decode_packet_safe(size_t count, size_t stride) {\n"
            "    size_t total = 0;\n"
            "    if (__builtin_mul_overflow(count, stride, &total)) return nullptr;\n"
            "    return malloc(count * stride);\n"
            "}\n",
            encoding="utf-8",
        )
        (root / "buffer.rs").write_text(
            "pub fn read_into_uninit_vuln(r: &mut dyn std::io::Read, n: usize) -> std::io::Result<Vec<u8>> {\n"
            "    let mut v = Vec::with_capacity(1usize << n);\n"
            "    unsafe { v.set_len(n); }\n"
            "    r.read_exact(&mut v)?;\n"
            "    Ok(v)\n"
            "}\n\n"
            "pub unsafe fn slice_no_check_vuln(p: *const u8, len: usize) -> &'static [u8] {\n"
            "    std::slice::from_raw_parts(p, len)\n"
            "}\n",
            encoding="utf-8",
        )

        res = scan_systems_invariants(root)
        cats = {f["category"] for f in res["findings"]}
        fns = {f["function"] for f in res["findings"]}
        required_cats = {
            "ALLOC_ARITHMETIC_OVERFLOW",
            "CPP_MEMCPY_VARIABLE_LEN_NO_BOUND",
            "CPP_ASYNC_DANGLING_CAPTURE",
            "RUST_UNSAFE_SET_LEN_GAP",
            "RUST_UNSAFE_SLICE_NO_BOUNDS",
        }
        missing = required_cats - cats
        if missing:
            raise AssertionError(f"systems_invariant_auditor missed categories: {missing} (got {cats})")
        if "decode_packet_safe" in fns:
            raise AssertionError("Negative control failed: __builtin_mul_overflow safe function was falsely flagged!")

    return {
        "status": "PASS",
        "findings_total": res["findings_total"],
        "categories_verified": sorted(required_cats),
        "safe_control_excluded": True,
    }


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="Trazer C/C++, Rust & Go memory, overflow & lifetime invariant auditor")
    sub = ap.add_subparsers(dest="subcmd", required=True)

    p_sc = sub.add_parser("scan", help="Scan C/C++, Rust, and Go code for memory/overflow/lifetime invariant gaps")
    p_sc.add_argument("repo", help="Path to local repository")
    p_sc.add_argument("--top", type=int, default=40)
    p_sc.add_argument("--include-tests", action="store_true")
    p_sc.add_argument("--json", action="store_true")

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
            else f"[PASS] systems_invariant_auditor self-test: findings={res['findings_total']} ({len(res['categories_verified'])} classes), safe_control_excluded=True"
        )
        return 0

    if args.subcmd == "scan":
        res = scan_systems_invariants(Path(args.repo), include_tests=args.include_tests, top_n=args.top)
        if args.json:
            print(json.dumps(res, indent=2, ensure_ascii=False))
        else:
            print(
                f"=== TRAZER SYSTEMS MEMORY & ARITHMETIC AUDITOR ===\n"
                f"Scanned {res['systems_files_scanned']} C/C++/Rust/Go files ({res['functions_scanned']} functions) -> "
                f"{res['findings_total']} invariant leads"
            )
            for idx, f in enumerate(res["findings"], 1):
                print(
                    f"  #{idx:<2} [{f['severity']:<8}] {f['file_path']}:{f['line']} fn `{f['function']}` "
                    f"[{f['category']}]\n       {f['snippet']}\n       -> {f['invariant_note']}"
                )
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
