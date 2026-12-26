#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
source_auditor.py — Deterministic Source-First Static Surface, Variant & Dedup Auditor

Pure Python 3 stdlib static analyzer for personal/internal software projects, open-source
repositories, and authorized vulnerability research. Strictly read-only: never executes
target code and never performs network probes against targets.

Subcommands:
  surface   Map language breakdown, unfuzzed trust boundaries, and top sink hotspots
  variants  Function-level sibling variant analysis (Python AST + brace-balanced spans)
            to pinpoint handlers/resolvers/parsers missing a peer security guard
  dedup     Pre-submission duplicate risk check against local git history & changelogs
  self-test Deterministic offline verification suite (used by G11 in regression_harness)
"""
from __future__ import annotations

import argparse
import ast
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterable

try:
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
except Exception:
    pass

SKIP_DIRS = {
    ".git",
    "__pycache__",
    "node_modules",
    "vendor",
    "third_party",
    "3rdparty",
    "external",
    "dist",
    "build",
    "out",
    "target",
    ".venv",
    "venv",
    ".next",
    ".nuxt",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
    "coverage",
    ".gradle",
    ".idea",
}

TEST_DIR_MARKERS = {
    "test",
    "tests",
    "__tests__",
    "testing",
    "testdata",
    "fixtures",
    "mocks",
    "__mocks__",
    "examples",
    "example",
    "benches",
    "benchmarks",
    "docs",
    "findings",
}

LANG_BY_EXT = {
    ".py": "python",
    ".rs": "rust",
    ".go": "go",
    ".c": "c_cpp",
    ".cc": "c_cpp",
    ".cpp": "c_cpp",
    ".cxx": "c_cpp",
    ".h": "c_cpp",
    ".hpp": "c_cpp",
    ".ts": "ts_js",
    ".tsx": "ts_js",
    ".js": "ts_js",
    ".jsx": "ts_js",
    ".mjs": "ts_js",
    ".java": "java_kotlin",
    ".kt": "java_kotlin",
    ".php": "php_hack",
    ".hack": "php_hack",
    ".hh": "php_hack",
}

MAX_FILE_BYTES = 1_500_000

# Strictly analytical trust-boundary sink signatures (category, weight, regex, note)
TRUST_SINKS: list[tuple[str, int, re.Pattern[str], str]] = [
    (
        "MEMORY_UNSAFE_FFI",
        5,
        re.compile(
            r"\b(?:unsafe\s*\{|transmute\b|from_raw_parts(?:_mut)?\b|get_unchecked(?:_mut)?\b|"
            r"set_len\b|memcpy\s*\(|memmove\s*\(|realloc\s*\(|alloca\s*\(|JNIEnv\b|ctypes\.|cffi\.)"
        ),
        "Memory-safety / FFI / raw-pointer boundary",
    ),
    (
        "UNBOUNDED_ALLOC_DOS",
        4,
        re.compile(
            r"(?:\bwith_capacity\s*\(|\breserve_exact\s*\(|\bmake\s*\(\s*\[\]\s*(?:byte|u8|[A-Za-z0-9_*]+)\s*,|"
            r"\bmalloc\s*\(|\bcalloc\s*\(|\brealloc\s*\(|\bio(?:util)?\.ReadAll\s*\(|"
            r"\b(?:lzma|zstd|zlib|flate|gzip)\.(?:NewReader|decompress|open)\s*\()",
        ),
        "Resource allocation / decompression amplification boundary",
    ),
    (
        "DESERIALIZATION_PARSER",
        5,
        re.compile(
            r"\b(?:pickle\.loads?\b|yaml\.(?:load|unsafe_load)\b|torch\.load\b|marshal\.loads?\b|"
            r"ObjectInputStream\b|readObject\s*\(|unserialize\s*\(|bincode::|rkyv::|"
            r"serde_json::from_|protobuf|asn1|decode_header|parse_frame| CheckBytes\b|validate_bytecheck)"
        ),
        "Untrusted parser / deserialization boundary",
    ),
    (
        "AUTHZ_GRAPHQL_TENANT",
        4,
        re.compile(
            r"(?:@(?:Mutation|Query|Authorized|RequirePermission)\b|\bdef\s+resolve_[a-zA-Z0-9_]+\b|"
            r"\b(?:viewer_id|tenant_id|workspace_id|org_id|account_id|ad_account_id|business_id)\b|"
            r"\b(?:PrivacyPolicy|EntPrivacy|check_permission|has_permission|can_viewer)\b)"
        ),
        "Multi-tenant / GraphQL / authorization boundary",
    ),
    (
        "CRYPTO_SIGNATURE_OAUTH",
        4,
        re.compile(
            r"\b(?:redirect_uri\b|postMessage\s*\(|verify_signature\b|hmac\.new\b|"
            r"compare_digest\b|jwt\.decode\b|client_secret\b|oauth_state\b)"
        ),
        "OAuth / JWT / webhook cryptographic verification boundary",
    ),
    (
        "PATH_ARCHIVE_FS",
        4,
        re.compile(
            r"\b(?:extractall\s*\(|ZipInputStream\b|tar\.NewReader\b|canonicalize\s*\(|"
            r"realpath\s*\(|readlink\s*\(|symlink\s*\()"
        ),
        "Archive extraction / symlink / path canonicalization boundary",
    ),
    (
        "SSRF_URL_FETCH",
        3,
        re.compile(
            r"\b(?:requests\.(?:get|post|request)\s*\(|urllib\.request\.urlopen\s*\(|"
            r"http\.(?:Get|Post|NewRequest)\s*\(|reqwest::|curl_exec\s*\(|webhook_url\b|callback_url\b)"
        ),
        "Outbound URL / webhook fetch boundary",
    ),
    (
        "PROCESS_CODE_EXEC_SINK",
        5,
        re.compile(
            r"(?:shell\s*=\s*True|\bos\.system\s*\(|\beval\s*\(|\bexec\s*\(|"
            r"\bCommand::new\s*\(|\bexec\.Command\s*\(|Runtime\.getRuntime\(\)\.exec\s*\()"
        ),
        "Dynamic execution / command boundary",
    ),
]

AUTO_GUARD_RX = re.compile(
    r"\b(?:"
    r"(?:check|verify|validate|require|ensure|assert|enforce|authorize|authenticate|guard)"
    r"_[a-zA-Z0-9_]{2,40}"
    r"|"
    r"(?:check|verify|validate|require|ensure|assert|enforce|authorize|authenticate)"
    r"(?:Perm|Permission|Auth|Role|Viewer|Access|Token|Sig|Signature|Origin|Scope|Owner|Tenant|Admin|Bound|Bounds|Limit|Size|ACL|Csrf|Nonce|State)[a-zA-Z0-9_]*"
    r")\b"
)

AUTO_GUARD_BLACKLIST = {
    "assert_eq",
    "assert_ne",
    "debug_assert_eq",
    "debug_assert_ne",
    "assert_matches",
    "check_status",
    "validate_utf8",
}

TRIVIAL_FN_NAMES = {
    "new",
    "default",
    "fmt",
    "clone",
    "drop",
    "len",
    "is_empty",
    "as_str",
    "as_bytes",
    "to_string",
    "from",
    "into",
    "hash",
    "eq",
    "cmp",
    "partial_cmp",
    "__init__",
    "__repr__",
    "__str__",
    "__len__",
    "__eq__",
    "__hash__",
    "constructor",
    "toString",
    "valueOf",
    "main",
    "init",
}


@dataclass
class SinkHit:
    category: str
    line: int
    weight: int
    snippet: str


@dataclass
class FileHotspot:
    path: str
    language: str
    loc: int
    score: int
    categories: list[str]
    has_nearby_fuzzer: bool
    hits: list[SinkHit] = field(default_factory=list)


@dataclass
class FunctionSpan:
    file_path: str
    language: str
    name: str
    cohort_key: str
    start_line: int
    end_line: int
    decorators: list[str]
    body: str


@dataclass
class VariantCandidate:
    cohort: str
    guard: str
    guarded_peers: int
    total_peers: int
    coverage_ratio: float
    missing_function: str
    file_path: str
    line: int
    peer_examples: list[str]


def is_test_path(rel_parts: tuple[str, ...], filename: str) -> bool:
    low_name = filename.lower()
    if any(p.lower() in TEST_DIR_MARKERS for p in rel_parts[:-1]):
        return True
    if (
        low_name.startswith("test_")
        or low_name.endswith("_test.py")
        or low_name.endswith("_test.go")
        or low_name.endswith("_test.rs")
        or low_name.endswith(".test.ts")
        or low_name.endswith(".spec.ts")
        or low_name.endswith(".test.tsx")
        or low_name.endswith(".spec.tsx")
        or low_name.endswith(".test.js")
        or low_name.endswith(".spec.js")
        or low_name.endswith("test.java")
        or low_name.endswith("test.kt")
    ):
        return True
    return False


def iter_source_files(root: Path, include_tests: bool = False) -> Iterable[tuple[Path, str, str]]:
    """Yield (abs_path, rel_posix_path, language) for supported non-ignored source files."""
    root = root.resolve()
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = sorted(
            d for d in dirs if d not in SKIP_DIRS and not d.startswith(".git")
        )
        for fn in sorted(files):
            if fn.endswith((".min.js", ".bundle.js", ".d.ts", ".pb.go", "_pb2.py")):
                continue
            ext = os.path.splitext(fn)[1].lower()
            lang = LANG_BY_EXT.get(ext)
            if not lang:
                continue
            abs_p = Path(dirpath) / fn
            try:
                if abs_p.stat().st_size > MAX_FILE_BYTES:
                    continue
            except OSError:
                continue
            rel_parts = abs_p.relative_to(root).parts
            if not include_tests and is_test_path(rel_parts, fn):
                continue
            yield abs_p, "/".join(rel_parts), lang


def _detect_fuzz_targets(root: Path) -> set[str]:
    fuzzed_stems: set[str] = set()
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        rel_dir = Path(dirpath).relative_to(root).as_posix().lower()
        in_fuzz_dir = "fuzz" in rel_dir
        for fn in files:
            low = fn.lower()
            if in_fuzz_dir or "fuzz" in low:
                stem = os.path.splitext(low)[0].replace("fuzz_", "").replace("_fuzz", "")
                if stem:
                    fuzzed_stems.add(stem)
            elif low.endswith((".c", ".cc", ".cpp", ".rs", ".go", ".py")):
                p = Path(dirpath) / fn
                try:
                    if p.stat().st_size <= 250_000:
                        txt = p.read_text("utf-8", errors="replace")
                        if "LLVMFuzzerTestOneInput" in txt or "fuzz_target!" in txt or "func Fuzz" in txt:
                            stem = os.path.splitext(low)[0]
                            fuzzed_stems.add(stem)
                except OSError:
                    pass
    return fuzzed_stems


def scan_surface(
    repo: Path,
    top_n: int = 20,
    category_filter: str | None = None,
    include_tests: bool = False,
) -> dict:
    repo = repo.resolve()
    if not repo.is_dir():
        raise FileNotFoundError(f"Repository directory not found: {repo}")

    lang_files: Counter[str] = Counter()
    lang_loc: Counter[str] = Counter()
    cat_totals: Counter[str] = Counter()
    hotspots: list[FileHotspot] = []

    security_docs = [
        rel
        for rel in (
            "SECURITY.md",
            ".github/SECURITY.md",
            "docs/SECURITY.md",
            "CONTRIBUTING.md",
            "ARCHITECTURE.md",
            "docs/architecture.md",
        )
        if (repo / rel).is_file()
    ]
    fuzzed_stems = _detect_fuzz_targets(repo)

    for abs_p, rel_p, lang in iter_source_files(repo, include_tests=include_tests):
        try:
            text = abs_p.read_text("utf-8", errors="replace")
        except OSError:
            continue
        lines = text.splitlines()
        loc = len(lines)
        lang_files[lang] += 1
        lang_loc[lang] += loc

        file_hits: list[SinkHit] = []
        cats_seen: set[str] = set()
        for lineno, raw_line in enumerate(lines, 1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith(("//", "#", "/*", "*")):
                continue
            for cat, weight, rx, _note in TRUST_SINKS:
                if category_filter and cat != category_filter.upper():
                    continue
                if rx.search(stripped):
                    cats_seen.add(cat)
                    cat_totals[cat] += 1
                    if len(file_hits) < 12:
                        file_hits.append(
                            SinkHit(
                                category=cat,
                                line=lineno,
                                weight=weight,
                                snippet=stripped[:140],
                            )
                        )

        if not cats_seen:
            continue

        stem_low = os.path.splitext(os.path.basename(rel_p).lower())[0]
        has_fuzzer = stem_low in fuzzed_stems
        per_cat_counts: Counter[str] = Counter()
        raw_weight = 0
        for h in file_hits:
            per_cat_counts[h.category] += 1
            if per_cat_counts[h.category] == 1:
                raw_weight += h.weight
            elif per_cat_counts[h.category] <= 4:
                raw_weight += 1
        # Cross-boundary multiplier: files mixing parser/deser + unsafe/alloc or authz + fetch rank higher
        diversity_bonus = max(0, len(cats_seen) - 1) * 8
        unfuzzed_bonus = 6 if (not has_fuzzer and ("MEMORY_UNSAFE_FFI" in cats_seen or "DESERIALIZATION_PARSER" in cats_seen or "UNBOUNDED_ALLOC_DOS" in cats_seen)) else 0
        total_score = raw_weight + diversity_bonus + unfuzzed_bonus

        hotspots.append(
            FileHotspot(
                path=rel_p,
                language=lang,
                loc=loc,
                score=total_score,
                categories=sorted(cats_seen),
                has_nearby_fuzzer=has_fuzzer,
                hits=file_hits[:6],
            )
        )

    hotspots.sort(key=lambda h: (-h.score, -len(h.categories), h.path))
    return {
        "repo": str(repo),
        "security_docs": security_docs,
        "fuzz_targets_detected": len(fuzzed_stems),
        "languages": {
            k: {"files": lang_files[k], "loc": lang_loc[k]}
            for k in sorted(lang_files, key=lambda x: -lang_loc[x])
        },
        "category_hit_totals": dict(cat_totals.most_common()),
        "hotspots": [asdict(h) for h in hotspots[: max(1, top_n)]],
        "total_hotspot_files": len(hotspots),
    }


def _strip_comments_for_guard_scan(text: str, lang: str) -> str:
    """Strip comments so `# TODO: check_permission()` is never mistaken for an active guard!"""
    if lang == "python":
        out_lines = []
        for ln in text.splitlines():
            # Strip trailing/full-line Python comments outside quotes conservatively
            s = ln.lstrip()
            if s.startswith("#"):
                continue
            out_lines.append(ln.split("#", 1)[0])
        return "\n".join(out_lines)
    # Strip /* ... */ block comments and // single-line comments
    no_block = re.sub(r"/\*.*?\*/", " ", text, flags=re.DOTALL)
    out_lines = []
    for ln in no_block.splitlines():
        s = ln.lstrip()
        if s.startswith("//"):
            continue
        out_lines.append(ln.split("//", 1)[0])
    return "\n".join(out_lines)


def _role_prefix(fn_name: str, decorators: list[str]) -> str:
    for dec in decorators:
        low_d = dec.lower()
        for tag in ("mutation", "query", "post", "put", "delete", "patch", "get", "route", "rpc", "authorized"):
            if tag in low_d:
                return f"decorator:{tag}"
    m = re.match(r"^([a-zA-Z]+)_", fn_name)
    if m and len(m.group(1)) >= 3:
        return f"prefix:{m.group(1).lower()}"
    m_camel = re.match(r"^(resolve|handle|on|do|parse|decode|deserialize|execute|mutate|create|update|delete|fetch|load)[A-Z]", fn_name)
    if m_camel:
        return f"prefix:{m_camel.group(1).lower()}"
    return "module_peers"


def _extract_python_functions(rel_path: str, text: str) -> list[FunctionSpan]:
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return []
    lines = text.splitlines()
    spans: list[FunctionSpan] = []
    parent_dir = os.path.dirname(rel_path) or "."

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.name in TRIVIAL_FN_NAMES or (node.name.startswith("__") and node.name.endswith("__")):
                continue
            start = node.lineno
            end = getattr(node, "end_lineno", start) or start
            if end - start < 1:
                continue
            decs = []
            for d in node.decorator_list:
                try:
                    decs.append(ast.unparse(d))
                except Exception:
                    decs.append("")
            raw_body = "\n".join(lines[max(0, start - 1) : min(len(lines), end)])
            body_text = _strip_comments_for_guard_scan(raw_body, "python")
            role = _role_prefix(node.name, decs)
            cohort = f"{rel_path}::{role}" if role != "module_peers" else f"{parent_dir}/{os.path.basename(rel_path)}::peers"
            spans.append(
                FunctionSpan(
                    file_path=rel_path,
                    language="python",
                    name=node.name,
                    cohort_key=cohort,
                    start_line=start,
                    end_line=end,
                    decorators=decs,
                    body=body_text,
                )
            )
    return spans


_BRACE_FN_PATTERNS: dict[str, re.Pattern[str]] = {
    "rust": re.compile(
        r"^\s*(?:pub(?:\([^)]+\))?\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*[<(]"
    ),
    "go": re.compile(
        r"^\s*func\s+(?:\([^)]+\)\s+)?([a-zA-Z_][a-zA-Z0-9_]*)\s*\("
    ),
    "ts_js": re.compile(
        r"^\s*(?:export\s+)?(?:default\s+)?(?:public\s+|private\s+|protected\s+)?(?:static\s+)?(?:async\s+)?"
        r"(?:function\s+)?([a-zA-Z_$][a-zA-Z0-9_$]*)\s*(?:<[^>]+>)?\s*\([^;]*$"
    ),
    "java_kotlin": re.compile(
        r"^\s*(?:public|protected|private|internal|override|suspend|fun|static|final|\s)+"
        r"(?:[A-Za-z0-9_<>,.?\[\]]+\s+)?([a-zA-Z_][a-zA-Z0-9_]*)\s*\([^;]*$"
    ),
    "php_hack": re.compile(
        r"^\s*(?:public|protected|private|static|async|final|\s)*function\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\("
    ),
    "c_cpp": re.compile(
        r"^\s*(?:static\s+|inline\s+|virtual\s+|explicit\s+|constexpr\s+)*"
        r"[A-Za-z_][A-Za-z0-9_:*&<>,\s]+\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\([^;]*$"
    ),
}

_CONTROL_KEYWORDS = {
    "if",
    "for",
    "while",
    "switch",
    "catch",
    "match",
    "loop",
    "return",
    "sizeof",
    "typeof",
    "delete",
}


def _count_braces_clean(line: str) -> tuple[int, int]:
    """Count '{' and '}' outside string literals and single-line comments."""
    opens = 0
    closes = 0
    in_str: str | None = None
    esc = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == in_str:
                in_str = None
        else:
            if ch == "/" and i + 1 < n and line[i + 1] == "/":
                break
            if ch == "#" and i == 0:
                break
            if ch == "'":
                # Distinguish char literal ('x', '\n', '\u{10}') from Rust lifetime ('a, 'static, '_)
                close_idx = line.find("'", i + 1)
                if close_idx != -1 and (
                    close_idx == i + 2
                    or (i + 1 < n and line[i + 1] == "\\" and close_idx <= i + 12)
                ):
                    i = close_idx + 1
                    continue
            elif ch in ('"', "`"):
                in_str = ch
            elif ch == "{":
                opens += 1
            elif ch == "}":
                closes += 1
        i += 1
    return opens, closes


def _extract_brace_functions(rel_path: str, lang: str, text: str) -> list[FunctionSpan]:
    rx = _BRACE_FN_PATTERNS.get(lang)
    if not rx:
        return []
    lines = text.splitlines()
    spans: list[FunctionSpan] = []
    n = len(lines)
    i = 0
    pending_decorators: list[str] = []

    while i < n:
        raw = lines[i]
        stripped = raw.strip()
        if stripped.startswith(("@", "#[")):
            pending_decorators.append(stripped)
            i += 1
            continue

        m = rx.match(raw)
        if not m:
            if stripped and not stripped.startswith(("//", "/*", "*")):
                pending_decorators = []
            i += 1
            continue

        fn_name = m.group(1)
        if fn_name in _CONTROL_KEYWORDS or fn_name in TRIVIAL_FN_NAMES:
            pending_decorators = []
            i += 1
            continue

        # Locate opening brace within next 6 signature lines
        brace_depth = 0
        opened = False
        sig_end = min(n, i + 7)
        j = i
        while j < sig_end:
            op, cl = _count_braces_clean(lines[j])
            if op > 0:
                opened = True
            brace_depth += op - cl
            if opened:
                break
            if ";" in lines[j]:
                break
            j += 1

        if not opened:
            pending_decorators = []
            i += 1
            continue

        start_line = i + 1
        k = j + 1
        while k < n and brace_depth > 0 and (k - i) < 600:
            op, cl = _count_braces_clean(lines[k])
            brace_depth += op - cl
            k += 1

        end_line = k
        if end_line - start_line >= 2:
            raw_body = "\n".join(lines[i:end_line])
            body_text = _strip_comments_for_guard_scan(raw_body, lang)
            role = _role_prefix(fn_name, pending_decorators)
            cohort = f"{rel_path}::{role}" if role != "module_peers" else f"{rel_path}::peers"
            spans.append(
                FunctionSpan(
                    file_path=rel_path,
                    language=lang,
                    name=fn_name,
                    cohort_key=cohort,
                    start_line=start_line,
                    end_line=end_line,
                    decorators=list(pending_decorators),
                    body=body_text,
                )
            )
        pending_decorators = []
        i = max(i + 1, end_line)

    return spans


def hunt_variants(
    repo: Path,
    guard_pattern: str | None = None,
    auto_mode: bool = False,
    min_peers: int = 3,
    min_ratio: float = 0.60,
    include_tests: bool = False,
) -> dict:
    repo = repo.resolve()
    if not guard_pattern and not auto_mode:
        auto_mode = True

    cohorts: dict[str, list[FunctionSpan]] = defaultdict(list)
    files_scanned = 0
    functions_scanned = 0

    for abs_p, rel_p, lang in iter_source_files(repo, include_tests=include_tests):
        try:
            text = abs_p.read_text("utf-8", errors="replace")
        except OSError:
            continue
        files_scanned += 1
        if lang == "python":
            fn_spans = _extract_python_functions(rel_p, text)
        else:
            fn_spans = _extract_brace_functions(rel_p, lang, text)
        functions_scanned += len(fn_spans)
        for sp in fn_spans:
            cohorts[sp.cohort_key].append(sp)

    candidates: list[VariantCandidate] = []
    explicit_rx = re.compile(guard_pattern) if guard_pattern else None

    for cohort_key, spans in cohorts.items():
        if len(spans) < max(2, min_peers):
            continue

        guards_to_check: list[tuple[str, re.Pattern[str]]] = []
        if explicit_rx is not None:
            guards_to_check.append((guard_pattern or "", explicit_rx))
        if auto_mode:
            discovered: Counter[str] = Counter()
            for sp in spans:
                found_in_fn = {
                    g for g in AUTO_GUARD_RX.findall(sp.body)
                    if g not in AUTO_GUARD_BLACKLIST
                }
                # Do not count a guard calling itself in its own definition
                found_in_fn.discard(sp.name)
                for g in found_in_fn:
                    discovered[g] += 1
            for g_name, count in discovered.items():
                if count >= max(2, min_peers - 1):
                    guards_to_check.append((g_name, re.compile(rf"\b{re.escape(g_name)}\b")))

        seen_pairs: set[tuple[str, str]] = set()
        for g_label, g_rx in guards_to_check:
            guarded = [sp for sp in spans if sp.name != g_label and (g_rx.search(sp.body) or any(g_rx.search(d) for d in sp.decorators))]
            unguarded = [sp for sp in spans if sp.name != g_label and sp not in guarded]
            relevant_total = len(guarded) + len(unguarded)
            if relevant_total < max(2, min_peers) or not guarded or not unguarded:
                continue
            ratio = len(guarded) / relevant_total
            if ratio < min_ratio:
                continue
            peer_names = [f"{p.name}@L{p.start_line}" for p in guarded[:4]]
            for miss in unguarded:
                pair_key = (g_label, f"{miss.file_path}:{miss.start_line}:{miss.name}")
                if pair_key in seen_pairs:
                    continue
                seen_pairs.add(pair_key)
                candidates.append(
                    VariantCandidate(
                        cohort=cohort_key,
                        guard=g_label,
                        guarded_peers=len(guarded),
                        total_peers=relevant_total,
                        coverage_ratio=round(ratio, 3),
                        missing_function=miss.name,
                        file_path=miss.file_path,
                        line=miss.start_line,
                        peer_examples=peer_names,
                    )
                )

    candidates.sort(key=lambda c: (-c.coverage_ratio, -c.guarded_peers, c.file_path, c.line))
    return {
        "repo": str(repo),
        "mode": "explicit+auto" if (guard_pattern and auto_mode) else ("explicit" if guard_pattern else "auto"),
        "files_scanned": files_scanned,
        "functions_scanned": functions_scanned,
        "cohorts_evaluated": len(cohorts),
        "variants_found": len(candidates),
        "candidates": [asdict(c) for c in candidates[:40]],
    }


def _detect_github_slug(repo: Path) -> str | None:
    if not (repo / ".git").exists():
        return None
    proc = subprocess.run(
        ["git", "-C", str(repo), "remote", "get-url", "origin"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    url = (proc.stdout or "").strip()
    m = re.search(r"github\.com[:/]([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?$", url)
    return m.group(1) if m else None


def _query_github_online_dedup(slug: str, tokens: list[str]) -> tuple[list[dict], str]:
    gh_bin = shutil.which("gh")
    if not gh_bin:
        return [], "gh_cli_not_found"

    search_q = " ".join(tokens[:5])
    upstream_hits: list[dict] = []

    # 1) GitHub Security Advisories (GHSA)
    adv_proc = subprocess.run(
        [gh_bin, "api", f"/repos/{slug}/security-advisories?per_page=30"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=15,
    )
    if adv_proc.returncode == 0 and adv_proc.stdout.strip().startswith("["):
        try:
            for adv in json.loads(adv_proc.stdout):
                blob = f"{adv.get('summary', '')} {adv.get('description', '')}".lower()
                matched = [t for t in tokens if t in blob]
                if matched:
                    upstream_hits.append(
                        {
                            "kind": "GHSA",
                            "id": adv.get("ghsa_id") or adv.get("cve_id") or "advisory",
                            "state": adv.get("state", "published"),
                            "title": (adv.get("summary") or "")[:120],
                            "url": adv.get("html_url", ""),
                            "matched_tokens": matched,
                            "ratio": round(len(matched) / len(tokens), 2),
                        }
                    )
        except Exception:
            pass

    # 2) Pull Requests (open & closed/merged fixes)
    for kind, subcmd in (("PR", "pr"), ("ISSUE", "issue")):
        proc = subprocess.run(
            [
                gh_bin,
                subcmd,
                "list",
                "--repo",
                slug,
                "--state",
                "all",
                "--limit",
                "12",
                "--search",
                search_q,
                "--json",
                "number,title,state,url",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
        )
        if proc.returncode == 0 and proc.stdout.strip().startswith("["):
            try:
                for item in json.loads(proc.stdout):
                    title_low = (item.get("title") or "").lower()
                    matched = [t for t in tokens if t in title_low] or tokens[:1]
                    upstream_hits.append(
                        {
                            "kind": kind,
                            "id": f"#{item.get('number')}",
                            "state": item.get("state", ""),
                            "title": (item.get("title") or "")[:120],
                            "url": item.get("url", ""),
                            "matched_tokens": matched,
                            "ratio": round(len(matched) / len(tokens), 2),
                        }
                    )
            except Exception:
                pass

    upstream_hits.sort(key=lambda x: -x["ratio"])
    return upstream_hits[:15], "queried_ok"


def check_dedup(
    repo: Path,
    query: str,
    limit: int = 80,
    online: bool = False,
    remote_slug: str | None = None,
) -> dict:
    repo = repo.resolve()
    tokens = [
        t.lower()
        for t in re.findall(r"[a-zA-Z0-9_./-]{3,}", query)
        if t.lower() not in {"the", "and", "for", "with", "from", "into", "bug", "vuln", "vulnerability", "issue"}
    ]
    if not tokens:
        raise ValueError("Query must contain at least one meaningful technical keyword (>= 3 chars)")

    commit_matches: list[dict] = []
    if (repo / ".git").exists():
        proc = subprocess.run(
            [
                "git",
                "-C",
                str(repo),
                "log",
                f"-n{max(10, min(500, limit))}",
                "--pretty=format:%h|%ad|%s",
                "--date=short",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        for line in proc.stdout.splitlines():
            parts = line.split("|", 2)
            if len(parts) != 3:
                continue
            sha, date_s, subj = parts
            low_subj = subj.lower()
            matched = [t for t in tokens if t in low_subj]
            if matched:
                commit_matches.append(
                    {
                        "sha": sha,
                        "date": date_s,
                        "subject": subj,
                        "matched_tokens": matched,
                        "ratio": round(len(matched) / len(tokens), 2),
                    }
                )

    doc_matches: list[dict] = []
    for doc_name in ("SECURITY.md", ".github/SECURITY.md", "CHANGELOG.md", "CHANGES.md", "HISTORY.md", "RELEASE_NOTES.md"):
        doc_p = repo / doc_name
        if not doc_p.is_file():
            continue
        try:
            lines = doc_p.read_text("utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for idx, ln in enumerate(lines, 1):
            low_ln = ln.lower()
            matched = [t for t in tokens if t in low_ln]
            if len(matched) >= max(1, min(2, len(tokens))):
                doc_matches.append(
                    {
                        "file": doc_name,
                        "line": idx,
                        "snippet": ln.strip()[:140],
                        "matched_tokens": matched,
                        "ratio": round(len(matched) / len(tokens), 2),
                    }
                )

    commit_matches.sort(key=lambda m: -m["ratio"])
    doc_matches.sort(key=lambda m: -m["ratio"])

    upstream_matches: list[dict] = []
    online_status = "offline_only"
    slug = remote_slug or (_detect_github_slug(repo) if online else None)
    if (online or remote_slug) and slug:
        try:
            upstream_matches, online_status = _query_github_online_dedup(slug, tokens)
        except Exception as exc:
            online_status = f"online_error:{type(exc).__name__}"

    top_ratio = max(
        [m["ratio"] for m in commit_matches]
        + [m["ratio"] for m in doc_matches]
        + [m["ratio"] for m in upstream_matches]
        + [0.0]
    )
    if top_ratio >= 0.75 and len(tokens) >= 2:
        verdict = "HIGH_DUP_RISK"
    elif top_ratio > 0.0:
        verdict = "REVIEW_CANDIDATES"
    else:
        verdict = "CLEAR_LOCAL_AND_UPSTREAM" if online_status == "queried_ok" else "CLEAR_LOCAL"

    return {
        "repo": str(repo),
        "remote_slug": slug,
        "online_status": online_status,
        "query": query,
        "tokens": tokens,
        "verdict": verdict,
        "top_overlap_ratio": top_ratio,
        "commit_matches": commit_matches[:15],
        "doc_matches": doc_matches[:15],
        "upstream_matches": upstream_matches,
        "mandatory_external_check": (
            f"Live GitHub GHSA/PR/Issue check completed against {slug}."
            if online_status == "queried_ok"
            else "Pass --online (or --remote owner/repo) on submission day to query live GitHub GHSA, PRs, and issues."
        ),
    }


def run_self_test() -> dict:
    """Deterministic self-test used by regression_harness Guardian G11."""
    with tempfile.TemporaryDirectory(prefix="trazer_src_audit_") as td:
        root = Path(td)
        (root / "SECURITY.md").write_text(
            "# Security Policy\nFixed CVE-2026-0001 in decode_legacy_frame bounds check.\n",
            encoding="utf-8",
        )
        pkg = root / "graphql_api"
        pkg.mkdir()
        (pkg / "mutations.py").write_text(
            "def check_viewer_permission(ctx, org_id):\n"
            "    if not ctx.can_access(org_id):\n"
            "        raise PermissionError('denied')\n\n"
            "def resolve_create_campaign(ctx, org_id, payload):\n"
            "    check_viewer_permission(ctx, org_id)\n"
            "    return {'ok': True}\n\n"
            "def resolve_update_campaign(ctx, org_id, payload):\n"
            "    check_viewer_permission(ctx, org_id)\n"
            "    return {'ok': True}\n\n"
            "def resolve_delete_campaign(ctx, org_id):\n"
            "    check_viewer_permission(ctx, org_id)\n"
            "    return {'deleted': True}\n\n"
            "def resolve_export_billing_tokens(ctx, org_id):\n"
            "    # BUG: forgot check_viewer_permission(ctx, org_id)!\n"
            "    return {'secret_export': org_id}\n",
            encoding="utf-8",
        )
        rs_dir = root / "codec"
        rs_dir.mkdir()
        (rs_dir / "frame.rs").write_text(
            "pub fn validate_frame_cap(sz: usize) -> bool { sz <= 65536 }\n\n"
            "pub fn decode_control_frame(buf: &[u8], sz: usize) -> Vec<u8> {\n"
            "    assert!(validate_frame_cap(sz));\n"
            "    Vec::with_capacity(sz)\n"
            "}\n\n"
            "pub fn decode_data_frame(buf: &[u8], sz: usize) -> Vec<u8> {\n"
            "    assert!(validate_frame_cap(sz));\n"
            "    Vec::with_capacity(sz)\n"
            "}\n\n"
            "pub fn decode_extension_frame(buf: &[u8], sz: usize) -> Vec<u8> {\n"
            "    unsafe { std::ptr::read(buf.as_ptr()) };\n"
            "    Vec::with_capacity(sz)\n"
            "}\n",
            encoding="utf-8",
        )

        surf = scan_surface(root, top_n=10)
        if surf["total_hotspot_files"] < 2:
            raise AssertionError(f"Expected >=2 hotspot files, got {surf['total_hotspot_files']}")
        top_path = surf["hotspots"][0]["path"]
        if "codec/frame.rs" != top_path:
            raise AssertionError(f"Expected codec/frame.rs #1 hotspot, got {top_path}")

        var_auto = hunt_variants(root, auto_mode=True, min_peers=3, min_ratio=0.60)
        missing_names = {c["missing_function"] for c in var_auto["candidates"]}
        if "resolve_export_billing_tokens" not in missing_names:
            raise AssertionError(f"Python AST variant missed resolve_export_billing_tokens: {missing_names}")
        if "decode_extension_frame" not in missing_names:
            raise AssertionError(f"Rust brace variant missed decode_extension_frame: {missing_names}")

        dedup_hit = check_dedup(root, "decode_legacy_frame bounds")
        if dedup_hit["verdict"] != "HIGH_DUP_RISK":
            raise AssertionError(f"Expected HIGH_DUP_RISK on SECURITY.md match, got {dedup_hit['verdict']}")
        dedup_clear = check_dedup(root, "graphql export_billing_tokens tenant bypass")
        if dedup_clear["verdict"] != "CLEAR_LOCAL":
            raise AssertionError(f"Expected CLEAR_LOCAL on novel finding, got {dedup_clear['verdict']}")

        return {
            "status": "PASS",
            "hotspots": surf["total_hotspot_files"],
            "variants_caught": sorted(missing_names),
            "dedup_verdicts": [dedup_hit["verdict"], dedup_clear["verdict"]],
        }


def _print_surface_human(res: dict) -> None:
    print(f"=== TRAZER SOURCE SURFACE AUDIT (read-only) ===\nRepo: {res['repo']}")
    print(f"Security docs : {', '.join(res['security_docs']) if res['security_docs'] else '(none found)'}")
    print(f"Fuzz harnesses: {res['fuzz_targets_detected']}")
    if res["languages"]:
        langs_s = ", ".join(f"{k} ({v['files']} files, {v['loc']} LOC)" for k, v in res["languages"].items())
        print(f"Languages     : {langs_s}")
    print(f"\n--- Top Trust-Boundary Hotspots ({len(res['hotspots'])} of {res['total_hotspot_files']}) ---")
    for idx, h in enumerate(res["hotspots"], 1):
        fuzz_tag = "fuzzed" if h["has_nearby_fuzzer"] else "UNFUZZED"
        cats = ", ".join(h["categories"])
        print(f"  #{idx:<2} [score={h['score']:>3} | {fuzz_tag}] {h['path']} ({h['loc']} LOC) -> {cats}")
        for hit in h["hits"][:3]:
            print(f"       L{hit['line']}: [{hit['category']}] {hit['snippet']}")


def _print_variants_human(res: dict) -> None:
    print(f"=== TRAZER VARIANT HUNTER ({res['mode']}) ===\nRepo: {res['repo']}")
    print(
        f"Scanned {res['files_scanned']} files / {res['functions_scanned']} functions across "
        f"{res['cohorts_evaluated']} peer cohorts."
    )
    if not res["candidates"]:
        print("No missing-guard sibling variants met the threshold.")
        return
    print(f"\n--- Missing-Guard Sibling Variants ({res['variants_found']}) ---")
    for idx, c in enumerate(res["candidates"], 1):
        pct = int(round(c["coverage_ratio"] * 100))
        print(
            f"  #{idx:<2} {c['file_path']}:{c['line']} -> fn `{c['missing_function']}` "
            f"OMITS `{c['guard']}` (enforced in {c['guarded_peers']}/{c['total_peers']} peers = {pct}%)"
        )
        print(f"       Guarded siblings: {', '.join(c['peer_examples'])}")


def _print_dedup_human(res: dict) -> None:
    print(f"=== TRAZER PRE-SUBMISSION DEDUP CHECK ===\nRepo   : {res['repo']}")
    print(f"Query  : {res['query']}")
    print(f"Verdict: {res['verdict']} (max token overlap={int(res['top_overlap_ratio']*100)}%)")
    for cm in res["commit_matches"][:8]:
        print(f"  [commit {cm['sha']} {cm['date']}] ({int(cm['ratio']*100)}%) {cm['subject']}")
    for dm in res["doc_matches"][:8]:
        print(f"  [{dm['file']}:L{dm['line']}] ({int(dm['ratio']*100)}%) {dm['snippet']}")
    for um in res.get("upstream_matches", [])[:8]:
        print(f"  [upstream {um['kind']} {um['id']} {um['state']}] ({int(um['ratio']*100)}%) {um['title']} {um['url']}")
    print(f"Note   : {res['mandatory_external_check']}")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="Trazer deterministic static source, variant & dedup auditor")
    sub = ap.add_subparsers(dest="subcmd", required=True)

    p_surf = sub.add_parser("surface", help="Map trust-boundary hotspots across a local repository")
    p_surf.add_argument("repo", help="Path to local repository")
    p_surf.add_argument("--top", type=int, default=20, help="Number of top hotspot files to display")
    p_surf.add_argument("--category", default=None, help="Filter by specific trust-boundary category")
    p_surf.add_argument("--include-tests", action="store_true", help="Include test/benchmark directories")
    p_surf.add_argument("--json", action="store_true", help="Output structured JSON")

    p_var = sub.add_parser("variants", help="Detect sibling functions omitting a peer security guard")
    p_var.add_argument("repo", help="Path to local repository")
    p_var.add_argument("--guard", default=None, help="Regex/symbol of security guard to check across siblings")
    p_var.add_argument("--auto", action="store_true", help="Auto-discover dominant guards in peer cohorts")
    p_var.add_argument("--min-peers", type=int, default=3, help="Minimum peer functions in cohort (default: 3)")
    p_var.add_argument("--min-ratio", type=float, default=0.60, help="Minimum guarded ratio (default: 0.60)")
    p_var.add_argument("--include-tests", action="store_true", help="Include test directories")
    p_var.add_argument("--json", action="store_true", help="Output structured JSON")

    p_ded = sub.add_parser("dedup", help="Check local git/docs and optional live GitHub GHSA/PRs/issues for duplicates")
    p_ded.add_argument("repo", help="Path to local repository")
    p_ded.add_argument("--query", required=True, help="Space-separated technical keywords of the candidate bug")
    p_ded.add_argument("--limit", type=int, default=100, help="Git commits to scan (default: 100)")
    p_ded.add_argument("--online", action="store_true", help="Also query live GitHub GHSA, PRs, and issues via `gh` CLI")
    p_ded.add_argument("--remote", default=None, help="Explicit GitHub owner/repo slug for online check")
    p_ded.add_argument("--json", action="store_true", help="Output structured JSON")

    p_st = sub.add_parser("self-test", help="Run offline deterministic verification suite")
    p_st.add_argument("--json", action="store_true", help="Output structured JSON")
    return ap


def main(argv: list[str] | None = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)

    if args.subcmd == "self-test":
        res = run_self_test()
        if args.json:
            print(json.dumps(res, indent=2, ensure_ascii=False))
        else:
            print(
                f"[PASS] source_auditor self-test: hotspots={res['hotspots']}, "
                f"variants={res['variants_caught']}, dedup={res['dedup_verdicts']}"
            )
        return 0

    if args.subcmd == "surface":
        res = scan_surface(Path(args.repo), top_n=args.top, category_filter=args.category, include_tests=args.include_tests)
        if args.json:
            print(json.dumps(res, indent=2, ensure_ascii=False))
        else:
            _print_surface_human(res)
        return 0

    if args.subcmd == "variants":
        res = hunt_variants(
            Path(args.repo),
            guard_pattern=args.guard,
            auto_mode=args.auto or (args.guard is None),
            min_peers=args.min_peers,
            min_ratio=args.min_ratio,
            include_tests=args.include_tests,
        )
        if args.json:
            print(json.dumps(res, indent=2, ensure_ascii=False))
        else:
            _print_variants_human(res)
        return 0

    if args.subcmd == "dedup":
        res = check_dedup(
            Path(args.repo),
            query=args.query,
            limit=args.limit,
            online=args.online,
            remote_slug=args.remote,
        )
        if args.json:
            print(json.dumps(res, indent=2, ensure_ascii=False))
        else:
            _print_dedup_human(res)
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
