#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
taint_tracer.py — Static AST Dataflow Taint & Cross-Function Call-Graph Dominator Tracer

Pure Python 3 stdlib static analyzer that eliminates two major blind spots of regex-only tools:
  1. `taint-py`: Real Python AST intra-procedural parameter-to-sink dataflow tracker. Tracks
     untrusted function arguments through assignments, f-strings, binary/format ops, container
     indexing, and attribute lookups into dangerous sinks, discounting paths dominated by
     explicit integer casts (`int(...)`), allowlist checks, or guard calls.
  2. `callchain`: Cross-language reverse call-graph & upstream-guard dominator tracer across
     Python, Rust, Go, C/C++, TypeScript/JS, Java/Kotlin, and PHP/Hack. Reconstructs caller
     chains (`entrypoint -> caller -> sink`) and reports whether any upstream caller already
     enforces a security guard (deterministically catching `FP-UPSTREAM-MIDDLEWARE-03`).

Strictly read-only static analysis; never executes target code.
"""
from __future__ import annotations

import argparse
import ast
import json
import os
import re
import sys
import tempfile
from collections import defaultdict
from dataclasses import asdict, dataclass, field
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

PYTHON_DANGEROUS_SINKS: dict[str, tuple[str, set[int] | None]] = {
    "eval": ("CODE_EXEC", {0}),
    "exec": ("CODE_EXEC", {0}),
    "os.system": ("COMMAND_EXEC", {0}),
    "os.popen": ("COMMAND_EXEC", {0}),
    "subprocess.run": ("COMMAND_EXEC", {0}),
    "subprocess.Popen": ("COMMAND_EXEC", {0}),
    "subprocess.call": ("COMMAND_EXEC", {0}),
    "subprocess.check_output": ("COMMAND_EXEC", {0}),
    "pickle.loads": ("UNSAFE_DESERIALIZATION", {0}),
    "pickle.load": ("UNSAFE_DESERIALIZATION", {0}),
    "marshal.loads": ("UNSAFE_DESERIALIZATION", {0}),
    "yaml.load": ("UNSAFE_DESERIALIZATION", {0}),
    "yaml.unsafe_load": ("UNSAFE_DESERIALIZATION", {0}),
    "torch.load": ("UNSAFE_DESERIALIZATION", {0}),
    "tarfile.open": ("ARCHIVE_BOUNDARY", {0}),
    "extractall": ("ARCHIVE_PATH_TRAVERSAL", None),
    "requests.get": ("SSRF_FETCH", {0}),
    "requests.post": ("SSRF_FETCH", {0}),
    "requests.request": ("SSRF_FETCH", {1}),
    "urllib.request.urlopen": ("SSRF_FETCH", {0}),
    "httpx.get": ("SSRF_FETCH", {0}),
    "httpx.post": ("SSRF_FETCH", {0}),
    "cursor.execute": ("SQL_QUERY_SINK", {0}),
    "session.execute": ("SQL_QUERY_SINK", {0}),
    "render_template_string": ("SSTI_SINK", {0}),
}

SANITIZER_CALLS = {
    "int",
    "float",
    "bool",
    "uuid.UUID",
    "UUID",
    "shlex.quote",
    "html.escape",
    "os.path.basename",
}

CALL_TOKEN_RX = re.compile(r"\b([a-zA-Z_][a-zA-Z0-9_]*)\s*\(")
GUARD_CALL_RX = source_auditor.AUTO_GUARD_RX


@dataclass
class TaintFinding:
    file_path: str
    function: str
    line: int
    sink_call: str
    sink_category: str
    tainted_expr: str
    source_params: list[str]
    guards_in_function: list[str]
    confidence: str


@dataclass
class FunctionNode:
    uid: str
    name: str
    file_path: str
    language: str
    start_line: int
    end_line: int
    is_entrypoint: bool
    guards: list[str]
    callees: list[str] = field(default_factory=list)


def _call_qualname(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _call_qualname(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    return ""


def _expr_taint_sources(node: ast.AST, env: dict[str, set[str]]) -> set[str]:
    """Recursively compute which untrusted parameter names taint `node`."""
    if isinstance(node, ast.Call):
        cname = _call_qualname(node.func)
        short = cname.split(".")[-1]
        if cname in SANITIZER_CALLS or short in SANITIZER_CALLS:
            return set()
        out: set[str] = set()
        for a in node.args:
            out |= _expr_taint_sources(a, env)
        for kw in node.keywords:
            out |= _expr_taint_sources(kw.value, env)
        if isinstance(node.func, ast.Attribute):
            out |= _expr_taint_sources(node.func.value, env)
        return out

    if isinstance(node, ast.Name):
        return set(env.get(node.id, set()))

    if isinstance(node, ast.JoinedStr):
        out = set()
        for v in node.values:
            if isinstance(v, ast.FormattedValue):
                out |= _expr_taint_sources(v.value, env)
        return out

    if isinstance(node, ast.BinOp):
        return _expr_taint_sources(node.left, env) | _expr_taint_sources(node.right, env)

    if isinstance(node, ast.Subscript):
        return _expr_taint_sources(node.value, env) | _expr_taint_sources(node.slice, env)

    if isinstance(node, ast.Attribute):
        return _expr_taint_sources(node.value, env)

    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        out = set()
        for elt in node.elts:
            out |= _expr_taint_sources(elt, env)
        return out

    if isinstance(node, ast.Dict):
        out = set()
        for k in node.keys:
            if k is not None:
                out |= _expr_taint_sources(k, env)
        for v in node.values:
            out |= _expr_taint_sources(v, env)
        return out

    if isinstance(node, ast.IfExp):
        return _expr_taint_sources(node.body, env) | _expr_taint_sources(node.orelse, env)

    return set()


def _is_constant_safe_sql(arg_node: ast.AST) -> bool:
    """Parameterized query `cursor.execute('SELECT ... WHERE id = ?', (uid,))` has constant arg[0]."""
    return isinstance(arg_node, ast.Constant) and isinstance(arg_node.value, str)


def _analyze_python_fn_ast(
    rel_path: str,
    fn_node: ast.FunctionDef | ast.AsyncFunctionDef,
) -> list[TaintFinding]:
    params = [
        a.arg
        for a in (
            list(fn_node.args.posonlyargs)
            + list(fn_node.args.args)
            + list(fn_node.args.kwonlyargs)
        )
        if a.arg not in ("self", "cls")
    ]
    if fn_node.args.vararg:
        params.append(fn_node.args.vararg.arg)
    if fn_node.args.kwarg:
        params.append(fn_node.args.kwarg.arg)
    if not params:
        return []

    env: dict[str, set[str]] = {p: {p} for p in params}
    guards_seen: list[str] = []
    findings: list[TaintFinding] = []

    for stmt in ast.walk(fn_node):
        if isinstance(stmt, ast.Call):
            cname = _call_qualname(stmt.func)
            short = cname.split(".")[-1]
            if GUARD_CALL_RX.match(short) and short not in guards_seen:
                guards_seen.append(short)

    # Sequential walk over top-level and nested statements preserving source line order
    ordered_nodes = sorted(
        [n for n in ast.walk(fn_node) if hasattr(n, "lineno")],
        key=lambda x: (getattr(x, "lineno", 0), getattr(x, "col_offset", 0)),
    )

    seen_lines: set[tuple[int, str]] = set()
    for node in ordered_nodes:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            tgt = node.targets[0].id
            src_taint = _expr_taint_sources(node.value, env)
            if src_taint:
                env[tgt] = src_taint
            elif tgt in env and tgt not in params:
                env.pop(tgt, None)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
            tgt = node.target.id
            src_taint = _expr_taint_sources(node.value, env)
            if src_taint:
                env[tgt] = src_taint

        elif isinstance(node, ast.Call):
            cname = _call_qualname(node.func)
            short = cname.split(".")[-1]
            sink_spec = PYTHON_DANGEROUS_SINKS.get(cname) or PYTHON_DANGEROUS_SINKS.get(short)
            if not sink_spec:
                continue
            category, arg_positions = sink_spec

            # yaml.load with SafeLoader is safe
            if cname == "yaml.load":
                kw_texts = [ast.unparse(kw.value) for kw in node.keywords if kw.arg == "Loader"]
                if any("SafeLoader" in t for t in kw_texts):
                    continue
            # torch.load with weights_only=True is hardened
            if cname == "torch.load":
                if any(
                    kw.arg == "weights_only" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                    for kw in node.keywords
                ):
                    continue
            # subprocess without shell=True using list constant/args is lower risk unless arg[0] itself is tainted command
            if category == "SQL_QUERY_SINK" and node.args and _is_constant_safe_sql(node.args[0]):
                continue

            tainted_params: set[str] = set()
            checked_exprs: list[str] = []
            if arg_positions is None:
                if isinstance(node.func, ast.Attribute):
                    tainted_params |= _expr_taint_sources(node.func.value, env)
                    checked_exprs.append(ast.unparse(node.func.value))
                for a in node.args:
                    tainted_params |= _expr_taint_sources(a, env)
                    checked_exprs.append(ast.unparse(a))
            else:
                for idx in arg_positions:
                    if idx < len(node.args):
                        a = node.args[idx]
                        tainted_params |= _expr_taint_sources(a, env)
                        checked_exprs.append(ast.unparse(a))
                for kw in node.keywords:
                    if kw.arg in ("url", "cmd", "command", "args", "query", "sql", "data", "stream"):
                        tainted_params |= _expr_taint_sources(kw.value, env)
                        checked_exprs.append(ast.unparse(kw.value))

            if not tainted_params:
                continue
            key = (node.lineno, cname)
            if key in seen_lines:
                continue
            seen_lines.add(key)

            conf = "HIGH" if not guards_seen else "MEDIUM_GUARD_PRESENT"
            findings.append(
                TaintFinding(
                    file_path=rel_path,
                    function=fn_node.name,
                    line=node.lineno,
                    sink_call=cname,
                    sink_category=category,
                    tainted_expr=", ".join(checked_exprs)[:120],
                    source_params=sorted(tainted_params),
                    guards_in_function=list(guards_seen),
                    confidence=conf,
                )
            )
    return findings


def scan_python_taint(repo: Path, include_tests: bool = False) -> dict:
    repo = repo.resolve()
    findings: list[TaintFinding] = []
    files_checked = 0

    for abs_p, rel_p, lang in source_auditor.iter_source_files(repo, include_tests=include_tests):
        if lang != "python":
            continue
        try:
            txt = abs_p.read_text("utf-8", errors="replace")
            tree = ast.parse(txt)
        except (OSError, SyntaxError):
            continue
        files_checked += 1
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                findings.extend(_analyze_python_fn_ast(rel_p, node))

    findings.sort(key=lambda f: (0 if f.confidence == "HIGH" else 1, f.file_path, f.line))
    return {
        "repo": str(repo),
        "python_files_analyzed": files_checked,
        "taint_paths_found": len(findings),
        "findings": [asdict(f) for f in findings[:60]],
    }


def _detect_is_entrypoint(sp: source_auditor.FunctionSpan, raw_header: str) -> bool:
    if any(
        any(tag in d.lower() for tag in ("route", "post", "get", "put", "delete", "mutation", "query", "rpc", "expose", "reactmethod", "export"))
        for d in sp.decorators
    ):
        return True
    if sp.name.startswith(("resolve_", "handle_", "api_", "rpc_", "on_", "Java_")):
        return True
    if sp.language == "rust" and "pub fn " in raw_header or "pub async fn " in raw_header:
        return True
    if sp.language == "go" and sp.name[:1].isupper():
        return True
    if sp.language == "ts_js" and "export " in raw_header:
        return True
    return False


def trace_callchains(
    repo: Path,
    target_symbol: str,
    max_depth: int = 5,
    include_tests: bool = False,
) -> dict:
    """Build cross-file reverse call chains to `target_symbol` and collect upstream guards."""
    repo = repo.resolve()
    nodes_by_uid: dict[str, FunctionNode] = {}
    uids_by_name: dict[str, list[str]] = defaultdict(list)

    for abs_p, rel_p, lang in source_auditor.iter_source_files(repo, include_tests=include_tests):
        try:
            raw_text = abs_p.read_text("utf-8", errors="replace")
        except OSError:
            continue
        raw_lines = raw_text.splitlines()
        spans = (
            source_auditor._extract_python_functions(rel_p, raw_text)
            if lang == "python"
            else source_auditor._extract_brace_functions(rel_p, lang, raw_text)
        )
        for sp in spans:
            uid = f"{sp.file_path}:{sp.start_line}:{sp.name}"
            hdr = raw_lines[sp.start_line - 1] if 0 < sp.start_line <= len(raw_lines) else ""
            guards = sorted(
                {g for g in GUARD_CALL_RX.findall(sp.body) if g != sp.name}
                | {g for d in sp.decorators for g in GUARD_CALL_RX.findall(d)}
            )
            callees = sorted(
                {
                    c
                    for c in CALL_TOKEN_RX.findall(sp.body)
                    if c != sp.name and c not in source_auditor._CONTROL_KEYWORDS
                }
            )
            fn_node = FunctionNode(
                uid=uid,
                name=sp.name,
                file_path=sp.file_path,
                language=sp.language,
                start_line=sp.start_line,
                end_line=sp.end_line,
                is_entrypoint=_detect_is_entrypoint(sp, hdr),
                guards=guards,
                callees=callees,
            )
            nodes_by_uid[uid] = fn_node
            uids_by_name[sp.name].append(uid)

    # Reverse adjacency: callee_name -> list[caller_uid]
    callers_of_name: dict[str, list[str]] = defaultdict(list)
    for uid, node in nodes_by_uid.items():
        for callee in node.callees:
            callers_of_name[callee].append(uid)

    # Locate target node(s) by exact function name or `file:line` substring
    target_uids: list[str] = []
    if ":" in target_symbol:
        for uid in nodes_by_uid:
            if target_symbol in uid:
                target_uids.append(uid)
    else:
        target_uids.extend(uids_by_name.get(target_symbol, []))

    chains: list[dict] = []

    def _dfs(curr_uid: str, path_uids: list[str]) -> None:
        curr = nodes_by_uid[curr_uid]
        caller_uids = [c for c in callers_of_name.get(curr.name, []) if c not in path_uids]
        if not caller_uids or len(path_uids) >= max(1, max_depth):
            ordered = list(reversed(path_uids))
            chain_guards: list[str] = []
            for u in ordered:
                for g in nodes_by_uid[u].guards:
                    tag = f"{g}@{nodes_by_uid[u].name}"
                    if tag not in chain_guards:
                        chain_guards.append(tag)
            entry_node = nodes_by_uid[ordered[0]]
            chains.append(
                {
                    "entrypoint": entry_node.uid,
                    "is_public_entrypoint": entry_node.is_entrypoint,
                    "hops": len(ordered) - 1,
                    "chain": [nodes_by_uid[u].uid for u in ordered],
                    "dominating_guards": chain_guards,
                    "status": "GUARDED_UPSTREAM" if chain_guards else "UNGUARDED_PATH",
                }
            )
            return
        for c_uid in caller_uids[:8]:
            _dfs(c_uid, path_uids + [c_uid])

    for t_uid in target_uids:
        _dfs(t_uid, [t_uid])

    chains.sort(
        key=lambda c: (
            0 if c["status"] == "UNGUARDED_PATH" else 1,
            0 if c["is_public_entrypoint"] else 1,
            c["hops"],
        )
    )
    return {
        "repo": str(repo),
        "target": target_symbol,
        "functions_indexed": len(nodes_by_uid),
        "matching_targets": target_uids,
        "chains_found": len(chains),
        "unguarded_chains": sum(1 for c in chains if c["status"] == "UNGUARDED_PATH"),
        "guarded_chains": sum(1 for c in chains if c["status"] == "GUARDED_UPSTREAM"),
        "chains": chains[:25],
    }


def run_self_test() -> dict:
    """Deterministic self-test used by regression_harness Guardian G15."""
    with tempfile.TemporaryDirectory(prefix="trazer_taint_") as td:
        root = Path(td)
        (root / "service.py").write_text(
            "import pickle\nimport sqlite3\n\n"
            "def check_tenant_permission(ctx, tenant_id):\n"
            "    if ctx.tenant != tenant_id:\n"
            "        raise PermissionError('forbidden')\n\n"
            "def _internal_load_blob(raw_blob):\n"
            "    return pickle.loads(raw_blob)\n\n"
            "def resolve_safe_import(ctx, tenant_id, raw_blob):\n"
            "    check_tenant_permission(ctx, tenant_id)\n"
            "    return _internal_load_blob(raw_blob)\n\n"
            "def resolve_unguarded_import(ctx, tenant_id, raw_blob):\n"
            "    payload = raw_blob\n"
            "    return _internal_load_blob(payload)\n\n"
            "def query_safe_cast(conn, raw_id):\n"
            "    clean_id = int(raw_id)\n"
            "    cur = conn.cursor()\n"
            "    return cur.execute(f'SELECT * FROM items WHERE id = {clean_id}')\n",
            encoding="utf-8",
        )

        taint_res = scan_python_taint(root)
        tainted_fns = {f["function"] for f in taint_res["findings"]}
        if "_internal_load_blob" not in tainted_fns:
            raise AssertionError(f"Expected _internal_load_blob tainted sink, got {tainted_fns}")
        if "query_safe_cast" in tainted_fns:
            raise AssertionError("int(raw_id) sanitizer failed to clear taint on query_safe_cast")

        cc = trace_callchains(root, "_internal_load_blob")
        if cc["unguarded_chains"] != 1 or cc["guarded_chains"] != 1:
            raise AssertionError(f"Expected 1 guarded and 1 unguarded chain, got {cc}")
        top_chain = cc["chains"][0]
        if top_chain["status"] != "UNGUARDED_PATH" or "resolve_unguarded_import" not in top_chain["entrypoint"]:
            raise AssertionError(f"Expected resolve_unguarded_import as #1 unguarded chain, got {top_chain}")

    return {
        "status": "PASS",
        "taint_hits": len(tainted_fns),
        "unguarded_chains": cc["unguarded_chains"],
        "guarded_chains": cc["guarded_chains"],
    }


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="Trazer AST taint & cross-function call-chain dominator tracer")
    sub = ap.add_subparsers(dest="subcmd", required=True)

    p_tp = sub.add_parser("taint-py", help="Run AST parameter-to-sink taint tracking on Python code")
    p_tp.add_argument("repo", help="Path to local repository")
    p_tp.add_argument("--include-tests", action="store_true")
    p_tp.add_argument("--json", action="store_true")

    p_cc = sub.add_parser("callchain", help="Trace reverse caller chains and upstream security guards to a sink")
    p_cc.add_argument("repo", help="Path to local repository")
    p_cc.add_argument("--sink", required=True, help="Function name or file:line substring")
    p_cc.add_argument("--max-depth", type=int, default=5)
    p_cc.add_argument("--include-tests", action="store_true")
    p_cc.add_argument("--json", action="store_true")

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
            else f"[PASS] taint_tracer self-test: taint_hits={res['taint_hits']}, unguarded={res['unguarded_chains']}, guarded={res['guarded_chains']}"
        )
        return 0

    if args.subcmd == "taint-py":
        res = scan_python_taint(Path(args.repo), include_tests=args.include_tests)
        if args.json:
            print(json.dumps(res, indent=2, ensure_ascii=False))
        else:
            print(f"=== TRAZER PYTHON AST TAINT AUDIT ===\nAnalyzed {res['python_files_analyzed']} files -> {res['taint_paths_found']} tainted sink paths")
            for f in res["findings"]:
                print(
                    f"  [{f['confidence']}] {f['file_path']}:{f['line']} fn `{f['function']}` "
                    f"params({','.join(f['source_params'])}) -> `{f['sink_call']}` [{f['sink_category']}]"
                )
        return 0

    if args.subcmd == "callchain":
        res = trace_callchains(Path(args.repo), args.sink, max_depth=args.max_depth, include_tests=args.include_tests)
        if args.json:
            print(json.dumps(res, indent=2, ensure_ascii=False))
        else:
            print(
                f"=== TRAZER CALL-CHAIN & UPSTREAM GUARD DOMINATOR ===\n"
                f"Target: {res['target']} | Unguarded paths: {res['unguarded_chains']} | Guarded upstream: {res['guarded_chains']}"
            )
            for idx, c in enumerate(res["chains"], 1):
                guards_s = ", ".join(c["dominating_guards"]) if c["dominating_guards"] else "NONE"
                print(f"  #{idx} [{c['status']}] {' -> '.join(c['chain'])} (guards: {guards_s})")
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
