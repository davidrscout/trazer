#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
graphql_authz_matrix.py — GraphQL / Relay Persisted-Query Extractor & Differential AuthZ Oracle

Built specifically for modern Big-Tech / Meta Whitehat application architectures:
  1. `extract`: Passively scans local JS/TS bundles, Relay `__generated__` artifacts, and
     `.graphql`/`.gql` schemas to inventory GraphQL mutations/queries, persisted `doc_id`
     identifiers, and high-risk cross-tenant / secondary object ID arguments (`business_id`,
     `ad_account_id`, `page_id`, `workspace_id`, `org_id`, `actor_id`, `asset_id`, `target_id`).
  2. `eval-diff`: Solves the classic GraphQL HTTP-200 false-positive/false-negative problem.
     Compares JSON responses between an Owner Whitehat Test Account and a Challenger/Revoked
     Whitehat Test Account, classifying exact authorization behavior:
       - `ENFORCED_DENIAL`: Challenger receives explicit auth error and null/empty protected data
       - `CROSS_ACCOUNT_DATA_LEAK`: Challenger receives non-null protected fields/nodes matching Owner
       - `UNAUTHORIZED_MUTATION_SUCCESS`: Challenger mutation returns non-null result without auth error
       - `ID_EXISTENCE_ORACLE`: Error code/structure differs between private existing ID and random ID

Strictly local/offline file analysis; sends zero network traffic.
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
from typing import Any

try:
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
except Exception:
    pass

SKIP_DIRS = {".git", "__pycache__", "node_modules", "vendor", "dist", "coverage", ".venv", "venv"}

# Relay persisted operation descriptors in compiled JS/TS artifacts:
# e.g. params: { id: "7491827364519283", metadata: {}, name: "BizAssetTransferMutation", operationKind: "mutation" }
RX_RELAY_PARAMS = re.compile(
    r"""(?s)(?:params|operation)\s*[:=]\s*\{.{0,600}?\bid\s*:\s*["']([0-9a-fA-F]{10,32})["'].{0,600}?"""
    r"""\bname\s*:\s*["']([A-Za-z0-9_]+)["'].{0,600}?\boperationKind\s*:\s*["'](mutation|query|subscription)["']"""
)
RX_RELAY_ALT = re.compile(
    r"""(?s)\bname\s*:\s*["']([A-Za-z0-9_]+(?:Mutation|Query|Subscription))["'].{0,500}?\b(?:doc_id|id|queryID)\s*:\s*["']([0-9a-fA-F]{10,32})["']"""
)
RX_GQL_OP_DEF = re.compile(
    r"\b(mutation|query|subscription)\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:\(([^)]{0,800})\))?"
)
RX_VAR_DECL = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*)\s*:\s*([A-Za-z0-9_!\[\]]+)")
RX_INPUT_FIELDS = re.compile(
    r"\b([a-zA-Z_][a-zA-Z0-9_]*(?:_id|Id|ID|actor|owner|tenant|org|business|workspace|account|page|pixel|asset|role|member|redirect|webhook|url|token))\b"
)

HIGH_RISK_ID_KEYWORDS = (
    "business",
    "ad_account",
    "adaccount",
    "account",
    "tenant",
    "workspace",
    "org",
    "page",
    "pixel",
    "asset",
    "catalog",
    "actor",
    "owner",
    "target",
    "member",
    "role",
    "permission",
    "webhook",
    "redirect",
    "callback",
    "app_id",
)

AUTH_DENIAL_PATTERNS = re.compile(
    r"(?i)\b(?:permission|unauthorized|unauthenticated|forbidden|not\s+authorized|"
    r"access\s+denied|viewer\s+cannot|privacy|insufficient\s+role|not\s+allowed|login_required)\b"
)


@dataclass
class GraphQLOperation:
    name: str
    kind: str
    doc_id: str | None
    source_file: str
    variables: list[str]
    sensitive_args: list[str]
    authz_priority_score: int


def _score_operation(kind: str, name: str, sensitive_args: list[str], doc_id: str | None) -> int:
    score = 10 if kind == "mutation" else 4
    if doc_id:
        score += 4
    low_name = name.lower()
    for verb in ("transfer", "delete", "remove", "invite", "grant", "assign", "export", "update", "link", "token", "webhook", "admin", "billing", "role"):
        if verb in low_name:
            score += 5
    score += min(20, len(sensitive_args) * 4)
    return score


def extract_operations(target_path: Path) -> dict:
    target_path = target_path.resolve()
    files_to_scan: list[Path] = []
    if target_path.is_file():
        files_to_scan.append(target_path)
    else:
        for dirpath, dirs, files in os.walk(target_path):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
            for fn in sorted(files):
                if fn.endswith((".js", ".jsx", ".ts", ".tsx", ".mjs", ".graphql", ".gql", ".json")):
                    p = Path(dirpath) / fn
                    try:
                        if p.stat().st_size <= 3_000_000:
                            files_to_scan.append(p)
                    except OSError:
                        pass

    ops_by_key: dict[tuple[str, str], GraphQLOperation] = {}

    for p in files_to_scan:
        try:
            text = p.read_text("utf-8", errors="replace")
        except OSError:
            continue
        rel = p.name if target_path.is_file() else p.relative_to(target_path).as_posix()

        for m in RX_RELAY_PARAMS.finditer(text):
            doc_id, name, kind = m.group(1), m.group(2), m.group(3).lower()
            window = text[max(0, m.start() - 200) : min(len(text), m.end() + 800)]
            sens = sorted({f for f in RX_INPUT_FIELDS.findall(window) if any(k in f.lower() for k in HIGH_RISK_ID_KEYWORDS)})
            key = (name, doc_id)
            ops_by_key[key] = GraphQLOperation(
                name=name,
                kind=kind,
                doc_id=doc_id,
                source_file=rel,
                variables=sens,
                sensitive_args=sens,
                authz_priority_score=_score_operation(kind, name, sens, doc_id),
            )

        for m in RX_RELAY_ALT.finditer(text):
            name, doc_id = m.group(1), m.group(2)
            if (name, doc_id) in ops_by_key:
                continue
            kind = "mutation" if name.endswith("Mutation") else "query"
            window = text[max(0, m.start() - 200) : min(len(text), m.end() + 800)]
            sens = sorted({f for f in RX_INPUT_FIELDS.findall(window) if any(k in f.lower() for k in HIGH_RISK_ID_KEYWORDS)})
            ops_by_key[(name, doc_id)] = GraphQLOperation(
                name=name,
                kind=kind,
                doc_id=doc_id,
                source_file=rel,
                variables=sens,
                sensitive_args=sens,
                authz_priority_score=_score_operation(kind, name, sens, doc_id),
            )

        for m in RX_GQL_OP_DEF.finditer(text):
            kind, name, raw_args = m.group(1).lower(), m.group(2), (m.group(3) or "")
            if any(k[0] == name for k in ops_by_key):
                continue
            vars_decl = [f"${v}:{t}" for v, t in RX_VAR_DECL.findall(raw_args)]
            body_win = text[m.start() : min(len(text), m.end() + 600)]
            sens = sorted({f for f in RX_INPUT_FIELDS.findall(body_win) if any(k in f.lower() for k in HIGH_RISK_ID_KEYWORDS)})
            ops_by_key[(name, "")] = GraphQLOperation(
                name=name,
                kind=kind,
                doc_id=None,
                source_file=rel,
                variables=vars_decl,
                sensitive_args=sens,
                authz_priority_score=_score_operation(kind, name, sens, None),
            )

    ops = sorted(ops_by_key.values(), key=lambda o: (-o.authz_priority_score, o.name))
    matrix_plan = [
        {
            "operation": o.name,
            "doc_id": o.doc_id,
            "kind": o.kind,
            "target_parameters": o.sensitive_args,
            "test_cases": [
                "TC1_BASELINE_OWNER: Execute with Whitehat Test Account A on Account A's own asset (control_healthy).",
                "TC2_CROSS_TENANT_EXTERNAL: Replay with Whitehat Test Account B session + Account A's secondary ID (expect strict ACL denial).",
                "TC3_LOW_ROLE_ESCALATION: Replay with low-privilege member of Account A workspace attempting admin/owner mutation.",
                "TC4_POST_REVOCATION_RESIDUAL: Revoke Test Account B's partner/member role and immediately replay with B's active token.",
            ],
        }
        for o in ops[:15]
        if o.kind == "mutation" or o.sensitive_args
    ]

    return {
        "target": str(target_path),
        "files_scanned": len(files_to_scan),
        "operations_found": len(ops),
        "persisted_doc_ids": sum(1 for o in ops if o.doc_id),
        "mutations_found": sum(1 for o in ops if o.kind == "mutation"),
        "operations": [asdict(o) for o in ops[:50]],
        "multi_role_matrix_plan": matrix_plan,
        "safe_harbor_rule": "Execute ONLY across your own isolated Whitehat Test Accounts. Never supply real user/business IDs.",
    }


def _collect_non_null_leaves(obj: Any, prefix: str = "") -> dict[str, Any]:
    leaves: dict[str, Any] = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k == "__typename":
                continue
            sub = f"{prefix}.{k}" if prefix else k
            leaves.update(_collect_non_null_leaves(v, sub))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            sub = f"{prefix}[{idx}]"
            leaves.update(_collect_non_null_leaves(item, sub))
    elif obj is not None and obj != "" and obj is not False:
        leaves[prefix] = obj
    return leaves


def evaluate_graphql_diff(
    owner_payload: dict[str, Any],
    challenger_payload: dict[str, Any],
    nonexistent_baseline_payload: dict[str, Any] | None = None,
    operation_kind: str = "query",
) -> dict[str, Any]:
    """Deterministic GraphQL R39 authorization differential oracle."""
    owner_data = owner_payload.get("data")
    chal_data = challenger_payload.get("data")
    chal_errors = challenger_payload.get("errors") or []

    owner_leaves = _collect_non_null_leaves(owner_data)
    chal_leaves = _collect_non_null_leaves(chal_data)

    err_text = " | ".join(str(e.get("message", "")) for e in chal_errors if isinstance(e, dict))
    has_auth_error = bool(AUTH_DENIAL_PATTERNS.search(err_text))

    shared_keys = sorted(set(owner_leaves) & set(chal_leaves))
    leaked_exact_values = [k for k in shared_keys if owner_leaves[k] == chal_leaves[k]]

    if operation_kind.lower() == "mutation":
        if chal_leaves and not has_auth_error:
            verdict = "UNAUTHORIZED_MUTATION_SUCCESS"
        elif chal_leaves and has_auth_error:
            verdict = "PARTIAL_MUTATION_OR_DATA_LEAK_DESPITE_ERROR"
        else:
            verdict = "ENFORCED_DENIAL"
    else:
        if leaked_exact_values:
            verdict = "CROSS_ACCOUNT_DATA_LEAK"
        elif chal_leaves and not has_auth_error:
            verdict = "PARTIAL_OBJECT_ACCESS"
        else:
            verdict = "ENFORCED_DENIAL"

    existence_oracle = False
    if verdict == "ENFORCED_DENIAL" and nonexistent_baseline_payload is not None:
        base_errors = nonexistent_baseline_payload.get("errors") or []
        base_err_codes = [e.get("extensions", {}).get("code") or e.get("message", "")[:40] for e in base_errors if isinstance(e, dict)]
        chal_err_codes = [e.get("extensions", {}).get("code") or e.get("message", "")[:40] for e in chal_errors if isinstance(e, dict)]
        if base_err_codes != chal_err_codes:
            existence_oracle = True

    return {
        "verdict": verdict,
        "operation_kind": operation_kind.lower(),
        "owner_non_null_fields": len(owner_leaves),
        "challenger_non_null_fields": len(chal_leaves),
        "leaked_matching_fields": leaked_exact_values,
        "challenger_has_auth_error": has_auth_error,
        "private_id_existence_oracle": existence_oracle,
    }


def run_self_test() -> dict:
    """Deterministic self-test used by regression_harness Guardian G16."""
    with tempfile.TemporaryDirectory(prefix="trazer_gql_") as td:
        bundle = Path(td) / "relay_bundle.js"
        bundle.write_text(
            '__d("BizPixelTransferMutation.graphql", [], (function(a, b, c, d, e, f) {\n'
            '  var node = {\n'
            '    params: {\n'
            '      id: "8819203948571625",\n'
            '      metadata: {},\n'
            '      name: "BizPixelTransferMutation",\n'
            '      operationKind: "mutation"\n'
            '    },\n'
            '    inputFields: ["business_id", "pixel_id", "target_ad_account_id"]\n'
            '  };\n'
            '}));\n',
            encoding="utf-8",
        )
        ext = extract_operations(Path(td))
        if ext["persisted_doc_ids"] != 1 or ext["operations"][0]["doc_id"] != "8819203948571625":
            raise AssertionError(f"Relay doc_id extraction failed: {ext}")
        if "business_id" not in ext["operations"][0]["sensitive_args"]:
            raise AssertionError(f"Missed sensitive arg business_id: {ext['operations'][0]}")

    # Oracle case 1: HTTP 200 OK GraphQL denial -> must be ENFORCED_DENIAL (not false positive!)
    owner_ok = {"data": {"businessNode": {"id": "101", "billingSecret": "tok_owner_A"}}}
    chal_denied = {
        "data": {"businessNode": None},
        "errors": [{"message": "Permissions error: viewer cannot access businessNode", "extensions": {"code": 1357004}}],
    }
    res_deny = evaluate_graphql_diff(owner_ok, chal_denied, operation_kind="query")
    if res_deny["verdict"] != "ENFORCED_DENIAL":
        raise AssertionError(f"Expected ENFORCED_DENIAL on GraphQL 200 error, got {res_deny}")

    # Oracle case 2: Partial field leak even when an error array is present!
    chal_leak = {
        "data": {"businessNode": {"id": "101", "billingSecret": "tok_owner_A"}},
        "errors": [{"message": "Subfield auditLog permission denied"}],
    }
    res_leak = evaluate_graphql_diff(owner_ok, chal_leak, operation_kind="query")
    if res_leak["verdict"] != "CROSS_ACCOUNT_DATA_LEAK":
        raise AssertionError(f"Expected CROSS_ACCOUNT_DATA_LEAK on partial GraphQL response, got {res_leak}")

    return {
        "status": "PASS",
        "relay_doc_id_extracted": ext["operations"][0]["doc_id"],
        "denial_verdict": res_deny["verdict"],
        "leak_verdict": res_leak["verdict"],
    }


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="Trazer GraphQL/Relay persisted-query extractor & multi-role AuthZ oracle")
    sub = ap.add_subparsers(dest="subcmd", required=True)

    p_ex = sub.add_parser("extract", help="Extract GraphQL operations, Relay doc_ids, and multi-role test plans from local files")
    p_ex.add_argument("target", help="Path to local JS bundle, schema file, or repository")
    p_ex.add_argument("--json", action="store_true")

    p_ev = sub.add_parser("eval-diff", help="Compare Owner vs Challenger GraphQL JSON responses (R39 differential oracle)")
    p_ev.add_argument("--owner", required=True, help="Path to Owner Test Account JSON response")
    p_ev.add_argument("--challenger", required=True, help="Path to Challenger Test Account JSON response")
    p_ev.add_argument("--nonexistent", default=None, help="Optional JSON response for random non-existent ID")
    p_ev.add_argument("--kind", default="query", choices=["query", "mutation"])
    p_ev.add_argument("--json", action="store_true")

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
            else f"[PASS] graphql_authz_matrix self-test: doc_id={res['relay_doc_id_extracted']}, oracles=({res['denial_verdict']}, {res['leak_verdict']})"
        )
        return 0

    if args.subcmd == "extract":
        res = extract_operations(Path(args.target))
        if args.json:
            print(json.dumps(res, indent=2, ensure_ascii=False))
        else:
            print(
                f"=== TRAZER GRAPHQL / RELAY EXTRACTOR ===\n"
                f"Scanned {res['files_scanned']} files -> {res['operations_found']} ops "
                f"({res['persisted_doc_ids']} Relay doc_ids, {res['mutations_found']} mutations)"
            )
            for op in res["operations"][:20]:
                did = f"doc_id={op['doc_id']}" if op["doc_id"] else "schema-op"
                print(f"  [score={op['authz_priority_score']:>2}] {op['kind'].upper():<8} {op['name']} ({did}) args={op['sensitive_args']}")
        return 0

    if args.subcmd == "eval-diff":
        owner_j = json.loads(Path(args.owner).read_text("utf-8"))
        chal_j = json.loads(Path(args.challenger).read_text("utf-8"))
        nonex_j = json.loads(Path(args.nonexistent).read_text("utf-8")) if args.nonexistent else None
        res = evaluate_graphql_diff(owner_j, chal_j, nonex_j, operation_kind=args.kind)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
