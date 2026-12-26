#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
bounty_pipeline.py — Universal Multi-Agent Sharding, Adversarial Refutation & Verification Gate

Implements Trazer v2.3's multi-agent codebase & application auditing pipeline in a dedicated
SQLite WAL ledger (`bounty.db`), keeping `init_engagement.sql`'s 31-table contract intact.

Enforced SQLite kernel invariants:
  1. Adaptive ROE Profiles: `standard` (default for own projects/local codebases, active local
     tests permitted), `lab` (full lab pentest), and `restricted` (external third-party scopes,
     where `allow_active_scans = 0` and `require_isolated_test_accounts = 1` are enforced by `CHECK`).
  2. Multi-Agent Separation: `verifier_agent <> proposer_agent` enforced by `CHECK`
     constraint (an agent can NEVER rubber-stamp its own hypothesis).
  3. Adversarial Refutation Trigger: `SURVIVED` verdict rejected unless threat-model
     alignment, non-self-impact, and upstream guard checks are all explicitly verified.
  4. R39 Differential Proof Trigger: a proof cannot be attached unless the claim already
     `SURVIVED` adversarial refutation, executes real target code (`executes_real_target_code = 1`),
     positive and negative control hashes differ (`positive_output_sha256 <> negative_output_sha256`),
     dedup was checked, and `no_third_party_data = 1`.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import sqlite3
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import client_surface_auditor  # noqa: E402
import diff_analyzer  # noqa: E402
import graphql_authz_matrix  # noqa: E402
import source_auditor  # noqa: E402
import systems_invariant_auditor  # noqa: E402
import taint_tracer  # noqa: E402

try:
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
except Exception:
    pass

PROGRAM_PRESETS: dict[str, dict] = {
    "standard": {
        "display_name": "Universal Codebase & Application Audit (Own Project / General)",
        "allow_active_scans": 1,
        "require_isolated_test_accounts": 0,
        "roe_rules": [
            "Adapt strictly to the operator's initial prompt (audit-only vs audit-and-fix, local runtime tests allowed).",
            "Combine static sensors (AST, taint, variants, systems invariants, diffs) with real local execution.",
            "Enforce 2-agent adversarial verification and R39 negative control so zero false positives survive.",
        ],
    },
    "lab": {
        "display_name": "Full-Scope Lab / Infrastructure / Pentest Audit",
        "allow_active_scans": 1,
        "require_isolated_test_accounts": 0,
        "roe_rules": [
            "Full active probing, service enumeration, exploitation, and privilege escalation permitted within lab scope.",
            "Verify every critical finding with raw command output and R39 differential controls.",
        ],
    },
    "restricted": {
        "display_name": "Restricted External Scope (Passive / Safe-Harbor)",
        "allow_active_scans": 0,
        "require_isolated_test_accounts": 1,
        "roe_rules": [
            "Operate strictly within explicit written scope using isolated test accounts only; never touch third-party data.",
            "Zero automated network scanners, port sweeps, DoS, or high-rate fuzzing against live external infrastructure.",
            "Run heavy static analysis and unit-test reproduction locally; send only minimal manual differential requests.",
            "Enforce 2-agent adversarial refutation, real-code PoC, R39 negative control, and deduplication before reporting.",
        ],
    },
}

BOUNTY_DDL = """
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS bounty_programs (
    program_id TEXT PRIMARY KEY,
    preset TEXT NOT NULL CHECK(preset IN ('standard', 'lab', 'restricted')),
    display_name TEXT NOT NULL,
    scope_json TEXT NOT NULL,
    roe_json TEXT NOT NULL,
    allow_active_scans INTEGER NOT NULL DEFAULT 1 CHECK(allow_active_scans IN (0, 1)),
    require_isolated_test_accounts INTEGER NOT NULL DEFAULT 0 CHECK(require_isolated_test_accounts IN (0, 1)),
    created_at TEXT NOT NULL,
    CHECK(preset <> 'restricted' OR (allow_active_scans = 0 AND require_isolated_test_accounts = 1))
);

CREATE TABLE IF NOT EXISTS bounty_shards (
    shard_id TEXT PRIMARY KEY,
    program_id TEXT NOT NULL REFERENCES bounty_programs(program_id) ON DELETE CASCADE,
    repo_path TEXT NOT NULL,
    worker_slot INTEGER NOT NULL,
    assigned_files_json TEXT NOT NULL,
    variant_leads_json TEXT NOT NULL,
    brief_markdown TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'READY' CHECK(status IN ('READY', 'IN_PROGRESS', 'COMPLETED')),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS bounty_claims (
    claim_id TEXT PRIMARY KEY,
    program_id TEXT NOT NULL REFERENCES bounty_programs(program_id) ON DELETE CASCADE,
    proposer_agent TEXT NOT NULL CHECK(length(trim(proposer_agent)) >= 2),
    title TEXT NOT NULL CHECK(length(trim(title)) >= 8),
    target_asset TEXT NOT NULL,
    commit_sha TEXT NOT NULL CHECK(length(trim(commit_sha)) >= 6),
    violated_promise TEXT NOT NULL CHECK(length(trim(violated_promise)) >= 12),
    entry_source TEXT NOT NULL CHECK(length(trim(entry_source)) >= 5),
    sink_file_line TEXT NOT NULL CHECK(instr(sink_file_line, ':') > 1),
    trace_steps_json TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'PROPOSED'
        CHECK(status IN ('PROPOSED', 'SURVIVED', 'REFUTED', 'PROVEN')),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS bounty_challenges (
    challenge_id TEXT PRIMARY KEY,
    claim_id TEXT NOT NULL REFERENCES bounty_claims(claim_id) ON DELETE CASCADE,
    proposer_agent TEXT NOT NULL,
    verifier_agent TEXT NOT NULL,
    upstream_guards_checked TEXT NOT NULL,
    threat_model_aligned INTEGER NOT NULL CHECK(threat_model_aligned IN (0, 1)),
    not_self_impact INTEGER NOT NULL CHECK(not_self_impact IN (0, 1)),
    novelty_angle TEXT NOT NULL DEFAULT 'deep-invariant',
    verdict TEXT NOT NULL CHECK(verdict IN ('SURVIVED', 'REFUTED')),
    notes TEXT NOT NULL,
    created_at TEXT NOT NULL,
    CHECK(verifier_agent <> proposer_agent)
);

CREATE TRIGGER IF NOT EXISTS trg_bounty_challenge_gate
BEFORE INSERT ON bounty_challenges
FOR EACH ROW
WHEN NEW.verdict = 'SURVIVED'
  AND (
      NEW.threat_model_aligned <> 1
      OR NEW.not_self_impact <> 1
      OR length(trim(NEW.upstream_guards_checked)) < 10
      OR length(trim(NEW.novelty_angle)) < 10
  )
BEGIN
    SELECT RAISE(ABORT, 'ADVERSARIAL_GATE_FAILED: SURVIVED requires threat_model_aligned=1, not_self_impact=1, upstream_guards_checked>=10 chars, and novelty_angle>=10 chars (anti-private-dup gate)');
END;

CREATE TABLE IF NOT EXISTS bounty_proofs (
    proof_id TEXT PRIMARY KEY,
    claim_id TEXT NOT NULL UNIQUE REFERENCES bounty_claims(claim_id) ON DELETE CASCADE,
    positive_test_cmd TEXT NOT NULL CHECK(length(trim(positive_test_cmd)) >= 4),
    positive_excerpt TEXT NOT NULL,
    positive_output_sha256 TEXT NOT NULL CHECK(length(positive_output_sha256) = 64),
    negative_control_cmd TEXT NOT NULL CHECK(length(trim(negative_control_cmd)) >= 4),
    negative_excerpt TEXT NOT NULL,
    negative_output_sha256 TEXT NOT NULL CHECK(length(negative_output_sha256) = 64),
    executes_real_target_code INTEGER NOT NULL DEFAULT 1 CHECK(executes_real_target_code = 1),
    dedup_verdict TEXT NOT NULL CHECK(dedup_verdict IN ('CLEAR_LOCAL', 'REVIEWED_UNIQUE')),
    no_third_party_data INTEGER NOT NULL CHECK(no_third_party_data = 1),
    minimal_patch TEXT NOT NULL CHECK(length(trim(minimal_patch)) >= 8),
    created_at TEXT NOT NULL,
    CHECK(positive_output_sha256 <> negative_output_sha256)
);

CREATE TRIGGER IF NOT EXISTS trg_bounty_proof_requires_survived
BEFORE INSERT ON bounty_proofs
FOR EACH ROW
WHEN (SELECT status FROM bounty_claims WHERE claim_id = NEW.claim_id) <> 'SURVIVED'
BEGIN
    SELECT RAISE(ABORT, 'R39_GATE_FAILED: Claim must pass independent adversarial challenge (SURVIVED) before attaching proof');
END;
"""


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def connect_bounty_db(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(db_path), timeout=15.0)
    con.row_factory = sqlite3.Row
    con.executescript(BOUNTY_DDL)
    con.execute("PRAGMA foreign_keys = ON")
    return con


def init_program(db_path: Path, program_id: str, preset: str, scope_items: list[str]) -> dict:
    if preset not in PROGRAM_PRESETS:
        raise ValueError(f"Unsupported preset {preset!r}; choose from {sorted(PROGRAM_PRESETS)}")
    clean_scope = [s.strip() for s in scope_items if s.strip()]
    if not clean_scope:
        raise ValueError("At least one explicit in-scope repo or asset is required")

    meta = PROGRAM_PRESETS[preset]
    allow_scans = int(meta["allow_active_scans"])
    isolated_accts = int(meta["require_isolated_test_accounts"])
    now = _utc_now()
    con = connect_bounty_db(db_path)
    try:
        con.execute(
            "INSERT OR REPLACE INTO bounty_programs("
            "program_id, preset, display_name, scope_json, roe_json, "
            "allow_active_scans, require_isolated_test_accounts, created_at"
            ") VALUES(?,?,?,?,?,?,?,?)",
            (
                program_id,
                preset,
                meta["display_name"],
                json.dumps(clean_scope, ensure_ascii=False),
                json.dumps(meta["roe_rules"], ensure_ascii=False),
                allow_scans,
                isolated_accts,
                now,
            ),
        )
        con.commit()
    finally:
        con.close()

    return {
        "program_id": program_id,
        "preset": preset,
        "display_name": meta["display_name"],
        "scope": clean_scope,
        "allow_active_scans": bool(allow_scans),
        "require_isolated_test_accounts": bool(isolated_accts),
        "db": str(db_path),
    }


def create_shards(db_path: Path, program_id: str, repo_path: Path, workers: int = 3) -> dict:
    if workers < 1 or workers > 16:
        raise ValueError("workers must be between 1 and 16")
    repo_path = repo_path.resolve()
    surf = source_auditor.scan_surface(repo_path, top_n=max(workers * 8, 24))
    var_res = source_auditor.hunt_variants(repo_path, auto_mode=True, min_peers=3, min_ratio=0.60)

    hotspots = surf["hotspots"]
    variants_by_file: dict[str, list[dict]] = {}
    for vc in var_res["candidates"]:
        variants_by_file.setdefault(vc["file_path"], []).append(vc)

    # Greedy load-balanced distribution by hotspot score across worker slots
    buckets: list[dict] = [
        {"slot": idx + 1, "load": 0, "files": [], "categories": set(), "variants": []}
        for idx in range(workers)
    ]
    for h in hotspots:
        target_bucket = min(buckets, key=lambda b: (b["load"], len(b["files"])))
        target_bucket["files"].append(
            {"path": h["path"], "score": h["score"], "categories": h["categories"]}
        )
        target_bucket["load"] += max(1, h["score"])
        target_bucket["categories"].update(h["categories"])
        if h["path"] in variants_by_file:
            target_bucket["variants"].extend(variants_by_file[h["path"]])

    # Assign any remaining variant-only files not already in top hotspots
    assigned_paths = {f["path"] for b in buckets for f in b["files"]}
    for fpath, vlist in variants_by_file.items():
        if fpath not in assigned_paths:
            target_bucket = min(buckets, key=lambda b: (b["load"], len(b["files"])))
            target_bucket["files"].append({"path": fpath, "score": 10, "categories": ["VARIANT_OUTLIER"]})
            target_bucket["load"] += 10
            target_bucket["categories"].add("VARIANT_OUTLIER")
            target_bucket["variants"].extend(vlist)

    now = _utc_now()
    shards_out: list[dict] = []
    con = connect_bounty_db(db_path)
    try:
        row = con.execute("SELECT display_name FROM bounty_programs WHERE program_id = ?", (program_id,)).fetchone()
        if not row:
            raise RuntimeError(f"Program {program_id!r} not initialized in {db_path}")
        con.execute("DELETE FROM bounty_shards WHERE program_id = ? AND repo_path = ?", (program_id, str(repo_path)))

        for b in buckets:
            if not b["files"]:
                continue
            slot = b["slot"]
            shard_id = f"shard_{program_id}_w{slot}_{secrets.token_hex(3)}"
            agent_handle = f"hunter_w{slot}"
            files_lines = "\n".join(
                f"- `{f['path']}` (score={f['score']}, boundaries={', '.join(f['categories'])})"
                for f in b["files"]
            )
            var_lines = (
                "\n".join(
                    f"- `{v['file_path']}:{v['line']}` fn `{v['missing_function']}` omits `{v['guard']}` "
                    f"({v['guarded_peers']}/{v['total_peers']} peers guarded)"
                    for v in b["variants"][:8]
                )
                or "- (No automatic missing-guard outliers in this slice; inspect trust-boundary invariants manually)"
            )
            brief = (
                f"# Shard Brief `{shard_id}` — Agent `{agent_handle}`\n"
                f"Program: {row['display_name']} (`{program_id}`)\n"
                f"Doctrine: Load `SKILL-LITE.md` + `modules/bug-bounty-source.md` (read-only source audit).\n\n"
                f"## Assigned Hotspot Slice (disjoint ownership — do not audit outside this slice)\n"
                f"{files_lines}\n\n"
                f"## Pre-Mined Variant Leads\n"
                f"{var_lines}\n\n"
                f"## Required Output Contract\n"
                f"1. Trace complete `untrusted_input -> transforms -> sink (file:line)`.\n"
                f"2. Identify the exact security promise in `SECURITY.md`/architecture violated.\n"
                f"3. Submit surviving hypotheses via `python -B trazer.py audit propose --agent {agent_handle} ...`.\n"
                f"4. Do NOT self-verify: a separate `verifier_*` agent must run `audit challenge`.\n"
            )
            con.execute(
                "INSERT INTO bounty_shards(shard_id, program_id, repo_path, worker_slot, "
                "assigned_files_json, variant_leads_json, brief_markdown, status, created_at) "
                "VALUES(?,?,?,?,?,?,?,'READY',?)",
                (
                    shard_id,
                    program_id,
                    str(repo_path),
                    slot,
                    json.dumps(b["files"], ensure_ascii=False),
                    json.dumps(b["variants"], ensure_ascii=False),
                    brief,
                    now,
                ),
            )
            shards_out.append(
                {
                    "shard_id": shard_id,
                    "worker_slot": slot,
                    "agent_handle": agent_handle,
                    "file_count": len(b["files"]),
                    "variant_leads": len(b["variants"]),
                    "categories": sorted(b["categories"]),
                    "brief_markdown": brief,
                }
            )
        con.commit()
    finally:
        con.close()

    return {
        "program_id": program_id,
        "repo": str(repo_path),
        "shards_created": len(shards_out),
        "shards": shards_out,
    }


def propose_claim(
    db_path: Path,
    program_id: str,
    proposer_agent: str,
    title: str,
    target_asset: str,
    commit_sha: str,
    violated_promise: str,
    entry_source: str,
    sink_file_line: str,
    trace_steps: list[str],
) -> dict:
    clean_steps = [s.strip() for s in trace_steps if s.strip()]
    if len(clean_steps) < 2:
        raise ValueError("A complete source-to-sink trace requires at least 2 explicit steps")

    claim_id = f"CLM-{secrets.token_hex(4).upper()}"
    now = _utc_now()
    con = connect_bounty_db(db_path)
    try:
        prog = con.execute("SELECT scope_json FROM bounty_programs WHERE program_id = ?", (program_id,)).fetchone()
        if not prog:
            raise RuntimeError(f"Program {program_id!r} not found in {db_path}")
        scope_list = json.loads(prog["scope_json"])
        if not any(target_asset == sc or target_asset.startswith(sc.rstrip("*")) or sc in target_asset for sc in scope_list):
            raise ValueError(f"Target asset {target_asset!r} is NOT in declared program scope {scope_list}")

        con.execute(
            "INSERT INTO bounty_claims("
            "claim_id, program_id, proposer_agent, title, target_asset, commit_sha, "
            "violated_promise, entry_source, sink_file_line, trace_steps_json, status, created_at"
            ") VALUES(?,?,?,?,?,?,?,?,?,?,'PROPOSED',?)",
            (
                claim_id,
                program_id,
                proposer_agent.strip(),
                title.strip(),
                target_asset.strip(),
                commit_sha.strip(),
                violated_promise.strip(),
                entry_source.strip(),
                sink_file_line.strip(),
                json.dumps(clean_steps, ensure_ascii=False),
                now,
            ),
        )
        con.commit()
    finally:
        con.close()

    return {"claim_id": claim_id, "status": "PROPOSED", "proposer_agent": proposer_agent, "sink": sink_file_line}


def challenge_claim(
    db_path: Path,
    claim_id: str,
    verifier_agent: str,
    upstream_guards_checked: str,
    threat_model_aligned: bool,
    not_self_impact: bool,
    verdict: str,
    notes: str,
    novelty_angle: str = "Non-obvious sibling variant / deep subsystem invariant",
) -> dict:
    verdict_up = verdict.upper().strip()
    challenge_id = f"CHG-{secrets.token_hex(4).upper()}"
    now = _utc_now()
    con = connect_bounty_db(db_path)
    try:
        claim = con.execute(
            "SELECT proposer_agent, status FROM bounty_claims WHERE claim_id = ?", (claim_id,)
        ).fetchone()
        if not claim:
            raise RuntimeError(f"Claim {claim_id!r} not found")

        con.execute(
            "INSERT INTO bounty_challenges("
            "challenge_id, claim_id, proposer_agent, verifier_agent, upstream_guards_checked, "
            "threat_model_aligned, not_self_impact, novelty_angle, verdict, notes, created_at"
            ") VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (
                challenge_id,
                claim_id,
                claim["proposer_agent"],
                verifier_agent.strip(),
                upstream_guards_checked.strip(),
                1 if threat_model_aligned else 0,
                1 if not_self_impact else 0,
                novelty_angle.strip(),
                verdict_up,
                notes.strip() or verdict_up,
                now,
            ),
        )
        con.execute("UPDATE bounty_claims SET status = ? WHERE claim_id = ?", (verdict_up, claim_id))
        con.commit()
    finally:
        con.close()

    return {
        "challenge_id": challenge_id,
        "claim_id": claim_id,
        "verifier_agent": verifier_agent,
        "verdict": verdict_up,
    }


def prove_claim(
    db_path: Path,
    claim_id: str,
    positive_test_cmd: str,
    positive_output: str,
    negative_control_cmd: str,
    negative_output: str,
    dedup_verdict: str,
    no_third_party_data: bool,
    minimal_patch: str,
    executes_real_target_code: bool = True,
) -> dict:
    proof_id = f"PRF-{secrets.token_hex(4).upper()}"
    pos_sha = _sha256_text(positive_output)
    neg_sha = _sha256_text(negative_output)
    now = _utc_now()

    con = connect_bounty_db(db_path)
    try:
        con.execute(
            "INSERT INTO bounty_proofs("
            "proof_id, claim_id, positive_test_cmd, positive_excerpt, positive_output_sha256, "
            "negative_control_cmd, negative_excerpt, negative_output_sha256, executes_real_target_code, "
            "dedup_verdict, no_third_party_data, minimal_patch, created_at"
            ") VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                proof_id,
                claim_id,
                positive_test_cmd.strip(),
                positive_output[:1000],
                pos_sha,
                negative_control_cmd.strip(),
                negative_output[:1000],
                neg_sha,
                1 if executes_real_target_code else 0,
                dedup_verdict.strip().upper(),
                1 if no_third_party_data else 0,
                minimal_patch.strip(),
                now,
            ),
        )
        con.execute("UPDATE bounty_claims SET status = 'PROVEN' WHERE claim_id = ?", (claim_id,))
        con.commit()
    finally:
        con.close()

    return {
        "proof_id": proof_id,
        "claim_id": claim_id,
        "status": "PROVEN",
        "positive_sha256": pos_sha,
        "negative_sha256": neg_sha,
    }


def export_submission_report(db_path: Path, claim_id: str, out_path: Path | None = None) -> str:
    con = connect_bounty_db(db_path)
    try:
        claim = con.execute("SELECT * FROM bounty_claims WHERE claim_id = ?", (claim_id,)).fetchone()
        if not claim:
            raise RuntimeError(f"Claim {claim_id!r} not found")
        if claim["status"] != "PROVEN":
            raise RuntimeError(
                f"REPORT_GATE_BLOCKED: Claim {claim_id} is {claim['status']!r}, not 'PROVEN'. "
                "Trazer forbids exporting unverified reports."
            )
        prog = con.execute("SELECT * FROM bounty_programs WHERE program_id = ?", (claim["program_id"],)).fetchone()
        chal = con.execute(
            "SELECT * FROM bounty_challenges WHERE claim_id = ? AND verdict = 'SURVIVED' ORDER BY created_at DESC LIMIT 1",
            (claim_id,),
        ).fetchone()
        proof = con.execute("SELECT * FROM bounty_proofs WHERE claim_id = ?", (claim_id,)).fetchone()
        if not chal or not proof:
            raise RuntimeError(f"REPORT_GATE_BLOCKED: Incomplete adversarial challenge or R39 proof for {claim_id}")
    finally:
        con.close()

    steps = json.loads(claim["trace_steps_json"])
    steps_md = "\n".join(f"{idx}. {st}" for idx, st in enumerate(steps, 1))
    md = (
        f"# {claim['title']}\n\n"
        f"- **Program:** {prog['display_name']} (`{claim['program_id']}`)\n"
        f"- **Target Asset:** `{claim['target_asset']}` @ commit `{claim['commit_sha']}`\n"
        f"- **Root-Cause Location:** `{claim['sink_file_line']}`\n"
        f"- **Verification Trail:** Proposed by `{claim['proposer_agent']}` -> "
        f"Adversarially challenged by `{chal['verifier_agent']}` (`SURVIVED`) -> R39 Differential Proof (`{proof['proof_id']}`)\n\n"
        f"---\n\n"
        f"## 1. Security Promise / Invariant Violated\n\n"
        f"{claim['violated_promise']}\n\n"
        f"## 2. Source-to-Sink Causal Trace\n\n"
        f"- **Untrusted Entrypoint:** `{claim['entry_source']}`\n"
        f"- **Terminal Sink:** `{claim['sink_file_line']}`\n\n"
        f"{steps_md}\n\n"
        f"## 3. Adversarial Verification (False-Positive Elimination)\n\n"
        f"- **Upstream / Middleware Guards Checked:** {chal['upstream_guards_checked']}\n"
        f"- **Threat Model Alignment:** Verified (`1`) | **Non-Self-Impact:** Verified (`1`)\n"
        f"- **Anti-Private-Dup Novelty Angle:** {chal['novelty_angle']}\n"
        f"- **Verifier Notes:** {chal['notes']}\n\n"
        f"## 4. Minimal Reproducible Proof & Negative Control (R39)\n\n"
        f"### A. Vulnerable Case (`{proof['positive_output_sha256'][:16]}...`)\n"
        f"Command:\n```bash\n{proof['positive_test_cmd']}\n```\n"
        f"Observed Output:\n```text\n{proof['positive_excerpt'].strip()}\n```\n\n"
        f"### B. Healthy Negative Control (`{proof['negative_output_sha256'][:16]}...`)\n"
        f"Command:\n```bash\n{proof['negative_control_cmd']}\n```\n"
        f"Observed Output:\n```text\n{proof['negative_excerpt'].strip()}\n```\n\n"
        f"## 5. Minimal Root-Cause Remediation\n\n"
        f"```diff\n{proof['minimal_patch']}\n```\n\n"
        f"## 6. Verification & Scope Attestation\n\n"
        f"- **Profile:** `{prog['preset']}` (`allow_active_scans={prog['allow_active_scans']}`)\n"
        f"- **Deduplication Check:** `{proof['dedup_verdict']}`\n"
        f"- **Real Target Code Executed:** Confirmed (`executes_real_target_code={proof['executes_real_target_code']}`)\n"
        f"- **Zero Unauthorized Third-Party Data:** Confirmed (`no_third_party_data={proof['no_third_party_data']}`)\n"
    )
    if out_path:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(md, encoding="utf-8")
    return md


def quickstart_workspace(
    workspace_dir: Path,
    repo_path: Path,
    program_id: str | None = None,
    preset: str = "standard",
    workers: int = 3,
    diff_commits: int = 20,
) -> dict:
    """One-command audit workspace bootstrapper: runs all 7 static sensors + sharding."""
    repo_path = repo_path.resolve()
    if not repo_path.is_dir():
        raise FileNotFoundError(f"Target repository directory does not exist: {repo_path}")

    workspace_dir = workspace_dir.resolve()
    workspace_dir.mkdir(parents=True, exist_ok=True)
    shards_dir = workspace_dir / "shards"
    shards_dir.mkdir(parents=True, exist_ok=True)

    asset_name = repo_path.name
    prog_id = program_id or f"{preset}-{asset_name}".lower()
    db_path = workspace_dir / "bounty.db"

    init_info = init_program(db_path, prog_id, preset, [asset_name, str(repo_path)])
    surf = source_auditor.scan_surface(repo_path, top_n=25)
    variants = source_auditor.hunt_variants(repo_path, auto_mode=True, min_peers=3, min_ratio=0.60)
    sys_inv = (
        systems_invariant_auditor.scan_systems_invariants(repo_path, top_n=25)
        if any(k in surf["languages"] for k in ("rust", "c_cpp", "go"))
        else {"findings_total": 0, "findings": []}
    )
    py_taint = taint_tracer.scan_python_taint(repo_path) if "python" in surf["languages"] else {"taint_paths_found": 0, "findings": []}
    gql = graphql_authz_matrix.extract_operations(repo_path)
    client = client_surface_auditor.audit_client_repo(repo_path)
    diffs = (
        diff_analyzer.scan_repo_diffs(repo_path, commits=diff_commits)
        if (repo_path / ".git").exists()
        else {"signals_found": 0, "recommended_variant_guards": [], "signals": []}
    )
    shard_info = create_shards(db_path, prog_id, repo_path, workers=workers)

    shard_files: list[str] = []
    for sh in shard_info["shards"]:
        sp = shards_dir / f"{sh['agent_handle']}.md"
        sp.write_text(sh["brief_markdown"], encoding="utf-8")
        shard_files.append(str(sp))

    snapshot = {
        "program": init_info,
        "repo": str(repo_path),
        "surface_summary": {
            "languages": surf["languages"],
            "security_docs": surf["security_docs"],
            "fuzz_targets_detected": surf["fuzz_targets_detected"],
            "total_hotspot_files": surf["total_hotspot_files"],
            "top_hotspots": surf["hotspots"][:12],
        },
        "variants_summary": {
            "variants_found": variants["variants_found"],
            "top_candidates": variants["candidates"][:12],
        },
        "systems_invariants_summary": {
            "findings_total": sys_inv["findings_total"],
            "top_findings": sys_inv["findings"][:12],
        },
        "python_taint_summary": {
            "taint_paths_found": py_taint["taint_paths_found"],
            "top_findings": py_taint["findings"][:10],
        },
        "graphql_summary": {
            "operations_found": gql["operations_found"],
            "persisted_doc_ids": gql["persisted_doc_ids"],
            "mutations_found": gql["mutations_found"],
            "top_operations": gql["operations"][:10],
        },
        "client_surface_summary": {
            "deeplinks_discovered": client["deeplinks_discovered"],
            "findings_count": client["findings_count"],
            "top_findings": client["findings"][:10],
        },
        "git_diff_summary": {
            "signals_found": diffs["signals_found"],
            "recommended_variant_guards": diffs["recommended_variant_guards"],
            "top_signals": diffs["signals"][:10],
        },
        "shards": shard_files,
    }
    snap_path = workspace_dir / "recon_snapshot.json"
    snap_path.write_text(json.dumps(snapshot, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    hs_md = "\n".join(
        f"- `{h['path']}` (score={h['score']}, {'fuzzed' if h['has_nearby_fuzzer'] else 'UNFUZZED'}, {', '.join(h['categories'])})"
        for h in surf["hotspots"][:10]
    ) or "- (No trust-boundary hotspots matched)"
    var_md = "\n".join(
        f"- `{c['file_path']}:{c['line']}` fn `{c['missing_function']}` omits `{c['guard']}` ({c['guarded_peers']}/{c['total_peers']} peers)"
        for c in variants["candidates"][:10]
    ) or "- (No automatic missing-guard outliers above 60% threshold)"
    diff_md = "\n".join(
        f"- `[{s['severity']}]` `{s['commit_sha']}` `{s['file_path']}:{s['line']}` `{s['signal_type']}` -- {s['detail']}"
        for s in diffs["signals"][:8]
    ) or "- (No high-risk recent diff regressions or not a git clone)"

    brief_md = (
        f"# Trazer Audit Workspace -- `{asset_name}` (`{prog_id}`)\n\n"
        f"- **Profile:** {init_info['display_name']} (`preset={preset}`, `allow_active_scans={int(init_info['allow_active_scans'])}`)\n"
        f"- **Target Repo:** `{repo_path}`\n"
        f"- **Ledger DB:** `{db_path}`\n"
        f"- **Static Snapshot:** `{snap_path}`\n"
        f"- **Shards Created:** {len(shard_files)} (`shards/hunter_w*.md`)\n\n"
        f"## 1. Automated Sensor Telemetry\n"
        f"- **Hotspot Files:** {surf['total_hotspot_files']} (Fuzz harnesses detected: {surf['fuzz_targets_detected']})\n"
        f"- **Missing-Guard Sibling Variants:** {variants['variants_found']}\n"
        f"- **C/C++/Rust/Go Memory & Overflow Leads:** {sys_inv['findings_total']}\n"
        f"- **Python AST Taint Paths:** {py_taint['taint_paths_found']}\n"
        f"- **GraphQL / Relay Operations:** {gql['operations_found']} ({gql['persisted_doc_ids']} Relay `doc_id`s)\n"
        f"- **Client / Mobile / Bridge Findings:** {client['findings_count']} ({client['deeplinks_discovered']} deep-links)\n"
        f"- **Recent Git Diff Signals:** {diffs['signals_found']}\n\n"
        f"## 2. Top Trust-Boundary Hotspots\n{hs_md}\n\n"
        f"## 3. Top Missing-Guard Variant Leads\n{var_md}\n\n"
        f"## 4. Recent Commit Diff Signals\n{diff_md}\n"
    )
    brief_path = workspace_dir / "WORKSPACE_BRIEF.md"
    brief_path.write_text(brief_md, encoding="utf-8")

    return {
        "workspace": str(workspace_dir),
        "db": str(db_path),
        "brief": str(brief_path),
        "snapshot": str(snap_path),
        "shards": shard_files,
        "counts": {
            "hotspots": surf["total_hotspot_files"],
            "variants": variants["variants_found"],
            "systems_invariants": sys_inv["findings_total"],
            "python_taint": py_taint["taint_paths_found"],
            "graphql_ops": gql["operations_found"],
            "client_findings": client["findings_count"],
            "diff_signals": diffs["signals_found"],
        },
    }


def get_pipeline_status(db_path: Path, program_id: str | None = None) -> dict:
    con = connect_bounty_db(db_path)
    try:
        if program_id:
            progs = [dict(r) for r in con.execute("SELECT * FROM bounty_programs WHERE program_id = ?", (program_id,))]
            claims = [dict(r) for r in con.execute("SELECT * FROM bounty_claims WHERE program_id = ? ORDER BY created_at DESC", (program_id,))]
            shards = [dict(r) for r in con.execute("SELECT shard_id, program_id, worker_slot, status FROM bounty_shards WHERE program_id = ?", (program_id,))]
        else:
            progs = [dict(r) for r in con.execute("SELECT * FROM bounty_programs")]
            claims = [dict(r) for r in con.execute("SELECT * FROM bounty_claims ORDER BY created_at DESC")]
            shards = [dict(r) for r in con.execute("SELECT shard_id, program_id, worker_slot, status FROM bounty_shards")]
    finally:
        con.close()
    return {"programs": progs, "shards": shards, "claims": claims}


def run_self_test() -> dict:
    """Deterministic causal + negative-control self-test used by Guardian G12."""
    with tempfile.TemporaryDirectory(prefix="trazer_bounty_pipe_") as td:
        root = Path(td)
        db = root / "bounty.db"
        repo = root / "sample_app_repo"
        repo.mkdir()
        (repo / "SECURITY.md").write_text("# Security\nCross-tenant mutations require viewer ACL.\n", encoding="utf-8")
        (repo / "api.py").write_text(
            "def check_viewer_acl(ctx, tenant_id):\n    assert ctx.tenant == tenant_id\n\n"
            "def resolve_update_ad(ctx, tenant_id):\n    check_viewer_acl(ctx, tenant_id)\n    return 1\n\n"
            "def resolve_delete_ad(ctx, tenant_id):\n    check_viewer_acl(ctx, tenant_id)\n    return 1\n\n"
            "def resolve_pause_ad(ctx, tenant_id):\n    check_viewer_acl(ctx, tenant_id)\n    return 1\n\n"
            "def resolve_transfer_pixel(ctx, tenant_id):\n    return {'transferred': tenant_id}\n",
            encoding="utf-8",
        )

        # Verify both default 'standard' (personal project: allow_active_scans=1) and 'restricted' (allow_active_scans=0)
        std_info = init_program(db, "own-app-1", "standard", ["sample_app_repo"])
        if not std_info["allow_active_scans"]:
            raise AssertionError("Expected allow_active_scans=True on 'standard' preset")
        init_program(db, "audit-proj-1", "restricted", ["sample_app_repo"])
        sh = create_shards(db, "audit-proj-1", repo, workers=2)
        if sh["shards_created"] < 1:
            raise AssertionError("Expected >=1 shard generated")

        clm = propose_claim(
            db,
            program_id="audit-proj-1",
            proposer_agent="hunter_w1",
            title="Missing check_viewer_acl in resolve_transfer_pixel allows cross-tenant pixel transfer",
            target_asset="sample_app_repo",
            commit_sha="a1b2c3d4",
            violated_promise="Cross-tenant GraphQL mutations must enforce check_viewer_acl on target tenant_id.",
            entry_source="GraphQL Mutation transferPixel(tenant_id)",
            sink_file_line="api.py:14",
            trace_steps=[
                "Authenticated Tenant B test user invokes transferPixel(tenant_id=Tenant_A)",
                "Router dispatches directly to resolve_transfer_pixel(ctx, tenant_id) at api.py:14",
                "Function mutates pixel ownership without calling check_viewer_acl(ctx, tenant_id)",
            ],
        )
        cid = clm["claim_id"]

        # Negative Gate 1: proof before adversarial challenge MUST fail via SQLite TRIGGER
        blocked_unverified = False
        try:
            prove_claim(
                db, cid, "pytest -k vuln", "PASS: transferred Tenant_A",
                "pytest -k control", "PermissionError: denied", "CLEAR_LOCAL", True,
                "+ check_viewer_acl(ctx, tenant_id)",
            )
        except sqlite3.IntegrityError:
            blocked_unverified = True
        if not blocked_unverified:
            raise AssertionError("R39 trigger failed to block proof before adversarial challenge")

        # Negative Gate 2: proposer agent attempting to self-verify MUST fail via SQLite CHECK
        blocked_self_verify = False
        try:
            challenge_claim(
                db, cid, verifier_agent="hunter_w1",
                upstream_guards_checked="Checked schema middleware and router decorators; no upstream ACL.",
                threat_model_aligned=True, not_self_impact=True, verdict="SURVIVED", notes="self",
            )
        except sqlite3.IntegrityError:
            blocked_self_verify = True
        if not blocked_self_verify:
            raise AssertionError("CHECK failed to block proposer self-verification")

        # Negative Gate 3: SURVIVED with not_self_impact=False MUST fail via SQLite TRIGGER
        blocked_self_impact = False
        try:
            challenge_claim(
                db, cid, verifier_agent="verifier_skeptic",
                upstream_guards_checked="Checked schema middleware and router decorators; no upstream ACL.",
                threat_model_aligned=True, not_self_impact=False, verdict="SURVIVED", notes="bad",
            )
        except sqlite3.IntegrityError:
            blocked_self_impact = True
        if not blocked_self_impact:
            raise AssertionError("Trigger failed to block SURVIVED when not_self_impact=False")

        # Valid independent adversarial challenge
        challenge_claim(
            db, cid, verifier_agent="verifier_skeptic",
            upstream_guards_checked="Inspected schema.py and router middleware: auth checks login only, tenant ACL is per-resolver.",
            threat_model_aligned=True, not_self_impact=True, verdict="SURVIVED",
            notes="3/4 sibling mutations enforce check_viewer_acl; omission confirmed reachable.",
        )

        # Negative Gate 4: identical positive and negative output hashes MUST fail via SQLite CHECK
        blocked_same_hash = False
        try:
            prove_claim(
                db, cid, "pytest -k a", "SAME_OUTPUT", "pytest -k b", "SAME_OUTPUT",
                "CLEAR_LOCAL", True, "+ check_viewer_acl(ctx, tenant_id)",
            )
        except sqlite3.IntegrityError:
            blocked_same_hash = True
        if not blocked_same_hash:
            raise AssertionError("CHECK failed to block identical positive/negative R39 output hashes")

        # Negative Gate 5: Simulated/stub PoC (executes_real_target_code=False) MUST fail via SQLite CHECK
        blocked_stub_poc = False
        try:
            prove_claim(
                db, cid, "pytest -k vuln", "OUT_VULN", "pytest -k ctrl", "OUT_CTRL",
                "CLEAR_LOCAL", True, "+ check_viewer_acl(ctx, tenant_id)",
                executes_real_target_code=False,
            )
        except sqlite3.IntegrityError:
            blocked_stub_poc = True
        if not blocked_stub_poc:
            raise AssertionError("CHECK failed to block simulated/stub PoC (executes_real_target_code=False)")

        # Valid R39 proof + report export
        prove_claim(
            db, cid,
            positive_test_cmd="pytest tests/test_pixel_acl.py -k test_cross_tenant_transfer_issue",
            positive_output="ASSERTION CONFIRMED: test_user_B transferred test_user_A pixel_01",
            negative_control_cmd="pytest tests/test_pixel_acl.py -k test_cross_tenant_update_control",
            negative_output="EXPECTED DENIAL: PermissionError raised by check_viewer_acl on resolve_update_ad",
            dedup_verdict="CLEAR_LOCAL",
            no_third_party_data=True,
            minimal_patch="@@ -14,2 +14,3 @@ def resolve_transfer_pixel(ctx, tenant_id):\n+    check_viewer_acl(ctx, tenant_id)",
        )
        rep = export_submission_report(db, cid)
        if "## 4. Minimal Reproducible Proof & Negative Control (R39)" not in rep:
            raise AssertionError("Exported report missing R39 section")

        return {
            "status": "PASS",
            "shards_created": sh["shards_created"],
            "claim_id": cid,
            "negative_gates_enforced": 5,
            "report_bytes": len(rep),
        }


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="Trazer multi-agent bounty sharding & adversarial verification ledger")
    sub = ap.add_subparsers(dest="subcmd", required=True)

    p_qs = sub.add_parser("quickstart", help="One-command workspace bootstrap running all 6 static sensors + sharding")
    p_qs.add_argument("--workspace", required=True, help="Output workspace folder for bounty.db and shard briefs")
    p_qs.add_argument("--repo", required=True, help="Path to cloned target repository")
    p_qs.add_argument("--program", default=None, help="Optional program ID")
    p_qs.add_argument("--preset", default="standard", choices=sorted(PROGRAM_PRESETS))
    p_qs.add_argument("--workers", type=int, default=3)
    p_qs.add_argument("--commits", type=int, default=20)
    p_qs.add_argument("--json", action="store_true")

    p_init = sub.add_parser("init", help="Initialize a fail-closed Bug Bounty / Source Audit ledger")
    p_init.add_argument("--db", required=True, help="Path to bounty SQLite WAL database")
    p_init.add_argument("--program", required=True, help="Project or audit identifier (e.g. my-app)")
    p_init.add_argument("--preset", default="standard", choices=sorted(PROGRAM_PRESETS))
    p_init.add_argument("--scope", required=True, help="Comma-separated list of in-scope repos or assets")
    p_init.add_argument("--json", action="store_true")

    p_sh = sub.add_parser("shard", help="Partition a local repo into N disjoint multi-agent hunter briefs")
    p_sh.add_argument("--db", required=True)
    p_sh.add_argument("--program", required=True)
    p_sh.add_argument("--repo", required=True)
    p_sh.add_argument("--workers", type=int, default=3)
    p_sh.add_argument("--json", action="store_true")

    p_pr = sub.add_parser("propose", help="Propose a candidate vulnerability hypothesis with full trace")
    p_pr.add_argument("--db", required=True)
    p_pr.add_argument("--program", required=True)
    p_pr.add_argument("--agent", required=True, help="Proposer agent ID (e.g. hunter_w1)")
    p_pr.add_argument("--title", required=True)
    p_pr.add_argument("--asset", required=True)
    p_pr.add_argument("--commit", required=True)
    p_pr.add_argument("--promise", required=True, help="Explicit security promise/invariant violated")
    p_pr.add_argument("--source", required=True, help="Untrusted input entrypoint")
    p_pr.add_argument("--sink", required=True, help="Exact file:line sink")
    p_pr.add_argument("--trace", required=True, help="Pipe-separated ('|') ordered trace steps")
    p_pr.add_argument("--json", action="store_true")

    p_ch = sub.add_parser("challenge", help="Record independent adversarial refutation attempt (verifier != proposer)")
    p_ch.add_argument("--db", required=True)
    p_ch.add_argument("--claim", required=True)
    p_ch.add_argument("--verifier", required=True, help="Independent verifier agent ID")
    p_ch.add_argument("--upstream-check", required=True, help="Upstream middleware/validators inspected")
    p_ch.add_argument("--threat-model-ok", type=int, choices=[0, 1], required=True)
    p_ch.add_argument("--not-self-impact", type=int, choices=[0, 1], required=True)
    p_ch.add_argument("--novelty-angle", default="Non-obvious sibling variant / deep subsystem invariant", help="Why this avoids private duplicate queues")
    p_ch.add_argument("--verdict", required=True, choices=["SURVIVED", "REFUTED", "survived", "refuted"])
    p_ch.add_argument("--notes", default="")
    p_ch.add_argument("--json", action="store_true")

    p_pv = sub.add_parser("prove", help="Attach R39 positive + negative control execution proof & dedup status")
    p_pv.add_argument("--db", required=True)
    p_pv.add_argument("--claim", required=True)
    p_pv.add_argument("--pos-cmd", required=True)
    p_pv.add_argument("--pos-out", required=True)
    p_pv.add_argument("--neg-cmd", required=True)
    p_pv.add_argument("--neg-out", required=True)
    p_pv.add_argument("--dedup", required=True, choices=["CLEAR_LOCAL", "REVIEWED_UNIQUE"])
    p_pv.add_argument("--real-code", type=int, choices=[0, 1], default=1, help="1 = executed against real target code (0 = simulated stub -> blocked)")
    p_pv.add_argument("--no-pii", type=int, choices=[0, 1], default=1)
    p_pv.add_argument("--patch", required=True, help="Minimal root-cause patch snippet")
    p_pv.add_argument("--json", action="store_true")

    p_rp = sub.add_parser("report", help="Export submission-ready report (only unlocked when status == PROVEN)")
    p_rp.add_argument("--db", required=True)
    p_rp.add_argument("--claim", required=True)
    p_rp.add_argument("--out", default=None)

    p_st = sub.add_parser("status", help="Inspect current programs, shards, and claims")
    p_st.add_argument("--db", required=True)
    p_st.add_argument("--program", default=None)
    p_st.add_argument("--json", action="store_true")

    p_selftest = sub.add_parser("self-test", help="Run deterministic causal + negative-gate self-test")
    p_selftest.add_argument("--json", action="store_true")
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
                f"[PASS] bounty_pipeline self-test: shards={res['shards_created']}, "
                f"negative_gates={res['negative_gates_enforced']}/5, report={res['report_bytes']}B"
            )
        return 0

    if args.subcmd == "quickstart":
        res = quickstart_workspace(
            Path(args.workspace),
            Path(args.repo),
            program_id=args.program,
            preset=args.preset,
            workers=args.workers,
            diff_commits=args.commits,
        )
        if args.json:
            print(json.dumps(res, indent=2, ensure_ascii=False))
        else:
            c = res["counts"]
            print(
                f"[READY] Audit workspace created at {res['workspace']}\n"
                f"  Brief   : {res['brief']}\n"
                f"  Shards  : {len(res['shards'])} worker briefs\n"
                f"  Sensors : hotspots={c['hotspots']}, variants={c['variants']}, systems={c['systems_invariants']}, "
                f"taint={c['python_taint']}, graphql={c['graphql_ops']}, client={c['client_findings']}, diffs={c['diff_signals']}"
            )
        return 0

    if args.subcmd == "init":
        res = init_program(Path(args.db), args.program, args.preset, args.scope.split(","))
        print(json.dumps(res, indent=2, ensure_ascii=False) if args.json else f"[OK] Initialized {res['display_name']} ({res['program_id']}) -> {res['db']}")
        return 0

    if args.subcmd == "shard":
        res = create_shards(Path(args.db), args.program, Path(args.repo), workers=args.workers)
        if args.json:
            print(json.dumps(res, indent=2, ensure_ascii=False))
        else:
            print(f"=== TRAZER MULTI-AGENT SHARDS ({res['shards_created']} workers) ===")
            for s in res["shards"]:
                print(f"  [{s['shard_id']}] {s['agent_handle']}: {s['file_count']} hotspot files, {s['variant_leads']} variant leads")
        return 0

    if args.subcmd == "propose":
        res = propose_claim(
            Path(args.db), args.program, args.agent, args.title, args.asset,
            args.commit, args.promise, args.source, args.sink, args.trace.split("|"),
        )
        print(json.dumps(res, indent=2, ensure_ascii=False) if args.json else f"[PROPOSED] {res['claim_id']} by {res['proposer_agent']} @ {res['sink']}")
        return 0

    if args.subcmd == "challenge":
        res = challenge_claim(
            Path(args.db), args.claim, args.verifier, args.upstream_check,
            bool(args.threat_model_ok), bool(args.not_self_impact), args.verdict, args.notes,
            novelty_angle=args.novelty_angle,
        )
        print(json.dumps(res, indent=2, ensure_ascii=False) if args.json else f"[{res['verdict']}] {res['claim_id']} challenged by {res['verifier_agent']}")
        return 0

    if args.subcmd == "prove":
        res = prove_claim(
            Path(args.db), args.claim, args.pos_cmd, args.pos_out,
            args.neg_cmd, args.neg_out, args.dedup, bool(args.no_pii), args.patch,
            executes_real_target_code=bool(args.real_code),
        )
        print(json.dumps(res, indent=2, ensure_ascii=False) if args.json else f"[PROVEN] {res['claim_id']} -> {res['proof_id']}")
        return 0

    if args.subcmd == "report":
        md = export_submission_report(Path(args.db), args.claim, Path(args.out) if args.out else None)
        print(md)
        return 0

    if args.subcmd == "status":
        res = get_pipeline_status(Path(args.db), args.program)
        if args.json:
            print(json.dumps(res, indent=2, ensure_ascii=False))
        else:
            print(f"Programs: {len(res['programs'])} | Shards: {len(res['shards'])} | Claims: {len(res['claims'])}")
            for c in res["claims"]:
                print(f"  [{c['claim_id']}] {c['status']:<9} {c['sink_file_line']} — {c['title']}")
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
