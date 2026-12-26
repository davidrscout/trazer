#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
pattern_memory.py — Cross-Engagement Bug Archetype & False-Positive Trap Memory

Provides Axis-4 memory scalability for Trazer:
  1. Ships a curated, anonymized knowledge base of high-signal vulnerability archetypes
     and known AI false-positive traps (`resources/patterns-library/bounty-archetypes.json`).
  2. Supports an uncommitted local operator memory file (`--store`, default outside git
     or ignored `.trazer_local_memory.json`) to accumulate verified wins and refuted FPs
     across engagements without leaking target data into the repository.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sqlite3
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

try:
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
except Exception:
    pass

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent
DEFAULT_KB = REPO_ROOT / "resources" / "patterns-library" / "bounty-archetypes.json"


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_kb(kb_path: Path = DEFAULT_KB, local_store: Path | None = None) -> dict:
    data = json.loads(kb_path.read_text("utf-8"))
    archetypes = list(data.get("archetypes", []))
    fp_traps = list(data.get("fp_traps", []))

    if local_store and local_store.is_file():
        local_data = json.loads(local_store.read_text("utf-8"))
        for entry in local_data.get("entries", []):
            if entry.get("kind") == "WIN":
                archetypes.append(
                    {
                        "id": entry["id"],
                        "title": entry["title"],
                        "languages": entry.get("languages", []),
                        "keywords": entry.get("keywords", []),
                        "prior_boost": entry.get("prior_boost", 0.25),
                        "mechanism": entry.get("lesson", ""),
                        "audit_playbook": entry.get("playbook", "Apply verified combat lesson."),
                    }
                )
            elif entry.get("kind") == "FP":
                fp_traps.append(
                    {
                        "id": entry["id"],
                        "title": entry["title"],
                        "keywords": entry.get("keywords", []),
                        "rejection_reason": entry.get("lesson", ""),
                    }
                )
    return {"archetypes": archetypes, "fp_traps": fp_traps}


def _discover_hexbrain_db() -> Path | None:
    env_db = os.environ.get("HEXBRAIN_DB", "").strip()
    if env_db and Path(env_db).is_file():
        return Path(env_db)
    env_home = os.environ.get("HEXBRAIN_HOME", "").strip()
    if env_home and (Path(env_home) / "data" / "hexbrain.db").is_file():
        return Path(env_home) / "data" / "hexbrain.db"
    # Portable relative sibling check (e.g. <workspace>/_externos/hexbrainai/data/hexbrain.db)
    for base in (REPO_ROOT.parent, Path.cwd()):
        cand = base / "_externos" / "hexbrainai" / "data" / "hexbrain.db"
        if cand.is_file():
            return cand
    return None


def _query_hexbrain_priors(tokens: set[str], limit: int = 5) -> list[dict]:
    db_p = _discover_hexbrain_db()
    if not db_p:
        return []
    long_toks = sorted([t for t in tokens if len(t) >= 4], key=len, reverse=True)[:4]
    if not long_toks:
        return []
    where_clauses = " OR ".join(["LOWER(title) LIKE ? OR LOWER(COALESCE(weakness,'')) LIKE ?"] * len(long_toks))
    params: list[object] = []
    for t in long_toks:
        pat = f"%{t}%"
        params.extend([pat, pat])
    params.append(limit)
    out: list[dict] = []
    try:
        con = sqlite3.connect(f"file:{db_p.as_posix()}?mode=ro", uri=True, timeout=5.0)
        con.row_factory = sqlite3.Row
        try:
            rows = con.execute(
                f"SELECT program_name, title, severity, COALESCE(NULLIF(weakness,''), weakness_guess, '') AS w, "
                f"COALESCE(bounty, 0) AS b FROM reports WHERE ({where_clauses}) "
                f"ORDER BY COALESCE(bounty, 0) DESC LIMIT ?",
                params,
            ).fetchall()
            for r in rows:
                out.append(
                    {
                        "program": r["program_name"] or "public-disclosed",
                        "title": (r["title"] or "")[:110],
                        "severity": r["severity"] or "unknown",
                        "weakness": (r["w"] or "")[:70],
                        "bounty_usd": float(r["b"] or 0.0),
                    }
                )
        finally:
            con.close()
    except Exception:
        return []
    return out


def match_signals(
    signals_text: str,
    language: str | None = None,
    kb_path: Path = DEFAULT_KB,
    local_store: Path | None = None,
) -> dict:
    kb = load_kb(kb_path=kb_path, local_store=local_store)
    tokens = {t.lower() for t in re.findall(r"[a-zA-Z0-9_]{2,}", signals_text)}
    lang_low = language.lower().strip() if language else None

    ranked_arch: list[dict] = []
    for arch in kb["archetypes"]:
        arch_langs = [l.lower() for l in arch.get("languages", [])]
        if lang_low and arch_langs and lang_low not in arch_langs:
            lang_bonus = 0.0
        else:
            lang_bonus = 0.05 if (lang_low and lang_low in arch_langs) else 0.0

        kws = [k.lower() for k in arch.get("keywords", [])]
        hits = sorted(k for k in kws if k in tokens or any(k in tok or tok in k for tok in tokens if len(tok) >= 4))
        if not hits:
            continue
        score = round(min(0.99, arch.get("prior_boost", 0.20) + 0.08 * len(hits) + lang_bonus), 3)
        ranked_arch.append(
            {
                "id": arch["id"],
                "title": arch["title"],
                "relevance_score": score,
                "matched_keywords": hits,
                "mechanism": arch["mechanism"],
                "audit_playbook": arch["audit_playbook"],
            }
        )

    ranked_arch.sort(key=lambda x: (-x["relevance_score"], x["id"]))

    matched_fps: list[dict] = []
    for fp in kb["fp_traps"]:
        kws = [k.lower() for k in fp.get("keywords", [])]
        hits = sorted(k for k in kws if k in tokens or any(k in tok for tok in tokens if len(tok) >= 4))
        if hits:
            matched_fps.append(
                {
                    "id": fp["id"],
                    "title": fp["title"],
                    "matched_keywords": hits,
                    "rejection_reason": fp["rejection_reason"],
                }
            )

    hexbrain_priors = _query_hexbrain_priors(tokens, limit=5)

    return {
        "signals": signals_text,
        "language": lang_low,
        "matched_archetypes": ranked_arch[:6],
        "fp_traps_to_refute": matched_fps[:5],
        "hexbrain_historical_priors": hexbrain_priors,
    }


def record_lesson(
    store_path: Path,
    kind: str,
    title: str,
    keywords: list[str],
    lesson: str,
    languages: list[str] | None = None,
) -> dict:
    kind_up = kind.upper().strip()
    if kind_up not in ("WIN", "FP"):
        raise ValueError("kind must be WIN or FP")
    if not title.strip() or len(lesson.strip()) < 10:
        raise ValueError("title and a descriptive lesson (>= 10 chars) are required")

    if store_path.is_file():
        payload = json.loads(store_path.read_text("utf-8"))
    else:
        payload = {"schema_version": "2.0.0", "entries": []}

    seq = len(payload["entries"]) + 1
    entry_id = f"LOCAL-{kind_up}-{seq:03d}"
    record = {
        "id": entry_id,
        "kind": kind_up,
        "title": title.strip(),
        "languages": [l.strip().lower() for l in (languages or []) if l.strip()],
        "keywords": [k.strip().lower() for k in keywords if k.strip()],
        "lesson": lesson.strip(),
        "recorded_at": _utc_now(),
    }
    payload["entries"].append(record)
    store_path.parent.mkdir(parents=True, exist_ok=True)
    store_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return record


def run_self_test() -> dict:
    """Deterministic self-test used by regression_harness Guardian G13."""
    res1 = match_signals("graphql mutation viewer tenant org_id permission", language="python")
    ids1 = [a["id"] for a in res1["matched_archetypes"]]
    if not ids1 or ids1[0] != "ARCH-GRAPHQL-VIEWER-04":
        raise AssertionError(f"Expected ARCH-GRAPHQL-VIEWER-04 #1, got {ids1}")
    fp_ids1 = {f["id"] for f in res1["fp_traps_to_refute"]}
    if "FP-UPSTREAM-MIDDLEWARE-03" not in fp_ids1:
        raise AssertionError(f"Expected FP-UPSTREAM-MIDDLEWARE-03 warning, got {fp_ids1}")

    with tempfile.TemporaryDirectory(prefix="trazer_mem_") as td:
        store = Path(td) / "local_mem.json"
        rec = record_lesson(
            store,
            kind="WIN",
            title="JSI HostObject Lifetime UAF on Bridge Teardown",
            keywords=["jsi", "hostobject", "teardown", "bridge"],
            lesson="HostObject raw pointer outlives JS runtime teardown during reload.",
            languages=["c_cpp"],
        )
        res2 = match_signals("jsi hostobject bridge teardown", language="c_cpp", local_store=store)
        ids2 = {a["id"] for a in res2["matched_archetypes"]}
        if rec["id"] not in ids2:
            raise AssertionError(f"Recorded local lesson {rec['id']} not matched: {ids2}")

    return {
        "status": "PASS",
        "top_archetype": ids1[0],
        "fp_traps_surfaced": sorted(fp_ids1),
        "local_learning_verified": True,
    }


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="Trazer cross-engagement bug archetype & FP trap memory")
    sub = ap.add_subparsers(dest="subcmd", required=True)

    p_m = sub.add_parser("match", help="Match observed code/API signals against verified bug archetypes & FP traps")
    p_m.add_argument("--signals", required=True, help="Keywords, sink names, or surface observations")
    p_m.add_argument("--lang", default=None, help="Target language filter (rust, python, c_cpp, ts_js, go, ...)")
    p_m.add_argument("--store", default=None, help="Optional path to local uncommitted memory JSON")
    p_m.add_argument("--json", action="store_true", help="Output structured JSON")

    p_r = sub.add_parser("record", help="Record an anonymized verified WIN or refuted FP into local memory")
    p_r.add_argument("--store", required=True, help="Path to local uncommitted memory JSON")
    p_r.add_argument("--kind", required=True, choices=["WIN", "FP", "win", "fp"], help="Lesson type")
    p_r.add_argument("--title", required=True, help="Concise structural pattern title")
    p_r.add_argument("--tags", required=True, help="Comma-separated matching keywords")
    p_r.add_argument("--langs", default="", help="Optional comma-separated languages")
    p_r.add_argument("--lesson", required=True, help="Root-cause invariant or why it was a false positive")
    p_r.add_argument("--json", action="store_true", help="Output structured JSON")

    p_l = sub.add_parser("list", help="List built-in archetypes and false-positive traps")
    p_l.add_argument("--store", default=None, help="Optional local memory JSON")
    p_l.add_argument("--json", action="store_true", help="Output structured JSON")

    p_s = sub.add_parser("self-test", help="Run deterministic offline verification")
    p_s.add_argument("--json", action="store_true", help="Output structured JSON")
    return ap


def main(argv: list[str] | None = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)

    if args.subcmd == "self-test":
        res = run_self_test()
        if args.json:
            print(json.dumps(res, indent=2, ensure_ascii=False))
        else:
            print(f"[PASS] pattern_memory self-test: top={res['top_archetype']}, fps={res['fp_traps_surfaced']}")
        return 0

    if args.subcmd == "list":
        kb = load_kb(local_store=Path(args.store) if args.store else None)
        if args.json:
            print(json.dumps(kb, indent=2, ensure_ascii=False))
        else:
            print(f"=== TRAZER PATTERN MEMORY ({len(kb['archetypes'])} archetypes, {len(kb['fp_traps'])} FP traps) ===")
            for a in kb["archetypes"]:
                print(f"  [{a['id']}] (+{a['prior_boost']:.2f}) {a['title']}")
            print("\n--- Mandatory False-Positive Traps to Refute ---")
            for f in kb["fp_traps"]:
                print(f"  [{f['id']}] {f['title']} -> {f['rejection_reason']}")
        return 0

    if args.subcmd == "match":
        res = match_signals(
            args.signals,
            language=args.lang,
            local_store=Path(args.store) if args.store else None,
        )
        if args.json:
            print(json.dumps(res, indent=2, ensure_ascii=False))
        else:
            print(f"=== TRAZER MEMORY MATCH ===\nSignals: {res['signals']}")
            for a in res["matched_archetypes"]:
                print(f"  * [{a['id']}] score={a['relevance_score']} | {a['title']} (hits: {', '.join(a['matched_keywords'])})")
                print(f"      Playbook: {a['audit_playbook']}")
            if res["fp_traps_to_refute"]:
                print("\n--- Adversarial FP Traps to Refute Before Proposing ---")
                for fp in res["fp_traps_to_refute"]:
                    print(f"  ! [{fp['id']}] {fp['title']}: {fp['rejection_reason']}")
            if res.get("hexbrain_historical_priors"):
                print("\n--- Historical Disclosed Bounty Priors (HexBrain Corpus) ---")
                for hp in res["hexbrain_historical_priors"]:
                    print(f"  $ {hp['bounty_usd']:>8,.0f} | [{hp['severity']}] {hp['program']}: {hp['title']}")
        return 0

    if args.subcmd == "record":
        rec = record_lesson(
            Path(args.store),
            kind=args.kind,
            title=args.title,
            keywords=[t for t in args.tags.split(",")],
            lesson=args.lesson,
            languages=[l for l in args.langs.split(",")] if args.langs else None,
        )
        if args.json:
            print(json.dumps(rec, indent=2, ensure_ascii=False))
        else:
            print(f"[RECORDED] {rec['id']} ({rec['kind']}): {rec['title']}")
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
