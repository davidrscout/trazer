#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
proof_capsule.py — Cápsulas de verificación reproducibles (R31 / R32 / R33 / R39)

Materializa el contrato doctrinal:
  "Sin PoC reproducible + control negativo + contra-evidencia, no hay hallazgo confirmado."

Funciones principales:
  - `create_capsule(...)`: valida evidencia real en `evidence` (R1/R32), valida
    contra-evidencia con `governance_ledger.validate_counterevidence` (R39),
    exige `repro_argv` y `neg_control_argv` como listas no vacías de strings
    (jamás `shell=True`), construye JSON canónico ordenado (`schema="rtm.proof_capsule.v1"`)
    y sella `capsule_sha256`.
  - `verify_capsule(...)`: recalcula `capsule_sha256` (falla cerrado con
    `RuntimeError("R32 CAPSULE_TAMPERED: ...")` ante alteración), contrasta
    `evidence.sha256` contra DB, exige `scope_guard.require_active_scope` si
    `target_host` está definido antes de cualquier replay (R33), ejecuta replay
    positivo + control negativo con `shell=False`, calcula `independent_context_hash`
    (R31) y registra una fila real en `verifications` (`VERIFIED` / `DISCREPANCY` /
    `INCONCLUSIVE`).

Stdlib puro + módulos locales del repo (`init_engagement`, `route_rank`,
`governance_ledger`, `scope_guard`). Portable Windows/Linux.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import uuid
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import governance_ledger  # noqa: E402
import init_engagement  # noqa: E402
import route_rank  # noqa: E402
import scope_guard  # noqa: E402

try:
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
except Exception:
    pass

CAPSULE_SCHEMA = "rtm.proof_capsule.v1"


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _canonical_json(obj: dict) -> str:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _is_hex64(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(ch in "0123456789abcdefABCDEF" for ch in value)
    )


def _require_nonempty_str(name: str, value: object, strip: bool = True) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} debe ser un string no vacío")
    return value.strip() if strip else value


def _validate_argv(name: str, argv: object) -> list[str]:
    if not isinstance(argv, list) or not argv:
        raise ValueError(f"{name} debe ser una lista no vacía de strings (jamás shell=True)")
    if not all(isinstance(item, str) for item in argv):
        raise ValueError(f"{name} debe contener únicamente strings")
    if not argv[0].strip():
        raise ValueError(f"{name}[0] (ejecutable) no puede estar vacío")
    return list(argv)


def _run_command(argv: list[str], timeout: float) -> dict:
    try:
        proc = subprocess.run(
            argv,
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
        stdout = proc.stdout or ""
        stderr = proc.stderr or ""
        sep = "\n" if stdout and stderr else ""
        combined = f"{stdout}{sep}{stderr}"
        return {
            "completed": True,
            "exit_code": proc.returncode,
            "stdout": stdout,
            "stderr": stderr,
            "combined": combined,
            "output_sha256": _sha256_text(combined),
            "error": None,
        }
    except subprocess.TimeoutExpired as exc:
        raw_out = exc.stdout or ""
        raw_err = exc.stderr or ""
        out = raw_out if isinstance(raw_out, str) else raw_out.decode("utf-8", errors="replace")
        err = raw_err if isinstance(raw_err, str) else raw_err.decode("utf-8", errors="replace")
        sep = "\n" if out and err else ""
        combined = f"{out}{sep}{err}"
        return {
            "completed": False,
            "exit_code": None,
            "stdout": out,
            "stderr": err,
            "combined": combined,
            "output_sha256": _sha256_text(combined),
            "error": f"TIMEOUT:{timeout}s",
        }
    except OSError as exc:
        return {
            "completed": False,
            "exit_code": None,
            "stdout": "",
            "stderr": "",
            "combined": "",
            "output_sha256": _sha256_text(""),
            "error": f"OSERROR:{exc}",
        }


def _ensure_validation_mission(
    con,
    engagement_id: str,
    validator_id: str,
    now: str,
    ver_status: str,
) -> str:
    """Devuelve el primer mission_id del engagement o crea `val_capsule_*` respetando FKs."""
    existing = con.execute(
        "SELECT id FROM missions WHERE engagement_id=? ORDER BY created_at ASC, id ASC LIMIT 1",
        (engagement_id,),
    ).fetchone()
    if existing:
        return existing["id"]

    edge_row = con.execute(
        "SELECT id FROM edges WHERE engagement_id=? ORDER BY last_scored_at ASC, id ASC LIMIT 1",
        (engagement_id,),
    ).fetchone()
    if edge_row:
        route_id = edge_row["id"]
    else:
        nodes = con.execute(
            "SELECT id FROM nodes WHERE engagement_id=? ORDER BY first_seen ASC, id ASC LIMIT 2",
            (engagement_id,),
        ).fetchall()
        node_ids = [r["id"] for r in nodes]
        while len(node_ids) < 2:
            nid = route_rank._new_id("val_node")
            idx = len(node_ids)
            kind = "position" if idx == 0 else "objective"
            con.execute(
                "INSERT INTO nodes(id,engagement_id,kind,ref,label,state,confidence,"
                "metadata_json,first_seen,last_seen,archived) VALUES(?,?,?,?,?,?,?,?,?,?,0)",
                (
                    nid,
                    engagement_id,
                    kind,
                    f"capsule:{nid}",
                    f"Capsule Anchor {idx}",
                    "OBSERVED",
                    0.5,
                    "{}",
                    now,
                    now,
                ),
            )
            node_ids.append(nid)

        route_id = route_rank._new_id("edge_val")
        con.execute(
            "INSERT INTO edges(id,engagement_id,src_node_id,dst_node_id,technique,"
            "preconditions_json,evidence_ids_json,evidence_strength,impact,cost,risk,"
            "confidence,backward_bonus,score,status,last_scored_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                route_id,
                engagement_id,
                node_ids[0],
                node_ids[1],
                "proof_capsule_validation",
                "{}",
                "[]",
                0.0,
                0.0,
                0.0,
                0.0,
                0.5,
                0.0,
                0.0,
                "READY",
                now,
            ),
        )

    mid = f"val_capsule_{uuid.uuid4().hex[:10]}"
    mission_ver_status = "VERIFIED" if ver_status == "VERIFIED" else "PENDING"
    con.execute(
        "INSERT INTO missions(id,engagement_id,route_id,module,agent_id,packet_json,"
        "state,max_calls,max_tokens,max_minutes,expected_effect_json,verification_status,"
        "created_at,expires_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (
            mid,
            engagement_id,
            route_id,
            "proof_capsule",
            validator_id,
            json.dumps({"purpose": "proof_capsule_verification"}, sort_keys=True),
            "VERIFYING",
            2,
            0,
            5,
            json.dumps({"oracle": "R39_PROOF_CAPSULE"}, sort_keys=True),
            mission_ver_status,
            now,
            now,
        ),
    )
    return mid


def create_capsule(
    db_path: str,
    engagement_id: str,
    finding_key: str,
    evidence_id: str,
    title: str,
    pre_state_oracle: str,
    expected_marker: str,
    neg_control_marker_absent: str,
    counterevidence: str,
    repro_argv: list[str],
    neg_control_argv: list[str],
    target_host: str | None = None,
    out_path: str | None = None,
) -> dict:
    """Crea y sella con SHA-256 una cápsula reproducible R31/R39 desde `evidence`."""
    clean_db = _require_nonempty_str("db_path", db_path)
    clean_eng = _require_nonempty_str("engagement_id", engagement_id)
    clean_fk = _require_nonempty_str("finding_key", finding_key)
    clean_evid = _require_nonempty_str("evidence_id", evidence_id)
    clean_title = _require_nonempty_str("title", title)
    clean_pre = _require_nonempty_str("pre_state_oracle", pre_state_oracle)
    clean_marker = _require_nonempty_str("expected_marker", expected_marker, strip=False)
    clean_neg_marker = _require_nonempty_str(
        "neg_control_marker_absent", neg_control_marker_absent, strip=False
    )

    if not governance_ledger.validate_counterevidence(counterevidence):
        raise ValueError(
            "R39 COUNTEREVIDENCE_INVALID: contra-evidencia vacía, trivial ('N/A'/'none') o < 15 caracteres"
        )
    clean_ce = " ".join(counterevidence.strip().split())

    clean_repro = _validate_argv("repro_argv", repro_argv)
    clean_neg = _validate_argv("neg_control_argv", neg_control_argv)

    clean_target: str | None = None
    if target_host is not None:
        if not isinstance(target_host, str) or not target_host.strip():
            raise ValueError("target_host no puede ser vacío cuando se especifica")
        clean_target = target_host.strip()

    if not os.path.isfile(clean_db):
        raise FileNotFoundError(f"base de datos no encontrada: {clean_db}")

    con = route_rank._connect(clean_db)
    try:
        ev_row = con.execute(
            "SELECT id, sha256, kind, path FROM evidence WHERE id=? AND engagement_id=?",
            (clean_evid, clean_eng),
        ).fetchone()
        if not ev_row:
            raise RuntimeError(
                f"R1/R32 EVIDENCE_NOT_FOUND: evidence_id={clean_evid!r} no existe para engagement={clean_eng!r}"
            )
        ev_sha = str(ev_row["sha256"] or "").strip().lower()
        if not ev_sha:
            raise RuntimeError(f"R32 EVIDENCE_SHA_MISSING: evidence_id={clean_evid!r} sin sha256")
    finally:
        con.close()

    payload = {
        "schema": CAPSULE_SCHEMA,
        "capsule_id": route_rank._new_id("cap"),
        "created_at": _utc_now(),
        "engagement_id": clean_eng,
        "finding_key": clean_fk,
        "title": clean_title,
        "evidence_id": clean_evid,
        "evidence_sha256": ev_sha,
        "evidence_kind": ev_row["kind"],
        "evidence_path": ev_row["path"],
        "pre_state_oracle": clean_pre,
        "expected_marker": clean_marker,
        "neg_control_marker_absent": clean_neg_marker,
        "counterevidence": clean_ce,
        "repro_argv": clean_repro,
        "neg_control_argv": clean_neg,
        "target_host": clean_target,
    }
    capsule_sha = _sha256_text(_canonical_json(payload))
    capsule = dict(payload)
    capsule["capsule_sha256"] = capsule_sha

    if out_path:
        parent = os.path.dirname(os.path.abspath(out_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        serialized = json.dumps(capsule, sort_keys=True, indent=2, ensure_ascii=False) + "\n"
        with open(out_path, "w", encoding="utf-8", newline="\n") as f:
            f.write(serialized)

    return capsule


def verify_capsule(
    capsule_path: str,
    db_path: str,
    engagement_id: str,
    validator_id: str,
    replay: bool = False,
    timeout: float = 15.0,
    mission_id: str | None = None,
) -> dict:
    """Verifica integridad SHA-256, evidencia en DB, scope R33 y replay R39 en `verifications`."""
    clean_cap_path = _require_nonempty_str("capsule_path", capsule_path)
    clean_db = _require_nonempty_str("db_path", db_path)
    clean_eng = _require_nonempty_str("engagement_id", engagement_id)
    clean_val = _require_nonempty_str("validator_id", validator_id)
    if timeout <= 0:
        raise ValueError("timeout debe ser > 0")
    if not os.path.isfile(clean_cap_path):
        raise FileNotFoundError(f"cápsula no encontrada: {clean_cap_path}")
    if not os.path.isfile(clean_db):
        raise FileNotFoundError(f"base de datos no encontrada: {clean_db}")

    try:
        with open(clean_cap_path, "r", encoding="utf-8") as f:
            capsule = json.load(f)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"R32 CAPSULE_TAMPERED: JSON inválido o corrupto ({exc})") from exc

    if not isinstance(capsule, dict):
        raise RuntimeError("R32 CAPSULE_TAMPERED: la cápsula no es un objeto JSON")

    sealed_sha = capsule.get("capsule_sha256")
    if not _is_hex64(sealed_sha):
        raise RuntimeError("R32 CAPSULE_TAMPERED: falta capsule_sha256 hex64 válido")

    body = {k: v for k, v in capsule.items() if k != "capsule_sha256"}
    recalc_sha = _sha256_text(_canonical_json(body))
    if sealed_sha.lower() != recalc_sha:
        raise RuntimeError(
            f"R32 CAPSULE_TAMPERED: capsule_sha256={sealed_sha} != recalculado={recalc_sha}"
        )

    if capsule.get("schema") != CAPSULE_SCHEMA:
        raise RuntimeError(f"R32 CAPSULE_SCHEMA_INVALID: {capsule.get('schema')!r}")
    if capsule.get("engagement_id") != clean_eng:
        raise RuntimeError(
            f"R32 CAPSULE_ENGAGEMENT_MISMATCH: cápsula pertenece a {capsule.get('engagement_id')!r}, no a {clean_eng!r}"
        )
    if not governance_ledger.validate_counterevidence(capsule.get("counterevidence", "")):
        raise RuntimeError("R39 COUNTEREVIDENCE_INVALID: contra-evidencia inválida dentro de la cápsula")

    repro_argv = _validate_argv("repro_argv", capsule.get("repro_argv"))
    neg_argv = _validate_argv("neg_control_argv", capsule.get("neg_control_argv"))
    ev_id = _require_nonempty_str("evidence_id", capsule.get("evidence_id"))
    ev_sha_sealed = _require_nonempty_str("evidence_sha256", capsule.get("evidence_sha256")).lower()
    expected_marker = _require_nonempty_str("expected_marker", capsule.get("expected_marker"), strip=False)
    neg_marker = _require_nonempty_str(
        "neg_control_marker_absent", capsule.get("neg_control_marker_absent"), strip=False
    )

    con = route_rank._connect(clean_db)
    try:
        eng_row = con.execute("SELECT id FROM engagements WHERE id=?", (clean_eng,)).fetchone()
        if not eng_row:
            raise RuntimeError(f"R32 ENGAGEMENT_NOT_FOUND: {clean_eng}")
        ev_row = con.execute(
            "SELECT id, sha256 FROM evidence WHERE id=? AND engagement_id=?",
            (ev_id, clean_eng),
        ).fetchone()
        if not ev_row:
            raise RuntimeError(
                f"R32 EVIDENCE_NOT_FOUND: evidence_id={ev_id!r} no existe en {clean_eng}"
            )
        db_ev_sha = str(ev_row["sha256"] or "").strip().lower()
        if db_ev_sha != ev_sha_sealed:
            raise RuntimeError(
                f"R32 EVIDENCE_SHA_MISMATCH: DB={db_ev_sha} != capsule={ev_sha_sealed}"
            )
    finally:
        con.close()

    target_host = capsule.get("target_host")
    if replay and isinstance(target_host, str) and target_host.strip():
        scope_guard.require_active_scope(clean_db, clean_eng, target_host.strip())

    repro_res: dict | None = None
    neg_res: dict | None = None
    pos_ok: bool | None = None
    neg_ok: bool | None = None

    if replay:
        repro_res = _run_command(repro_argv, timeout=float(timeout))
        pos_ok = bool(repro_res["completed"]) and (expected_marker in repro_res["combined"])

        neg_res = _run_command(neg_argv, timeout=float(timeout))
        neg_ok = bool(neg_res["completed"]) and (neg_marker not in neg_res["combined"])

        status = "VERIFIED" if (pos_ok and neg_ok) else "DISCREPANCY"
    else:
        status = "INCONCLUSIVE"

    now = _utc_now()
    con = route_rank._connect(clean_db)
    try:
        if mission_id is not None:
            clean_mid = _require_nonempty_str("mission_id", mission_id)
            m_row = con.execute(
                "SELECT id FROM missions WHERE id=? AND engagement_id=?",
                (clean_mid, clean_eng),
            ).fetchone()
            if not m_row:
                raise ValueError(f"mission_id={clean_mid!r} no existe para {clean_eng!r}")
            eff_mission_id = clean_mid
        else:
            eff_mission_id = _ensure_validation_mission(con, clean_eng, clean_val, now, status)

        ctx_payload = {
            "capsule_id": capsule.get("capsule_id"),
            "capsule_sha256": sealed_sha.lower(),
            "evidence_id": ev_id,
            "evidence_sha256": ev_sha_sealed,
            "mission_id": eff_mission_id,
            "validator_id": clean_val,
            "replay": bool(replay),
            "status": status,
            "repro_output_sha256": repro_res["output_sha256"] if repro_res else None,
            "neg_output_sha256": neg_res["output_sha256"] if neg_res else None,
        }
        independent_context_hash = _sha256_text(_canonical_json(ctx_payload))

        expected_obj = {
            "capsule_id": capsule.get("capsule_id"),
            "capsule_sha256": sealed_sha.lower(),
            "finding_key": capsule.get("finding_key"),
            "pre_state_oracle": capsule.get("pre_state_oracle"),
            "expected_marker": expected_marker,
            "neg_control_marker_absent": neg_marker,
            "replay_requested": bool(replay),
        }
        observed_obj = {
            "integrity_ok": True,
            "evidence_sha256_match": True,
            "replay_executed": bool(replay),
            "positive_matched": pos_ok,
            "negative_clean": neg_ok,
            "repro_exit_code": repro_res["exit_code"] if repro_res else None,
            "neg_exit_code": neg_res["exit_code"] if neg_res else None,
            "repro_output_sha256": repro_res["output_sha256"] if repro_res else None,
            "neg_output_sha256": neg_res["output_sha256"] if neg_res else None,
            "repro_error": repro_res["error"] if repro_res else None,
            "neg_error": neg_res["error"] if neg_res else None,
        }

        ver_id = route_rank._new_id("ver")
        con.execute(
            "INSERT INTO verifications(id,engagement_id,mission_id,validator_id,observable_type,"
            "expected_json,observed_json,evidence_ids_json,independent_context_hash,status,created_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (
                ver_id,
                clean_eng,
                eff_mission_id,
                clean_val,
                "proof_capsule_r39",
                json.dumps(expected_obj, sort_keys=True, ensure_ascii=False),
                json.dumps(observed_obj, sort_keys=True, ensure_ascii=False),
                json.dumps([ev_id]),
                independent_context_hash,
                status,
                now,
            ),
        )
        con.commit()
    finally:
        con.close()

    return {
        "verification_id": ver_id,
        "engagement_id": clean_eng,
        "mission_id": eff_mission_id,
        "validator_id": clean_val,
        "capsule_id": capsule.get("capsule_id"),
        "capsule_sha256": sealed_sha.lower(),
        "finding_key": capsule.get("finding_key"),
        "evidence_id": ev_id,
        "independent_context_hash": independent_context_hash,
        "status": status,
        "replay": bool(replay),
        "positive_matched": pos_ok,
        "negative_clean": neg_ok,
        "created_at": now,
    }


def self_test() -> None:
    """Prueba determinista en TemporaryDirectory (31 tablas, gates, tamper, replay R39)."""
    with tempfile.TemporaryDirectory(prefix="proof_capsule_") as td:
        db = os.path.join(td, "engagement.db")
        init_engagement.init_db(db)
        eng = "eng_capsule_test"
        now = _utc_now()

        ev_bytes = b"HTTP/1.1 200 OK\nX-Probe-Nonce: NONCE_OK_9182\n"
        ev_sha = hashlib.sha256(ev_bytes).hexdigest()

        con = route_rank._connect(db)
        try:
            con.execute(
                "INSERT INTO engagements(id,name,mode,status,scope_json,roe_json,"
                "current_phase,token_budget,time_budget_ms,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (
                    eng,
                    "Capsule Self-Test",
                    "LAB",
                    "ACTIVE",
                    json.dumps({"targets": ["127.0.0.1"]}),
                    json.dumps({"authorized": True, "roe": "self-test"}),
                    "F3",
                    100000,
                    3600000,
                    now,
                ),
            )
            con.execute(
                "INSERT INTO nodes(id,engagement_id,kind,ref,label,state,confidence,first_seen,last_seen) "
                "VALUES(?,?,?,?,?,?,?,?,?)",
                ("n_src", eng, "position", "pos:local", "Runner Local", "REACHED", 1.0, now, now),
            )
            con.execute(
                "INSERT INTO nodes(id,engagement_id,kind,ref,label,state,confidence,first_seen,last_seen) "
                "VALUES(?,?,?,?,?,?,?,?,?)",
                ("n_dst", eng, "objective", "127.0.0.1:8080", "Target Oracle", "OBSERVED", 0.9, now, now),
            )
            con.execute(
                "INSERT INTO evidence(id,engagement_id,kind,path,sha256,captured_at,summary_json) "
                "VALUES(?,?,?,?,?,?,?)",
                ("ev_cap_01", eng, "http_response", "evidence/probe_9182.txt", ev_sha, now, "{}"),
            )
            con.execute(
                "INSERT INTO edges(id,engagement_id,src_node_id,dst_node_id,technique,"
                "evidence_ids_json,evidence_strength,impact,cost,risk,confidence,score,status,last_scored_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    "e_cap_01",
                    eng,
                    "n_src",
                    "n_dst",
                    "auth_oracle_probe",
                    json.dumps(["ev_cap_01"]),
                    5.0,
                    5.0,
                    0.0,
                    0.0,
                    1.0,
                    10.0,
                    "READY",
                    now,
                ),
            )
            con.execute(
                "INSERT INTO missions(id,engagement_id,route_id,module,agent_id,packet_json,"
                "state,max_calls,max_tokens,max_minutes,expected_effect_json,verification_status,created_at,expires_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    "mis_cap_01",
                    eng,
                    "e_cap_01",
                    "F3",
                    "agent_eje",
                    "{}",
                    "VERIFYING",
                    10,
                    5000,
                    15,
                    "{}",
                    "PENDING",
                    now,
                    now,
                ),
            )
            con.commit()
        finally:
            con.close()

        repro_ok = [sys.executable, "-c", "print('NONCE_OK_9182')"]
        neg_clean = [sys.executable, "-c", "print('CLEAN_NO_EFFECT')"]
        valid_ce = (
            "Sonda neutra devuelve CLEAN_NO_EFFECT sin marcador NONCE_OK_9182 ni cambios en respuesta."
        )

        # 1. Gates: rechazar counterevidence="N/A" y evidence_id inexistente
        bad_ce_rejected = False
        try:
            create_capsule(
                db, eng, "n_src->n_dst::auth_oracle_probe", "ev_cap_01",
                "Auth Oracle", "pre_sha:0000", "NONCE_OK_9182", "NONCE_OK_9182",
                "N/A", repro_ok, neg_clean, target_host="127.0.0.1",
            )
        except (ValueError, RuntimeError):
            bad_ce_rejected = True
        if not bad_ce_rejected:
            raise RuntimeError("create_capsule NO rechazó counterevidence='N/A'")

        missing_ev_rejected = False
        try:
            create_capsule(
                db, eng, "n_src->n_dst::auth_oracle_probe", "ev_missing_999",
                "Auth Oracle", "pre_sha:0000", "NONCE_OK_9182", "NONCE_OK_9182",
                valid_ce, repro_ok, neg_clean, target_host="127.0.0.1",
            )
        except (ValueError, RuntimeError):
            missing_ev_rejected = True
        if not missing_ev_rejected:
            raise RuntimeError("create_capsule NO rechazó evidence_id inexistente")
        print("CAPSULE-GATES OK")

        # 2. Creación válida + archivo capsule.json con capsule_sha256 válido
        cap_path = os.path.join(td, "capsule.json")
        cap = create_capsule(
            db_path=db,
            engagement_id=eng,
            finding_key="n_src->n_dst::auth_oracle_probe",
            evidence_id="ev_cap_01",
            title="Auth Oracle Probe",
            pre_state_oracle="pre_sha:baseline_clean",
            expected_marker="NONCE_OK_9182",
            neg_control_marker_absent="NONCE_OK_9182",
            counterevidence=valid_ce,
            repro_argv=repro_ok,
            neg_control_argv=neg_clean,
            target_host="127.0.0.1",
            out_path=cap_path,
        )
        if not os.path.isfile(cap_path) or not _is_hex64(cap.get("capsule_sha256")):
            raise RuntimeError(f"cápsula inválida generada: {cap}")

        # 3. Modificar 1 byte de capsule.json -> R32 CAPSULE_TAMPERED
        with open(cap_path, "rb") as f:
            raw_bytes = f.read()
        if b"\r\n" in raw_bytes:
            raise RuntimeError("capsule.json contiene CRLF")
        needle = b"Auth Oracle Probe"
        idx = raw_bytes.index(needle)
        tampered_bytes = raw_bytes[:idx] + b"X" + raw_bytes[idx + 1 :]
        tampered_path = os.path.join(td, "capsule_tampered.json")
        with open(tampered_path, "wb") as f:
            f.write(tampered_bytes)

        tamper_caught = False
        try:
            verify_capsule(tampered_path, db, eng, "val_tamper", replay=False)
        except RuntimeError as exc:
            tamper_caught = "R32 CAPSULE_TAMPERED" in str(exc)
        if not tamper_caught:
            raise RuntimeError("verify_capsule NO detectó alteración de 1 byte en capsule.json")
        print("CAPSULE-TAMPER OK")

        # 4. Replay válido -> VERIFIED en verifications con independent_context_hash
        res_ok = verify_capsule(
            cap_path, db, eng, "val_indep_1", replay=True, mission_id="mis_cap_01"
        )
        if res_ok["status"] != "VERIFIED" or not _is_hex64(res_ok["independent_context_hash"]):
            raise RuntimeError(f"replay válido no devolvió VERIFIED: {res_ok}")

        con = route_rank._connect(db)
        try:
            vrow = con.execute(
                "SELECT status, independent_context_hash FROM verifications WHERE id=?",
                (res_ok["verification_id"],),
            ).fetchone()
            if not vrow or vrow["status"] != "VERIFIED" or not _is_hex64(vrow["independent_context_hash"]):
                raise RuntimeError(f"fila VERIFIED ausente o inválida en verifications: {dict(vrow) if vrow else None}")
        finally:
            con.close()

        # 5. Control negativo contaminado (imprime el marcador) -> DISCREPANCY (caza FP R39)
        cap_fp_path = os.path.join(td, "capsule_fp.json")
        create_capsule(
            db_path=db,
            engagement_id=eng,
            finding_key="n_src->n_dst::auth_oracle_probe",
            evidence_id="ev_cap_01",
            title="Auth Oracle False Positive",
            pre_state_oracle="pre_sha:baseline_clean",
            expected_marker="NONCE_OK_9182",
            neg_control_marker_absent="NONCE_OK_9182",
            counterevidence=valid_ce,
            repro_argv=repro_ok,
            neg_control_argv=[sys.executable, "-c", "print('NONCE_OK_9182')"],
            target_host="127.0.0.1",
            out_path=cap_fp_path,
        )
        res_fp = verify_capsule(cap_fp_path, db, eng, "val_indep_2", replay=True, mission_id=None)
        if res_fp["status"] != "DISCREPANCY" or res_fp["negative_clean"] is not False:
            raise RuntimeError(f"control negativo contaminado NO devolvió DISCREPANCY: {res_fp}")
        print("CAPSULE-REPLAY-R39 OK")
        print("SELF-TEST PASS")


def _parse_json_argv(raw: str, flag_name: str) -> list[str]:
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"{flag_name} debe ser JSON válido (lista de strings): {exc}") from exc
    return _validate_argv(flag_name, parsed)


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="Proof Capsules reproducibles R31/R32/R33/R39 sobre engagement.db"
    )
    ap.add_argument("--db", default="engagement.db", help="Ruta a engagement.db")
    ap.add_argument("--eng", default="eng_default", help="ID del engagement")
    ap.add_argument(
        "--self-test",
        action="store_true",
        help="Ejecuta prueba determinista completa en DB temporal",
    )
    sub = ap.add_subparsers(dest="cmd", required=False)

    p_create = sub.add_parser("create", help="Crea y sella una proof capsule JSON con SHA-256")
    p_create.add_argument("--db", default=argparse.SUPPRESS)
    p_create.add_argument("--eng", default=argparse.SUPPRESS)
    p_create.add_argument("--finding-key", required=True)
    p_create.add_argument("--evidence-id", required=True)
    p_create.add_argument("--title", required=True)
    p_create.add_argument("--pre-state-oracle", required=True)
    p_create.add_argument("--expected-marker", required=True)
    p_create.add_argument("--neg-control-marker-absent", required=True)
    p_create.add_argument("--counterevidence", required=True)
    p_create.add_argument("--repro-argv", required=True, help="JSON list de argv positivo")
    p_create.add_argument("--neg-control-argv", required=True, help="JSON list de argv control negativo")
    p_create.add_argument("--target-host", default=None)
    p_create.add_argument("--out", default=None, help="Ruta de salida para capsule.json")

    p_verify = sub.add_parser("verify", help="Verifica cápsula (integridad, evidencia, R33 y replay R39)")
    p_verify.add_argument("--db", default=argparse.SUPPRESS)
    p_verify.add_argument("--eng", default=argparse.SUPPRESS)
    p_verify.add_argument("--capsule", required=True, help="Ruta al archivo capsule.json")
    p_verify.add_argument("--validator-id", default="val_independent")
    p_verify.add_argument("--replay", action="store_true", help="Ejecuta replay positivo + control negativo")
    p_verify.add_argument("--timeout", type=float, default=15.0)
    p_verify.add_argument("--mission-id", default=None)

    return ap


def main(argv: list[str] | None = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    try:
        if args.self_test:
            self_test()
            return 0
        if not args.cmd:
            ap.print_help(sys.stderr)
            return 2
        if args.cmd == "create":
            res = create_capsule(
                db_path=args.db,
                engagement_id=args.eng,
                finding_key=args.finding_key,
                evidence_id=args.evidence_id,
                title=args.title,
                pre_state_oracle=args.pre_state_oracle,
                expected_marker=args.expected_marker,
                neg_control_marker_absent=args.neg_control_marker_absent,
                counterevidence=args.counterevidence,
                repro_argv=_parse_json_argv(args.repro_argv, "--repro-argv"),
                neg_control_argv=_parse_json_argv(args.neg_control_argv, "--neg-control-argv"),
                target_host=args.target_host,
                out_path=args.out,
            )
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return 0
        if args.cmd == "verify":
            res = verify_capsule(
                capsule_path=args.capsule,
                db_path=args.db,
                engagement_id=args.eng,
                validator_id=args.validator_id,
                replay=args.replay,
                timeout=args.timeout,
                mission_id=args.mission_id,
            )
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return 0
    except Exception as exc:
        print(f"FAIL {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
