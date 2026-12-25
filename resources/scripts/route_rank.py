#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
route_rank.py — Motor ejecutable de construcción del camino (R11/R12/R16/R17/R24/R28/R34/R36)

Cierra la brecha entre la doctrina (`ops/route-planner.md`, `SKILL.md`) y el esquema SQLite
(`init_engagement.sql`):
  1. Calcula el Score v2 determinista en código (el coste DIVIDE: 0=min, 3=horas, 5=días):
       Score = ((Evid + Impact) * (0.5 + Conf/2) * (1 + BackwardBonus)) / (1 + Coste + 0.5*Riesgo)
               [+ 0.25 si patrón corroborado en signals.md con prior >= 0.6]
  2. Impone R16 (Puertas antes que llaves): clasifica 🔴/🟡/🟠, detecta KEY_WITHOUT_DOOR
     (coste alto sobre puerta especulativa sin evidencia) y aplica R28 (BackwardBonus solo
     con puerta conectada).
  3. Conecta `route_locks` y `missions` (R24/R19): exclusión mutua con TTL y expiración
     automática de leases huérfanos.
  4. Conecta `negative_findings` y `decisions` (R17/R12): muerte automática de ruta tras
     2 intentos consecutivos sin evidencia nueva (`no_evidence_2x` → GRAVEYARD) y
     backtracking explícito a ramas hermanas del nodo padre.
  5. Impone R1/R39 al avanzar el grafo: prohibido marcar una arista VERIFIED sin
     `evidence_id` real en la tabla `evidence`; al verificar, desbloquea automáticamente
     las aristas siguientes (`HYPOTHESIS` → `READY`).
  6. Exporta la tabla viva de `ops/route-planner.md` en Markdown/texto/JSON directamente
     desde `engagement.db` (cero cálculo manual).

Stdlib puro (sqlite3, argparse, json, hashlib). Portable Windows/Linux.
"""
import argparse
import hashlib
import json
import math
import os
import re
import sqlite3
import sys
import tempfile
import uuid
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import init_engagement  # noqa: E402

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

CANONICAL_EVID = (0.0, 1.0, 3.0, 5.0)
CANONICAL_IMPACT = (0.0, 3.0, 4.0, 5.0)
CORROBORATION_BONUS = 0.25

BRUTE_TECHNIQUE_TOKENS = (
    "brute",
    "hydra",
    "medusa",
    "patator",
    "password_spray",
    "password-spray",
    "spray",
    "credential_stuff",
    "wordlist_login",
    "dict_attack",
    "fuerza_bruta",
)


def is_brute_force_technique(technique: str) -> bool:
    """R15 (100%): detecta técnicas de fuerza bruta/spraying/matrices (excluye R36 checklist de defaults)."""
    low = (technique or "").strip().lower()
    if re.search(r"\d+\s*[x×]\s*\d+", low):
        return True  # dimensiones de matriz (54x35, 12x6…) = combos brute, aunque el nombre diga R36
    if "r36" in low or "stupid-first" in low or "stupid_first" in low:
        return False
    return any(tok in low for tok in BRUTE_TECHNIQUE_TOKENS)


def stuck_reflection(
    db_path: str,
    engagement_id: str,
    stuck_on: str,
    q1_solucion_aqui: str,
    q2_me_saltado: str,
    q3_ensenanza: str,
    q4_aqui_o_otro_lado: str,
    q5_pensando_o_repitiendo: str,
) -> str:
    """Regla de hierro «SIEMPRE HAY CAMINO» (transversal): ritual fijo de 5 preguntas
    en cada atasco — el martillo (R15) está muerto y también lo está rendirse.
    Las respuestas se REGISTRAN en `decisions` (action=STUCK_REFLECTION):
    gestionado = respuestas escritas → re-rankear (R17) → pivotar a alternativa viva.
    Auditable, no vibe."""
    qa = {
        "stuck_on": stuck_on,
        "q1_hay_solucion_aqui": q1_solucion_aqui,
        "q2_me_he_saltado_algo": q2_me_saltado,
        "q3_ensenanza_del_fallo": q3_ensenanza,
        "q4_camino_aqui_o_en_otro_lado": q4_aqui_o_otro_lado,
        "q5_pensando_o_repitiendo": q5_pensando_o_repitiendo,
    }
    resumen = " | ".join(f"{k}={v}" for k, v in qa.items() if k != "stuck_on")[:400]
    con = _connect(db_path)
    try:
        ensure_engagement(con, engagement_id)
        dec_id = _new_id("dec")
        con.execute(
            "INSERT INTO decisions(id,engagement_id,mission_id,cause,evidence_ids_json,"
            "action,expected_signal,actual_signal,result,reasoning_json,created_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (
                dec_id,
                engagement_id,
                None,
                f"stuck_reflection:{stuck_on}",
                "[]",
                "STUCK_REFLECTION",
                "Pivot rankeado a alternativa viva (R17)",
                resumen,
                "GESTIONADO",
                json.dumps(qa, ensure_ascii=False),
                _fmt_utc(),
            ),
        )
        con.commit()
        return dec_id
    finally:
        con.close()


DOOR_EMOJI = {
    "CONFIRMED": "🔴",
    "PROBABLE": "🟡",
    "SPECULATIVE": "🟠",
}


def _utc_dt() -> datetime:
    return datetime.now(timezone.utc)


def _fmt_utc(dt: datetime | None = None) -> str:
    return (dt or _utc_dt()).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso_ts(ts_str: str | None) -> float:
    """Convierte ISO-8601 a epoch segundos (float), o -inf si vacío/inválido."""
    if not ts_str:
        return float("-inf")
    s = ts_str.strip()
    if not s:
        return float("-inf")
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except Exception:
        return float("-inf")


def _new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:10]}"


def _connect(db_path: str) -> sqlite3.Connection:
    con = sqlite3.connect(db_path)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA foreign_keys=ON")
    con.execute("PRAGMA busy_timeout=5000")
    return con


def _validate_range(name: str, val: float, lo: float, hi: float) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)) or math.isnan(val) or math.isinf(val):
        raise ValueError(f"{name} inválido: {val!r}")
    fval = float(val)
    if fval < lo - 1e-9 or fval > hi + 1e-9:
        raise ValueError(f"{name}={fval} fuera de rango permitido [{lo}, {hi}]")
    return min(max(fval, lo), hi)


def compute_score(
    evidence_strength: float,
    impact: float,
    confidence: float,
    cost: float,
    risk: float = 0.0,
    backward_bonus: float = 0.0,
    pattern_corroborated: bool = False,
) -> float:
    """Fórmula de scoring v2 normalizada (PROMPT_MAESTRO v2 §SCORING / SKILL R17).

    Coste ∈ [0, 5]: 0=minutos, 3=horas, 5=días (MÁS ALTO = MÁS CARO; divide).
    """
    evid = _validate_range("evidence_strength", evidence_strength, 0.0, 5.0)
    imp = _validate_range("impact", impact, 0.0, 5.0)
    conf = _validate_range("confidence", confidence, 0.0, 1.0)
    cst = _validate_range("cost", cost, 0.0, 5.0)
    rsk = _validate_range("risk", risk, 0.0, 5.0)
    bonus = _validate_range("backward_bonus", backward_bonus, 0.0, 0.30)

    numerator = (evid + imp) * (0.5 + conf / 2.0) * (1.0 + bonus)
    denominator = 1.0 + cst + 0.5 * rsk
    score = numerator / denominator
    if pattern_corroborated:
        score += CORROBORATION_BONUS
    return round(score, 4)


def classify_door(evidence_strength: float, explicit_class: str | None = None) -> str:
    """Clasifica puerta según R16 (🔴 CONFIRMED / 🟡 PROBABLE / 🟠 SPECULATIVE)."""
    if explicit_class:
        norm = explicit_class.strip().upper()
        aliases = {
            "ROJA": "CONFIRMED", "ROJO": "CONFIRMED", "CONFIRMED": "CONFIRMED", "🔴": "CONFIRMED",
            "AMARILLA": "PROBABLE", "AMARILLO": "PROBABLE", "PROBABLE": "PROBABLE", "🟡": "PROBABLE",
            "NARANJA": "SPECULATIVE", "SPECULATIVE": "SPECULATIVE", "ESPECULATIVA": "SPECULATIVE", "🟠": "SPECULATIVE",
        }
        if norm not in aliases:
            raise ValueError(f"door_class desconocida: {explicit_class!r} (usar CONFIRMED/PROBABLE/SPECULATIVE)")
        return aliases[norm]
    if evidence_strength >= 3.0:
        return "CONFIRMED"
    if evidence_strength >= 1.0:
        return "PROBABLE"
    return "SPECULATIVE"


def evaluate_r16_warnings(
    evidence_strength: float,
    impact: float,
    cost: float,
    backward_bonus: float,
    door_class: str,
) -> list[str]:
    """Detecta violaciones doctrinales R16/R28 en una ruta candidata."""
    warns: list[str] = []
    if door_class == "SPECULATIVE" and cost >= 2.0:
        warns.append(
            "R16_KEY_WITHOUT_DOOR: coste>=2.0 sobre puerta 🟠 especulativa (timebox máx 15m; verificar puerta primero)"
        )
    if evidence_strength == 0.0 and backward_bonus > 0.0:
        warns.append(
            "R28_BONUS_WITHOUT_EVIDENCE: backward_bonus>0 sin evidencia de conexión hacia objetivo"
        )
    if door_class == "CONFIRMED" and evidence_strength < 3.0:
        warns.append(
            "R16_DOOR_MISMATCH: puerta declarada 🔴 CONFIRMED pero evidence_strength < 3"
        )
    if evidence_strength not in CANONICAL_EVID:
        warns.append(f"SCALE_NOTE: Evid={evidence_strength} fuera de escalones discretos {{0,1,3,5}}")
    if impact not in CANONICAL_IMPACT:
        warns.append(f"SCALE_NOTE: Impact={impact} fuera de escalones discretos {{0,3,4,5}}")
    return warns


def _parse_meta_list_or_obj(raw: str | None) -> dict:
    """Normaliza preconditions_json (puede ser lista legacy '[]' o dict enriquecido)."""
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except Exception:
        return {}
    if isinstance(parsed, dict):
        return parsed
    if isinstance(parsed, list):
        return {"items": parsed}
    return {}


def _edge_signature(src_node_id: str, dst_node_id: str, technique: str) -> str:
    return f"{src_node_id}->{dst_node_id}::{technique.strip().lower()}"


def ensure_engagement(
    con: sqlite3.Connection,
    engagement_id: str,
    name: str = "active-engagement",
    mode: str = "HTB",
    target: str = "127.0.0.1",
) -> str:
    row = con.execute("SELECT id FROM engagements WHERE id=?", (engagement_id,)).fetchone()
    if row:
        return engagement_id
    now = _fmt_utc()
    con.execute(
        "INSERT INTO engagements(id,name,mode,status,scope_json,roe_json,"
        "current_phase,token_budget,time_budget_ms,created_at) "
        "VALUES(?,?,?,?,?,?,?,?,?,?)",
        (
            engagement_id,
            name,
            mode,
            "ACTIVE",
            json.dumps({"targets": [target]}),
            json.dumps({"mode": mode, "authorized": True}),
            "FASE_2_DECISION",
            250000,
            14400000,
            now,
        ),
    )
    return engagement_id


def add_node(
    db_path: str,
    engagement_id: str,
    node_id: str,
    kind: str,
    ref: str,
    label: str,
    state: str = "OBSERVED",
    confidence: float = 0.8,
    metadata: dict | None = None,
) -> dict:
    conf = _validate_range("confidence", confidence, 0.0, 1.0)
    now = _fmt_utc()
    con = _connect(db_path)
    try:
        ensure_engagement(con, engagement_id)
        existing = con.execute("SELECT id, first_seen FROM nodes WHERE id=?", (node_id,)).fetchone()
        if existing:
            con.execute(
                "UPDATE nodes SET kind=?, ref=?, label=?, state=?, confidence=?, "
                "metadata_json=?, last_seen=? WHERE id=?",
                (kind, ref, label, state, conf, json.dumps(metadata or {}), now, node_id),
            )
        else:
            con.execute(
                "INSERT INTO nodes(id,engagement_id,kind,ref,label,state,confidence,"
                "metadata_json,first_seen,last_seen,archived) VALUES(?,?,?,?,?,?,?,?,?,?,0)",
                (node_id, engagement_id, kind, ref, label, state, conf, json.dumps(metadata or {}), now, now),
            )
        con.commit()
        return {"node_id": node_id, "engagement_id": engagement_id, "state": state, "confidence": conf}
    finally:
        con.close()


def add_evidence(
    db_path: str,
    engagement_id: str,
    evidence_id: str,
    kind: str,
    path: str,
    content_or_sha256: str,
    summary: dict | None = None,
) -> dict:
    """Registra evidencia verificable (R1/R32) para habilitar transiciones VERIFIED."""
    if content_or_sha256.startswith("sha256:") and len(content_or_sha256) == 71:
        digest = content_or_sha256[7:]
    elif len(content_or_sha256) == 64 and all(c in "0123456789abcdefABCDEF" for c in content_or_sha256):
        digest = content_or_sha256.lower()
    elif os.path.isfile(content_or_sha256):
        h = hashlib.sha256()
        with open(content_or_sha256, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        digest = h.hexdigest()
    else:
        digest = hashlib.sha256(content_or_sha256.encode("utf-8")).hexdigest()

    now = _fmt_utc()
    con = _connect(db_path)
    try:
        ensure_engagement(con, engagement_id)
        con.execute(
            "INSERT OR REPLACE INTO evidence(id,engagement_id,kind,path,sha256,captured_at,summary_json) "
            "VALUES(?,?,?,?,?,?,?)",
            (evidence_id, engagement_id, kind, path, digest, now, json.dumps(summary or {})),
        )
        con.commit()
        return {"evidence_id": evidence_id, "sha256": digest, "path": path}
    finally:
        con.close()


def add_edge(
    db_path: str,
    engagement_id: str,
    edge_id: str,
    src_node_id: str,
    dst_node_id: str,
    technique: str,
    evidence_strength: float,
    impact: float,
    confidence: float,
    cost: float,
    risk: float = 0.0,
    backward_bonus: float = 0.0,
    status: str = "READY",
    door_class: str | None = None,
    pattern_corroborated: bool = False,
    evidence_ids: list[str] | None = None,
    strict_r16: bool = False,
) -> dict:
    """Inserta o actualiza una arista calculando Score v2 y validando puertas R16/R28."""
    resolved_door = classify_door(evidence_strength, door_class)
    warns = evaluate_r16_warnings(evidence_strength, impact, cost, backward_bonus, resolved_door)
    if strict_r16 and any(w.startswith(("R16_KEY_WITHOUT_DOOR", "R28_")) for w in warns):
        raise ValueError("Bloqueado por --strict-r16: " + "; ".join(warns))

    score = compute_score(
        evidence_strength=evidence_strength,
        impact=impact,
        confidence=confidence,
        cost=cost,
        risk=risk,
        backward_bonus=backward_bonus,
        pattern_corroborated=pattern_corroborated,
    )
    now = _fmt_utc()
    meta = {
        "door_class": resolved_door,
        "pattern_corroborated": bool(pattern_corroborated),
        "warnings": warns,
    }
    if resolved_door == "SPECULATIVE":
        meta["timebox_min"] = 15

    con = _connect(db_path)
    try:
        ensure_engagement(con, engagement_id)
        for nid in (src_node_id, dst_node_id):
            if not con.execute("SELECT 1 FROM nodes WHERE id=?", (nid,)).fetchone():
                raise ValueError(f"nodo inexistente: {nid} (créalo antes con add-node)")

        # Comprobar si ya está muerta en negative_findings (evita resucitar pozos sin evidencia nueva)
        sig = _edge_signature(src_node_id, dst_node_id, technique)
        nf = con.execute(
            "SELECT causa_muerte, cooldown_until FROM negative_findings "
            "WHERE engagement_id=? AND signature=?",
            (engagement_id, sig),
        ).fetchone()
        if nf and status in ("READY", "HYPOTHESIS"):
            cd = nf["cooldown_until"]
            if not cd or cd > now:
                status = "GRAVEYARD"
                warns.append(
                    f"GRAVEYARD_GUARD: firma {sig} ya murió ({nf['causa_muerte']}); mantenida en GRAVEYARD"
                )
                meta["warnings"] = warns

        existing = con.execute("SELECT id FROM edges WHERE id=?", (edge_id,)).fetchone()
        if existing:
            con.execute(
                "UPDATE edges SET src_node_id=?, dst_node_id=?, technique=?, preconditions_json=?, "
                "evidence_ids_json=?, evidence_strength=?, impact=?, cost=?, risk=?, confidence=?, "
                "backward_bonus=?, score=?, status=?, last_scored_at=? WHERE id=?",
                (
                    src_node_id,
                    dst_node_id,
                    technique,
                    json.dumps(meta),
                    json.dumps(evidence_ids or []),
                    float(evidence_strength),
                    float(impact),
                    float(cost),
                    float(risk),
                    float(confidence),
                    float(backward_bonus),
                    score,
                    status,
                    now,
                    edge_id,
                ),
            )
        else:
            con.execute(
                "INSERT INTO edges(id,engagement_id,src_node_id,dst_node_id,technique,"
                "preconditions_json,evidence_ids_json,evidence_strength,impact,cost,risk,"
                "confidence,backward_bonus,score,status,last_scored_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    edge_id,
                    engagement_id,
                    src_node_id,
                    dst_node_id,
                    technique,
                    json.dumps(meta),
                    json.dumps(evidence_ids or []),
                    float(evidence_strength),
                    float(impact),
                    float(cost),
                    float(risk),
                    float(confidence),
                    float(backward_bonus),
                    score,
                    status,
                    now,
                ),
            )
        con.commit()
        return {
            "edge_id": edge_id,
            "score": score,
            "status": status,
            "door_class": resolved_door,
            "warnings": warns,
        }
    finally:
        con.close()


def expire_stale_locks(con: sqlite3.Connection, engagement_id: str, now_iso: str | None = None) -> int:
    """R19/R24: libera leases expirados de agentes fantasma y restaura aristas a READY."""
    now = now_iso or _fmt_utc()
    stale = con.execute(
        "SELECT route_id, mission_id FROM route_locks "
        "WHERE engagement_id=? AND status='ACTIVE' AND lease_expires_at <= ?",
        (engagement_id, now),
    ).fetchall()
    for row in stale:
        con.execute(
            "UPDATE route_locks SET status='EXPIRED' WHERE route_id=?",
            (row["route_id"],),
        )
        con.execute(
            "UPDATE missions SET state='EXPIRED', ended_at=? "
            "WHERE id=? AND state IN ('QUEUED','DISPATCHED','RUNNING')",
            (now, row["mission_id"]),
        )
        con.execute(
            "UPDATE edges SET status='READY' WHERE id=? AND status='LOCKED'",
            (row["route_id"],),
        )
    return len(stale)


def _consecutive_dry_attempts(con: sqlite3.Connection, engagement_id: str, edge_id: str) -> tuple[int, int]:
    """Devuelve (intentos_secos_consecutivos, intentos_totales) para una arista."""
    rows = con.execute(
        "SELECT result, reasoning_json FROM decisions "
        "WHERE engagement_id=? ORDER BY created_at DESC, rowid DESC",
        (engagement_id,),
    ).fetchall()
    consecutive_dry = 0
    total = 0
    counting_streak = True
    for r in rows:
        meta = _parse_meta_list_or_obj(r["reasoning_json"])
        if meta.get("edge_id") != edge_id:
            continue
        total += 1
        res = (r["result"] or "").upper()
        if counting_streak:
            if res == "NO_NEW_EVIDENCE":
                consecutive_dry += 1
            elif res in ("PROGRESS", "VERIFIED"):
                counting_streak = False
    return consecutive_dry, total


def lock_route(
    db_path: str,
    engagement_id: str,
    edge_id: str,
    agent_id: str,
    module: str = "decision-tree",
    ttl_minutes: int = 10,
    mission_id: str | None = None,
) -> dict:
    """Adquiere lease exclusivo en `route_locks` (R24) creando misión trazable en `missions`."""
    if ttl_minutes <= 0:
        raise ValueError("ttl_minutes debe ser > 0")
    now_dt = _utc_dt()
    now = _fmt_utc(now_dt)
    exp = _fmt_utc(now_dt + timedelta(minutes=ttl_minutes))
    con = _connect(db_path)
    try:
        expire_stale_locks(con, engagement_id, now)
        edge = con.execute(
            "SELECT id, status, src_node_id, dst_node_id, technique FROM edges "
            "WHERE id=? AND engagement_id=?",
            (edge_id, engagement_id),
        ).fetchone()
        if not edge:
            raise ValueError(f"arista no encontrada: {edge_id}")
        if edge["status"] in ("GRAVEYARD", "OUT_OF_SCOPE", "VERIFIED"):
            raise RuntimeError(f"no se puede bloquear ruta en estado terminal {edge['status']}")

        cur_lock = con.execute(
            "SELECT owner_agent_id, status, lease_expires_at, mission_id FROM route_locks WHERE route_id=?",
            (edge_id,),
        ).fetchone()
        if cur_lock and cur_lock["status"] == "ACTIVE" and cur_lock["owner_agent_id"] != agent_id:
            raise RuntimeError(
                f"R24 LEASE_CONFLICT: ruta {edge_id} bloqueada por {cur_lock['owner_agent_id']} "
                f"hasta {cur_lock['lease_expires_at']}"
            )

        mid = mission_id or (
            cur_lock["mission_id"]
            if (cur_lock and cur_lock["status"] == "ACTIVE" and cur_lock["owner_agent_id"] == agent_id)
            else _new_id("mis")
        )
        if not con.execute("SELECT 1 FROM missions WHERE id=?", (mid,)).fetchone():
            con.execute(
                "INSERT INTO missions(id,engagement_id,route_id,module,agent_id,packet_json,"
                "state,max_calls,max_tokens,max_minutes,expected_effect_json,created_at,expires_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    mid,
                    engagement_id,
                    edge_id,
                    module,
                    agent_id,
                    json.dumps({"edge_id": edge_id, "technique": edge["technique"]}),
                    "RUNNING",
                    30,
                    50000,
                    ttl_minutes,
                    json.dumps({"target_node": edge["dst_node_id"]}),
                    now,
                    exp,
                ),
            )

        con.execute(
            "INSERT INTO route_locks(route_id,engagement_id,owner_agent_id,mission_id,status,"
            "acquired_at,heartbeat_at,lease_expires_at) VALUES(?,?,?,?,?,?,?,?) "
            "ON CONFLICT(route_id) DO UPDATE SET "
            "owner_agent_id=excluded.owner_agent_id, mission_id=excluded.mission_id, "
            "status='ACTIVE', heartbeat_at=excluded.heartbeat_at, lease_expires_at=excluded.lease_expires_at",
            (edge_id, engagement_id, agent_id, mid, "ACTIVE", now, now, exp),
        )
        con.execute("UPDATE edges SET status='LOCKED' WHERE id=?", (edge_id,))
        con.commit()
        return {
            "route_id": edge_id,
            "owner_agent_id": agent_id,
            "mission_id": mid,
            "lease_expires_at": exp,
            "status": "LOCKED",
        }
    finally:
        con.close()


def heartbeat_route(
    db_path: str,
    engagement_id: str,
    edge_id: str,
    agent_id: str,
    ttl_minutes: int = 10,
) -> dict:
    """R24: renueva heartbeat_at y lease_expires_at en route_locks/missions para el dueño activo."""
    if ttl_minutes <= 0:
        raise ValueError("ttl_minutes debe ser > 0")
    now_dt = _utc_dt()
    now = _fmt_utc(now_dt)
    exp = _fmt_utc(now_dt + timedelta(minutes=ttl_minutes))
    con = _connect(db_path)
    try:
        expire_stale_locks(con, engagement_id, now)
        con.commit()
        cur_lock = con.execute(
            "SELECT owner_agent_id, status, lease_expires_at, mission_id "
            "FROM route_locks WHERE route_id=? AND engagement_id=?",
            (edge_id, engagement_id),
        ).fetchone()
        if not cur_lock:
            raise RuntimeError(f"R24 HEARTBEAT_DENIED: no existe lease para ruta {edge_id}")
        if cur_lock["status"] != "ACTIVE":
            raise RuntimeError(
                f"R24 HEARTBEAT_DENIED: lease de {edge_id} en estado {cur_lock['status']}"
            )
        if cur_lock["owner_agent_id"] != agent_id:
            raise RuntimeError(
                f"R24 HEARTBEAT_DENIED: lease de {edge_id} pertenece a {cur_lock['owner_agent_id']}, no a {agent_id}"
            )
        con.execute(
            "UPDATE route_locks SET heartbeat_at=?, lease_expires_at=? "
            "WHERE route_id=? AND engagement_id=? AND status='ACTIVE'",
            (now, exp, edge_id, engagement_id),
        )
        con.execute(
            "UPDATE missions SET expires_at=? WHERE id=? AND engagement_id=?",
            (exp, cur_lock["mission_id"], engagement_id),
        )
        con.commit()
        return {
            "route_id": edge_id,
            "owner_agent_id": agent_id,
            "mission_id": cur_lock["mission_id"],
            "heartbeat_at": now,
            "lease_expires_at": exp,
            "status": "ACTIVE",
        }
    finally:
        con.close()


def unlock_route(
    db_path: str,
    engagement_id: str,
    edge_id: str,
    restore_status: str = "READY",
) -> dict:
    now = _fmt_utc()
    con = _connect(db_path)
    try:
        lock = con.execute(
            "SELECT mission_id, status FROM route_locks WHERE route_id=? AND engagement_id=?",
            (edge_id, engagement_id),
        ).fetchone()
        if lock and lock["status"] == "ACTIVE":
            con.execute("UPDATE route_locks SET status='RELEASED', heartbeat_at=? WHERE route_id=?", (now, edge_id))
            con.execute(
                "UPDATE missions SET state='CANCELLED', ended_at=? "
                "WHERE id=? AND state IN ('QUEUED','DISPATCHED','RUNNING')",
                (now, lock["mission_id"]),
            )
        con.execute(
            "UPDATE edges SET status=? WHERE id=? AND engagement_id=? AND status='LOCKED'",
            (restore_status, edge_id, engagement_id),
        )
        con.commit()
        return {"route_id": edge_id, "status": restore_status}
    finally:
        con.close()


def _find_backtrack_candidates(con: sqlite3.Connection, engagement_id: str, dead_src_node_id: str, dead_edge_id: str) -> dict:
    """R12: vuelve al nodo padre con premisa intacta y devuelve ramas hermanas vivas."""
    siblings = con.execute(
        "SELECT e.id, e.dst_node_id, e.technique, e.score, e.status, n.label AS dst_label "
        "FROM edges e JOIN nodes n ON n.id = e.dst_node_id "
        "WHERE e.engagement_id=? AND e.src_node_id=? AND e.id<>? "
        "AND e.status IN ('READY','HYPOTHESIS') "
        "ORDER BY CASE WHEN e.status='READY' THEN 0 ELSE 1 END, e.score DESC",
        (engagement_id, dead_src_node_id, dead_edge_id),
    ).fetchall()

    global_top = con.execute(
        "SELECT e.id, e.src_node_id, e.dst_node_id, e.technique, e.score, e.status "
        "FROM edges e WHERE e.engagement_id=? AND e.id<>? "
        "AND e.status IN ('READY','HYPOTHESIS') "
        "ORDER BY e.score DESC LIMIT 1",
        (engagement_id, dead_edge_id),
    ).fetchone()

    return {
        "parent_node_id": dead_src_node_id,
        "parent_exhausted": len(siblings) == 0,
        "sibling_routes": [dict(r) for r in siblings],
        "global_fallback": dict(global_top) if global_top else None,
    }


def record_attempt(
    db_path: str,
    engagement_id: str,
    edge_id: str,
    outcome: str,
    action: str = "probe",
    expected_signal: str = "observable_effect",
    actual_signal: str = "",
    evidence_ids: list[str] | None = None,
    cooldown_minutes: int | None = None,
) -> dict:
    """Registra resultado de intento sobre una ruta y ejecuta la máquina de estados:
    - `no_evidence`: suma 1 intento seco; al 2º consecutivo → GRAVEYARD + negative_findings + R12 backtrack.
    - `progress`: exige evidencia nueva real; resetea racha seca y mantiene ruta READY.
    - `verified`: exige evidencia real en tabla `evidence` (R1/R39); marca nodo destino REACHED
      y promueve aristas hijas `HYPOTHESIS` → `READY`.
    - `technique_exhausted` / `timeout` / `scope_boundary`: muerte inmediata documentada.
    """
    norm_outcome = outcome.strip().lower()
    valid_outcomes = {
        "no_evidence",
        "progress",
        "verified",
        "technique_exhausted",
        "timeout",
        "scope_boundary",
    }
    if norm_outcome not in valid_outcomes:
        raise ValueError(f"outcome inválido: {outcome!r} (usar {sorted(valid_outcomes)})")

    ev_list = [e.strip() for e in (evidence_ids or []) if e and e.strip()]
    now_dt = _utc_dt()
    now = _fmt_utc(now_dt)

    con = _connect(db_path)
    try:
        expire_stale_locks(con, engagement_id, now)
        edge = con.execute(
            "SELECT * FROM edges WHERE id=? AND engagement_id=?",
            (edge_id, engagement_id),
        ).fetchone()
        if not edge:
            raise ValueError(f"arista no encontrada: {edge_id}")
        if edge["status"] in ("GRAVEYARD", "OUT_OF_SCOPE") and norm_outcome != "verified":
            raise RuntimeError(f"arista {edge_id} ya está en {edge['status']}")

        # Validar que todo evidence_id citado exista en tabla evidence (R1/R32)
        for evid in ev_list:
            exists = con.execute(
                "SELECT 1 FROM evidence WHERE id=? AND engagement_id=?",
                (evid, engagement_id),
            ).fetchone()
            if not exists:
                raise RuntimeError(
                    f"R1/R32: evidence_id {evid!r} no existe en tabla evidence para {engagement_id}"
                )

        if norm_outcome in ("verified", "progress") and not ev_list:
            raise RuntimeError(
                f"R1/R39: prohibido declarar outcome={norm_outcome!r} sin --evidence-id registrado"
            )

        lock = con.execute(
            "SELECT mission_id, status FROM route_locks WHERE route_id=? AND engagement_id=?",
            (edge_id, engagement_id),
        ).fetchone()
        mission_id = lock["mission_id"] if (lock and lock["status"] == "ACTIVE") else None

        prev_dry, prev_total = _consecutive_dry_attempts(con, engagement_id, edge_id)
        cur_evids = json.loads(edge["evidence_ids_json"] or "[]")
        merged_evids = list(dict.fromkeys(cur_evids + ev_list))

        decision_result = norm_outcome.upper()
        if norm_outcome == "no_evidence":
            decision_result = "NO_NEW_EVIDENCE"

        new_dry = (prev_dry + 1) if norm_outcome == "no_evidence" else 0
        total_attempts = prev_total + 1

        con.execute(
            "INSERT INTO decisions(id,engagement_id,mission_id,cause,evidence_ids_json,"
            "action,expected_signal,actual_signal,result,reasoning_json,created_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (
                _new_id("dec"),
                engagement_id,
                mission_id,
                f"route_attempt:{edge_id}",
                json.dumps(ev_list),
                action,
                expected_signal,
                actual_signal or norm_outcome,
                decision_result,
                json.dumps({
                    "edge_id": edge_id,
                    "consecutive_dry": new_dry,
                    "total_attempts": total_attempts,
                }),
                now,
            ),
        )

        # Liberar lock activo tras registrar el intento
        if lock and lock["status"] == "ACTIVE":
            con.execute("UPDATE route_locks SET status='RELEASED', heartbeat_at=? WHERE route_id=?", (now, edge_id))

        unlocked_children: list[str] = []
        backtrack: dict | None = None
        graveyard_cause: str | None = None

        if norm_outcome == "verified":
            new_status = "VERIFIED"
            con.execute(
                "UPDATE edges SET status='VERIFIED', evidence_ids_json=?, last_scored_at=? WHERE id=?",
                (json.dumps(merged_evids), now, edge_id),
            )
            con.execute(
                "UPDATE nodes SET state='REACHED', confidence=1.0, last_seen=? WHERE id=?",
                (now, edge["dst_node_id"]),
            )
            if mission_id:
                con.execute(
                    "UPDATE missions SET state='INTEGRATED', verification_status='VERIFIED', ended_at=? WHERE id=?",
                    (now, mission_id),
                )
            # Promover rutas hijas HYPOTHESIS → READY salvo que estén en negative_findings
            children = con.execute(
                "SELECT id, src_node_id, dst_node_id, technique FROM edges "
                "WHERE engagement_id=? AND src_node_id=? AND status='HYPOTHESIS'",
                (engagement_id, edge["dst_node_id"]),
            ).fetchall()
            for ch in children:
                sig = _edge_signature(ch["src_node_id"], ch["dst_node_id"], ch["technique"])
                dead = con.execute(
                    "SELECT 1 FROM negative_findings WHERE engagement_id=? AND signature=?",
                    (engagement_id, sig),
                ).fetchone()
                if not dead:
                    con.execute("UPDATE edges SET status='READY' WHERE id=?", (ch["id"],))
                    unlocked_children.append(ch["id"])

        elif norm_outcome == "progress":
            new_status = "READY"
            con.execute(
                "UPDATE edges SET status='READY', evidence_ids_json=?, last_scored_at=? WHERE id=?",
                (json.dumps(merged_evids), now, edge_id),
            )
            if mission_id:
                con.execute(
                    "UPDATE missions SET state='INTEGRATED', ended_at=? WHERE id=?",
                    (now, mission_id),
                )

        else:
            # ¿Muere la ruta? (2 intentos secos consecutivos o fallo terminal explícito)
            kill_now = (norm_outcome == "no_evidence" and new_dry >= 2) or (
                norm_outcome in ("technique_exhausted", "timeout", "scope_boundary")
            )
            if kill_now:
                graveyard_cause = "no_evidence_2x" if norm_outcome == "no_evidence" else norm_outcome
                new_status = "OUT_OF_SCOPE" if graveyard_cause == "scope_boundary" else "GRAVEYARD"
                con.execute("UPDATE edges SET status=?, evidence_ids_json=? WHERE id=?", (new_status, json.dumps(merged_evids), edge_id))
                if mission_id:
                    con.execute("UPDATE missions SET state='FAILED', ended_at=? WHERE id=?", (now, mission_id))
                sig = _edge_signature(edge["src_node_id"], edge["dst_node_id"], edge["technique"])
                if graveyard_cause == "no_evidence_2x" and cooldown_minutes is None:
                    eff_cooldown = 360
                else:
                    eff_cooldown = cooldown_minutes
                cd_iso = (
                    _fmt_utc(now_dt + timedelta(minutes=eff_cooldown))
                    if eff_cooldown and eff_cooldown > 0
                    else None
                )
                con.execute(
                    "INSERT INTO negative_findings(id,engagement_id,signature,target,technique,"
                    "causa_muerte,attempts,evidence_ids_json,cooldown_until,created_at) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?) "
                    "ON CONFLICT(engagement_id,signature) DO UPDATE SET "
                    "causa_muerte=excluded.causa_muerte, attempts=excluded.attempts, "
                    "evidence_ids_json=excluded.evidence_ids_json, cooldown_until=excluded.cooldown_until",
                    (
                        _new_id("nf"),
                        engagement_id,
                        sig,
                        edge["dst_node_id"],
                        edge["technique"],
                        graveyard_cause,
                        total_attempts,
                        json.dumps(merged_evids),
                        cd_iso,
                        now,
                    ),
                )
                backtrack = _find_backtrack_candidates(con, engagement_id, edge["src_node_id"], edge_id)
            else:
                new_status = "READY"
                con.execute("UPDATE edges SET status='READY', evidence_ids_json=? WHERE id=?", (json.dumps(merged_evids), edge_id))
                if mission_id:
                    con.execute("UPDATE missions SET state='FAILED', ended_at=? WHERE id=?", (now, mission_id))

        con.commit()
        return {
            "edge_id": edge_id,
            "new_status": new_status,
            "consecutive_dry_attempts": new_dry,
            "total_attempts": total_attempts,
            "graveyard_cause": graveyard_cause,
            "unlocked_children": unlocked_children,
            "backtrack": backtrack,
        }
    finally:
        con.close()


def rescore_all(db_path: str, engagement_id: str) -> int:
    """Recalcula el Score v2 de todas las aristas del engagement en `engagement.db`."""
    now = _fmt_utc()
    con = _connect(db_path)
    try:
        rows = con.execute("SELECT * FROM edges WHERE engagement_id=?", (engagement_id,)).fetchall()
        for r in rows:
            meta = _parse_meta_list_or_obj(r["preconditions_json"])
            corr = bool(meta.get("pattern_corroborated", False))
            sc = compute_score(
                evidence_strength=r["evidence_strength"],
                impact=r["impact"],
                confidence=r["confidence"],
                cost=r["cost"],
                risk=r["risk"],
                backward_bonus=r["backward_bonus"],
                pattern_corroborated=corr,
            )
            con.execute("UPDATE edges SET score=?, last_scored_at=? WHERE id=?", (sc, now, r["id"]))
        con.commit()
        return len(rows)
    finally:
        con.close()


def rank_routes(
    db_path: str,
    engagement_id: str,
    top_n: int = 10,
    include_all_states: bool = False,
) -> dict:
    """Devuelve el backlog rankeado aplicando R17, R19/R24 (locks), negative_findings y R34."""
    now = _fmt_utc()
    con = _connect(db_path)
    try:
        expired_count = expire_stale_locks(con, engagement_id, now)
        con.commit()

        statuses = (
            ("READY", "HYPOTHESIS", "LOCKED", "VERIFIED", "FAILED", "GRAVEYARD", "OUT_OF_SCOPE")
            if include_all_states
            else ("READY", "HYPOTHESIS", "LOCKED")
        )
        placeholders = ",".join("?" for _ in statuses)
        rows = con.execute(
            f"SELECT e.*, s.label AS src_label, d.label AS dst_label, "
            f"rl.owner_agent_id, rl.status AS lock_status, rl.lease_expires_at "
            f"FROM edges e "
            f"JOIN nodes s ON s.id = e.src_node_id "
            f"JOIN nodes d ON d.id = e.dst_node_id "
            f"LEFT JOIN route_locks rl ON rl.route_id = e.id AND rl.status = 'ACTIVE' "
            f"WHERE e.engagement_id=? AND e.status IN ({placeholders})",
            (engagement_id, *statuses),
        ).fetchall()

        dead_sigs = {
            r["signature"]: r["causa_muerte"]
            for r in con.execute(
                "SELECT signature, causa_muerte, cooldown_until FROM negative_findings "
                "WHERE engagement_id=? AND (cooldown_until IS NULL OR cooldown_until > ?)",
                (engagement_id, now),
            ).fetchall()
        }

        ev_map = {
            ev_row["id"]: (ev_row["captured_at"] or "")
            for ev_row in con.execute(
                "SELECT id, captured_at FROM evidence WHERE engagement_id=?",
                (engagement_id,),
            ).fetchall()
        }

        items: list[dict] = []
        for r in rows:
            meta = _parse_meta_list_or_obj(r["preconditions_json"])
            corr = bool(meta.get("pattern_corroborated", False))
            live_score = compute_score(
                evidence_strength=r["evidence_strength"],
                impact=r["impact"],
                confidence=r["confidence"],
                cost=r["cost"],
                risk=r["risk"],
                backward_bonus=r["backward_bonus"],
                pattern_corroborated=corr,
            )
            door_cls = meta.get("door_class") or classify_door(r["evidence_strength"])
            dry_streak, total_att = _consecutive_dry_attempts(con, engagement_id, r["id"])
            sig = _edge_signature(r["src_node_id"], r["dst_node_id"], r["technique"])
            blocked_by_nf = dead_sigs.get(sig)

            try:
                edge_evids = json.loads(r["evidence_ids_json"] or "[]")
            except Exception:
                edge_evids = []
            ev_dates = [
                ev_map[eid]
                for eid in edge_evids
                if isinstance(eid, str) and eid in ev_map and ev_map[eid]
            ]
            latest_ev_at = max(ev_dates, key=_parse_iso_ts) if ev_dates else ""

            eff_status = r["status"]
            if blocked_by_nf and eff_status in ("READY", "HYPOTHESIS"):
                eff_status = "GRAVEYARD"

            items.append({
                "edge_id": r["id"],
                "src_node_id": r["src_node_id"],
                "dst_node_id": r["dst_node_id"],
                "src_label": r["src_label"],
                "dst_label": r["dst_label"],
                "technique": r["technique"],
                "door_class": door_cls,
                "door_emoji": DOOR_EMOJI[door_cls],
                "evidence_strength": r["evidence_strength"],
                "impact": r["impact"],
                "confidence": r["confidence"],
                "cost": r["cost"],
                "risk": r["risk"],
                "backward_bonus": r["backward_bonus"],
                "pattern_corroborated": corr,
                "score": live_score,
                "latest_evidence_at": latest_ev_at,
                "status": eff_status,
                "owner_agent_id": r["owner_agent_id"],
                "lease_expires_at": r["lease_expires_at"],
                "dry_streak": dry_streak,
                "total_attempts": total_att,
                "warnings": meta.get("warnings", []),
            })

        # Orden: accionables (READY/HYPOTHESIS) primero; bajo R15 cualquier ruta no-brute viva
        # siempre va antes que fuerza bruta/spraying, luego score DESC y desempate 3 niveles:
        # (1) menor coste -> (2) evidencia más reciente (captured_at) -> (3) edge_id lexicográfico
        state_rank = {
            "READY": 0,
            "HYPOTHESIS": 1,
            "LOCKED": 2,
            "VERIFIED": 3,
            "FAILED": 4,
            "GRAVEYARD": 5,
            "OUT_OF_SCOPE": 6,
        }
        has_non_brute_alive = any(
            it["status"] in ("READY", "HYPOTHESIS") and not is_brute_force_technique(it["technique"])
            for it in items
        )
        items.sort(
            key=lambda x: (
                1 if (has_non_brute_alive and x["status"] in ("READY", "HYPOTHESIS") and is_brute_force_technique(x["technique"])) else 0,
                state_rank.get(x["status"], 9),
                -x["score"],
                x["cost"],
                -_parse_iso_ts(x["latest_evidence_at"]),
                x["edge_id"],
            )
        )

        # Directiva R17 + compuerta R15: fuerza bruta queda diferida mientras haya rutas no-brute vivas
        actionable = [it for it in items if it["status"] in ("READY", "HYPOTHESIS")]
        non_brute_actionable = [it for it in actionable if not (has_non_brute_alive and is_brute_force_technique(it["technique"]))]
        top1_score = non_brute_actionable[0]["score"] if non_brute_actionable else None
        deferred_brute: list[str] = []
        non_brute_idx = 0
        for it in actionable:
            if has_non_brute_alive and is_brute_force_technique(it["technique"]):
                it["directive"] = "R15_BRUTE_DEFERRED"
                deferred_brute.append(it["edge_id"])
                continue
            if non_brute_idx == 0:
                it["directive"] = "WORK_TOP1"
            elif non_brute_idx == 1 and top1_score and top1_score > 0 and it["score"] >= 0.90 * top1_score and it["cost"] <= 1.0:
                it["directive"] = "TIE_ALT_90PCT"
            else:
                it["directive"] = "STANDBY"
            non_brute_idx += 1
        for it in items:
            if "directive" not in it:
                it["directive"] = it["status"]

        # Comprobación R34: concentración >=80% de intentos en un mismo nodo padre habiendo otras ramas vivas
        advisories: list[str] = []
        if deferred_brute:
            advisories.append(
                f"R15_ANTI_BRUTE_GATE: fuerza bruta diferida ({', '.join(deferred_brute)}) mientras existan rutas de superficie/CVE/lógica sin agotar"
            )
        total_attempts_all = sum(it["total_attempts"] for it in items)
        if total_attempts_all >= 4 and len(actionable) >= 2:
            by_src: dict[str, int] = {}
            for it in items:
                by_src[it["src_node_id"]] = by_src.get(it["src_node_id"], 0) + it["total_attempts"]
            busiest_src, busiest_att = max(by_src.items(), key=lambda kv: kv[1])
            other_alive = [it for it in actionable if it["src_node_id"] != busiest_src]
            if busiest_att / total_attempts_all >= 0.80 and other_alive:
                advisories.append(
                    f"R34_RESERVE_20PCT: {busiest_att}/{total_attempts_all} intentos concentrados en {busiest_src}; "
                    f"reserva 20% para ruta alternativa {other_alive[0]['edge_id']} (score={other_alive[0]['score']:.2f})"
                )

        graveyard_rows = con.execute(
            "SELECT signature, target, technique, causa_muerte, attempts FROM negative_findings "
            "WHERE engagement_id=? ORDER BY created_at DESC",
            (engagement_id,),
        ).fetchall()

        return {
            "engagement_id": engagement_id,
            "expired_locks_reaped": expired_count,
            "advisories": advisories,
            "routes": items[:top_n],
            "graveyard": [dict(g) for g in graveyard_rows],
        }
    finally:
        con.close()


def render_markdown(ranking: dict) -> str:
    """Genera la tabla Markdown exacta de `ops/route-planner.md` desde `engagement.db`."""
    lines = [
        "| # | Ruta (desde posición X hasta objetivo vía puerta P) | Puerta | Evid ∈{0,1,3,5} | Impact ∈{0,3,4,5} | Conf ∈[0,1] | Coste ∈[0,5] (0=min · 3=horas · 5=días; MÁS ALTO = MÁS CARO, la fórmula divide) | Riesgo ∈[0,5] | BackwardBonus ≤0.30 | Score | Estado |",
        "|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for i, r in enumerate(ranking["routes"], 1):
        route_desc = f"`{r['edge_id']}`: {r['src_label']} → {r['dst_label']} vía `{r['technique']}`"
        door_str = f"{r['door_emoji']} {r['door_class']}"
        state_bits = [r["status"]]
        if r["directive"] in ("WORK_TOP1", "TIE_ALT_90PCT"):
            state_bits.append(r["directive"])
        if r["owner_agent_id"]:
            state_bits.append(f"owner={r['owner_agent_id']}")
        if r["dry_streak"]:
            state_bits.append(f"secos={r['dry_streak']}/2")
        lines.append(
            f"| {i} | {route_desc} | {door_str} | {r['evidence_strength']:g} | {r['impact']:g} | "
            f"{r['confidence']:.2f} | {r['cost']:g} | {r['risk']:g} | {r['backward_bonus']:.2f} | "
            f"**{r['score']:.2f}** | {' · '.join(state_bits)} |"
        )
    if ranking["advisories"]:
        lines.append("")
        for adv in ranking["advisories"]:
            lines.append(f"> ⚠️ {adv}")
    if ranking["graveyard"]:
        lines.append("")
        lines.append("### Graveyard (`negative_findings`)")
        for g in ranking["graveyard"]:
            lines.append(
                f"- `{g['signature']}` → **{g['causa_muerte']}** ({g['attempts']} intentos)"
            )
    return "\n".join(lines)


def render_table(ranking: dict) -> str:
    lines = [
        f"ENGAGEMENT={ranking['engagement_id']}  EXPIRED_LOCKS_REAPED={ranking['expired_locks_reaped']}",
        f"{'#':<3} {'EDGE':<14} {'PUERTA':<13} {'EVID':>4} {'IMP':>4} {'CONF':>5} {'COST':>4} {'RISK':>4} {'BON':>5} {'SCORE':>7}  {'ESTADO / DIRECTIVA'}",
        "-" * 96,
    ]
    for i, r in enumerate(ranking["routes"], 1):
        st = f"{r['status']} [{r['directive']}]"
        if r["dry_streak"]:
            st += f" (dry={r['dry_streak']}/2)"
        if r["owner_agent_id"]:
            st += f" @{r['owner_agent_id']}"
        lines.append(
            f"{i:<3} {r['edge_id']:<14} {r['door_emoji']} {r['door_class']:<10} "
            f"{r['evidence_strength']:>4g} {r['impact']:>4g} {r['confidence']:>5.2f} "
            f"{r['cost']:>4g} {r['risk']:>4g} {r['backward_bonus']:>5.2f} "
            f"{r['score']:>7.2f}  {st} — {r['src_label']} -> {r['dst_label']} ({r['technique']})"
        )
        for w in r["warnings"]:
            lines.append(f"      WARN: {w}")
    for adv in ranking["advisories"]:
        lines.append(f"ADVISORY: {adv}")
    if ranking["graveyard"]:
        lines.append(f"GRAVEYARD ({len(ranking['graveyard'])}): " + ", ".join(
            f"{g['signature']}[{g['causa_muerte']}]" for g in ranking["graveyard"]
        ))
    return "\n".join(lines)


def self_test() -> None:
    """Suite determinista del motor de rutas:
    1. Matemática exacta de la fórmula v2 (ejemplo canónico min=6.0 vs horas=1.5).
    2. Guardián R16 (KEY_WITHOUT_DOOR) y límites de rango (BackwardBonus <= 0.30).
    3. Ciclo completo SQLite sobre las 31 tablas de `init_engagement.sql`:
       nodos/aristas → ranking → lease lock R24 y expiración → 2 intentos secos →
       muerte automática a GRAVEYARD + negative_findings (`no_evidence_2x`) +
       backtracking R12 a hermana → rechazo R1 sin evidencia → verificación con
       evidencia real + promoción de arista hija HYPOTHESIS → READY → export Markdown.
    """
    # 1) Test matemático canónico (Evid=3, Impact=5, Conf=0.5, Risk=0, Bonus=0)
    score_minutes = compute_score(evidence_strength=3, impact=5, confidence=0.5, cost=0, risk=0, backward_bonus=0)
    score_hours = compute_score(evidence_strength=3, impact=5, confidence=0.5, cost=3, risk=0, backward_bonus=0)
    if not math.isclose(score_minutes, 6.0, rel_tol=1e-6):
        raise RuntimeError(f"fórmula v2 rota para Coste=0 (esperado 6.0, obtenido {score_minutes})")
    if not math.isclose(score_hours, 1.5, rel_tol=1e-6):
        raise RuntimeError(f"fórmula v2 rota para Coste=3 (esperado 1.5, obtenido {score_hours})")
    if not (score_minutes > score_hours):
        raise RuntimeError("escala invertida: ruta de horas puntuó igual o mejor que ruta de minutos")
    print(f"FORMULA-V2 OK (min=0 -> {score_minutes:.2f} > horas=3 -> {score_hours:.2f})")

    # 2) Validación de límites (R28 backward_bonus <= 0.30) y R16 KEY_WITHOUT_DOOR
    rejected_bonus = False
    try:
        compute_score(3, 5, 0.5, 0, backward_bonus=0.45)
    except ValueError:
        rejected_bonus = True
    if not rejected_bonus:
        raise RuntimeError("compute_score NO rechazó backward_bonus > 0.30")

    r16_warns = evaluate_r16_warnings(0, 5, 4, 0.0, classify_door(0))
    if not any("R16_KEY_WITHOUT_DOOR" in w for w in r16_warns):
        raise RuntimeError("R16 NO detectó llave cara sobre puerta especulativa 🟠")
    print("R16-R28-GATES OK (bonus>0.30 rechazado; KEY_WITHOUT_DOOR detectado)")

    # 3) Ciclo completo de grafo en SQLite temporal
    with tempfile.TemporaryDirectory(prefix="route_rank_") as td:
        db = os.path.join(td, "engagement.db")
        init_engagement.init_db(db)
        eng = "eng_route_test"

        add_node(db, eng, "n_start", "position", "attacker:vpn", "Posición VPN inicial", state="REACHED", confidence=1.0)
        add_node(db, eng, "n_web_admin", "door", "tcp:8080/admin", "Consola Web 8080", state="OBSERVED", confidence=0.9)
        add_node(db, eng, "n_smb_svc", "door", "tcp:445/backup", "SMB Backup Share", state="OBSERVED", confidence=0.8)
        add_node(db, eng, "n_root_flag", "objective", "host:root", "Control Root / Flag", state="HYPOTHESIS", confidence=0.5)

        # Ruta A (rápida, Coste=0 -> 6.00)
        add_edge(db, eng, "e_fast_web", "n_start", "n_web_admin", "auth_bypass_probe",
                 evidence_strength=3, impact=5, confidence=0.5, cost=0, risk=0)
        # Ruta B (hermana cara, Coste=3 -> 1.50)
        add_edge(db, eng, "e_slow_crack", "n_start", "n_smb_svc", "offline_hash_campaign",
                 evidence_strength=3, impact=5, confidence=0.5, cost=3, risk=0)
        # Ruta C (hija post-foothold, empieza en HYPOTHESIS hasta abrir n_web_admin)
        add_edge(db, eng, "e_pivot_root", "n_web_admin", "n_root_flag", "sudo_privesc_chain",
                 evidence_strength=3, impact=5, confidence=0.8, cost=1, risk=0,
                 backward_bonus=0.20, status="HYPOTHESIS")

        rk0 = rank_routes(db, eng)
        if rk0["routes"][0]["edge_id"] != "e_fast_web" or rk0["routes"][0]["directive"] != "WORK_TOP1":
            raise RuntimeError(f"top-1 inicial inesperado: {rk0['routes'][0]}")

        # R24: lock por agente A (TTL por defecto 10m = 600s) bloquea intento de lock por agente B y permite heartbeat
        lock_res = lock_route(db, eng, "e_fast_web", agent_id="agent_alpha")
        con_chk = _connect(db)
        try:
            lk_row = con_chk.execute(
                "SELECT acquired_at, lease_expires_at, mission_id FROM route_locks WHERE route_id=?",
                ("e_fast_web",),
            ).fetchone()
            ttl_sec = _parse_iso_ts(lk_row["lease_expires_at"]) - _parse_iso_ts(lk_row["acquired_at"])
            if not math.isclose(ttl_sec, 600.0, abs_tol=2.0):
                raise RuntimeError(f"R24 TTL por defecto inesperado: {ttl_sec}s (esperado 600s)")
        finally:
            con_chk.close()

        hb_ok = heartbeat_route(db, eng, "e_fast_web", agent_id="agent_alpha", ttl_minutes=10)
        if hb_ok["status"] != "ACTIVE" or hb_ok["mission_id"] != lock_res["mission_id"]:
            raise RuntimeError(f"heartbeat válido devolvió resultado inesperado: {hb_ok}")
        con_chk = _connect(db)
        try:
            mis_row = con_chk.execute(
                "SELECT expires_at FROM missions WHERE id=?", (lock_res["mission_id"],)
            ).fetchone()
            if mis_row["expires_at"] != hb_ok["lease_expires_at"]:
                raise RuntimeError("heartbeat no sincronizó missions.expires_at con lease_expires_at")
        finally:
            con_chk.close()

        hb_denied = False
        try:
            heartbeat_route(db, eng, "e_fast_web", agent_id="agent_beta")
        except RuntimeError as exc:
            hb_denied = "HEARTBEAT_DENIED" in str(exc)
        if not hb_denied:
            raise RuntimeError("R24 NO rechazó heartbeat de otro agente (agent_beta)")

        conflict_caught = False
        try:
            lock_route(db, eng, "e_fast_web", agent_id="agent_beta", ttl_minutes=10)
        except RuntimeError as exc:
            conflict_caught = "LEASE_CONFLICT" in str(exc)
        if not conflict_caught:
            raise RuntimeError("R24 NO impidió doble lock concurrente sobre la misma ruta")
        print("R24-LOCK + HEARTBEAT OK (TTL 10m, heartbeat válido y rechazo ajeno verificados)")

        # R17: 2 intentos consecutivos sin evidencia nueva -> GRAVEYARD + negative_findings (+6h cooldown) + R12 backtrack
        a1 = record_attempt(db, eng, "e_fast_web", outcome="no_evidence", action="probe_1")
        if a1["new_status"] != "READY" or a1["consecutive_dry_attempts"] != 1:
            raise RuntimeError(f"1er intento seco mal transicionado: {a1}")
        a2 = record_attempt(db, eng, "e_fast_web", outcome="no_evidence", action="probe_2")
        if a2["new_status"] != "GRAVEYARD" or a2["graveyard_cause"] != "no_evidence_2x":
            raise RuntimeError(f"2º intento seco NO envió ruta a GRAVEYARD: {a2}")
        if not a2["backtrack"] or a2["backtrack"]["sibling_routes"][0]["id"] != "e_slow_crack":
            raise RuntimeError(f"R12 backtracking NO recomendó la rama hermana viva: {a2['backtrack']}")
        con_chk = _connect(db)
        try:
            nf_row = con_chk.execute(
                "SELECT cooldown_until, created_at FROM negative_findings WHERE engagement_id=? AND signature=?",
                (eng, _edge_signature("n_start", "n_web_admin", "auth_bypass_probe")),
            ).fetchone()
            if not nf_row or not nf_row["cooldown_until"]:
                raise RuntimeError("no_evidence_2x no pobló cooldown_until por defecto (+6h)")
            cd_sec = _parse_iso_ts(nf_row["cooldown_until"]) - _parse_iso_ts(nf_row["created_at"])
            if not math.isclose(cd_sec, 6 * 3600.0, abs_tol=2.0):
                raise RuntimeError(f"cooldown_until por defecto incorrecto: {cd_sec}s (esperado 21600s)")
        finally:
            con_chk.close()
        print("R17-GRAVEYARD + R12-BACKTRACK + COOLDOWN-6H OK (2x sin evidencia -> +6h + salto a hermana)")

        # R1/R39: prohibido verificar sin evidencia registrada
        r1_rejected = False
        try:
            record_attempt(db, eng, "e_slow_crack", outcome="verified", evidence_ids=[])
        except RuntimeError:
            r1_rejected = True
        if not r1_rejected:
            raise RuntimeError("R1 NO rechazó marcar VERIFIED sin evidencia")

        # Añadir otra ruta hermana hacia n_web_admin, verificarla con evidencia real y comprobar promoción de e_pivot_root
        add_edge(db, eng, "e_web_alt", "n_start", "n_web_admin", "default_creds_r36",
                 evidence_strength=3, impact=5, confidence=0.9, cost=0, risk=0)
        add_evidence(db, eng, "ev_login_01", "http_response", "evidence/login_session.txt",
                     "HTTP/1.1 200 OK\nSet-Cookie: sid=verified_nonce_9f3a")
        v_res = record_attempt(db, eng, "e_web_alt", outcome="verified",
                               action="r36_login", evidence_ids=["ev_login_01"])
        if v_res["new_status"] != "VERIFIED" or "e_pivot_root" not in v_res["unlocked_children"]:
            raise RuntimeError(f"verificación NO desbloqueó arista hija HYPOTHESIS -> READY: {v_res}")

        rk_final = rank_routes(db, eng, include_all_states=True)
        md = render_markdown(rk_final)
        if "| # | Ruta" not in md or "Graveyard (`negative_findings`)" not in md:
            raise RuntimeError("export Markdown incompleto")
        print("R1-VERIFY + FRONTIER-UNLOCK + MARKDOWN OK")

        # 4) Desempate determinista 3 niveles: (1) menor coste -> (2) captured_at más reciente -> (3) edge_id
        eng_tie = "eng_tiebreak_test"
        add_node(db, eng_tie, "n_t0", "position", "attacker:vpn", "Start", state="REACHED", confidence=1.0)
        add_node(db, eng_tie, "n_t1", "door", "tcp:80", "D1", state="OBSERVED", confidence=0.9)
        add_node(db, eng_tie, "n_t2", "door", "tcp:81", "D2", state="OBSERVED", confidence=0.9)
        add_node(db, eng_tie, "n_t3", "door", "tcp:82", "D3", state="OBSERVED", confidence=0.9)
        add_node(db, eng_tie, "n_t4", "door", "tcp:83", "D4", state="OBSERVED", confidence=0.9)
        add_node(db, eng_tie, "n_t5", "door", "tcp:84", "D5", state="OBSERVED", confidence=0.9)

        add_evidence(db, eng_tie, "ev_old", "http_response", "ev/old.txt", "old")
        add_evidence(db, eng_tie, "ev_new", "http_response", "ev/new.txt", "new")
        con_tie = _connect(db)
        try:
            con_tie.execute("UPDATE evidence SET captured_at='2026-12-01T10:00:00Z' WHERE id='ev_old'")
            con_tie.execute("UPDATE evidence SET captured_at='2026-12-01T12:00:00Z' WHERE id='ev_new'")
            con_tie.commit()
        finally:
            con_tie.close()

        # Mismo score=4.0 con distinto coste: cost=0 (e_cost0) debe ganar a cost=1 (e_cost1)
        add_edge(db, eng_tie, "e_cost1", "n_t0", "n_t1", "t_c1", 3, 5, 1.0, 1, evidence_ids=["ev_new"])
        add_edge(db, eng_tie, "e_cost0", "n_t0", "n_t2", "t_c0", 3, 5, 0.0, 0, evidence_ids=["ev_old"])
        # Mismo score=3.0 y mismo cost=1: ev_new (e_b_newer) debe ganar a ev_old (e_a_older)
        add_edge(db, eng_tie, "e_a_older", "n_t0", "n_t3", "t_old", 3, 5, 0.5, 1, evidence_ids=["ev_old"])
        add_edge(db, eng_tie, "e_b_newer", "n_t0", "n_t4", "t_new", 3, 5, 0.5, 1, evidence_ids=["ev_new"])
        # Mismo score=3.0, mismo cost=1, misma evidencia/sin evidencia: edge_id lexicográfico (e_c_lex1 < e_c_lex2)
        add_edge(db, eng_tie, "e_c_lex2", "n_t0", "n_t5", "t_l2", 3, 5, 0.5, 1)
        add_edge(db, eng_tie, "e_c_lex1", "n_t0", "n_t1", "t_l1", 3, 5, 0.5, 1)

        rk_tie = rank_routes(db, eng_tie, top_n=10)
        got_order = [r["edge_id"] for r in rk_tie["routes"]]
        exp_order = ["e_cost0", "e_cost1", "e_b_newer", "e_a_older", "e_c_lex1", "e_c_lex2"]
        if got_order != exp_order:
            raise RuntimeError(f"Desempate 3 niveles incorrecto: esperado {exp_order}, obtenido {got_order}")
        if rk_tie["routes"][2]["latest_evidence_at"] != "2026-12-01T12:00:00Z":
            raise RuntimeError(f"latest_evidence_at incorrecto: {rk_tie['routes'][2]}")
        print("TIEBREAKER-3LVL OK (coste -> captured_at reciente -> edge_id lexicográfico)")
        print("SELF-TEST PASS (fórmula v2 + R16/R28 + R24 locks/heartbeat + R17 graveyard 2x/+6h + R12 backtrack + tiebreak 3 niveles)")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="Motor de ranking y estado de rutas sobre engagement.db (stdlib sqlite3)"
    )
    ap.add_argument("--db", default="engagement.db", help="Ruta a engagement.db")
    ap.add_argument("--eng", default="eng_default", help="ID del engagement")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_score = sub.add_parser("calc", help="Calcula Score v2 puntual sin tocar DB")
    p_score.add_argument("--evid", type=float, required=True)
    p_score.add_argument("--impact", type=float, required=True)
    p_score.add_argument("--conf", type=float, required=True)
    p_score.add_argument("--cost", type=float, required=True)
    p_score.add_argument("--risk", type=float, default=0.0)
    p_score.add_argument("--bonus", type=float, default=0.0)
    p_score.add_argument("--corroborated", action="store_true")

    p_node = sub.add_parser("add-node", help="Crea o actualiza un nodo del grafo (R11)")
    p_node.add_argument("--id", required=True)
    p_node.add_argument("--kind", required=True, help="position | door | host | cred | objective")
    p_node.add_argument("--ref", required=True, help="Referencia técnica (ej. tcp:8080/admin)")
    p_node.add_argument("--label", required=True)
    p_node.add_argument("--state", default="OBSERVED")
    p_node.add_argument("--conf", type=float, default=0.8)

    p_ev = sub.add_parser("add-evidence", help="Registra evidencia con SHA256 en tabla evidence (R1/R32)")
    p_ev.add_argument("--id", required=True)
    p_ev.add_argument("--kind", required=True)
    p_ev.add_argument("--path", required=True)
    p_ev.add_argument("--content", required=True, help="Fichero local, texto de salida o sha256:<hex>")

    p_edge = sub.add_parser("add-edge", help="Crea o actualiza una ruta calculando su Score v2")
    p_edge.add_argument("--id", required=True)
    p_edge.add_argument("--src", required=True)
    p_edge.add_argument("--dst", required=True)
    p_edge.add_argument("--technique", required=True)
    p_edge.add_argument("--evid", type=float, required=True)
    p_edge.add_argument("--impact", type=float, required=True)
    p_edge.add_argument("--conf", type=float, required=True)
    p_edge.add_argument("--cost", type=float, required=True)
    p_edge.add_argument("--risk", type=float, default=0.0)
    p_edge.add_argument("--bonus", type=float, default=0.0)
    p_edge.add_argument("--door-class", default=None, help="CONFIRMED | PROBABLE | SPECULATIVE")
    p_edge.add_argument("--status", default="READY", choices=["READY", "HYPOTHESIS"])
    p_edge.add_argument("--corroborated", action="store_true", help="+0.25 por señal confirmada en patterns-library")
    p_edge.add_argument("--strict-r16", action="store_true", help="Rechaza llaves caras sobre puertas especulativas")

    p_rank = sub.add_parser("rank", help="Devuelve el top-N de rutas y genera backlog vivo")
    p_rank.add_argument("--top", type=int, default=10)
    p_rank.add_argument("--all", action="store_true", help="Incluir rutas VERIFIED/GRAVEYARD")
    p_rank.add_argument("--format", default="table", choices=["table", "markdown", "json"])

    p_rescore = sub.add_parser("rescore", help="Recalcula el Score v2 de todas las aristas en DB")
    _ = p_rescore

    p_lock = sub.add_parser("lock", help="Adquiere lease exclusivo en route_locks (R24)")
    p_lock.add_argument("--edge", required=True)
    p_lock.add_argument("--agent", required=True)
    p_lock.add_argument("--module", default="decision-tree")
    p_lock.add_argument("--ttl-min", type=int, default=10)

    p_hb = sub.add_parser("heartbeat", help="Renueva heartbeat y lease_expires_at en route_locks (R24)")
    p_hb.add_argument("--edge", required=True)
    p_hb.add_argument("--agent", required=True)
    p_hb.add_argument("--ttl-min", type=int, default=10)

    p_unlock = sub.add_parser("unlock", help="Libera lease activo sobre una arista")
    p_unlock.add_argument("--edge", required=True)
    p_unlock.add_argument("--status", default="READY", choices=["READY", "HYPOTHESIS"])

    p_att = sub.add_parser("attempt", help="Registra intento y aplica muerte 2x / verificación / backtracking")
    p_att.add_argument("--edge", required=True)
    p_att.add_argument(
        "--outcome",
        required=True,
        choices=["no_evidence", "progress", "verified", "technique_exhausted", "timeout", "scope_boundary"],
    )
    p_att.add_argument("--action", default="probe")
    p_att.add_argument("--expected-signal", default="observable_effect")
    p_att.add_argument("--actual-signal", default="")
    p_att.add_argument("--evidence-id", action="append", default=[], help="ID en tabla evidence (repetible)")
    p_att.add_argument("--cooldown-min", type=int, default=None)

    sub.add_parser("self-test", help="Ejecuta batería completa de tests en DB temporal")
    return ap


def main(argv: list[str] | None = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    try:
        if args.cmd == "self-test":
            self_test()
            return 0
        if args.cmd == "calc":
            sc = compute_score(
                args.evid, args.impact, args.conf, args.cost, args.risk, args.bonus, args.corroborated
            )
            door = classify_door(args.evid)
            warns = evaluate_r16_warnings(args.evid, args.impact, args.cost, args.bonus, door)
            print(json.dumps({"score": sc, "door_class": door, "warnings": warns}, ensure_ascii=False))
            return 0
        if args.cmd == "add-node":
            res = add_node(args.db, args.eng, args.id, args.kind, args.ref, args.label, args.state, args.conf)
            print(json.dumps(res, ensure_ascii=False))
            return 0
        if args.cmd == "add-evidence":
            res = add_evidence(args.db, args.eng, args.id, args.kind, args.path, args.content)
            print(json.dumps(res, ensure_ascii=False))
            return 0
        if args.cmd == "add-edge":
            res = add_edge(
                args.db, args.eng, args.id, args.src, args.dst, args.technique,
                args.evid, args.impact, args.conf, args.cost, args.risk, args.bonus,
                status=args.status, door_class=args.door_class,
                pattern_corroborated=args.corroborated, strict_r16=args.strict_r16,
            )
            print(json.dumps(res, ensure_ascii=False))
            return 0
        if args.cmd == "rescore":
            n = rescore_all(args.db, args.eng)
            print(f"RESCORE OK edges={n}")
            return 0
        if args.cmd == "rank":
            rk = rank_routes(args.db, args.eng, top_n=args.top, include_all_states=args.all)
            if args.format == "markdown":
                print(render_markdown(rk))
            elif args.format == "json":
                print(json.dumps(rk, indent=2, ensure_ascii=False))
            else:
                print(render_table(rk))
            return 0
        if args.cmd == "lock":
            res = lock_route(args.db, args.eng, args.edge, args.agent, args.module, args.ttl_min)
            print(json.dumps(res, ensure_ascii=False))
            return 0
        if args.cmd == "heartbeat":
            res = heartbeat_route(args.db, args.eng, args.edge, args.agent, args.ttl_min)
            print(json.dumps(res, ensure_ascii=False))
            return 0
        if args.cmd == "unlock":
            res = unlock_route(args.db, args.eng, args.edge, args.status)
            print(json.dumps(res, ensure_ascii=False))
            return 0
        if args.cmd == "attempt":
            res = record_attempt(
                args.db, args.eng, args.edge, args.outcome,
                action=args.action, expected_signal=args.expected_signal,
                actual_signal=args.actual_signal, evidence_ids=args.evidence_id,
                cooldown_minutes=args.cooldown_min,
            )
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return 0
    except Exception as exc:
        print(f"FAIL {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
