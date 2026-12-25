#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
engagement_runner.py — Controlador de ciclo y estado del engagement en código
(R1/R13/R17/R19/R22/R23/R24/R25/R31/R33/R39/R42)

Convierte las reglas operativas en compuertas ejecutables sobre `engagement.db`:
  - `start`         : inicializa DB (31 tablas), registra `scope_json`/ROE y fases con presupuesto (R22).
  - `check-scope`   : valida IP/CIDR/hostname contra `scope_json` antes de actuar (R33).
  - `register-door` : registra puerta y celda en `doors` + `authorization_matrix` (R42).
  - `acquire-next`  : impone trabajar solo la ruta #1 (o empate >=90% barato, R17), verifica scope (R33),
                      presupuesto de fase (R22) y matriz R42, y adquiere lease en `route_locks` (R24).
  - `record-step`   : registra ejecución en `commands_log` con guardia anti-repetición (`dedup_signature`),
                      persiste salida en `evidence` con SHA256 (R1/R32), imputa consumo en `budget_ledger`
                      y `phases` (R22), añade `verifications` (R31/R39) y actualiza la ruta (`route_rank`).
  - `checkpoint`    : copia atómica de SQLite (`backup`), prueba `integrity_check` en la copia,
                      calcula `evidence_root_hash`, guarda resumen anti-olvido en `invariants` (R13/R25)
                      y opcionalmente registra `handoffs` (R19).
  - `resume`        : verifica SHA256 del último checkpoint e invariantes y reconstruye contexto en frío.

Stdlib puro. Portable Windows/Linux.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import os
import re
import sqlite3
import sys
import tempfile
from urllib.parse import urlsplit

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import init_engagement  # noqa: E402
import route_rank  # noqa: E402

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

DEFAULT_PHASES = (
    ("F1", 0.20),
    ("F2", 0.15),
    ("F3", 0.35),
    ("F4", 0.20),
    ("F5", 0.10),
)

CLOUD_METADATA_IPS = (
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("fd00:ec2::254"),
)
CLOUD_METADATA_HOSTS = ("metadata.google.internal",)
SENSITIVE_TLDS = ("gov", "mil")
_TIME_WINDOW_RE = re.compile(r"^(\d{2}):(\d{2})-(\d{2}):(\d{2})$")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _extract_host_candidate(ref_or_target: str) -> str | None:
    """Extrae IP o hostname si `ref` contiene un host explícito (ej. '10.129.1.5:8080' o 'host://app.lab')."""
    s = (ref_or_target or "").strip()
    if not s or s.startswith(("local:", "pos:", "pattern:", "tcp:", "udp:", "host:root", "attacker:")):
        return None
    if "://" in s:
        s = s.split("://", 1)[1]
    s = s.split("/", 1)[0]
    if ":" in s:
        host_part = s.split(":", 1)[0]
        if host_part:
            s = host_part
    return s or None


def is_target_in_scope(target: str, allowed_targets: list[str]) -> bool:
    """R33 gate for exact IP/CIDR or exact FQDN/wildcard subdomains.

    Host inputs are canonicalized as IP literals or IDNA FQDNs. URLs, ports,
    paths and malformed labels fail closed. `*.example.test` covers subdomains,
    not the apex `example.test`.
    """
    if not isinstance(target, str):
        return False
    cand = target.strip().lower().rstrip(".")
    if not cand:
        return False
    cand_ip = None
    try:
        cand_ip = ipaddress.ip_address(cand)
    except ValueError:
        if any(ch in cand for ch in "/:@[]"):
            return False
        labels = cand.split(".")
        if any(not label for label in labels):
            return False
        try:
            cand = ".".join(label.encode("idna").decode("ascii") for label in labels)
        except UnicodeError:
            return False
        labels = cand.split(".")
        if len(cand) > 253 or any(
            len(label) > 63 or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
            for label in labels
        ):
            return False

    for raw_rule in allowed_targets if isinstance(allowed_targets, list) else []:
        if not isinstance(raw_rule, str):
            continue
        rule = raw_rule.strip().lower().rstrip(".")
        if not rule:
            continue
        if cand_ip is not None:
            try:
                if "/" in rule and cand_ip in ipaddress.ip_network(rule, strict=False):
                    return True
                if "/" not in rule and cand_ip == ipaddress.ip_address(rule):
                    return True
            except ValueError:
                continue
        else:
            if rule.startswith("*."):
                raw_base = rule[2:]
                if any(ch in raw_base for ch in "/:@[]"):
                    continue
                try:
                    base = ".".join(
                        label.encode("idna").decode("ascii")
                        for label in raw_base.split(".")
                    )
                except UnicodeError:
                    continue
                base_labels = base.split(".") if base else []
                if base_labels and all(
                    len(label) <= 63
                    and re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
                    for label in base_labels
                ) and len(base) <= 253 and cand.endswith("." + base):
                    return True
            elif not any(ch in rule for ch in "/:@[]"):
                try:
                    normalized_rule = ".".join(
                        label.encode("idna").decode("ascii")
                        for label in rule.split(".")
                    )
                except UnicodeError:
                    continue
                rule_labels = normalized_rule.split(".")
                if (
                    len(normalized_rule) <= 253
                    and all(
                        len(label) <= 63
                        and re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
                        for label in rule_labels
                    )
                    and cand == normalized_rule
                ):
                    return True
    return False


def _parse_utc_window(window_str: str) -> tuple[int, int] | None:
    if not isinstance(window_str, str):
        return None
    m = _TIME_WINDOW_RE.match(window_str.strip())
    if not m:
        return None
    sh, sm, eh, em = (int(m.group(1)), int(m.group(2)), int(m.group(3)), int(m.group(4)))
    if not (0 <= sh <= 23 and 0 <= sm <= 59):
        return None
    if not ((0 <= eh <= 23 and 0 <= em <= 59) or (eh == 24 and em == 0)):
        return None
    return sh * 60 + sm, eh * 60 + em


def _minute_in_window(cur_min: int, start_min: int, end_min: int) -> bool:
    if start_min == end_min:
        return False
    if start_min < end_min:
        return start_min <= cur_min < end_min
    return cur_min >= start_min or cur_min < end_min


def _evaluate_roe_time_windows(
    roe_cfg: dict | None,
    now_utc: datetime | None = None,
) -> tuple[bool, str]:
    if roe_cfg is None:
        return True, "OK"
    if not isinstance(roe_cfg, dict):
        return False, "R29 OUTSIDE_TIME_WINDOW: roe_cfg debe ser un objeto JSON"

    has_auth = "authorized_windows" in roe_cfg and roe_cfg.get("authorized_windows") is not None
    has_blackout = "blackout_windows" in roe_cfg and roe_cfg.get("blackout_windows") is not None
    if not has_auth and not has_blackout:
        return True, "OK"

    if now_utc is None:
        now_dt = datetime.now(timezone.utc)
    elif now_utc.tzinfo is None:
        now_dt = now_utc.replace(tzinfo=timezone.utc)
    else:
        now_dt = now_utc.astimezone(timezone.utc)
    cur_min = now_dt.hour * 60 + now_dt.minute

    if has_blackout:
        blackouts = roe_cfg.get("blackout_windows")
        if not isinstance(blackouts, list):
            return False, "R29 OUTSIDE_TIME_WINDOW: blackout_windows debe ser una lista"
        for w in blackouts:
            parsed = _parse_utc_window(w)
            if parsed is None:
                return False, f"R29 OUTSIDE_TIME_WINDOW: blackout_window inválida {w!r}"
            if _minute_in_window(cur_min, parsed[0], parsed[1]):
                return False, (
                    f"R29 OUTSIDE_TIME_WINDOW: {now_dt.strftime('%H:%M')} UTC cae en blackout_window {w!r}"
                )

    if has_auth:
        auth_windows = roe_cfg.get("authorized_windows")
        if not isinstance(auth_windows, list) or not auth_windows:
            return False, "R29 OUTSIDE_TIME_WINDOW: authorized_windows vacío o inválido"
        matched = False
        for w in auth_windows:
            parsed = _parse_utc_window(w)
            if parsed is None:
                return False, f"R29 OUTSIDE_TIME_WINDOW: authorized_window inválida {w!r}"
            if _minute_in_window(cur_min, parsed[0], parsed[1]):
                matched = True
        if not matched:
            return False, (
                f"R29 OUTSIDE_TIME_WINDOW: {now_dt.strftime('%H:%M')} UTC fuera de authorized_windows"
            )

    return True, "OK"


def evaluate_roe_target(
    target: str,
    scope_cfg: dict,
    roe_cfg: dict | None = None,
    now_utc: datetime | None = None,
) -> tuple[bool, str]:
    """Fail-closed RoE V4 evaluator: scope, conflicts, forbidden/cloud/TLD blocks, and UTC windows."""
    if not isinstance(target, str) or not target.strip():
        return False, "R33 TARGET_REQUIRED: destino vacío"
    if not isinstance(scope_cfg, dict):
        return False, "R33 SCOPE_INVALID: scope_cfg debe ser un objeto JSON"

    targets = scope_cfg.get("targets") if "targets" in scope_cfg else scope_cfg.get("in_scope")
    if not isinstance(targets, list) or not [t for t in targets if isinstance(t, str) and t.strip()]:
        return False, "R33 SCOPE_EMPTY: el engagement no tiene targets autorizados"

    out_of_scope = scope_cfg.get("out_of_scope")
    if out_of_scope is not None and not isinstance(out_of_scope, list):
        return False, "R33 SCOPE_INVALID: out_of_scope debe ser una lista"

    norm_in = {r.strip().lower().rstrip(".") for r in targets if isinstance(r, str) and r.strip()}
    norm_out = {r.strip().lower().rstrip(".") for r in (out_of_scope or []) if isinstance(r, str) and r.strip()}
    conflict = norm_in & norm_out
    if conflict:
        return False, f"R33 SCOPE_CONFLICT: regla(s) presente(s) en targets y out_of_scope: {sorted(conflict)}"

    forbidden = scope_cfg.get("forbidden_destinations")
    if forbidden is not None and not isinstance(forbidden, list):
        return False, "R33 SCOPE_INVALID: forbidden_destinations debe ser una lista"

    cand = target.strip().lower().rstrip(".")
    cand_ip = None
    try:
        cand_ip = ipaddress.ip_address(cand)
    except ValueError:
        cand_ip = None

    if scope_cfg.get("allow_cloud_metadata") is not True:
        if cand_ip is not None and cand_ip in CLOUD_METADATA_IPS:
            return False, f"R33 CLOUD_METADATA_BLOCKED: {target!r} es endpoint de metadata cloud"
        if cand_ip is None and any(
            cand == host or cand.endswith("." + host) for host in CLOUD_METADATA_HOSTS
        ):
            return False, f"R33 CLOUD_METADATA_BLOCKED: {target!r} es endpoint de metadata cloud"

    if scope_cfg.get("allow_sensitive_tlds") is not True:
        if cand_ip is None and not any(ch in cand for ch in "/:@[]"):
            labels = [lbl for lbl in cand.split(".") if lbl]
            if labels and labels[-1] in SENSITIVE_TLDS:
                return False, f"R33 SENSITIVE_TLD_BLOCKED: {target!r} usa TLD sensible (.{labels[-1]})"

    if out_of_scope and is_target_in_scope(target, out_of_scope):
        return False, f"R33 OUT_OF_SCOPE_EXPLICIT: {target!r} coincide con out_of_scope"

    if forbidden and is_target_in_scope(target, forbidden):
        return False, f"R33 FORBIDDEN_DESTINATION: {target!r} coincide con forbidden_destinations"

    if not is_target_in_scope(target, targets):
        return False, f"R33 OUT_OF_SCOPE: {target!r} no coincide con el scope del engagement"

    win_ok, win_reason = _evaluate_roe_time_windows(roe_cfg, now_utc=now_utc)
    if not win_ok:
        return False, win_reason

    return True, "OK"


def validate_redirect_chain(
    urls: list[str],
    scope_cfg: dict,
    roe_cfg: dict | None = None,
) -> tuple[bool, str]:
    """Fail-closed check across every hop in an HTTP(S) redirect chain."""
    if not isinstance(urls, list) or not urls:
        return False, "R33 REDIRECT_CHAIN_EMPTY: cadena de URLs vacía"
    for raw_url in urls:
        if not isinstance(raw_url, str) or not raw_url.strip():
            return False, "R33 REDIRECT_INVALID_URL: URL vacía en cadena de redirección"
        try:
            parsed = urlsplit(raw_url.strip())
        except ValueError as exc:
            return False, f"R33 REDIRECT_INVALID_URL: URL malformada {raw_url!r}: {exc}"
        if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
            return False, f"R33 REDIRECT_INVALID_URL: esquema no http(s) o sin host válido en {raw_url!r}"
        ok, reason = evaluate_roe_target(parsed.hostname, scope_cfg, roe_cfg=roe_cfg)
        if not ok:
            return False, f"{reason} (redirect_url={raw_url!r})"
    return True, "OK"


def start_engagement(
    db_path: str,
    engagement_id: str,
    name: str,
    targets: list[str],
    mode: str = "HTB",
    token_budget: int = 200000,
    time_budget_ms: int = 7200000,
    roe_notes: str = "authorized-lab",
    out_of_scope: list[str] | None = None,
) -> dict:
    if not targets:
        raise ValueError("R8/R33: se requiere al menos un target explícito en --target")
    if not os.path.isfile(db_path):
        init_engagement.init_db(db_path)
    else:
        # Asegurar esquema presente si el fichero estaba vacío
        con_chk = route_rank._connect(db_path)
        has_eng = con_chk.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='engagements'"
        ).fetchone()
        con_chk.close()
        if not has_eng:
            init_engagement.init_db(db_path)

    now = route_rank._fmt_utc()
    con = route_rank._connect(db_path)
    try:
        scope_obj: dict[str, object] = {"targets": targets}
        if out_of_scope:
            scope_obj["out_of_scope"] = list(out_of_scope)
        roe_obj = {"mode": mode, "notes": roe_notes, "declared_at": now}
        con.execute(
            "INSERT OR REPLACE INTO engagements(id,name,mode,status,scope_json,roe_json,"
            "current_phase,token_budget,time_budget_ms,checkpoint_seq,created_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,COALESCE((SELECT checkpoint_seq FROM engagements WHERE id=?),0),?)",
            (
                engagement_id,
                name,
                mode,
                "ACTIVE",
                json.dumps(scope_obj),
                json.dumps(roe_obj),
                "F1",
                int(token_budget),
                int(time_budget_ms),
                engagement_id,
                now,
            ),
        )
        for idx, (p_name, ratio) in enumerate(DEFAULT_PHASES):
            p_status = "ACTIVE" if idx == 0 else "PENDING"
            con.execute(
                "INSERT OR IGNORE INTO phases(engagement_id,name,status,time_budget_ms,token_budget,started_at) "
                "VALUES(?,?,?,?,?,?)",
                (
                    engagement_id,
                    p_name,
                    p_status,
                    int(time_budget_ms * ratio),
                    int(token_budget * ratio),
                    now if idx == 0 else None,
                ),
            )
        con.commit()
    finally:
        con.close()

    route_rank.add_node(
        db_path=db_path,
        engagement_id=engagement_id,
        node_id="n_pos_0",
        kind="position",
        ref="pos:initial",
        label="Posición inicial autorizada",
        state="REACHED",
        confidence=1.0,
    )
    return {"engagement_id": engagement_id, "mode": mode, "targets": targets, "phase": "F1"}


def advance_phase(db_path: str, engagement_id: str, next_phase: str) -> dict:
    """Cierra la fase activa (DONE) y activa la siguiente fase (F1..F5) actualizando engagements.current_phase."""
    now = route_rank._fmt_utc()
    con = route_rank._connect(db_path)
    try:
        eng = con.execute("SELECT current_phase FROM engagements WHERE id=?", (engagement_id,)).fetchone()
        if not eng:
            raise ValueError(f"engagement inexistente: {engagement_id}")
        prev_phase = eng["current_phase"]
        target_row = con.execute(
            "SELECT id, status FROM phases WHERE engagement_id=? AND name=?",
            (engagement_id, next_phase),
        ).fetchone()
        if not target_row:
            con.execute(
                "INSERT INTO phases(engagement_id,name,status,time_budget_ms,token_budget,started_at) "
                "VALUES(?,?, 'ACTIVE', 1800000, 50000, ?)",
                (engagement_id, next_phase, now),
            )
        else:
            con.execute(
                "UPDATE phases SET status='ACTIVE', started_at=COALESCE(started_at, ?) WHERE id=?",
                (now, target_row["id"]),
            )
        if prev_phase != next_phase:
            con.execute(
                "UPDATE phases SET status='DONE', ended_at=? "
                "WHERE engagement_id=? AND name=? AND status IN ('ACTIVE','PAUSED','BUDGET_EXHAUSTED')",
                (now, engagement_id, prev_phase),
            )
        con.execute("UPDATE engagements SET current_phase=? WHERE id=?", (next_phase, engagement_id))
        con.commit()
        return {"engagement_id": engagement_id, "previous_phase": prev_phase, "current_phase": next_phase}
    finally:
        con.close()


def check_scope(db_path: str, engagement_id: str, target: str) -> dict:
    con = route_rank._connect(db_path)
    try:
        row = con.execute("SELECT scope_json, roe_json FROM engagements WHERE id=?", (engagement_id,)).fetchone()
        if not row:
            raise ValueError(f"engagement inexistente: {engagement_id}")
        scope_cfg = json.loads(row["scope_json"] or "{}")
        roe_cfg = json.loads(row["roe_json"] or "{}")
        allowed, reason = evaluate_roe_target(target, scope_cfg, roe_cfg)
        return {
            "target": target,
            "allowed": allowed,
            "reason": reason,
            "scope_targets": scope_cfg.get("targets", []) if isinstance(scope_cfg, dict) else [],
        }
    finally:
        con.close()


def register_door_authz(
    db_path: str,
    engagement_id: str,
    door_id: str,
    door_type: str,
    state: str,
    phase: str,
    verdict: str,
    agalla: str,
    agent: str = "EJE",
    precondition_evid: str = "VERDE",
    timebox_min: int = 15,
    closure: str = "EVID",
) -> dict:
    """Registra puerta y política en `doors` + `authorization_matrix` (invariante R42 en SQLite)."""
    now = route_rank._fmt_utc()
    con = route_rank._connect(db_path)
    try:
        con.execute(
            "INSERT OR REPLACE INTO doors(id,engagement_id,door_type,state,confirmed_at,last_transition_at) "
            "VALUES(?,?,?,?,?,?)",
            (
                door_id,
                engagement_id,
                door_type,
                state,
                now if state in ("CONFIRMED", "OPENED", "INTEGRATED") else None,
                now,
            ),
        )
        con.execute(
            "INSERT OR REPLACE INTO authorization_matrix(door_id,phase,verdict,agalla,agent,"
            "precondition_evid,timebox_min,closure) VALUES(?,?,?,?,?,?,?,?)",
            (door_id, phase, verdict, agalla, agent, precondition_evid, int(timebox_min), closure),
        )
        con.commit()
        return {"door_id": door_id, "phase": phase, "verdict": verdict, "agalla": agalla}
    finally:
        con.close()


def acquire_next_route(
    db_path: str,
    engagement_id: str,
    agent_id: str,
    requested_edge_id: str | None = None,
    target_host: str | None = None,
    ttl_minutes: int = 10,
) -> dict:
    """Compuerta pre-ejecución: valida presupuesto R22 (RGBA), top-1 R17, scope R33, matriz R42 y adquiere lock R24."""
    con = route_rank._connect(db_path)
    try:
        eng = con.execute("SELECT * FROM engagements WHERE id=?", (engagement_id,)).fetchone()
        if not eng:
            raise ValueError(f"engagement inexistente: {engagement_id}")
        if eng["status"] not in ("INIT", "ACTIVE"):
            raise RuntimeError(f"engagement en estado no ejecutable: {eng['status']}")

        cur_phase = eng["current_phase"]
        ph = con.execute(
            "SELECT * FROM phases WHERE engagement_id=? AND name=?",
            (engagement_id, cur_phase),
        ).fetchone()
        rgba_state = "GREEN"
        usage_ratio = 0.0
        if ph:
            if (
                ph["status"] == "BUDGET_EXHAUSTED"
                or ph["token_used"] >= ph["token_budget"]
                or ph["time_used_ms"] >= ph["time_budget_ms"]
            ):
                raise RuntimeError(
                    f"R22 BUDGET_EXHAUSTED: la fase {cur_phase} agotó su presupuesto "
                    f"(tokens={ph['token_used']}/{ph['token_budget']}, ms={ph['time_used_ms']}/{ph['time_budget_ms']})"
                )
            usage_ratio = max(
                ph["token_used"] / max(1, ph["token_budget"]),
                ph["time_used_ms"] / max(1, ph["time_budget_ms"]),
            )
            if usage_ratio >= 0.90:
                rgba_state = "RED"
            elif usage_ratio >= 0.70:
                rgba_state = "AMBER"

        scope_cfg = json.loads(eng["scope_json"] or "{}")
        roe_cfg = json.loads(eng["roe_json"] or "{}")
        win_ok, win_reason = _evaluate_roe_time_windows(roe_cfg)
        if not win_ok:
            raise RuntimeError(win_reason)
        if target_host:
            host_ok, host_reason = evaluate_roe_target(target_host, scope_cfg, roe_cfg)
            if not host_ok:
                raise RuntimeError(host_reason)

        ranking = route_rank.rank_routes(db_path, engagement_id, top_n=20)
        allowed_directives = ("WORK_TOP1", "TIE_ALT_90PCT")
        eligible = [r for r in ranking["routes"] if r["directive"] in allowed_directives]
        if not eligible:
            raise RuntimeError("No quedan rutas accionables (READY/HYPOTHESIS) en el backlog")

        if requested_edge_id:
            chosen = next((r for r in eligible if r["edge_id"] == requested_edge_id), None)
            if not chosen:
                top1 = eligible[0]
                raise RuntimeError(
                    f"R17 TOP1_ENFORCEMENT: prohibido trabajar {requested_edge_id!r} mientras la #1 es "
                    f"{top1['edge_id']!r} (score={top1['score']:.2f})"
                )
        else:
            chosen = eligible[0]

        if route_rank.is_brute_force_technique(chosen["technique"]):
            # R15 (100%): brute force MUERTA — el camino APPROVED ya no existe.
            # Pivotar a la siguiente alternativa rankeada (protocolo de alternativas).
            alt = next(
                (r for r in eligible if not route_rank.is_brute_force_technique(r["technique"])),
                None,
            )
            if alt is None:
                raise RuntimeError(
                    f"R15 BRUTE_PROHIBITED: {chosen['edge_id']} ({chosen['technique']}) es fuerza bruta "
                    "(muerta: sin APPROVED que la resucite) y no quedan rutas alternativas — pivotar: "
                    "re-enumerar la superficie viva y generar rutas rankeadas nuevas (R17)"
                )
            # «SIEMPRE HAY CAMINO»: autopreguntarse y gestionarse — el ritual de las
            # 5 preguntas queda registrado en decisions antes de pivotar.
            route_rank.stuck_reflection(
                db_path,
                engagement_id,
                stuck_on=f"brute_muerto:{chosen['edge_id']}",
                q1_solucion_aqui="Brute MUERTO (R15 100%): la solución aquí ya no es adivinar — es la alternativa rankeada",
                q2_me_saltado="Re-rankear tras el pivot (R17): las rutas vivas sin probar viven en el backlog",
                q3_ensenanza="El fallo enseña: matriz N×M ≠ camino — es ruido (martillo de goma sobre diamante)",
                q4_aqui_o_otro_lado=f"Alternativa viva: {alt['edge_id']} ({alt['technique']})",
                q5_pensando_o_repitiendo="Pivot = hipótesis nueva, no repetición: se trabaja la #1 rerankeada",
            )
            chosen = alt

        if rgba_state == "RED" and chosen["evidence_strength"] < 4.0:
            raise RuntimeError(
                f"R22 RGBA_RED_GATE: fase {cur_phase} al {usage_ratio*100:.1f}% (>=90%), "
                f"solo se permiten rutas con Evid>=4 (elegida {chosen['edge_id']} tiene Evid={chosen['evidence_strength']:g})"
            )
        if rgba_state == "AMBER" and chosen["evidence_strength"] < 3.0:
            raise RuntimeError(
                f"R22 RGBA_AMBER_GATE: fase {cur_phase} al {usage_ratio*100:.1f}% (>=70%), "
                f"solo se permiten rutas con Evid>=3 (elegida {chosen['edge_id']} tiene Evid={chosen['evidence_strength']:g})"
            )

        # Comprobar scope implícito en nodo destino si codifica IP/host explícito
        dst_node = con.execute("SELECT ref FROM nodes WHERE id=?", (chosen["dst_node_id"],)).fetchone()
        inferred_host = _extract_host_candidate(dst_node["ref"]) if dst_node else None
        if inferred_host:
            dst_ok, dst_reason = evaluate_roe_target(inferred_host, scope_cfg, roe_cfg)
            if not dst_ok:
                raise RuntimeError(f"{dst_reason} (dst_node={dst_node['ref']!r})")

        # Comprobar matriz R42 si el dst_node_id está registrado en doors para la fase activa
        authz = con.execute(
            "SELECT verdict, agalla, timebox_min FROM authorization_matrix WHERE door_id=? AND phase=?",
            (chosen["dst_node_id"], cur_phase),
        ).fetchone()
        if authz:
            if authz["verdict"] == "DENY":
                raise RuntimeError(
                    f"R42 AUTHZ_DENY: puerta {chosen['dst_node_id']} denegada en fase {cur_phase}"
                )
            ttl_minutes = min(ttl_minutes, int(authz["timebox_min"]))
    finally:
        con.close()

    lease = route_rank.lock_route(
        db_path=db_path,
        engagement_id=engagement_id,
        edge_id=chosen["edge_id"],
        agent_id=agent_id,
        module=cur_phase,
        ttl_minutes=ttl_minutes,
    )
    return {
        "phase": cur_phase,
        "rgba_state": rgba_state,
        "selected_edge": chosen["edge_id"],
        "score": chosen["score"],
        "directive": chosen["directive"],
        "lease": lease,
    }


def record_step(
    db_path: str,
    engagement_id: str,
    edge_id: str,
    tool_name: str,
    argv_list: list[str],
    output_text: str,
    outcome: str,
    exit_code: int = 0,
    duration_ms: int = 100,
    tokens_in: int = 0,
    tokens_out: int = 0,
    tool_version: str = "1.0",
    allow_duplicate_retry: bool = False,
    validator_id: str | None = None,
    expected_signal: str = "observable_effect",
) -> dict:
    """Registra comando en `commands_log`, evidencia SHA256 en `evidence`, gasto R22 y transición de ruta."""
    now = route_rank._fmt_utc()
    argv_json = json.dumps(argv_list, ensure_ascii=False)
    dedup_sig = _sha256_bytes(f"{tool_name}::{argv_json}".encode("utf-8"))
    out_bytes = (output_text or "").encode("utf-8")
    raw_sha = _sha256_bytes(out_bytes)

    con = route_rank._connect(db_path)
    try:
        eng = con.execute("SELECT status, current_phase FROM engagements WHERE id=?", (engagement_id,)).fetchone()
        if not eng:
            raise ValueError(f"engagement inexistente: {engagement_id}")
        if eng["status"] not in ("INIT", "ACTIVE"):
            raise RuntimeError(f"R26 ENGAGEMENT_INACTIVE: no se pueden registrar pasos en estado {eng['status']}")
        cur_phase = eng["current_phase"]

        tr_row = con.execute(
            "SELECT status FROM tool_registry WHERE LOWER(name)=LOWER(?) ORDER BY version DESC LIMIT 1",
            (tool_name,),
        ).fetchone()
        if tr_row and tr_row["status"] == "QUARANTINED":
            raise RuntimeError(f"R27 TOOL_QUARANTINED: la herramienta {tool_name!r} está en cuarentena")

        lock = con.execute(
            "SELECT mission_id, owner_agent_id, status FROM route_locks WHERE route_id=? AND engagement_id=?",
            (edge_id, engagement_id),
        ).fetchone()
        if not lock or lock["status"] != "ACTIVE":
            raise RuntimeError(
                f"R24 NO_ACTIVE_LEASE: adquiere primero el lock sobre {edge_id!r} con acquire-next"
            )
        mission_id = lock["mission_id"]

        prior_dup = con.execute(
            "SELECT id, exit_code FROM commands_log WHERE engagement_id=? AND dedup_signature=?",
            (engagement_id, dedup_sig),
        ).fetchone()
        if prior_dup and not allow_duplicate_retry:
            raise RuntimeError(
                f"DEDUP_GUARD: comando idéntico ya ejecutado ({prior_dup['id']}, exit={prior_dup['exit_code']}); "
                "cambia de hipótesis (R5) o pasa --allow-retry justificado"
            )

        cmd_id = route_rank._new_id("cmd")
        idemp_key = f"{mission_id}:{cmd_id}:{dedup_sig[:16]}"
        con.execute(
            "INSERT INTO commands_log(id,engagement_id,mission_id,tool_name,tool_version,"
            "argv_json,cwd,started_at,ended_at,duration_ms,exit_code,stdout_ref,raw_sha256,"
            "compression,bytes_raw,bytes_compressed,dedup_signature,idempotency_key) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,'none',?,?,?,?)",
            (
                cmd_id,
                engagement_id,
                mission_id,
                tool_name,
                tool_version,
                argv_json,
                os.getcwd(),
                now,
                now,
                int(duration_ms),
                int(exit_code),
                f"inline:{cmd_id}",
                raw_sha,
                len(out_bytes),
                len(out_bytes),
                dedup_sig,
                idemp_key,
            ),
        )

        ev_ids: list[str] = []
        norm_outcome = outcome.strip().lower()
        if out_bytes and norm_outcome in ("progress", "verified"):
            ev_id = route_rank._new_id("ev")
            con.execute(
                "INSERT OR IGNORE INTO evidence(id,engagement_id,kind,path,sha256,captured_at,"
                "source_command_id,summary_json) VALUES(?,?,?,?,?,?,?,?)",
                (
                    ev_id,
                    engagement_id,
                    "command_output",
                    f"commands_log/{cmd_id}",
                    raw_sha,
                    now,
                    cmd_id,
                    json.dumps({"tool": tool_name, "preview": output_text[:160]}),
                ),
            )
            # Recuperar id efectivo por si mismo sha+path existía
            row_ev = con.execute(
                "SELECT id FROM evidence WHERE engagement_id=? AND sha256=? AND path=?",
                (engagement_id, raw_sha, f"commands_log/{cmd_id}"),
            ).fetchone()
            if row_ev:
                ev_ids.append(row_ev["id"])

        if validator_id and ev_ids:
            ver_status = "VERIFIED" if norm_outcome == "verified" else "INCONCLUSIVE"
            ctx_hash = _sha256_bytes(f"{validator_id}:{mission_id}:{raw_sha}".encode("utf-8"))
            con.execute(
                "INSERT INTO verifications(id,engagement_id,mission_id,validator_id,observable_type,"
                "expected_json,observed_json,evidence_ids_json,independent_context_hash,status,created_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (
                    route_rank._new_id("ver"),
                    engagement_id,
                    mission_id,
                    validator_id,
                    "command_effect",
                    json.dumps({"expected": expected_signal}),
                    json.dumps({"sha256": raw_sha, "exit_code": exit_code}),
                    json.dumps(ev_ids),
                    ctx_hash,
                    ver_status,
                    now,
                ),
            )

        # Imputar presupuesto R22 en budget_ledger y actualizar fase
        con.execute(
            "INSERT INTO budget_ledger(id,engagement_id,phase,module,mission_id,"
            "tokens_in,tokens_out,cost_usd,time_ms,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (
                route_rank._new_id("bdg"),
                engagement_id,
                cur_phase,
                tool_name,
                mission_id,
                int(tokens_in),
                int(tokens_out),
                0.0,
                int(duration_ms),
                now,
            ),
        )
        ph = con.execute(
            "SELECT id, token_budget, token_used, time_budget_ms, time_used_ms FROM phases "
            "WHERE engagement_id=? AND name=?",
            (engagement_id, cur_phase),
        ).fetchone()
        phase_exhausted = False
        if ph:
            new_tok = ph["token_used"] + int(tokens_in) + int(tokens_out)
            new_ms = ph["time_used_ms"] + int(duration_ms)
            phase_exhausted = (new_tok >= ph["token_budget"]) or (new_ms >= ph["time_budget_ms"])
            con.execute(
                "UPDATE phases SET token_used=?, time_used_ms=?, status=? WHERE id=?",
                (new_tok, new_ms, "BUDGET_EXHAUSTED" if phase_exhausted else "ACTIVE", ph["id"]),
            )
        con.commit()
    finally:
        con.close()

    att = route_rank.record_attempt(
        db_path=db_path,
        engagement_id=engagement_id,
        edge_id=edge_id,
        outcome=norm_outcome,
        action=f"{tool_name} {' '.join(argv_list)}",
        expected_signal=expected_signal,
        actual_signal=f"exit={exit_code} sha256={raw_sha[:12]}",
        evidence_ids=ev_ids,
    )
    return {
        "command_id": cmd_id,
        "evidence_ids": ev_ids,
        "raw_sha256": raw_sha,
        "phase_budget_exhausted": phase_exhausted,
        "attempt_result": att,
    }


def create_checkpoint(
    db_path: str,
    engagement_id: str,
    ckpt_dir: str | None = None,
    trigger: str = "manual",
    handoff_from: str | None = None,
    handoff_to: str | None = None,
    handoff_summary: str = "",
) -> dict:
    """R23/R25/R19: snapshot consistente de SQLite + test de integridad + invariantes + handoff opcional."""
    base_dir = ckpt_dir or os.path.join(os.path.dirname(os.path.abspath(db_path)), "checkpoints")
    os.makedirs(base_dir, exist_ok=True)
    now = route_rank._fmt_utc()

    con = route_rank._connect(db_path)
    try:
        eng = con.execute("SELECT * FROM engagements WHERE id=?", (engagement_id,)).fetchone()
        if not eng:
            raise ValueError(f"engagement inexistente: {engagement_id}")
        seq = int(eng["checkpoint_seq"]) + 1

        ev_hashes = [
            r["sha256"]
            for r in con.execute(
                "SELECT sha256 FROM evidence WHERE engagement_id=? ORDER BY id",
                (engagement_id,),
            ).fetchall()
        ]
        ev_root_hash = _sha256_bytes("|".join(ev_hashes).encode("utf-8"))

        reached_nodes = [
            r["id"]
            for r in con.execute(
                "SELECT id FROM nodes WHERE engagement_id=? AND state='REACHED' ORDER BY id",
                (engagement_id,),
            ).fetchall()
        ]
        graveyard_cnt = con.execute(
            "SELECT COUNT(*) FROM negative_findings WHERE engagement_id=?",
            (engagement_id,),
        ).fetchone()[0]
        top_edge = con.execute(
            "SELECT id, score FROM edges WHERE engagement_id=? AND status IN ('READY','HYPOTHESIS') "
            "ORDER BY score DESC LIMIT 1",
            (engagement_id,),
        ).fetchone()

        digest_payload = {
            "seq": seq,
            "phase": eng["current_phase"],
            "reached_nodes": reached_nodes,
            "top_next_edge": dict(top_edge) if top_edge else None,
            "graveyard_count": graveyard_cnt,
            "evidence_count": len(ev_hashes),
            "evidence_root_hash": ev_root_hash,
        }
        digest_json = json.dumps(digest_payload, sort_keys=True, ensure_ascii=False)
        inv_checksum = _sha256_bytes(digest_json.encode("utf-8"))
        con.execute(
            "INSERT OR REPLACE INTO invariants(engagement_id,key,value_json,checksum,updated_at) "
            "VALUES(?,?,?,?,?)",
            (engagement_id, "state_digest", digest_json, inv_checksum, now),
        )
        con.execute("UPDATE engagements SET checkpoint_seq=? WHERE id=?", (seq, engagement_id))
        con.commit()

        snap_path = os.path.join(base_dir, f"{engagement_id}_seq{seq:04d}.db")
        manifest_path = os.path.join(base_dir, f"{engagement_id}_seq{seq:04d}_manifest.json")
        dst_con = sqlite3.connect(snap_path)
        try:
            con.backup(dst_con)
            ic = dst_con.execute("PRAGMA integrity_check").fetchone()[0]
        finally:
            dst_con.close()
        if ic != "ok":
            raise RuntimeError(f"copia de checkpoint corrupta: integrity_check={ic}")

        snap_sha = _sha256_file(snap_path)
        manifest = {
            "engagement_id": engagement_id,
            "seq": seq,
            "snapshot_db": snap_path,
            "snapshot_sha256": snap_sha,
            "evidence_root_hash": ev_root_hash,
            "invariant_checksum": inv_checksum,
            "created_at": now,
        }
        with open(manifest_path, "w", encoding="utf-8") as mf:
            json.dump(manifest, mf, indent=2, ensure_ascii=False)

        ckpt_id = f"ckpt_{engagement_id}_{seq:04d}"
        con.execute(
            "INSERT INTO checkpoints(id,engagement_id,seq,db_path,manifest_path,sha256,"
            "evidence_root_hash,trigger,restore_tested,created_at) VALUES(?,?,?,?,?,?,?,?,1,?)",
            (ckpt_id, engagement_id, seq, snap_path, manifest_path, snap_sha, ev_root_hash, trigger, now),
        )

        handoff_id = None
        if handoff_from and handoff_to:
            handoff_id = route_rank._new_id("hoff")
            con.execute(
                "INSERT INTO handoffs(id,engagement_id,from_agent,to_agent,evidence_ids_json,"
                "state_snapshot_id,context_hash,summary,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
                (
                    handoff_id,
                    engagement_id,
                    handoff_from,
                    handoff_to,
                    json.dumps([]),
                    ckpt_id,
                    inv_checksum,
                    handoff_summary or f"Relevo limpio en seq={seq}",
                    now,
                ),
            )
        con.commit()
        return {
            "checkpoint_id": ckpt_id,
            "seq": seq,
            "snapshot_sha256": snap_sha,
            "invariant_checksum": inv_checksum,
            "handoff_id": handoff_id,
            "state_digest": digest_payload,
        }
    finally:
        con.close()


def resume_engagement(db_path: str, engagement_id: str) -> dict:
    """Recuperación en frío: verifica integridad SQLite, SHA256 del último snapshot y checksum de invariantes."""
    con = route_rank._connect(db_path)
    try:
        ic = con.execute("PRAGMA integrity_check").fetchone()[0]
        if ic != "ok":
            raise RuntimeError(f"DB principal corrupta: {ic}")

        reaped = route_rank.expire_stale_locks(con, engagement_id)
        con.commit()

        inv = con.execute(
            "SELECT value_json, checksum FROM invariants WHERE engagement_id=? AND key='state_digest'",
            (engagement_id,),
        ).fetchone()
        if not inv:
            raise RuntimeError(f"no existe invariante state_digest para {engagement_id}")
        calc_chk = _sha256_bytes(inv["value_json"].encode("utf-8"))
        if calc_chk != inv["checksum"]:
            raise RuntimeError(f"R25 CHECKSUM_MISMATCH en invariants: {calc_chk} != {inv['checksum']}")

        ckpt = con.execute(
            "SELECT * FROM checkpoints WHERE engagement_id=? ORDER BY seq DESC LIMIT 1",
            (engagement_id,),
        ).fetchone()
        snapshot_verified = False
        if ckpt and os.path.isfile(ckpt["db_path"]):
            actual_sha = _sha256_file(ckpt["db_path"])
            if actual_sha != ckpt["sha256"]:
                raise RuntimeError(f"R23 SNAPSHOT_TAMPERED: {actual_sha} != {ckpt['sha256']}")
            snapshot_verified = True

        last_handoff = con.execute(
            "SELECT from_agent, to_agent, summary, created_at FROM handoffs "
            "WHERE engagement_id=? ORDER BY created_at DESC LIMIT 1",
            (engagement_id,),
        ).fetchone()

        return {
            "engagement_id": engagement_id,
            "integrity": ic,
            "expired_locks_reaped": reaped,
            "snapshot_verified": snapshot_verified,
            "state_digest": json.loads(inv["value_json"]),
            "last_handoff": dict(last_handoff) if last_handoff else None,
        }
    finally:
        con.close()


def self_test() -> None:
    with tempfile.TemporaryDirectory(prefix="eng_runner_") as td:
        db = os.path.join(td, "engagement.db")
        eng = "eng_harness_01"
        start_engagement(db, eng, "Harness Test", targets=["192.0.2.0/24", "*.lab.internal"],
                         token_budget=1000, time_budget_ms=60000)

        # 1) R33 Scope Gate: dentro y fuera de alcance
        if not check_scope(db, eng, "192.0.2.45")["allowed"]:
            raise RuntimeError("R33 rechazó IP válida dentro de 192.0.2.0/24")
        if check_scope(db, eng, "198.51.100.9")["allowed"]:
            raise RuntimeError("R33 NO rechazó IP fuera de alcance")
        scope_cases = (
            ("api.lab.internal", ["*.lab.internal"], True, "subdominio wildcard"),
            ("lab.internal", ["*.lab.internal"], False, "apex fuera del wildcard"),
            ("lab.internal.", ["lab.internal"], True, "FQDN con punto final"),
            ("https://lab.internal/path", ["*.lab.internal"], False, "URL no es host"),
            ("lab.internal:443", ["lab.internal"], False, "puerto no es host"),
            ("bad..lab.internal", ["*.lab.internal"], False, "label vacío"),
            ("-bad.lab.internal", ["*.lab.internal"], False, "label DNS inválido"),
            ("api.lab.internal", ["*.lab..internal"], False, "regla DNS inválida"),
            ("tést.lab.internal", ["xn--tst-bma.lab.internal"], True, "IDNA equivalente"),
        )
        for candidate, rules, expected, label in scope_cases:
            if is_target_in_scope(candidate, rules) is not expected:
                raise RuntimeError(f"R33 regresión de alcance ({label}): {candidate!r}, {rules!r}")

        # 1b) RoE V4: out_of_scope, conflicto, forbidden, metadata cloud, TLDs sensibles, ventanas UTC y redirects
        oos_scope = {"targets": ["192.0.2.0/24", "*.lab.internal"], "out_of_scope": ["192.0.2.99", "admin.lab.internal"]}
        ok, reason = evaluate_roe_target("192.0.2.99", oos_scope)
        if ok or "OUT_OF_SCOPE_EXPLICIT" not in reason:
            raise RuntimeError(f"RoE V4 no bloqueó out_of_scope IP: {(ok, reason)}")
        ok, reason = evaluate_roe_target("admin.lab.internal", oos_scope)
        if ok or "OUT_OF_SCOPE_EXPLICIT" not in reason:
            raise RuntimeError(f"RoE V4 no bloqueó out_of_scope hostname: {(ok, reason)}")

        conflict_scope = {"targets": ["192.0.2.0/24"], "out_of_scope": ["192.0.2.0/24"]}
        ok, reason = evaluate_roe_target("192.0.2.10", conflict_scope)
        if ok or "SCOPE_CONFLICT" not in reason:
            raise RuntimeError(f"RoE V4 no detectó SCOPE_CONFLICT: {(ok, reason)}")

        forb_scope = {"targets": ["192.0.2.0/24"], "forbidden_destinations": ["192.0.2.254"]}
        ok, reason = evaluate_roe_target("192.0.2.254", forb_scope)
        if ok or "FORBIDDEN_DESTINATION" not in reason:
            raise RuntimeError(f"RoE V4 no bloqueó forbidden_destinations: {(ok, reason)}")

        for meta_host in ("169.254.169.254", "fd00:ec2::254", "metadata.google.internal"):
            ok, reason = evaluate_roe_target(meta_host, {"targets": [meta_host]})
            if ok or "CLOUD_METADATA_BLOCKED" not in reason:
                raise RuntimeError(f"RoE V4 no bloqueó metadata cloud {meta_host}: {(ok, reason)}")
        ok, _ = evaluate_roe_target("169.254.169.254", {"targets": ["169.254.169.254"], "allow_cloud_metadata": True})
        if not ok:
            raise RuntimeError("RoE V4 no permitió metadata cloud con allow_cloud_metadata=True")

        for gov_host in ("portal.gov", "hq.mil"):
            ok, reason = evaluate_roe_target(gov_host, {"targets": ["*.gov", "*.mil"]})
            if ok or "SENSITIVE_TLD_BLOCKED" not in reason:
                raise RuntimeError(f"RoE V4 no bloqueó TLD sensible {gov_host}: {(ok, reason)}")
        ok, _ = evaluate_roe_target("portal.gov", {"targets": ["*.gov"], "allow_sensitive_tlds": True})
        if not ok:
            raise RuntimeError("RoE V4 no permitió .gov con allow_sensitive_tlds=True")

        roe_blackout = {"authorized_windows": ["22:00-06:00"], "blackout_windows": ["23:00-23:30"]}
        ok_night, _ = evaluate_roe_target("192.0.2.10", {"targets": ["192.0.2.0/24"]}, roe_blackout, now_utc=datetime(2026, 1, 1, 22, 30, tzinfo=timezone.utc))
        ok_after_mid, _ = evaluate_roe_target("192.0.2.10", {"targets": ["192.0.2.0/24"]}, roe_blackout, now_utc=datetime(2026, 1, 1, 2, 15, tzinfo=timezone.utc))
        blk_ok, blk_reason = evaluate_roe_target("192.0.2.10", {"targets": ["192.0.2.0/24"]}, roe_blackout, now_utc=datetime(2026, 1, 1, 23, 15, tzinfo=timezone.utc))
        out_ok, out_reason = evaluate_roe_target("192.0.2.10", {"targets": ["192.0.2.0/24"]}, roe_blackout, now_utc=datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc))
        if not ok_night or not ok_after_mid:
            raise RuntimeError("RoE V4 rechazó ventana nocturna válida")
        if blk_ok or "OUTSIDE_TIME_WINDOW" not in blk_reason:
            raise RuntimeError(f"RoE V4 no bloqueó blackout_windows: {(blk_ok, blk_reason)}")
        if out_ok or "OUTSIDE_TIME_WINDOW" not in out_reason:
            raise RuntimeError(f"RoE V4 no bloqueó fuera de authorized_windows: {(out_ok, out_reason)}")

        redir_ok, redir_reason = validate_redirect_chain(
            ["https://api.lab.internal/callback", "http://169.254.169.254/latest/meta-data/"],
            {"targets": ["192.0.2.0/24", "*.lab.internal"]},
        )
        if redir_ok or "CLOUD_METADATA_BLOCKED" not in redir_reason:
            raise RuntimeError(f"validate_redirect_chain no cazó redirect a 169.254.169.254: {(redir_ok, redir_reason)}")
        redir_clean, _ = validate_redirect_chain(
            ["https://api.lab.internal/start", "https://192.0.2.10:8443/done"],
            {"targets": ["192.0.2.0/24", "*.lab.internal"]},
        )
        if not redir_clean:
            raise RuntimeError("validate_redirect_chain rechazó cadena legítima")
        print("R33-SCOPE-GATE + ROE-V4 OK (CIDR/subdominio, out_of_scope, metadata, .gov/.mil, ventanas UTC y redirects)")

        # 2) Añadir 2 rutas con distinto score y verificar imposición R17 Top-1
        route_rank.add_node(db, eng, "door_top", "door", "192.0.2.10:8080", "Servicio Top", confidence=0.9)
        route_rank.add_node(db, eng, "door_low", "door", "192.0.2.10:9090", "Servicio Secundario", confidence=0.6)
        route_rank.add_edge(db, eng, "e_top", "n_pos_0", "door_top", "config_verify", 3, 5, 0.8, 0)
        route_rank.add_edge(db, eng, "e_low", "n_pos_0", "door_low", "slow_enum", 1, 3, 0.5, 3)

        r17_blocked = False
        try:
            acquire_next_route(db, eng, agent_id="agent_1", requested_edge_id="e_low")
        except RuntimeError as exc:
            r17_blocked = "TOP1_ENFORCEMENT" in str(exc)
        if not r17_blocked:
            raise RuntimeError("R17 NO bloqueó intento de saltarse la ruta #1")

        # 3) R42 Matriz de autorización: DENY bloquea adquisición; OK·A1 la permite
        register_door_authz(db, eng, "door_top", "D3", "CONFIRMED", "F1", "DENY", "A2")
        r42_blocked = False
        try:
            acquire_next_route(db, eng, agent_id="agent_1")
        except RuntimeError as exc:
            r42_blocked = "AUTHZ_DENY" in str(exc)
        if not r42_blocked:
            raise RuntimeError("R42 NO bloqueó puerta con veredicto DENY")

        register_door_authz(db, eng, "door_top", "D3", "CONFIRMED", "F1", "OK", "A1", timebox_min=10)
        acq = acquire_next_route(db, eng, agent_id="agent_1")
        if acq["selected_edge"] != "e_top":
            raise RuntimeError(f"acquire_next_route seleccionó ruta incorrecta: {acq}")
        print("R17-TOP1 + R42-AUTHZ + R24-LEASE OK")

        # 4) DEDUP_GUARD en commands_log + R1 evidencia SHA256 + R31 verificación
        step1 = record_step(
            db, eng, "e_top", tool_name="http_probe", argv_list=["--check", "192.0.2.10:8080"],
            output_text="HTTP/1.1 200 OK\nX-Verified-Token: nonce_abc123",
            outcome="progress", tokens_in=50, tokens_out=50, validator_id="val_indep_1",
        )
        if not step1["evidence_ids"]:
            raise RuntimeError("record_step no registró evidencia con SHA256")

        # Re-adquirir lock para probar guardia de comando duplicado y agotamiento de presupuesto R22
        acquire_next_route(db, eng, agent_id="agent_1")
        dup_blocked = False
        try:
            record_step(
                db, eng, "e_top", tool_name="http_probe", argv_list=["--check", "192.0.2.10:8080"],
                output_text="mismo intento", outcome="no_evidence",
            )
        except RuntimeError as exc:
            dup_blocked = "DEDUP_GUARD" in str(exc)
        if not dup_blocked:
            raise RuntimeError("DEDUP_GUARD NO bloqueó repetición idéntica de comando")

        # Consumir el resto del presupuesto de F1 (20% de 1000 = 200 tokens) y verificar bloqueo R22
        step2 = record_step(
            db, eng, "e_top", tool_name="http_verify", argv_list=["--confirm", "192.0.2.10:8080"],
            output_text="Confirmado con segundo canal independiente",
            outcome="verified", tokens_in=120, tokens_out=60, validator_id="val_indep_2",
        )
        if not step2["phase_budget_exhausted"]:
            raise RuntimeError("R22 no marcó fase F1 como BUDGET_EXHAUSTED al superar 200 tokens")

        r22_blocked = False
        try:
            acquire_next_route(db, eng, agent_id="agent_1")
        except RuntimeError as exc:
            r22_blocked = "BUDGET_EXHAUSTED" in str(exc)
        if not r22_blocked:
            raise RuntimeError("R22 NO bloqueó siguiente despacho con presupuesto de fase agotado")
        adv = advance_phase(db, eng, "F2")
        if adv["current_phase"] != "F2":
            raise RuntimeError(f"advance_phase falló transición a F2: {adv}")
        acq_f2 = acquire_next_route(db, eng, agent_id="agent_1")
        if acq_f2["phase"] != "F2" or acq_f2["selected_edge"] != "e_low" or acq_f2["rgba_state"] != "GREEN":
            raise RuntimeError(f"tras avanzar a F2 no despachó la siguiente ruta viva en GREEN: {acq_f2}")
        print("DEDUP-GUARD + R1-SHA256 + R22-BUDGET-GATE + ADVANCE-PHASE OK")

        # 4b) Semáforo R22 RGBA: AMBER (>=70% bloquea Evid=1, permite Evid>=3) y RED (>=90% bloquea Evid=3, permite Evid=5)
        route_rank.unlock_route(db, eng, "e_low")
        con_rgba = route_rank._connect(db)
        try:
            con_rgba.execute(
                "UPDATE phases SET token_used=105 WHERE engagement_id=? AND name='F2'",
                (eng,),
            )
            con_rgba.commit()
        finally:
            con_rgba.close()

        amber_blocked = False
        try:
            acquire_next_route(db, eng, agent_id="agent_1")
        except RuntimeError as exc:
            amber_blocked = "RGBA_AMBER_GATE" in str(exc)
        if not amber_blocked:
            raise RuntimeError("R22 RGBA AMBER (>=70%) NO bloqueó ruta con Evid=1")

        route_rank.add_node(db, eng, "door_amber", "door", "192.0.2.10:8443", "Servicio Amber", confidence=0.9)
        route_rank.add_edge(db, eng, "e_amber_ok", "n_pos_0", "door_amber", "direct_probe", 3, 5, 0.8, 0)
        acq_amber = acquire_next_route(db, eng, agent_id="agent_1")
        if acq_amber["rgba_state"] != "AMBER" or acq_amber["selected_edge"] != "e_amber_ok":
            raise RuntimeError(f"R22 RGBA AMBER no permitió ruta Evid>=3: {acq_amber}")

        route_rank.unlock_route(db, eng, "e_amber_ok")
        con_rgba = route_rank._connect(db)
        try:
            con_rgba.execute(
                "UPDATE phases SET token_used=135 WHERE engagement_id=? AND name='F2'",
                (eng,),
            )
            con_rgba.commit()
        finally:
            con_rgba.close()

        red_blocked = False
        try:
            acquire_next_route(db, eng, agent_id="agent_1")
        except RuntimeError as exc:
            red_blocked = "RGBA_RED_GATE" in str(exc)
        if not red_blocked:
            raise RuntimeError("R22 RGBA RED (>=90%) NO bloqueó ruta con Evid=3")

        route_rank.add_node(db, eng, "door_red", "door", "192.0.2.10:9443", "Servicio Red", confidence=1.0)
        route_rank.add_edge(db, eng, "e_red_ok", "n_pos_0", "door_red", "verified_path", 5, 5, 0.9, 0)
        acq_red = acquire_next_route(db, eng, agent_id="agent_1")
        if acq_red["rgba_state"] != "RED" or acq_red["selected_edge"] != "e_red_ok":
            raise RuntimeError(f"R22 RGBA RED no permitió ruta Evid=5: {acq_red}")
        print("R22-RGBA-GATES OK (AMBER >=70% Evid>=3 y RED >=90% Evid>=4 verificados)")

        # 5) Checkpoint atómico + handoff R19 + resume en frío con verificación SHA256 e invariantes R25
        ck = create_checkpoint(
            db, eng, trigger="phase_f1_complete",
            handoff_from="agent_1", handoff_to="agent_2", handoff_summary="F1 verificada, pasa a F2",
        )
        resumed = resume_engagement(db, eng)
        if not resumed["snapshot_verified"] or resumed["state_digest"]["seq"] != ck["seq"]:
            raise RuntimeError(f"resume_engagement falló verificación en frío: {resumed}")
        print("R23-CHECKPOINT + R25-INVARIANTS + R19-HANDOFF RESUME OK")
        print("SELF-TEST PASS (ciclo completo + fallos provocados R17/R22/R33/R42/DEDUP + recuperación en frío)")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="Controlador de ciclo ejecutable sobre engagement.db")
    ap.add_argument("--db", default="engagement.db")
    ap.add_argument("--eng", default="eng_default")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_start = sub.add_parser("start", help="Inicializa engagement, alcance R33 y presupuestos por fase R22")
    p_start.add_argument("--name", required=True)
    p_start.add_argument("--mode", default="HTB", choices=["HTB", "LAB", "ENTERPRISE"])
    p_start.add_argument("--target", action="append", required=True, help="IP, CIDR o dominio autorizado")
    p_start.add_argument("--out-of-scope", action="append", default=[], help="IP, CIDR o dominio excluido explícitamente (R33)")
    p_start.add_argument("--token-budget", type=int, default=200000)
    p_start.add_argument("--time-budget-ms", type=int, default=7200000)

    p_sc = sub.add_parser("check-scope", help="Verifica si un host/IP entra en scope_json (R33)")
    p_sc.add_argument("--target", required=True)

    p_ph = sub.add_parser("advance-phase", help="Cierra la fase actual y activa la siguiente (F1..F5)")
    p_ph.add_argument("--to", required=True, choices=["F0", "F1", "F2", "F3", "F4", "F5"])

    p_door = sub.add_parser("register-door", help="Registra puerta y política en authorization_matrix (R42)")
    p_door.add_argument("--door-id", required=True)
    p_door.add_argument("--door-type", default="D3", choices=[f"D{i}" for i in range(1, 11)])
    p_door.add_argument("--state", default="CONFIRMED", choices=["UNCONFIRMED", "CONFIRMED", "OPENED", "INTEGRATED", "DEAD"])
    p_door.add_argument("--phase", default="F1", choices=[f"F{i}" for i in range(0, 6)])
    p_door.add_argument("--verdict", required=True, choices=["OK", "STEP", "COND", "DENY"])
    p_door.add_argument("--agalla", default="A1", choices=["A0", "A1", "A2", "A3", "A4", "H", "R"])
    p_door.add_argument("--timebox-min", type=int, default=15)

    p_acq = sub.add_parser("acquire-next", help="Bloquea la ruta #1 verificando R17/R22/R33/R42")
    p_acq.add_argument("--agent", required=True)
    p_acq.add_argument("--edge", default=None)
    p_acq.add_argument("--target-host", default=None)
    p_acq.add_argument("--ttl-min", type=int, default=10)

    p_step = sub.add_parser("record-step", help="Registra comando, evidencia SHA256, presupuesto y resultado")
    p_step.add_argument("--edge", required=True)
    p_step.add_argument("--tool", required=True)
    p_step.add_argument("--arg", action="append", default=[])
    p_step.add_argument("--output-file", default=None)
    p_step.add_argument("--output-text", default="")
    p_step.add_argument("--outcome", required=True, choices=["no_evidence", "progress", "verified", "technique_exhausted", "timeout", "scope_boundary"])
    p_step.add_argument("--exit-code", type=int, default=0)
    p_step.add_argument("--duration-ms", type=int, default=100)
    p_step.add_argument("--tokens-in", type=int, default=0)
    p_step.add_argument("--tokens-out", type=int, default=0)
    p_step.add_argument("--allow-retry", action="store_true")
    p_step.add_argument("--validator", default=None)

    p_ck = sub.add_parser("checkpoint", help="Crea snapshot verificado, invariantes R25 y handoff opcional R19")
    p_ck.add_argument("--dir", default=None)
    p_ck.add_argument("--trigger", default="manual")
    p_ck.add_argument("--handoff-from", default=None)
    p_ck.add_argument("--handoff-to", default=None)
    p_ck.add_argument("--summary", default="")

    sub.add_parser("resume", help="Verifica integridad de checkpoint e invariantes y recupera estado en frío")
    sub.add_parser("self-test", help="Ejecuta prueba completa provocando todos los fallos de compuerta")
    return ap


def main(argv: list[str] | None = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    try:
        if args.cmd == "self-test":
            self_test()
            return 0
        if args.cmd == "start":
            res = start_engagement(
                args.db, args.eng, args.name, args.target, args.mode,
                args.token_budget, args.time_budget_ms, out_of_scope=args.out_of_scope,
            )
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return 0
        if args.cmd == "check-scope":
            res = check_scope(args.db, args.eng, args.target)
            print(json.dumps(res, ensure_ascii=False))
            return 0 if res["allowed"] else 2
        if args.cmd == "advance-phase":
            res = advance_phase(args.db, args.eng, args.to)
            print(json.dumps(res, ensure_ascii=False))
            return 0
        if args.cmd == "register-door":
            res = register_door_authz(
                args.db, args.eng, args.door_id, args.door_type, args.state,
                args.phase, args.verdict, args.agalla, timebox_min=args.timebox_min,
            )
            print(json.dumps(res, ensure_ascii=False))
            return 0
        if args.cmd == "acquire-next":
            res = acquire_next_route(args.db, args.eng, args.agent, args.edge, args.target_host, args.ttl_min)
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return 0
        if args.cmd == "record-step":
            out_txt = args.output_text
            if args.output_file:
                with open(args.output_file, "r", encoding="utf-8", errors="replace") as f:
                    out_txt = f.read()
            res = record_step(
                args.db, args.eng, args.edge, args.tool, args.arg, out_txt,
                outcome=args.outcome, exit_code=args.exit_code, duration_ms=args.duration_ms,
                tokens_in=args.tokens_in, tokens_out=args.tokens_out,
                allow_duplicate_retry=args.allow_retry, validator_id=args.validator,
            )
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return 0
        if args.cmd == "checkpoint":
            res = create_checkpoint(
                args.db, args.eng, args.dir, args.trigger,
                args.handoff_from, args.handoff_to, args.summary,
            )
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return 0
        if args.cmd == "resume":
            res = resume_engagement(args.db, args.eng)
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return 0
    except Exception as exc:
        print(f"FAIL {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
