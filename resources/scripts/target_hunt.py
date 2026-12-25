#!/usr/bin/env python3
"""target_hunt.py — MODO CAZA: elegir target cuando el prompt no trae ninguno.

Pool único y portable: `resources/targets/targets.md` (tabla markdown, estados
ACTIVO/COLA/QUEMADO). La caza:
  1. Filtra por estado (ACTIVO y QUEMADO fuera salvo flags).
  2. Sonda vivabilidad: DNS + TCP connect a `probe` (host o host:puerto;
     sin probe → SIN_PROBAR, no muerto).
  3. Rankea: vivabilidad (VIVO > SIN_PROBAR > MUERTO_HOY) y, a igualdad,
     frescura (días desde «última corrida»; nunca-corrido primero).
  4. Señala la clase del último engagement (si --db) para la rotación — la
     decisión final de rotación es del operador, no del script.
  5. CONDICIÓN DE VICTORIA (`--goal root|admin`): cuando el prompt trae un
      objetivo, el ranking PESE el fit objetivo-clase ANTES que la frescura —
      sin esto el desempate es alfabético y un SaaS gigante (saas-target-example) gana a una
      máquina donde root es literal (HTB). El fit es SEÑAL: el operador lo
      sobreescribe, igual que la rotación.
Opcional: `--log-db <db>` registra la decisión en `decisions`
(action=TARGET_HUNT, auditable, no vibe). `--json` para máquina.

Exit codes: 0 = hay candidato · 1 = pool vacío · 2 = candidatos pero todos
MUERTO_HOY/SIN_PROBAR sin ninguno VIVO (elegir exige confirmar superficie).
Solo stdlib. Lectura del registro: NUNCA lo reescribe.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import re
import socket
import sqlite3
import sys
import uuid
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_REGISTRY = os.path.join(HERE, "..", "targets", "targets.md")

# ---------------------------------------------------------------- registro

def parse_registry(path: str) -> list[dict]:
    """Extrae las filas de la tabla markdown del registro (robusto a prosa)."""
    if not os.path.isfile(path):
        return []
    rows: list[dict] = []
    header = None
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line.startswith("|"):
                header = None
                continue
            cells = [c.strip() for c in line.strip("|").split("|")]
            if header is None:
                if len(cells) >= 5 and cells[0].lower() == "target":
                    header = [c.lower() for c in cells]
                continue
            if all(set(c) <= set("-: ") for c in cells):  # fila separadora
                continue
            if len(cells) < len(header):
                cells += [""] * (len(header) - len(cells))
            row = dict(zip(header, cells))
            row["_raw"] = line
            rows.append(row)
    return rows


def last_run_days(row: dict, today: datetime) -> float | None:
    """Días desde «última corrida»; None = nunca corrido."""
    m = re.search(r"(\d{4})-(\d{2})-(\d{2})", row.get("última corrida", ""))
    if not m:
        return None
    try:
        d = datetime(int(m.group(1)), int(m.group(2)), int(m.group(3)), tzinfo=timezone.utc)
    except ValueError:
        return None
    return (today - d).total_seconds() / 86400.0


# ------------------------------------------------------------- vivabilidad

PLACEHOLDERS = {"", "—", "-", "–", "n/a", "none"}


def norm_probe(spec: str) -> str:
    """Normaliza el campo probe: placeholders («—», vacío…) → "" = sin probe."""
    s = (spec or "").strip()
    return "" if s.lower() in PLACEHOLDERS else s


def probe_host(spec: str, timeout: float = 3.0) -> tuple[bool | None, str]:
    """(vivo|None=sin-probe, detalle). `spec` = host o host:puerto; sin puerto → 443 y 80."""
    spec = norm_probe(spec)
    if not spec:
        return None, "sin probe"
    host, _, port = spec.partition(":")
    try:
        ports = [int(port)] if port else [443, 80]
    except ValueError:
        return False, f"puerto ilegal: {port!r}"
    for p in ports:
        try:
            # getaddrinfo CON el puerto: sin él el sockaddr trae port 0 y todo connect falla.
            infos = socket.getaddrinfo(host, p, proto=socket.IPPROTO_TCP)
        except socket.gaierror as exc:
            return False, f"DNS falla ({exc})"
        for family, socktype, proto, _, sa in infos:
            try:
                with socket.socket(family, socktype, proto) as s:
                    s.settimeout(timeout)
                    s.connect(sa)
                    return True, f"{host}:{p} abierto"
            except OSError:
                continue
    return False, f"DNS resuelve pero TCP cerrado en {ports}"


def check_liveness(rows: list[dict], timeout: float) -> list[dict]:
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        futs = {pool.submit(probe_host, r.get("probe", ""), timeout): r for r in rows}
        for fut in concurrent.futures.as_completed(futs):
            r = futs[fut]
            vivo, detalle = fut.result()
            if vivo is None:
                r["viv"] = "SIN_PROBAR"
            else:
                r["viv"] = "VIVO" if vivo else "MUERTO_HOY"
            r["viv_det"] = detalle
    return rows


# ---------------------------------------------------------------- ranking

VIV_RANK = {"VIVO": 0, "SIN_PROBAR": 1, "MUERTO_HOY": 2}

# Fit objetivo-clase (--goal): qué clase de target tiene superficie root/admin
# alcanzable. Señal para el ranking, NO veredicto (el operador sobreescribe).
FIT_ROOT = ("máquina", "maquina", "sistema", "linux", "arch", "ad-", "infra",
            "firmware", "binario", "root", "túnel", " tunnel", "machine", "vm", "vps")
FIT_ADMIN = ("código propio", "codigo propio", "plugin", "php/app", "php/js",
             "node+signer", "protocolo/código", "app (código", "bloque", "editor", "signer")
FIT_BOUNTY = ("bounty", "saas", "programa h1")


def goal_fit(row: dict, goal: str | None) -> int:
    """Tier de fit objetivo-clase: 0 mejor … 3 neutro (sin goal). Señal, no veredicto."""
    if not goal:
        return 3
    cls = (row.get("clase técnica", "") + " | " + row.get("target", "")).lower()
    root = any(k in cls for k in FIT_ROOT)
    admin = any(k in cls for k in FIT_ADMIN)
    bounty = any(k in cls for k in FIT_BOUNTY)
    if goal == "admin":
        if admin:
            return 0
        if root:
            return 1
        return 2 if bounty else 3
    # goal == "root": la máquina/sistema manda (root literal)
    if root:
        return 0
    if admin:
        return 1
    return 2 if bounty else 3


def rank(rows: list[dict], today: datetime, goal: str | None = None) -> list[dict]:
    def key(r: dict):
        days = last_run_days(r, today)
        freshness = -(days if days is not None else 10_000)  # nunca/antiguo primero
        return (VIV_RANK.get(r["viv"], 3), goal_fit(r, goal), freshness, r.get("target", "").lower())
    return sorted(rows, key=key)


def last_engagement_hint(db_path: str) -> str | None:
    """Señal de rotación: clase/notas del último engagement registrado."""
    try:
        con = sqlite3.connect(db_path)
        row = con.execute(
            "SELECT name, scope_json, created_at FROM engagements "
            "ORDER BY created_at DESC LIMIT 1"
        ).fetchone()
        con.close()
    except sqlite3.Error:
        return None
    if not row:
        return None
    name, scope, created = row
    notes = ""
    try:
        notes = json.loads(scope or "{}").get("notes", "")
    except (json.JSONDecodeError, TypeError):
        notes = str(scope or "")[:120]
    return f"último engagement: {name} ({created}) — {notes[:120]}"


# -------------------------------------------------------------------- log

def log_decision(db_path: str, eng_id: str, chosen: dict, all_rows: list[dict], goal: str | None = None) -> str:
    reasoning = {
        "elegido": chosen.get("target"),
        "vivabilidad": chosen.get("viv"),
        "detalle": chosen.get("viv_det"),
        "dias_ultima_corrida": last_run_days(chosen, datetime.now(timezone.utc)),
        "pool": [
            {"target": r.get("target"), "estado": r.get("estado"), "viv": r.get("viv")}
            for r in all_rows
        ],
        "goal": goal,
        "goal_fit": goal_fit(chosen, goal),
        "nota": "MODO CAZA: selección por registro+vivabilidad+frescura+fit (KB-CAZA-01); rotación y fit a criterio del operador",
    }
    try:
        con = sqlite3.connect(db_path)
        con.execute(
            "INSERT INTO decisions (id, engagement_id, mission_id, cause,"
            " evidence_ids_json, action, expected_signal, actual_signal, result,"
            " backpointer_id, reasoning_json, created_at)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                f"dec_{uuid.uuid4().hex[:10]}", eng_id, None,
                "caza de target: el prompt no trae objetivo previo",
                "[]", "TARGET_HUNT",
                "target VIVO rankeado #1 del registro + decisión registrada",
                f"{chosen.get('target')} ({chosen.get('viv')})",
                "PASS" if chosen.get("viv") == "VIVO" else "PARCIAL",
                None, json.dumps(reasoning, ensure_ascii=False),
                datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            ),
        )
        con.commit()
        con.close()
        return "ok"
    except sqlite3.Error as exc:
        return f"fallo log ({exc})"


# ------------------------------------------------------------------- main

def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--registry", default=DEFAULT_REGISTRY,
                    help=f"registro de targets (default: {DEFAULT_REGISTRY})")
    ap.add_argument("--db", default=None,
                    help="engagement.db para señal de rotación (última clase corrida)")
    ap.add_argument("--log-db", default=None,
                    help="engagement.db donde registrar la decisión (action=TARGET_HUNT)")
    ap.add_argument("--eng", default="pre_engage",
                    help="engagement_id del log (default: pre_engage)")
    ap.add_argument("--include-activo", action="store_true",
                    help="incluir filas ACTIVO (por defecto fuera)")
    ap.add_argument("--include-quemado", action="store_true",
                    help="incluir filas QUEMADO (por defecto fuera)")
    ap.add_argument("--timeout", type=float, default=3.0,
                    help="timeout de sondeo TCP por puerto (default 3 s)")
    ap.add_argument("--goal", choices=["root", "admin"], default=None,
                    help="condición de victoria del prompt (root/admin): pesa el "
                         "fit objetivo-clase en el ranking (señal; el operador manda)")
    ap.add_argument("--json", action="store_true", help="salida machine-readable")
    args = ap.parse_args()

    today = datetime.now(timezone.utc)
    all_rows = parse_registry(args.registry)
    if not all_rows:
        print(f"[caza] registro vacío o ilegible: {args.registry}", file=sys.stderr)
        print("ELEGIDO: (ninguno) — añadir filas al registro o preguntar al operador", file=sys.stderr)
        return 1

    pool = [
        r for r in all_rows
        if (r.get("estado", "").upper().startswith("COLA")
            or (args.include_activo and r.get("estado", "").upper().startswith("ACTIVO"))
            or (args.include_quemado and r.get("estado", "").upper().startswith("QUEMADO")))
    ]
    if not pool:
        print("[caza] sin candidatos COLA (¿todo ACTIVO/QUEMADO?)", file=sys.stderr)
        return 1

    check_liveness(pool, args.timeout)
    ranked = rank(pool, today, args.goal)

    if args.log_db:
        status = log_decision(args.log_db, args.eng, ranked[0], ranked, args.goal)
        if not args.json:
            print(f"[caza] log decisions: {status}", file=sys.stderr)

    hint = last_engagement_hint(args.db) if args.db else None

    if args.json:
        print(json.dumps({
            "elegido": ranked[0].get("target"),
            "ranking": [
                {
                    "target": r.get("target"), "clase": r.get("clase técnica"),
                    "estado": r.get("estado"), "viv": r.get("viv"),
                    "viv_det": r.get("viv_det"),
                    "dias_ultima_corrida": last_run_days(r, today),
                    "goal_fit": goal_fit(r, args.goal),
                }
                for r in ranked
            ],
            "goal": args.goal,
            "rotacion_hint": hint,
        }, ensure_ascii=False, indent=2))
    else:
        print(f"[caza] registro: {args.registry} · candidatos: {len(ranked)}")
        if args.goal:
            print(f"[caza] goal={args.goal} -- el fit objetivo-clase pesó en el ranking (señal; el operador puede sobreescribir)")
        for i, r in enumerate(ranked, 1):
            days = last_run_days(r, today)
            days_s = "nunca" if days is None else f"{days:.0f} d"
            mark = ">>" if i == 1 else "  "
            print(f"{mark} #{i:<2} {r.get('target','?')[:52]:<52}"
                  f" {r.get('clase técnica','?')[:26]:<26}"
                  f" {r.get('viv','?'):<11} última: {days_s}")
        if hint:
            print(f"[caza] rotación (señal, no puntuación): {hint}")
        chosen = ranked[0]
        if chosen["viv"] == "VIVO":
            print(f"\nELEGIDO: {chosen.get('target')} — VIVO ({chosen.get('viv_det')})")
            print("Siguiente: init_engagement.py init --db <carpeta>/engagement.db &&"
                  " engagement_runner.py … start --target <target> (FASE 0 ROE + notificación)")
        else:
            print(f"\nELEGIDO (condicional): {chosen.get('target')} — {chosen['viv']}"
                  f" ({chosen.get('viv_det')}); confirmar superficie antes de FASE 1")

    return 0 if ranked[0]["viv"] == "VIVO" else 2


if __name__ == "__main__":
    sys.exit(main())
