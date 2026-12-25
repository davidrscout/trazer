#!/usr/bin/env python3
"""patrol.py — Cierre de ronda en UN comando: observaciones → backlog rankeado → próxima acción.

Ensambla los motores de decisión que ya existen en `resources/scripts/` (no decide
nada por sí mismo — es la cinta transportadora, no el cerebro):

  P1 Ingesta  — `signal_matcher.py`: observaciones → señales de `signals.md` →
                siembra nodos/aristas en `engagement.db` (R36 gate + R16 puertas).
  P2 Rescore  — `route_rank.py rescore`: recalcula Score v2 de todas las aristas.
  P3 Rank     — `route_rank.py rank`: top-N backlog con R17, leases R24 y graveyard.
  P4 Estado   — SQL directo: graveyard activo, puertas UNCONFIRMED/CONFIRMED (R16),
                locks activos (R24) y fase viva del engagement.
  P5 Informe  — Markdown PATROL: backlog + advisories + próxima acción concreta +
                puertas que esperan evidencia + graveyard + locks.

Solo stdlib. Lectura/escritura acotada: siembra (P1) y rescore (P2) tocan la DB;
el resto es lectura. Sin `--obs`/`--obs-file`/`--from-db` hace solo re-rank del
grafo existente (útil al reanudar un engagement en frío).

Uso:
  python -B patrol.py --db engagement.db --eng eng_01 --obs "401 en /admin" --top 8
  python -B patrol.py --db engagement.db --eng eng_01 --from-db --out PATROL.md
  python -B patrol.py --self-test

Códigos de salida: 0 = ronda completa · 2 = DB o engagement ausente (fail-closed,
misma disciplina que scope_guard R33: sin registro no hay ronda).
"""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)


def _utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _run(script: str, *args: str) -> tuple[int, str, str]:
    """Ejecuta un script hermano con el mismo intérprete; devuelve (rc, stdout, stderr)."""
    cmd = [sys.executable, "-B", os.path.join(HERE, script), *args]
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                       errors="replace")
    return p.returncode, p.stdout, p.stderr


def _connect(db: str) -> sqlite3.Connection:
    con = sqlite3.connect(db)
    con.row_factory = sqlite3.Row
    return con


def patrol(db: str, eng: str, obs: list[str] | None = None,
           obs_file: str | None = None, from_db: bool = False,
           top: int = 8, out: str | None = None) -> int:
    """Ejecuta la ronda completa P1–P5 y devuelve el código de salida."""
    if not os.path.exists(db):
        print(f"[patrol] FAIL-CLOSED: no existe {db} — corre engagement_runner start primero",
              file=sys.stderr)
        return 2
    con = _connect(db)
    try:
        if con.execute("SELECT 1 FROM engagements WHERE id=?", (eng,)).fetchone() is None:
            print(f"[patrol] FAIL-CLOSED: engagement {eng!r} no existe en {db}",
                  file=sys.stderr)
            return 2
    finally:
        con.close()

    notes: list[str] = []

    # ── P1 Ingesta ────────────────────────────────────────────────────────
    seeded = None
    if obs or obs_file or from_db:
        args = ["--db", db, "--eng", eng, "--seed-db", "--format", "json"]
        for o in (obs or []):
            args += ["--obs", o]
        if obs_file:
            args += ["--obs-file", obs_file]
        if from_db and not (obs or obs_file):
            args += ["--from-db"]
        rc, so, se = _run("signal_matcher.py", *args)
        if rc != 0:
            print(f"[patrol] P1 signal_matcher rc={rc}: {se.strip()[:200]}", file=sys.stderr)
            return 2
        try:
            payload = json.loads(so)
        except ValueError:
            payload = None
        seeded = len(payload) if isinstance(payload, list) else None
        notes.append(f"P1 ingesta: signal_matcher sembró {seeded if seeded is not None else '?'} "
                     f"coincidencias de señal (R36/R16)")
    else:
        notes.append("P1 omitida: sin --obs/--obs-file/--from-db — solo re-rank del grafo "
                     "existente (modo reanuda-en-frío)")

    # ── P2 Rescore ────────────────────────────────────────────────────────
    rc, so, se = _run("route_rank.py", "--db", db, "--eng", eng, "rescore")
    if rc != 0:
        print(f"[patrol] P2 rescore rc={rc}: {se.strip()[:200]}", file=sys.stderr)
        return 2
    notes.append(f"P2 rescore: {so.strip()}")

    # ── P3 Rank ───────────────────────────────────────────────────────────
    rc, so, se = _run("route_rank.py", "--db", db, "--eng", eng, "rank",
                      "--top", str(top), "--format", "json")
    if rc != 0:
        print(f"[patrol] P3 rank rc={rc}: {se.strip()[:200]}", file=sys.stderr)
        return 2
    try:
        rk = json.loads(so)
    except ValueError:
        print("[patrol] P3 rank: JSON inválido en stdout de route_rank", file=sys.stderr)
        return 2

    # ── P4 Estado directo ─────────────────────────────────────────────────
    con = _connect(db)
    try:
        now = _utcnow()
        graveyard = con.execute(
            "SELECT signature, target, technique, causa_muerte, attempts FROM negative_findings "
            "WHERE engagement_id=? AND (cooldown_until IS NULL OR cooldown_until > ?) "
            "ORDER BY created_at DESC", (eng, now)).fetchall()
        doors_pending = con.execute(
            "SELECT id, door_type, state FROM doors WHERE engagement_id=? "
            "AND state IN ('UNCONFIRMED','CONFIRMED') ORDER BY state, id", (eng,)).fetchall()
        locks = con.execute(
            "SELECT route_id, owner_agent_id, lease_expires_at FROM route_locks "
            "WHERE engagement_id=? AND status='ACTIVE' AND lease_expires_at > ?",
            (eng, now)).fetchall()
        phase = con.execute(
            "SELECT name, status FROM phases WHERE engagement_id=? AND status='ACTIVE'",
            (eng,)).fetchone()
    finally:
        con.close()

    # ── P5 Informe ────────────────────────────────────────────────────────
    from route_rank import render_markdown  # import tardío: tabla Markdown canónica

    md: list[str] = []
    md.append(f"# PATROL — {eng} — ronda {now}")
    md.append("")
    md.append(f"- Fase viva: **{phase['name']}** ({phase['status']})" if phase
              else "- Fase viva: **ninguna ACTIVE** (avanzar fase con engagement_runner)")
    md.append(f"- Rutas en backlog: **{len(rk.get('routes', []))}** · "
              f"graveyard activo: **{len(graveyard)}** · "
              f"locks activos: **{len(locks)}** · "
              f"locks caducados podados: {rk.get('expired_locks_reaped', 0)}")
    for n in notes:
        md.append(f"- {n}")
    md.append("")

    md.append("## Backlog rankeado (Score v2, R17)")
    md.append("")
    md.append(render_markdown(rk))
    md.append("")

    advisories = rk.get("advisories") or []
    if advisories:
        md.append("## Advisories del motor (R17/R34)")
        md.append("")
        for a in advisories:
            md.append(f"- {a}")
        md.append("")

    md.append("## Próxima acción")
    md.append("")
    routes = rk.get("routes") or []
    if routes:
        top1 = routes[0]
        if top1.get("owner_agent_id"):
            md.append(f"- Ruta #1 `{top1['edge_id']}` YA tiene lease de "
                      f"`{top1['owner_agent_id']}` hasta {top1.get('lease_expires_at')} — "
                      "retomar esa, no abrir otra (R17: solo se trabaja la #1).")
        else:
            md.append(f"- Adquirir la ruta #1 y trabajarla (R17/R24):")
            md.append("")
            md.append("```bash")
            md.append(f"python -B resources/scripts/engagement_runner.py --db {db} "
                      f"--eng {eng} acquire-next --agent ORQ --edge {top1['edge_id']}")
            md.append("```")
    else:
        md.append("- Backlog vacío: no hay aristas vivas. Sembrar con observaciones "
                  "(P1) o registrar puertas con `register-door` antes de rankear.")
    md.append("")

    md.append("## Puertas que esperan evidencia (R16)")
    md.append("")
    if doors_pending:
        md.append("| Puerta | Tipo | Estado |")
        md.append("|---|---|---|")
        for d in doors_pending:
            md.append(f"| {d['id']} | {d['door_type']} | {d['state']} |")
        md.append("")
        md.append("UNCONFIRMED = sin evidencia de que exista; CONFIRMED = existe pero "
                  "no abierta. Ninguna llave cara antes de confirmar la puerta.")
    else:
        md.append("- Sin puertas pendientes: todas confirmadas/abiertas o muertas.")
    md.append("")

    md.append("## Graveyard activo (negative findings con cooldown vivo)")
    md.append("")
    if graveyard:
        md.append("| Firma | Objetivo | Técnica | Causa de muerte | Intentos |")
        md.append("|---|---|---|---|---|")
        for g in graveyard:
            md.append(f"| {g['signature']} | {g['target']} | {g['technique']} | "
                      f"{g['causa_muerte']} | {g['attempts']} |")
    else:
        md.append("- Graveyard vacío.")
    md.append("")

    md.append("## Locks activos (R24)")
    md.append("")
    if locks:
        md.append("| Ruta | Dueño | Expira |")
        md.append("|---|---|---|")
        for lk in locks:
            md.append(f"| {lk['route_id']} | {lk['owner_agent_id']} | {lk['lease_expires_at']} |")
    else:
        md.append("- Sin locks: ninguna ruta comprometida.")
    md.append("")

    text = "\n".join(md) + "\n"
    print(text, end="")
    if out:
        with open(out, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        print(f"[patrol] informe escrito en {out}", file=sys.stderr)
    return 0


# ────────────────────────────── self-test ──────────────────────────────

def self_test() -> int:
    """Fixture end-to-end: engagement vivo + 2 aristas (una muere 2x) → patrol completo."""
    import init_engagement

    with tempfile.TemporaryDirectory(prefix="patrol_") as td:
        db = os.path.join(td, "patrol.db")
        init_engagement.init_db(db)
        rc, _, se = _run("engagement_runner.py", "--db", db, "--eng", "t1",
                         "start", "--name", "t1", "--mode", "HTB", "--target", "127.0.0.1")
        if rc != 0:
            print(f"SELF-TEST FAIL: start rc={rc}: {se.strip()[:200]}")
            return 1

        for nid, kind, ref, label in (
            ("nA", "position", "tcp:8080/admin", "Posición admin"),
            ("nB", "objective", "flag:/root", "Objetivo flag"),
        ):
            rc, _, se = _run("route_rank.py", "--db", db, "--eng", "t1", "add-node",
                             "--id", nid, "--kind", kind, "--ref", ref, "--label", label)
            if rc != 0:
                print(f"SELF-TEST FAIL: add-node {nid} rc={rc}: {se.strip()[:200]}")
                return 1

        # e1 viva y cara (score alto), e2 destined a morir 2x sin evidencia.
        rc, _, se = _run("route_rank.py", "--db", db, "--eng", "t1", "add-edge",
                         "--id", "e1", "--src", "nA", "--dst", "nB",
                         "--technique", "login-defaults", "--evid", "3",
                         "--impact", "4", "--conf", "0.8", "--cost", "1")
        if rc != 0:
            print(f"SELF-TEST FAIL: add-edge e1 rc={rc}: {se.strip()[:200]}")
            return 1
        rc, _, se = _run("route_rank.py", "--db", db, "--eng", "t1", "add-edge",
                         "--id", "e2", "--src", "nA", "--dst", "nB",
                         "--technique", "smb-null-session", "--evid", "1",
                         "--impact", "2", "--conf", "0.3", "--cost", "2")
        if rc != 0:
            print(f"SELF-TEST FAIL: add-edge e2 rc={rc}: {se.strip()[:200]}")
            return 1
        for _ in range(2):
            rc, _, se = _run("route_rank.py", "--db", db, "--eng", "t1", "attempt",
                             "--edge", "e2", "--outcome", "no_evidence")
            if rc != 0:
                print(f"SELF-TEST FAIL: attempt e2 rc={rc}: {se.strip()[:200]}")
                return 1

        rc = patrol(db, "t1", obs=["401 en /admin con cookie ausente"], top=8)
        if rc != 0:
            print(f"SELF-TEST FAIL: patrol rc={rc}")
            return 1

        # Re-capturar el informe: patrol imprime a stdout; re-ejecutar capturando.
        rc2, out, _ = _capture_patrol(db, "t1", top=8)
        failures = []
        if rc2 != 0:
            failures.append(f"recaptura rc={rc2}")
        if "e1" not in out:
            failures.append("e1 (ruta viva) no aparece en el backlog")
        if "Próxima acción" not in out or "acquire-next" not in out:
            failures.append("falta la próxima acción concreta")
        if "smb-null-session" not in out or "no_evidence_2x" not in out:
            failures.append("e2 muerta 2x no aparece en graveyard (firma smb-null-session)")
        if "Puertas que esperan evidencia" not in out:
            failures.append("falta la sección de puertas R16")

        # Fallo provocado: DB inexistente → fail-closed rc=2.
        rc3 = patrol(os.path.join(td, "nope.db"), "t1")
        if rc3 != 2:
            failures.append(f"DB ausente debería dar rc=2, dio {rc3}")

        if failures:
            print("SELF-TEST FAIL:")
            for f_ in failures:
                print("  -", f_)
            return 1
        print("SELF-TEST PASS: ronda completa — backlog con e1 rankeada, próxima acción "
              "emitida, e2 en graveyard 2x, puertas R16 listadas, DB ausente fail-closed rc=2")
        return 0


def _capture_patrol(db: str, eng: str, top: int) -> tuple[int, str, str]:
    """Vuelve a lanzar patrol capturando stdout (para aserciones del self-test)."""
    import io
    import contextlib

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = patrol(db, eng, top=top)
    return rc, buf.getvalue(), ""


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="patrol.py",
        description="Cierre de ronda en un comando: observaciones → backlog rankeado → próxima acción.",
    )
    p.add_argument("--db", default="engagement.db", help="Ruta a engagement.db")
    p.add_argument("--eng", default="eng_default", help="ID del engagement")
    p.add_argument("--obs", action="append", default=[], help="Observación textual (repetible)")
    p.add_argument("--obs-file", default=None, help="Fichero con observaciones (texto o JSON)")
    p.add_argument("--from-db", action="store_true",
                   help="Cruza las observaciones ya guardadas en nodes/evidence")
    p.add_argument("--top", type=int, default=8, help="Tamaño del backlog (defecto 8)")
    p.add_argument("--out", default=None, help="Escribe el informe PATROL.md además de stdout")
    p.add_argument("--self-test", action="store_true", help="Fixture end-to-end en DB temporal")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.self_test:
        return self_test()
    return patrol(args.db, args.eng, obs=args.obs, obs_file=args.obs_file,
                  from_db=args.from_db, top=args.top, out=args.out)


if __name__ == "__main__":
    raise SystemExit(main())
