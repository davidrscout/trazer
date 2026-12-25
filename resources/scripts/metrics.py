#!/usr/bin/env python3
"""metrics.py — métricas de detección del grafo CON DENOMINADORES (engagement.db).

Complementa a `passat1_eval.py` (que mide pass@1 del agente sobre las tablas
`passat1_*`): este script mide la CALIDAD DEL GRAFO de exploración — cuántas
aristas se verifican, cuántas evidencias mintieron (falsos positivos), cuántas
rutas muertas resucitaron, cuánto cooldown queda vivo, qué puertas R16 siguen
abiertas y a qué coste (comandos) sale cada arista verificada.

Toda tasa se imprime CON su denominador y sus cifras crudas (`50.0% (2/4)`);
denominador 0 → «—» explícito, nunca una tasa inventada.

Métricas:
  detección            VERIFIED / aristas intentadas (VERIFIED+FAILED+GRAVEYARD+LOCKED)
  falsos positivos     aristas GRAVEYARD con evidencia / aristas GRAVEYARD
                       (evidencia que murió igual = evidencia engañosa)
  resurrección         VERIFIED con firma en negative_findings /
                       (VERIFIED+GRAVEYARD con firma nf) — murió y volvió
  cooldown activo      negative_findings con cooldown_until futuro / total firmas
  puertas R16          (CONFIRMED+OPENED+INTEGRATED) / puertas totales
  comandos/arista      filas commands_log / aristas VERIFIED (coste por éxito)

Uso:
  python -B metrics.py --db engagement.db --eng t1 [--json]
  python -B metrics.py --self-test          # fixture determinista en tempdir

Portable: solo stdlib (sqlite3/argparse/json). Cero red.
Códigos: 0 ejecutado · 2 fail-closed (DB o engagement ausentes).
"""
from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
NOW_FMT = "%Y-%m-%dT%H:%M:%SZ"


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime(NOW_FMT)


def _connect(db: str) -> sqlite3.Connection:
    con = sqlite3.connect(db)
    con.row_factory = sqlite3.Row
    return con


def _edge_signature(src: str, dst: str, technique: str) -> str:
    """Misma firma que route_rank._edge_signature (negative_findings se indexa por ella)."""
    return f"{src}->{dst}::{technique.strip().lower()}"


def _rate(num: int, den: int) -> float | None:
    return round(100.0 * num / den, 1) if den else None


def compute(db: str, eng: str) -> dict | None:
    """Devuelve el dict de métricas o None si el engagement no existe."""
    con = _connect(db)
    try:
        if not con.execute("SELECT 1 FROM engagements WHERE id=?", (eng,)).fetchone():
            return None

        # ── Estados de aristas ────────────────────────────────────────────
        status_rows = con.execute(
            "SELECT status, COUNT(*) AS n FROM edges WHERE engagement_id=? GROUP BY status",
            (eng,),
        ).fetchall()
        counts = {r["status"]: r["n"] for r in status_rows}
        verified = counts.get("VERIFIED", 0)
        failed = counts.get("FAILED", 0)
        graveyard = counts.get("GRAVEYARD", 0)
        locked = counts.get("LOCKED", 0)
        attempted = verified + failed + graveyard + locked

        # ── Falsos positivos: GRAVEYARD con evidencia != [] ───────────────
        gp_evid = con.execute(
            "SELECT evidence_ids_json FROM edges WHERE engagement_id=? AND status='GRAVEYARD'",
            (eng,),
        ).fetchall()
        gp_with_evidence = sum(
            1 for r in gp_evid if json.loads(r["evidence_ids_json"] or "[]")
        )

        # ── Resurrección: VERIFIED cuya firma murió en negative_findings ──
        edges_vg = con.execute(
            "SELECT id, src_node_id, dst_node_id, technique, status FROM edges "
            "WHERE engagement_id=? AND status IN ('VERIFIED','GRAVEYARD')",
            (eng,),
        ).fetchall()
        nf_sigs = {
            r["signature"]
            for r in con.execute(
                "SELECT signature FROM negative_findings WHERE engagement_id=?", (eng,)
            ).fetchall()
        }
        resurrected = 0
        died_or_revived = 0
        for e in edges_vg:
            sig = _edge_signature(e["src_node_id"], e["dst_node_id"], e["technique"])
            if sig in nf_sigs:
                died_or_revived += 1
                if e["status"] == "VERIFIED":
                    resurrected += 1

        # ── Cooldown activo ───────────────────────────────────────────────
        now = _now_iso()
        nfs = con.execute(
            "SELECT cooldown_until FROM negative_findings WHERE engagement_id=?", (eng,)
        ).fetchall()
        cooling = sum(1 for r in nfs if r["cooldown_until"] and r["cooldown_until"] > now)

        # ── Puertas R16 ───────────────────────────────────────────────────
        door_rows = con.execute(
            "SELECT state, COUNT(*) AS n FROM doors WHERE engagement_id=? GROUP BY state",
            (eng,),
        ).fetchall()
        door_counts = {r["state"]: r["n"] for r in door_rows}
        doors_total = sum(door_counts.values())
        doors_open = (
            door_counts.get("CONFIRMED", 0)
            + door_counts.get("OPENED", 0)
            + door_counts.get("INTEGRATED", 0)
        )

        # ── Coste: comandos por arista verificada ─────────────────────────
        n_cmds = con.execute(
            "SELECT COUNT(*) AS n FROM commands_log WHERE engagement_id=?", (eng,)
        ).fetchone()["n"]

        return {
            "engagement": eng,
            "deteccion": {
                "verificadas": verified,
                "intentadas": attempted,
                "tasa_pct": _rate(verified, attempted),
                "formula": "VERIFIED / (VERIFIED+FAILED+GRAVEYARD+LOCKED)",
            },
            "falsos_positivos": {
                "muertas_con_evidencia": gp_with_evidence,
                "muertas": graveyard,
                "tasa_pct": _rate(gp_with_evidence, graveyard),
                "formula": "GRAVEYARD con evidencia / GRAVEYARD (evidencia engañosa)",
            },
            "resurreccion": {
                "resucitadas": resurrected,
                "muertas_o_resucitadas": died_or_revived,
                "tasa_pct": _rate(resurrected, died_or_revived),
                "formula": "VERIFIED con firma nf / (VERIFIED+GRAVEYARD con firma nf)",
            },
            "cooldown_activo": {
                "activos": cooling,
                "firmas": len(nfs),
                "tasa_pct": _rate(cooling, len(nfs)),
                "formula": "negative_findings con cooldown_until futuro / total",
            },
            "puertas": {
                "abiertas": doors_open,
                "totales": doors_total,
                "tasa_pct": _rate(doors_open, doors_total),
                "formula": "(CONFIRMED+OPENED+INTEGRATED) / puertas totales",
            },
            "comandos_por_arista": {
                "comandos": n_cmds,
                "verificadas": verified,
                "ratio": round(n_cmds / verified, 2) if verified else None,
                "formula": "filas commands_log / aristas VERIFIED",
            },
        }
    finally:
        con.close()


# --------------------------------------------------------------------------
# Render
# --------------------------------------------------------------------------
def _pct(tasa: float | None, num: int, den: int) -> str:
    if tasa is None:
        return f"— ({num}/{den}, denominador 0)"
    return f"{tasa}% ({num}/{den})"


def render(m: dict) -> str:
    rows = [
        ("detección", _pct(m["deteccion"]["tasa_pct"], m["deteccion"]["verificadas"],
                          m["deteccion"]["intentadas"]), m["deteccion"]["formula"]),
        ("falsos positivos", _pct(m["falsos_positivos"]["tasa_pct"],
                                  m["falsos_positivos"]["muertas_con_evidencia"],
                                  m["falsos_positivos"]["muertas"]),
         m["falsos_positivos"]["formula"]),
        ("resurrección", _pct(m["resurreccion"]["tasa_pct"], m["resurreccion"]["resucitadas"],
                              m["resurreccion"]["muertas_o_resucitadas"]),
         m["resurreccion"]["formula"]),
        ("cooldown activo", _pct(m["cooldown_activo"]["tasa_pct"], m["cooldown_activo"]["activos"],
                                 m["cooldown_activo"]["firmas"]),
         m["cooldown_activo"]["formula"]),
        ("puertas R16", _pct(m["puertas"]["tasa_pct"], m["puertas"]["abiertas"],
                             m["puertas"]["totales"]), m["puertas"]["formula"]),
    ]
    cpp = m["comandos_por_arista"]
    ratio = "—" if cpp["ratio"] is None else f"{cpp['ratio']} ({cpp['comandos']}/{cpp['verificadas']})"
    rows.append(("comandos/arista verificada", ratio, cpp["formula"]))

    w_metric = max(len(r[0]) for r in rows) + 2
    w_value = max(len(r[1]) for r in rows) + 2
    out = [f"MÉTRICAS DEL ENGAGEMENT {m['engagement']} (con denominadores)"]
    out.append("=" * (w_metric + w_value + 46))
    out.append(f"{'métrica':<{w_metric}}| {'valor':<{w_value}}| denominador")
    out.append("-" * (w_metric + w_value + 46))
    for name, val, formula in rows:
        out.append(f"{name:<{w_metric}}| {val:<{w_value}}| {formula}")
    return "\n".join(out)


# --------------------------------------------------------------------------
# Self-test: fixture determinista con cifras esperadas exactas
# --------------------------------------------------------------------------
def _run(script: str, *args: str) -> tuple[int, str, str]:
    import subprocess

    cmd = [sys.executable, "-B", os.path.join(HERE, script), *args]
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                       errors="replace")
    return p.returncode, p.stdout, p.stderr


def _insert_evidence(con: sqlite3.Connection, eng: str, evid_id: str) -> None:
    con.execute(
        "INSERT INTO evidence(id,engagement_id,kind,path,sha256,captured_at,summary_json) "
        "VALUES(?,?,?,?,?,?,?)",
        (evid_id, eng, "screenshot", f"/evidence/{evid_id}.png",
         f"sha-{evid_id}", _now_iso(), "{}"),
    )


def _insert_door(con: sqlite3.Connection, eng: str, door_id: str, dtype: str,
                 state: str) -> None:
    con.execute(
        "INSERT INTO doors(id,engagement_id,door_type,state,evidence_ids_json,"
        "confirmed_at,last_transition_at) VALUES(?,?,?,?,?,?,?)",
        (door_id, eng, dtype, state, "[]",
         _now_iso() if state != "UNCONFIRMED" else None, _now_iso()),
    )


def self_test() -> int:
    import tempfile

    import init_engagement

    failures: list[str] = []

    def check(name: str, cond: bool, detail: str = "") -> None:
        if cond:
            print(f"  [ok] {name}")
        else:
            print(f"  [FAIL] {name} {detail}")
            failures.append(name)

    with tempfile.TemporaryDirectory(prefix="metrics_") as td:
        db = os.path.join(td, "metrics.db")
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

        def add_edge(eid: str, technique: str) -> None:
            rc, _, se = _run("route_rank.py", "--db", db, "--eng", "t1", "add-edge",
                             "--id", eid, "--src", "nA", "--dst", "nB",
                             "--technique", technique, "--evid", "1",
                             "--impact", "3", "--conf", "0.7", "--cost", "1")
            if rc != 0:
                raise RuntimeError(f"add-edge {eid} rc={rc}: {se.strip()[:200]}")

        def attempt(eid: str, outcome: str, *ev: str) -> None:
            args = ["--edge", eid, "--outcome", outcome]
            for e in ev:
                args += ["--evidence-id", e]
            rc, _, se = _run("route_rank.py", "--db", db, "--eng", "t1", "attempt", *args)
            if rc != 0:
                raise RuntimeError(f"attempt {eid} {outcome} rc={rc}: {se.strip()[:200]}")

        con = _connect(db)
        try:
            _insert_evidence(con, "t1", "ev1")
            _insert_evidence(con, "t1", "ev2")
            con.commit()

            # e1: VERIFIED limpio (numerador de detección).
            add_edge("e1", "login-defaults")
            attempt("e1", "verified", "ev1")
            # e2: GRAVEYARD sin evidencia (muerte seca 2x).
            add_edge("e2", "smb-null-session")
            attempt("e2", "no_evidence")
            attempt("e2", "no_evidence")
            # e3: GRAVEYARD CON evidencia (falso positivo: la evidencia mintió).
            add_edge("e3", "null-bind-no-auth")
            attempt("e3", "progress", "ev1")
            attempt("e3", "no_evidence")
            attempt("e3", "no_evidence")
            # e5: muere 2x y RESUCITA con verified (firma nf + VERIFIED).
            add_edge("e5", "smb-guest-map")
            attempt("e5", "no_evidence")
            attempt("e5", "no_evidence")
            attempt("e5", "verified", "ev2")

            # Puertas R16: 3 abiertas (CONFIRMED/OPENED/INTEGRATED) + 1 esperando + 1 muerta.
            _insert_door(con, "t1", "d1", "D1", "CONFIRMED")
            _insert_door(con, "t1", "d2", "D2", "OPENED")
            _insert_door(con, "t1", "d3", "D3", "INTEGRATED")
            _insert_door(con, "t1", "d4", "D4", "UNCONFIRMED")
            _insert_door(con, "t1", "d5", "D5", "DEAD")

            # Coste: misión sobre e1 + 3 comandos loggeados.
            con.execute(
                "INSERT INTO missions(id,engagement_id,route_id,module,packet_json,state,"
                "max_calls,max_tokens,max_minutes,expected_effect_json,created_at,expires_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                ("m1", "t1", "e1", "web", "{}", "INTEGRATED", 10, 50000, 60, "{}",
                 _now_iso(), _now_iso()),
            )
            for i in range(1, 4):
                con.execute(
                    "INSERT INTO commands_log(id,engagement_id,mission_id,tool_name,"
                    "tool_version,argv_json,cwd,started_at,dedup_signature,idempotency_key) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (f"c{i}", "t1", "m1", "curl", "8.5", "[]", "/tmp", _now_iso(),
                     f"sig-{i}", f"idem-{i}"),
                )
            con.commit()

            # Cooldown de e3 vencido a mano (para que cooldown activo sea 2/3, no 3/3).
            past = (datetime.now(timezone.utc) - timedelta(hours=1)).strftime(NOW_FMT)
            con.execute(
                "UPDATE negative_findings SET cooldown_until=? "
                "WHERE engagement_id='t1' AND technique='null-bind-no-auth'",
                (past,),
            )
            con.commit()
        finally:
            con.close()

        # ── A · Cifras exactas ────────────────────────────────────────────
        m = compute(db, "t1")
        check("compute devuelve dict", m is not None)
        if m is None:
            return 1
        check("detección 50.0% (2/4): e1+e5 verificadas / e1+e2+e3+e5 intentadas",
              m["deteccion"]["verificadas"] == 2 and m["deteccion"]["intentadas"] == 4
              and m["deteccion"]["tasa_pct"] == 50.0,
              f"got={m['deteccion']}")
        check("falsos positivos 50.0% (1/2): solo e3 murió con evidencia",
              m["falsos_positivos"]["muertas_con_evidencia"] == 1
              and m["falsos_positivos"]["muertas"] == 2
              and m["falsos_positivos"]["tasa_pct"] == 50.0,
              f"got={m['falsos_positivos']}")
        check("resurrección 33.3% (1/3): e5 resucitó; e2+e3 siguen muertas",
              m["resurreccion"]["resucitadas"] == 1
              and m["resurreccion"]["muertas_o_resucitadas"] == 3
              and m["resurreccion"]["tasa_pct"] == 33.3,
              f"got={m['resurreccion']}")
        check("cooldown activo 66.7% (2/3): el de e3 fue vencido a mano",
              m["cooldown_activo"]["activos"] == 2 and m["cooldown_activo"]["firmas"] == 3
              and m["cooldown_activo"]["tasa_pct"] == 66.7,
              f"got={m['cooldown_activo']}")
        check("puertas R16 60.0% (3/5)",
              m["puertas"]["abiertas"] == 3 and m["puertas"]["totales"] == 5
              and m["puertas"]["tasa_pct"] == 60.0,
              f"got={m['puertas']}")
        check("comandos/arista 1.5 (3 comandos / 2 verificadas)",
              m["comandos_por_arista"]["comandos"] == 3
              and m["comandos_por_arista"]["verificadas"] == 2
              and m["comandos_por_arista"]["ratio"] == 1.5,
              f"got={m['comandos_por_arista']}")

        # ── B · Render con denominadores visibles ─────────────────────────
        txt = render(m)
        check("render muestra 50.0% (2/4)", "50.0% (2/4)" in txt, txt)
        check("render muestra 1.5 (3/2)", "1.5 (3/2)" in txt, txt)

        # ── C · JSON mode parsea ──────────────────────────────────────────
        check("json.dumps del dict funciona", isinstance(json.dumps(m), str))

        # ── D · Denominador 0 → «—» explícito, sin tasa inventada ────────
        rc, _, se = _run("engagement_runner.py", "--db", db, "--eng", "vacío",
                         "start", "--name", "vacio", "--mode", "HTB", "--target", "127.0.0.1")
        m2 = compute(db, "vacío")
        check("engagement vacío: todas las tasas son None (denominador 0)",
              m2 is not None
              and m2["deteccion"]["tasa_pct"] is None
              and m2["comandos_por_arista"]["ratio"] is None,
              f"got={m2}")
        txt2 = render(m2)
        check("render de denominador 0 muestra «—»", "—" in txt2, txt2)

        # ── E · Fail-closed: DB y engagement inexistentes → rc=2 ──────────
        rc_main = main(["--db", os.path.join(td, "nope.db"), "--eng", "t1"])
        check("fail-closed: DB ausente → rc=2", rc_main == 2, f"rc={rc_main}")
        rc_main = main(["--db", db, "--eng", "fantasma"])
        check("fail-closed: engagement inexistente → rc=2", rc_main == 2, f"rc={rc_main}")

    if failures:
        print(f"SELF-TEST FAIL: {len(failures)} — {', '.join(failures)}")
        return 1
    print("SELF-TEST PASS: detección 50% (2/4) + FP 50% (1/2) + resurrección 33.3% (1/3)"
          " + cooldown 66.7% (2/3) + puertas 60% (3/5) + coste 1.5 (3/2)"
          " + denominador 0 explícito + fail-closed rc=2")
    return 0


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------
def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="metrics.py", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--self-test", action="store_true",
                   help="fixture determinista con cifras esperadas exactas")
    g.add_argument("--db", help="ruta a engagement.db")
    ap.add_argument("--eng", help="id del engagement a medir")
    ap.add_argument("--json", action="store_true", help="volcar el dict como JSON")
    args = ap.parse_args(argv)

    if args.self_test:
        return self_test()

    if not args.db or not args.eng:
        ap.error("--db y --eng son obligatorios (o --self-test)")
    if not os.path.isfile(args.db):
        print(f"[metrics] FAIL-CLOSED: DB no existe: {args.db}", file=sys.stderr)
        return 2

    m = compute(args.db, args.eng)
    if m is None:
        print(f"[metrics] FAIL-CLOSED: engagement {args.eng!r} no existe en {args.db}",
              file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(m, ensure_ascii=False, indent=2))
    else:
        print(render(m))
    return 0


if __name__ == "__main__":
    sys.exit(main())
