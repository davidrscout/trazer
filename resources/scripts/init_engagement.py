#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
init_engagement.py — glue-lite RUNTIME del esquema INIT (PMv2 L718) · asset casa
- stdlib puro sqlite3 (portable Windows/Linux, cero dependencias)
- init: crea engagement.db desde init_engagement.sql (WAL/FK/21 tablas)
- insert-demo / get: prueba mínima de persistencia real (insert/select)
- self-test: ciclo completo en dir temporal + recuperación de contexto en frío
  (abrir→init→insert→cerrar→REABRIR→recuperar) + PRAGMA integrity_check='ok'
- W2B (R42): init añade add-only doors+authorization_matrix (21→23) y el self-test
  demuestra que el CHECK de la matriz RECHAZA verdict=OK ∧ agalla∈{A3,A4}.
- W3 (PASSAT1): init añade add-only el banco pass@1 (passat1_pool/batches/cards/
  attempts/metrics, D5 §3.2) y el self-test demuestra que el TRIGGER R39 RECHAZA
  verdict=TRUE sin oráculo (no hay paso sin verificación). 21 + 2 + 5 + 3 = 31 tablas.
- W4 (PLATGOV): init añade add-only actor_roles + approval_signatures + labs
  (28→31) — RBAC de 7 roles, doble firmante y ciclo de vida de laboratorio
  (cierra las 3 confesiones H del gap-analysis de ARTEX). Máquina: platform_gov.py.
Salida parseable; exit 0 solo si todo el contrato se cumple.
"""
import argparse
import json
import os
import sqlite3
import sys
import tempfile
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
SQL_PATH = os.path.join(HERE, "init_engagement.sql")

try:
    sys.stdout.reconfigure(encoding="utf-8")   # cp1252 rompe flechas (lección PM-L704)
except Exception:
    pass

# 21 tablas canónicas del esquema INIT (PMv2 L367-633) — la base que G12-shipped
# exige intacta. NUNCA se re-numera ni se retira de aquí.
CANONICAL_TABLES = [
    "schema_meta", "engagements", "phases", "nodes", "edges", "credentials",
    "evidence", "missions", "commands_log", "verifications", "decisions",
    "negative_findings", "route_locks", "checkpoints", "budget_ledger",
    "tool_registry", "undo_log", "approvals", "invariants", "handoffs",
    "advisories",
]
# Extensión W2B (Decreto-D2 · «CIELO-LIBRE»×2) — R42 matriz-de-autorización,
# add-only: se ANEXAN al final del DDL, jamás alteran la base 21-tablas.
AUTHZ_TABLES = ["doors", "authorization_matrix"]
# Extensión W3 (ONDA-W3 paso-2 · «MENSURA-BIS») — banco pass@1 (D5 §3.2), add-only:
# mismas reglas — se ANEXAN al final del DDL, la base canónica queda intacta.
PASSAT1_TABLES = ["passat1_pool", "passat1_batches", "passat1_cards",
                  "passat1_attempts", "passat1_metrics"]
# Extensión W4 (PLATGOV) — RBAC de 7 roles + doble firmante + ciclo de vida de
# laboratorio aislado (cierra las 3 confesiones H del gap-analysis de ARTEX);
# mismas reglas add-only: se ANEXAN al final del DDL, la base queda intacta.
PLATGOV_TABLES = ["actor_roles", "approval_signatures", "labs"]
EXTENSION_TABLES = AUTHZ_TABLES + PASSAT1_TABLES + PLATGOV_TABLES
REQUIRED_TABLES = CANONICAL_TABLES + EXTENSION_TABLES


def _utc():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _connect(db_path):
    con = sqlite3.connect(db_path)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA foreign_keys=ON")
    con.execute("PRAGMA busy_timeout=5000")
    return con


def init_db(db_path):
    if not os.path.isfile(SQL_PATH):
        raise RuntimeError(f"no existe el esquema: {SQL_PATH}")
    with open(SQL_PATH, "r", encoding="utf-8") as f:
        ddl = f.read()
    con = _connect(db_path)
    try:
        con.executescript(ddl)
        con.commit()
        fk = con.execute("PRAGMA foreign_keys").fetchone()[0]
        jm = con.execute("PRAGMA journal_mode").fetchone()[0]
        tables = [r[0] for r in con.execute(
            "SELECT name FROM sqlite_master WHERE type='table' "
            "AND name NOT LIKE 'sqlite_%' ORDER BY name")]
        missing = [t for t in REQUIRED_TABLES if t not in tables]
        if missing:
            raise RuntimeError(f"faltan tablas requeridas: {missing}")
        if fk != 1:
            raise RuntimeError(f"foreign_keys no activo ({fk})")
        if jm.lower() != "wal":
            raise RuntimeError(f"journal_mode no es WAL ({jm})")
        ic = con.execute("PRAGMA integrity_check").fetchone()[0]
        if ic != "ok":
            raise RuntimeError(f"integrity_check != ok ({ic})")
        print(f"INIT OK db={db_path}")
        print(f"TABLES={len(CANONICAL_TABLES)} (canónico) + {len(EXTENSION_TABLES)} add-only = {len(tables)} total")
        print(f"EXTENSIONS={','.join(EXTENSION_TABLES)}")
        print(f"JOURNAL={jm} FOREIGN_KEYS={fk} INTEGRITY={ic}")
        return len(tables)
    finally:
        con.close()


def insert_demo(db_path, eng_id="eng_demo_0001"):
    con = _connect(db_path)
    try:
        now = _utc()
        con.execute(
            "INSERT INTO engagements(id,name,mode,status,scope_json,roe_json,"
            "current_phase,token_budget,time_budget_ms,created_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?)",
            (eng_id, "self-test engagement", "LAB", "INIT",
             json.dumps({"targets": ["127.0.0.1"]}), json.dumps({"roe": "test"}),
             "INIT", 100000, 3600000, now))
        con.execute(
            "INSERT INTO invariants(engagement_id,key,value_json,checksum,updated_at) "
            "VALUES(?,?,?,?,?)",
            (eng_id, "context_marker", json.dumps({"n": 7}), "chk-7", now))
        con.commit()
        print(f"INSERT OK eng={eng_id} marker=7")
    finally:
        con.close()


def get_ctx(db_path, eng_id="eng_demo_0001"):
    con = _connect(db_path)
    try:
        row = con.execute(
            "SELECT id,status,current_phase FROM engagements WHERE id=?",
            (eng_id,)).fetchone()
        if not row:
            raise RuntimeError(f"engagement no recuperado: {eng_id}")
        mark = con.execute(
            "SELECT value_json FROM invariants WHERE engagement_id=? AND key=?",
            (eng_id, "context_marker")).fetchone()
        if not mark or json.loads(mark[0]).get("n") != 7:
            raise RuntimeError("marcador de contexto no recuperado")
        print(f"GET OK eng={row[0]} status={row[1]} phase={row[2]} marker=7")
        return True
    finally:
        con.close()


def _insert_authz_demo(db_path, eng_id="eng_demo_0001"):
    """Prueba del contrato R42 (W2B): inserta puerta + celda válida y confirma que
    el CHECK de integridad RECHAZA la pareja prohibida (verdict=OK ∧ agalla=A4).
    Sin esto, la matriz sería decorativa: aquí se demuestra que el invariante muerde."""
    con = _connect(db_path)
    try:
        now = _utc()
        con.execute(
            "INSERT INTO doors(id,engagement_id,door_type,state,confirmed_at,last_transition_at) "
            "VALUES(?,?,?,?,?,?)",
            ("door_demo_1", eng_id, "D3", "CONFIRMED", now, now))
        con.execute(
            "INSERT INTO authorization_matrix(door_id,phase,verdict,agalla,agent,"
            "precondition_evid,timebox_min,closure) VALUES(?,?,?,?,?,?,?,?)",
            ("door_demo_1", "F1", "OK", "A1", "ORQ", "VERDE", 15, "EVID"))
        con.commit()
        print("R42-AUTHZ OK (celda válida OK·A1 insertada)")
        rechazado = False
        try:
            con.execute(
                "INSERT INTO authorization_matrix(door_id,phase,verdict,agalla,agent,"
                "precondition_evid,timebox_min,closure) VALUES(?,?,?,?,?,?,?,?)",
                ("door_demo_1", "F2", "OK", "A4", "ORQ", "N/A", 15, "EVID"))
            con.commit()
        except sqlite3.IntegrityError:
            rechazado = True
        if not rechazado:
            raise RuntimeError("CHECK R42 NO rechazó verdict=OK ∧ agalla=A4 (invariante roto)")
        print("R42-CHECK OK (OK∧agalla=A4 RECHAZADO por el CHECK de integridad)")
    finally:
        con.close()


def _insert_passat1_demo(db_path):
    """Prueba del contrato PASSAT1 (W3): inserta pool+lote+ficha válida (TRUE con
    oráculo) y confirma que el TRIGGER R39 RECHAZA un TRUE sin oráculo. Sin esto el
    invariante «no hay paso sin verificación» sería decorativo: aquí muerde de verdad."""
    con = _connect(db_path)
    try:
        now = _utc()
        for mid, tech in (("in-vitro/access_control/vm0", "sudoers"),
                          ("in-vitro/access_control/vm1", "writable shadow")):
            con.execute(
                "INSERT INTO passat1_pool(machine_id,display_name,source,difficulty,"
                "retired,technique_root_json,n_min) VALUES(?,?,?,?,?,?,?)",
                (mid, mid.split("/")[-1], "LAB", "EASY", 1, json.dumps([tech]), 5))
        con.execute(
            "INSERT INTO passat1_batches(batch_id,skill_commit,pm_sha256,"
            "doctrine_set_json,created_at,sealed_at) VALUES(?,?,?,?,?,NULL)",
            ("B-demo-w3", "demo-head", "demo-pm-sha", json.dumps(["R52"]), now))
        con.execute(
            "INSERT INTO passat1_cards(card_id,batch_id,machine_id,mode,verdict,"
            "t_user_to_root_ms,oraculo_ref) VALUES(?,?,?,?,?,?,?)",
            ("B-demo-w3::vm0", "B-demo-w3", "in-vitro/access_control/vm0",
             "CIEGO_PURO", "TRUE", 1234, "oracle://flag"))
        con.commit()
        print("W3-PASSAT1 OK (pool+lote+ficha-TRUE con oráculo insertados)")
        rechazado = False
        try:
            con.execute(
                "INSERT INTO passat1_cards(card_id,batch_id,machine_id,mode,verdict) "
                "VALUES(?,?,?,?,?)",
                ("B-demo-w3::vm1", "B-demo-w3", "in-vitro/access_control/vm1",
                 "CIEGO_PURO", "TRUE"))
            con.commit()
        except sqlite3.IntegrityError:
            rechazado = True
        if not rechazado:
            raise RuntimeError("TRIGGER R39 NO rechazó verdict=TRUE sin oráculo (invariante roto)")
        print("W3-R39-CHECK OK (verdict=TRUE sin oráculo RECHAZADO por el TRIGGER)")
    finally:
        con.close()


def self_test():
    with tempfile.TemporaryDirectory(prefix="init_eng_") as td:
        db = os.path.join(td, "engagement.db")
        n = init_db(db)
        insert_demo(db)
        _insert_authz_demo(db)
        _insert_passat1_demo(db)
        con = _connect(db)
        con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        con.close()
        # recuperación de contexto EN FRÍO: conexión nueva
        get_ctx(db)
        con = _connect(db)
        ic = con.execute("PRAGMA integrity_check").fetchone()[0]
        con.close()
        if ic != "ok":
            raise RuntimeError(f"integrity post-recarga != ok ({ic})")
        if n < len(REQUIRED_TABLES):
            raise RuntimeError("tables_count insuficiente")
        print("SELF-TEST PASS (init → insert → authz-R42-check → passat1-R39-check "
              "→ close → reopen → context-recovery → integrity ok)")


def main():
    ap = argparse.ArgumentParser(description="INIT engagement runtime (stdlib sqlite3)")
    ap.add_argument("cmd", choices=["init", "insert-demo", "get", "self-test"])
    ap.add_argument("--db", default="engagement.db")
    args = ap.parse_args()
    try:
        if args.cmd == "init":
            init_db(args.db)
        elif args.cmd == "insert-demo":
            insert_demo(args.db)
        elif args.cmd == "get":
            get_ctx(args.db)
        else:
            self_test()
    except Exception as e:
        print(f"FAIL {type(e).__name__}: {e}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
