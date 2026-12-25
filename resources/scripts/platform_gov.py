#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
platform_gov.py — Gobernanza de plataforma: RBAC de 7 roles, doble firmante y
ciclo de vida de laboratorio aislado (extensión W4, tablas add-only).

Cierra las 3 confesiones H del gap-analysis de ARTEX:
  - RBAC multi-rol (7 roles):  rejilla de permisos replicada de server/rbac.go
    (viewer/auditor=read · operator=+operate · security_operator=+security_write
    · security_admin=+security_approve · approver=read+approve · admin=all),
    persistida en `actor_roles` (global o por engagement; el ámbito gana).
  - Doble aprobador:  `approval_signatures` append-only. Regla de dos:
    action_class A3/A4 (alto riesgo R42) exige 2 firmantes DISTINTOS y el
    requester nunca firma su propia petición; al completarse la aprobación pasa
    a APPROVED con `approver` = firmantes en orden de firma.
  - Ciclo de vida de laboratorio aislado:  `labs` + runner por máquina.
    Plano PLANNED→RUNNING→EVIDENCING→TEARDOWN→TERMINATED; fuera del plano,
    fail-closed. Raíz por defecto ~/htb-lab/<machine> (aislamiento por máquina).

Contrato rc: 0 = ok/ALLOW · 1 = observación válida (DENY por permiso) ·
2 = fail-closed (rol/acción/laboratorio desconocidos, transición ilegal).
Migración lazy: las 3 tablas se crean con IF NOT EXISTS al abrir cualquier DB
antigua (28 tablas), sin tocar el DDL canónico.

Stdlib puro. Portable Windows/Linux.
"""
import argparse
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import uuid
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import init_engagement  # noqa: E402

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

# --------------------------------------------------------------------------
# RBAC — los 7 roles y la rejilla replican server/rbac.go de ARTEX.
# --------------------------------------------------------------------------
ROLES = ("viewer", "auditor", "operator", "security_operator",
         "security_admin", "approver", "admin")

PERM_READ = "read"
PERM_OPERATE = "operate"
PERM_WRITE = "security_write"
PERM_APPROVE = "security_approve"
PERM_ADMIN = "admin"

ROLE_PERMISSIONS = {
    "viewer":            {PERM_READ},
    "auditor":           {PERM_READ},
    "operator":          {PERM_READ, PERM_OPERATE},
    "security_operator": {PERM_READ, PERM_OPERATE, PERM_WRITE},
    "security_admin":    {PERM_READ, PERM_OPERATE, PERM_WRITE, PERM_APPROVE},
    "approver":          {PERM_READ, PERM_APPROVE},
    "admin":             {PERM_READ, PERM_OPERATE, PERM_WRITE, PERM_APPROVE, PERM_ADMIN},
}

# acción expuesta al operador → permiso que exige
ACTION_PERMISSION = {
    "read":    PERM_READ,
    "operate": PERM_OPERATE,
    "write":   PERM_WRITE,
    "approve": PERM_APPROVE,
    "admin":   PERM_ADMIN,
}

# Regla de dos: estas action_class (alto riesgo R42) exigen 2 firmantes.
DUAL_CLASSES = ("A3", "A4")

# Plano de laboratorio (transiciones legales).
LAB_FLOW = {
    "RUNNING":     {"EVIDENCING", "TEARDOWN"},
    "EVIDENCING":  {"EVIDENCING", "TEARDOWN"},
    "TEARDOWN":    {"TERMINATED"},
    "TERMINATED":  set(),
    "FAILED":      set(),
    "PLANNED":     {"RUNNING"},
}

LAB_STATES = ("PLANNED", "RUNNING", "EVIDENCING", "TEARDOWN", "TERMINATED", "FAILED")

DDL_W4 = """
CREATE TABLE IF NOT EXISTS actor_roles (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  actor TEXT NOT NULL,
  role TEXT NOT NULL CHECK(role IN ('viewer','auditor','operator','security_operator','security_admin','approver','admin')),
  engagement_id TEXT REFERENCES engagements(id),
  granted_by TEXT NOT NULL,
  granted_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_actor_roles_scope ON actor_roles(actor, COALESCE(engagement_id, ''));
CREATE TABLE IF NOT EXISTS approval_signatures (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  approval_id TEXT NOT NULL REFERENCES approvals(id),
  signer TEXT NOT NULL,
  seq INTEGER NOT NULL,
  signed_at TEXT NOT NULL,
  UNIQUE(approval_id, seq),
  UNIQUE(approval_id, signer)
);
CREATE TABLE IF NOT EXISTS labs (
  lab_id TEXT PRIMARY KEY,
  machine TEXT NOT NULL,
  root_dir TEXT NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('PLANNED','RUNNING','EVIDENCING','TEARDOWN','TERMINATED','FAILED')),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  torn_at TEXT,
  evidence_sha256 TEXT
);
"""


def _utc():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def connect(db_path):
    """Abre la DB y aplica la migración lazy W4 (IF NOT EXISTS)."""
    con = sqlite3.connect(db_path)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA foreign_keys=ON")
    con.execute("PRAGMA busy_timeout=5000")
    con.executescript(DDL_W4)
    con.commit()
    return con


def _ensure_engagement(con, eng_id):
    row = con.execute("SELECT id FROM engagements WHERE id=?", (eng_id,)).fetchone()
    if row:
        return
    now = _utc()
    con.execute(
        "INSERT INTO engagements(id,name,mode,status,scope_json,roe_json,"
        "current_phase,token_budget,time_budget_ms,created_at) "
        "VALUES(?,?,?,?,?,?,?,?,?,?)",
        (eng_id, "default engagement", "LAB", "INIT",
         json.dumps({"targets": ["127.0.0.1"]}), json.dumps({"roe": "default"}),
         "INIT", 100000, 3600000, now))
    con.commit()


def _out(obj):
    print(json.dumps(obj, ensure_ascii=False))


# --------------------------------------------------------------------------
# RBAC
# --------------------------------------------------------------------------
def grant_role(con, actor, role, engagement=None, granted_by="operator"):
    if role not in ROLES:
        _out({"error": f"rol desconocido: {role}", "known": list(ROLES)})
        return 2
    if engagement:
        _ensure_engagement(con, engagement)
    now = _utc()
    if engagement:
        existing = con.execute(
            "SELECT role FROM actor_roles WHERE actor=? AND engagement_id=?",
            (actor, engagement)).fetchone()
    else:
        existing = con.execute(
            "SELECT role FROM actor_roles WHERE actor=? AND engagement_id IS NULL",
            (actor,)).fetchone()
    if existing and existing[0] == role:
        _out({"actor": actor, "role": role, "engagement": engagement,
              "result": "ya-existencia"})
        return 0
    if existing:
        if engagement:
            con.execute("UPDATE actor_roles SET role=?, granted_by=?, granted_at=? "
                        "WHERE actor=? AND engagement_id=?",
                        (role, granted_by, now, actor, engagement))
        else:
            con.execute("UPDATE actor_roles SET role=?, granted_by=?, granted_at=? "
                        "WHERE actor=? AND engagement_id IS NULL",
                        (role, granted_by, now, actor))
        con.commit()
        _out({"actor": actor, "role": role, "engagement": engagement,
              "result": "remplazado", "antes": existing[0]})
        return 0
    con.execute(
        "INSERT INTO actor_roles(actor,role,engagement_id,granted_by,granted_at) "
        "VALUES(?,?,?,?,?)", (actor, role, engagement, granted_by, now))
    con.commit()
    _out({"actor": actor, "role": role, "engagement": engagement,
          "result": "otorgado"})
    return 0


def resolve_role(con, actor, engagement=None):
    """Rol efectivo: el ámbito engagement gana sobre el global; nada → None."""
    if engagement:
        row = con.execute(
            "SELECT role FROM actor_roles WHERE actor=? AND engagement_id=?",
            (actor, engagement)).fetchone()
        if row:
            return row[0], "engagement"
    row = con.execute(
        "SELECT role FROM actor_roles WHERE actor=? AND engagement_id IS NULL",
        (actor,)).fetchone()
    if row:
        return row[0], "global"
    return None, None


def role_of(con, actor, engagement=None):
    role, scope = resolve_role(con, actor, engagement)
    _out({"actor": actor, "engagement": engagement,
          "role": role if role else "NONE", "scope": scope or "-"})
    return 0 if role else 1


def check(con, actor, action, engagement=None):
    if action not in ACTION_PERMISSION:
        _out({"actor": actor, "action": action, "verdict": "DENY",
              "reason": "accion-desconocida", "known": sorted(ACTION_PERMISSION)})
        return 2
    role, scope = resolve_role(con, actor, engagement)
    if role is None:
        _out({"actor": actor, "action": action, "verdict": "DENY",
              "reason": "sin-rol (fail-closed)"})
        return 2
    need = ACTION_PERMISSION[action]
    if need in ROLE_PERMISSIONS[role]:
        _out({"actor": actor, "role": role, "scope": scope, "action": action,
              "verdict": "ALLOW"})
        return 0
    _out({"actor": actor, "role": role, "scope": scope, "action": action,
          "verdict": "DENY", "reason": f"rol no tiene {need}",
          "permisos-del-rol": sorted(ROLE_PERMISSIONS[role])})
    return 1


# --------------------------------------------------------------------------
# Doble firmante
# --------------------------------------------------------------------------
def request_approval(con, action_class, requester, engagement="default",
                     severity=1, roe_rule="R20"):
    if action_class not in ("A0", "A1", "A2", "A3", "A4"):
        _out({"error": f"action_class desconocida: {action_class}",
              "known": ["A0", "A1", "A2", "A3", "A4"]})
        return 2
    _ensure_engagement(con, engagement)
    appr_id = "appr_" + uuid.uuid4().hex[:12]
    con.execute(
        "INSERT INTO approvals(id,engagement_id,action_class,severity,roe_rule,"
        "requester,approver,reason,status,created_at) "
        "VALUES(?,?,?,?,?,?,?,?,?,?)",
        (appr_id, engagement, action_class, severity, roe_rule, requester,
         None, "petición de aprobación", "PENDING", _utc()))
    con.commit()
    dual = action_class in DUAL_CLASSES
    _out({"approval_id": appr_id, "action_class": action_class,
          "requester": requester, "firmantes-requeridos": 2 if dual else 1,
          "status": "PENDING"})
    return 0


def sign_approval(con, appr_id, signer):
    row = con.execute(
        "SELECT action_class, requester, status, approver FROM approvals "
        "WHERE id=?", (appr_id,)).fetchone()
    if not row:
        _out({"error": f"aprobación desconocida: {appr_id}"})
        return 2
    action_class, requester, status, _ = row
    if status != "PENDING":
        _out({"approval_id": appr_id, "error": f"ya decidida ({status})",
              "result": "fail-closed"})
        return 2
    if signer == requester:
        _out({"approval_id": appr_id, "error": "el requester no firma su propia petición",
              "requester": requester, "signer": signer})
        return 2
    dup = con.execute(
        "SELECT id FROM approval_signatures WHERE approval_id=? AND signer=?",
        (appr_id, signer)).fetchone()
    if dup:
        _out({"approval_id": appr_id, "error": "firmante duplicado", "signer": signer})
        return 2
    seq = (con.execute(
        "SELECT COALESCE(MAX(seq),0)+1 FROM approval_signatures WHERE approval_id=?",
        (appr_id,)).fetchone()[0])
    con.execute(
        "INSERT INTO approval_signatures(approval_id,signer,seq,signed_at) "
        "VALUES(?,?,?,?)", (appr_id, signer, seq, _utc()))
    needed = 2 if action_class in DUAL_CLASSES else 1
    have = seq
    if have >= needed:
        signers = [r[0] for r in con.execute(
            "SELECT signer FROM approval_signatures WHERE approval_id=? "
            "ORDER BY seq", (appr_id,))]
        con.execute("UPDATE approvals SET status='APPROVED', approver=? WHERE id=?",
                    (",".join(signers), appr_id))
        con.commit()
        _out({"approval_id": appr_id, "signer": signer, "seq": seq,
              "firmantes": f"{have}/{needed}", "status": "APPROVED",
              "approver": ",".join(signers)})
        return 0
    con.commit()
    _out({"approval_id": appr_id, "signer": signer, "seq": seq,
          "firmantes": f"{have}/{needed}", "status": "PENDING"})
    return 0


# --------------------------------------------------------------------------
# Ciclo de vida de laboratorio
# --------------------------------------------------------------------------
def _default_lab_root():
    return os.path.join(os.path.expanduser("~"), "htb-lab")


def lab_start(con, machine, root=None, lab_id=None):
    root = root or _default_lab_root()
    lab_root = os.path.join(root, machine)
    os.makedirs(lab_root, exist_ok=True)
    if lab_id is None:
        lab_id = f"lab_{machine}"
        n = 2
        while con.execute("SELECT 1 FROM labs WHERE lab_id=?", (lab_id,)).fetchone():
            lab_id = f"lab_{machine}_{n}"
            n += 1
    if con.execute("SELECT 1 FROM labs WHERE lab_id=?", (lab_id,)).fetchone():
        _out({"error": f"lab_id ya existe: {lab_id}"})
        return 2
    now = _utc()
    con.execute(
        "INSERT INTO labs(lab_id,machine,root_dir,state,created_at,updated_at) "
        "VALUES(?,?,?,?,?,?)", (lab_id, machine, lab_root, "RUNNING", now, now))
    con.commit()
    _out({"lab_id": lab_id, "machine": machine, "root_dir": lab_root,
          "state": "RUNNING", "transicion": "PLANNED→RUNNING"})
    return 0


def _lab_row(con, lab_id):
    return con.execute(
        "SELECT lab_id,machine,root_dir,state,evidence_sha256 FROM labs "
        "WHERE lab_id=?", (lab_id,)).fetchone()


def lab_transition(con, lab_id, target):
    row = _lab_row(con, lab_id)
    if not row:
        _out({"error": f"laboratorio desconocido: {lab_id}"})
        return None, 2
    state = row[3]
    if target not in LAB_FLOW[state]:
        _out({"lab_id": lab_id, "error": f"transición ilegal {state}→{target}",
              "legales": sorted(LAB_FLOW[state]) or "-"})
        return row, 2
    return row, 0


def lab_evidence(con, lab_id, sha256):
    row, rc = lab_transition(con, lab_id, "EVIDENCING")
    if rc != 0:
        return rc
    prev = json.loads(row[4]) if row[4] else []
    if sha256 not in prev:
        prev.append(sha256)
    con.execute("UPDATE labs SET state='EVIDENCING', evidence_sha256=?, "
                "updated_at=? WHERE lab_id=?",
                (json.dumps(prev), _utc(), lab_id))
    con.commit()
    _out({"lab_id": lab_id, "state": "EVIDENCING",
          "transicion": f"{row[3]}→EVIDENCING", "evidencias": prev})
    return 0


def lab_teardown(con, lab_id, purge=False):
    row, rc = lab_transition(con, lab_id, "TEARDOWN")
    if rc != 0:
        return rc
    now = _utc()
    con.execute("UPDATE labs SET state='TEARDOWN', updated_at=? WHERE lab_id=?",
                (now, lab_id))
    con.commit()
    removed = None
    if purge and os.path.isdir(row[2]):
        shutil.rmtree(row[2], ignore_errors=True)
        removed = row[2]
    con.execute("UPDATE labs SET state='TERMINATED', torn_at=?, updated_at=? "
                "WHERE lab_id=?", (_utc(), _utc(), lab_id))
    con.commit()
    _out({"lab_id": lab_id, "state": "TERMINATED",
          "transicion": f"{row[3]}→TEARDOWN→TERMINATED",
          "root_purgado": removed or "-"})
    return 0


def lab_status(con, lab_id):
    row = _lab_row(con, lab_id)
    if not row:
        _out({"error": f"laboratorio desconocido: {lab_id}"})
        return 2
    _out({"lab_id": row[0], "machine": row[1], "root_dir": row[2],
          "state": row[3],
          "evidencias": json.loads(row[4]) if row[4] else []})
    return 0


# --------------------------------------------------------------------------
# Self-test
# --------------------------------------------------------------------------
def self_test():
    assertions = 0

    def ok(cond, label):
        nonlocal assertions
        if not cond:
            raise AssertionError(f"self-test: {label}")
        assertions += 1

    import contextlib as _c
    import io as _io

    with tempfile.TemporaryDirectory(prefix="platgov_", ignore_cleanup_errors=True) as td:
        db = os.path.join(td, "engagement.db")
        with _c.redirect_stdout(_io.StringIO()):
            init_engagement.init_db(db)
        con = connect(db)
        try:
            with _c.redirect_stdout(_io.StringIO()):
                # --- RBAC: rejilla de 7 roles (replica de server/rbac.go) ---
                ok(grant_role(con, "alice", "operator") == 0, "grant alice operator")
                ok(role_of(con, "alice") == 0, "role-of alice")
                row = con.execute("SELECT role FROM actor_roles WHERE actor='alice'").fetchone()
                ok(row[0] == "operator", "alice persiste como operator")
                ok(check(con, "alice", "read") == 0, "operator puede read")
                ok(check(con, "alice", "operate") == 0, "operator puede operate")
                ok(check(con, "alice", "approve") == 1, "operator NO puede approve")
                ok(check(con, "alice", "write") == 1, "operator NO puede write")

                grant_role(con, "bob", "approver")
                ok(check(con, "bob", "approve") == 0, "approver puede approve")
                ok(check(con, "bob", "operate") == 1, "approver NO puede operate (mínimo privilegio)")
                ok(check(con, "bob", "read") == 0, "approver puede read")

                grant_role(con, "carol", "security_admin")
                ok(check(con, "carol", "write") == 0, "security_admin puede write")
                ok(check(con, "carol", "approve") == 0, "security_admin puede approve")
                ok(check(con, "carol", "admin") == 1, "security_admin NO puede admin")

                grant_role(con, "dan", "admin")
                ok(check(con, "dan", "admin") == 0, "admin puede todo")
                ok(check(con, "dan", "write") == 0, "admin puede write")

                grant_role(con, "erin", "viewer")
                ok(check(con, "erin", "read") == 0, "viewer puede read")
                ok(check(con, "erin", "operate") == 1, "viewer NO puede operate")
                ok(check(con, "frank", "read") == 2, "actor SIN rol = fail-closed rc 2")
                ok(check(con, "alice", "zzz") == 2, "acción desconocida = fail-closed rc 2")

                # idempotencia y reemplazo
                ok(grant_role(con, "alice", "operator") == 0, "grant repetido = ya-existencia")
                grant_role(con, "alice", "auditor")
                ok(check(con, "alice", "operate") == 1, "reemplazo a auditor quita operate")
                grant_role(con, "alice", "operator")

                # ámbito por engagement gana sobre global
                grant_role(con, "gina", "operator")
                grant_role(con, "gina", "viewer", engagement="eng_selftest")
                ok(role_of(con, "gina") == 0, "rol global de gina")
                r = con.execute("SELECT role FROM actor_roles WHERE actor='gina' "
                                "AND engagement_id='eng_selftest'").fetchone()
                ok(r[0] == "viewer", "ámbito engagement existe")
                ok(check(con, "gina", "operate", engagement="eng_selftest") == 1,
                   "en eng_selftest gina es viewer (ámbito gana)")
                ok(check(con, "gina", "operate") == 0, "fuera de eng_selftest gina es operator")

                # --- Doble firmante: regla de dos (A3/A4) ------------------
                buf = _io.StringIO()
                with _c.redirect_stdout(buf):
                    rc = request_approval(con, "A3", requester="operator_a")
                appr = json.loads(buf.getvalue())
                ok(rc == 0 and appr["firmantes-requeridos"] == 2, "A3 exige 2 firmantes")
                ok(sign_approval(con, appr["approval_id"], "operator_a") == 2,
                   "requester no firma su propia petición")
                ok(sign_approval(con, appr["approval_id"], "alice") == 0, "firma 1 alice")
                st = con.execute("SELECT status FROM approvals WHERE id=?",
                                 (appr["approval_id"],)).fetchone()[0]
                ok(st == "PENDING", "con 1/2 sigue PENDING")
                ok(sign_approval(con, appr["approval_id"], "alice") == 2, "firmante duplicado")
                ok(sign_approval(con, appr["approval_id"], "bob") == 0, "firma 2 bob")
                st, approver = con.execute(
                    "SELECT status, approver FROM approvals WHERE id=?",
                    (appr["approval_id"],)).fetchone()
                ok(st == "APPROVED" and approver == "alice,bob",
                   f"2/2 → APPROVED con approver=alice,bob (obtenido {st}/{approver})")
                ok(sign_approval(con, appr["approval_id"], "carol") == 2,
                   "sobre-firma tras APPROVED = fail-closed")

                # clase simple: 1 firmante basta
                buf2 = _io.StringIO()
                with _c.redirect_stdout(buf2):
                    request_approval(con, "A1", requester="operator_a")
                appr2 = json.loads(buf2.getvalue())
                ok(appr2["firmantes-requeridos"] == 1, "A1 exige 1 firmante")
                ok(sign_approval(con, appr2["approval_id"], "erin") == 0, "firma única erin")
                st2 = con.execute("SELECT status FROM approvals WHERE id=?",
                                  (appr2["approval_id"],)).fetchone()[0]
                ok(st2 == "APPROVED", "A1 con 1 firma → APPROVED")

                # --- Laboratorio: plano de estados -------------------------
                lab_root = os.path.join(td, "labs")
                ok(lab_start(con, "htb-01", root=lab_root) == 0, "lab-start htb-01")
                lab_id = "lab_htb-01"
                row = _lab_row(con, lab_id)
                ok(row[3] == "RUNNING", "lab arranca en RUNNING")
                ok(os.path.isdir(row[2]), "root del lab creada en disco")
                ok(lab_evidence(con, lab_id, "sha256:aaa") == 0, "evidencia → EVIDENCING")
                row = _lab_row(con, lab_id)
                ok(row[3] == "EVIDENCING" and "sha256:aaa" in row[4], "sha registrado")
                ok(lab_evidence(con, lab_id, "sha256:bbb") == 0, "segunda evidencia (permitida)")
                ok(lab_start(con, "htb-01", root=lab_root) == 0, "segundo lab auto-sufijado")
                ok(lab_teardown(con, lab_id) == 0, "teardown sin purga")
                row = _lab_row(con, lab_id)
                ok(row[3] == "TERMINATED", "lab TERMINATED")
                ok(os.path.isdir(row[2]), "sin --purge el root se conserva")
                ok(lab_teardown(con, lab_id) == 2, "teardown sobre TERMINATED = fail-closed")
                ok(lab_evidence(con, lab_id, "sha256:ccc") == 2, "evidencia sobre TERMINATED = fail-closed")
                ok(lab_status(con, "lab_inexistente") == 2, "lab desconocido = fail-closed")
                lab2 = "lab_htb-01_2"
                ok(lab_teardown(con, lab2, purge=True) == 0, "teardown con purga")
                ok(not os.path.isdir(_lab_row(con, lab2)[2]), "--purge borra el root")

                # --- Migración lazy: DB sin las 3 tablas W4 ----------------
                old = os.path.join(td, "old28.db")
                with _c.redirect_stdout(_io.StringIO()):
                    init_engagement.init_db(old)
                con_old = sqlite3.connect(old)
                con_old.executescript("DROP TABLE actor_roles; DROP TABLE approval_signatures; DROP TABLE labs;")
                con_old.commit()
                con_old.close()
                con2 = connect(old)   # la migración lazy recreate las 3 tablas
                ok(grant_role(con2, "zed", "admin") == 0, "grant sobre DB migrada lazy")
                ok(check(con2, "zed", "admin") == 0, "check sobre DB migrada lazy")
                con2.close()
        finally:
            con.close()

    print(f"SELF-TEST PASS ({assertions} aserciones — RBAC 7 roles + regla de dos "
          f"+ plano de laboratorio + migración lazy)")
    return 0


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------
def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Gobernanza de plataforma: RBAC de 7 roles, doble firmante "
                    "y ciclo de vida de laboratorio (W4).")
    ap.add_argument("--db", default="engagement.db")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("grant-role", help="otorga un rol a un actor")
    p.add_argument("--actor", required=True)
    p.add_argument("--role", required=True, choices=ROLES)
    p.add_argument("--engagement", default=None)
    p.add_argument("--by", default="operator")

    p = sub.add_parser("role-of", help="rol efectivo de un actor")
    p.add_argument("--actor", required=True)
    p.add_argument("--engagement", default=None)

    p = sub.add_parser("check", help="porta RBAC: actor × acción → ALLOW/DENY")
    p.add_argument("--actor", required=True)
    p.add_argument("--action", required=True, choices=sorted(ACTION_PERMISSION))
    p.add_argument("--engagement", default=None)

    p = sub.add_parser("request-approval", help="abre una aprobación (PENDING)")
    p.add_argument("--action-class", required=True,
                   choices=["A0", "A1", "A2", "A3", "A4"])
    p.add_argument("--requester", required=True)
    p.add_argument("--engagement", default="default")
    p.add_argument("--severity", type=int, default=1)
    p.add_argument("--roe-rule", default="R20")

    p = sub.add_parser("sign", help="firma una aprobación (append-only)")
    p.add_argument("--approval", required=True)
    p.add_argument("--signer", required=True)

    p = sub.add_parser("lab-start", help="levanta el laboratorio de una máquina")
    p.add_argument("--machine", required=True)
    p.add_argument("--root", default=None)
    p.add_argument("--lab", default=None)

    p = sub.add_parser("lab-evidence", help="registra evidencia SHA256 del lab")
    p.add_argument("--lab", required=True)
    p.add_argument("--sha256", required=True)

    p = sub.add_parser("lab-teardown", help="cierra el lab (TERMINATED)")
    p.add_argument("--lab", required=True)
    p.add_argument("--purge", action="store_true")

    p = sub.add_parser("lab-status", help="estado del lab")
    p.add_argument("--lab", required=True)

    sub.add_parser("self-test", help="banco completo en tempdir")

    args = ap.parse_args(argv)

    if args.cmd == "self-test":
        return self_test()

    con = connect(args.db)
    try:
        if args.cmd == "grant-role":
            return grant_role(con, args.actor, args.role, args.engagement, args.by)
        if args.cmd == "role-of":
            return role_of(con, args.actor, args.engagement)
        if args.cmd == "check":
            return check(con, args.actor, args.action, args.engagement)
        if args.cmd == "request-approval":
            return request_approval(con, args.action_class, args.requester,
                                    args.engagement, args.severity, args.roe_rule)
        if args.cmd == "sign":
            return sign_approval(con, args.approval, args.signer)
        if args.cmd == "lab-start":
            return lab_start(con, args.machine, args.root, args.lab)
        if args.cmd == "lab-evidence":
            return lab_evidence(con, args.lab, args.sha256)
        if args.cmd == "lab-teardown":
            return lab_teardown(con, args.lab, args.purge)
        if args.cmd == "lab-status":
            return lab_status(con, args.lab)
        return 2
    finally:
        con.close()


if __name__ == "__main__":
    sys.exit(main())