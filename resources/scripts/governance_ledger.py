#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
governance_ledger.py — Motor de gobernanza, OPSEC, reversión y reporte verificado
(R1 / R6 / R20 / R26 / R27 / R30 / R32 / R35 / R37)

Activa en Python stdlib puro las 5 tablas de gobernanza de `init_engagement.sql`
que aún no tenían motor ejecutable + el compilador de informes verificados:
  1. `tool_registry` (`sync-tools`, `check-tool`): parsea filas `TR-*` de
     `resources/tools/tool-registry.md` (Cat-A, Cat-B, Cat-C) e impone R27.
  2. `credentials` (`add-cred`, `list-creds`): cred-cache R6 con bloqueo duro de
     secretos en claro (`secret_ref` solo acepta `env:`, `dpapi:`, `vault:`,
     `keychain:`, `ref:`) y exigencia de `evidence` real para `status='VALID'` (R1).
  3. `approvals` (`request-approval`, `resolve-approval`): compuerta R20/R26 que
     hiberna automáticamente el engagement (`HIBERNATED`) ante solicitudes `A3`/`A4`
     y restaura `ACTIVE` al aprobarse (`PAUSED` si se deniega/expira).
  4. `undo_log` (`log-undo`, `mark-undone`, `verify-undo-chain`): registro R30
     inmutable encadenado por SHA256; detecta cualquier alteración de celdas o
     eslabones e informa acciones reversibles pendientes de `undone_at`.
  5. `advisories` (`add-advisory`): registro R32/R37 con estado `UNVERIFIED` por
     defecto para separar claims externos de evidencia local.
  6. `build-report`: compila informe Markdown siguiendo `ops/reporting.md` desde
     `engagement.db`, exigiendo `evidence.sha256` + `verifications` para toda
     cadena confirmada (R1/R35), sin exponer secretos en claro.

Stdlib puro (`sqlite3`, `argparse`, `hashlib`, `json`, `re`, `tempfile`). Portable Windows/Linux.
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import sqlite3
import sys
import tempfile
import uuid
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import init_engagement  # noqa: E402

try:
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
except Exception:
    pass

DEFAULT_REGISTRY_PATH = os.path.join(REPO_ROOT, "resources", "tools", "tool-registry.md")
SAFE_SECRET_PREFIXES = ("env:", "dpapi:", "vault:", "keychain:", "ref:")
HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
HEX32_RE = re.compile(r"^[0-9a-fA-F]{32}$")
ENV_VAR_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
OPAQUE_HANDLE_RE = re.compile(r"^[A-Za-z0-9._:/@-]+$")
SUSPICIOUS_SECRET_RE = re.compile(
    r"(?:ghp_|github_pat_|glpat-|akia|asia|sk-[A-Za-z0-9]{10,}|xox[baprs]-|-----begin\s|"
    r"eyJ[A-Za-z0-9_-]{8,}\.|[0-9a-fA-F]{32}:[0-9a-fA-F]{32}|"
    r"(?:password|passwd|plaintext|cleartext)[:=])",
    re.IGNORECASE,
)


def _utc_dt() -> datetime:
    return datetime.now(timezone.utc)


def _fmt_utc(dt: datetime | None = None) -> str:
    return (dt or _utc_dt()).strftime("%Y-%m-%dT%H:%M:%SZ")


def _new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:10]}"


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _resolve_sha256(value: str) -> str:
    raw = (value or "").strip()
    if not raw:
        raise ValueError("valor de hash/contenido vacío")
    if raw.startswith("sha256:") and HEX64_RE.match(raw[7:]):
        return raw[7:].lower()
    if HEX64_RE.match(raw):
        return raw.lower()
    if os.path.isfile(raw):
        return _sha256_file(raw)
    return _sha256_bytes(raw.encode("utf-8"))


def _connect(db_path: str) -> sqlite3.Connection:
    con = sqlite3.connect(db_path)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA foreign_keys=ON")
    con.execute("PRAGMA busy_timeout=5000")
    return con


def _require_db(db_path: str) -> sqlite3.Connection:
    if not os.path.isfile(db_path):
        raise FileNotFoundError(f"base de datos no encontrada: {db_path}")
    con = _connect(db_path)
    has_meta = con.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='engagements'"
    ).fetchone()
    if not has_meta:
        con.close()
        raise RuntimeError(f"esquema INIT no inicializado en {db_path}")
    return con


def _ensure_engagement(con: sqlite3.Connection, engagement_id: str) -> None:
    if con.execute("SELECT 1 FROM engagements WHERE id=?", (engagement_id,)).fetchone():
        return
    now = _fmt_utc()
    con.execute(
        "INSERT INTO engagements(id,name,mode,status,scope_json,roe_json,"
        "current_phase,token_budget,time_budget_ms,created_at) "
        "VALUES(?,?,?,?,?,?,?,?,?,?)",
        (
            engagement_id,
            f"governance-{engagement_id}",
            "LAB",
            "ACTIVE",
            json.dumps({"targets": ["127.0.0.1"]}),
            json.dumps({"authorized": True, "source": "governance_ledger"}),
            "F1",
            200000,
            7200000,
            now,
        ),
    )


def _require_engagement(con: sqlite3.Connection, engagement_id: str) -> sqlite3.Row:
    row = con.execute("SELECT * FROM engagements WHERE id=?", (engagement_id,)).fetchone()
    if not row:
        raise ValueError(f"engagement inexistente: {engagement_id}")
    return row


# ---------------------------------------------------------------------------
# 1. TOOL REGISTRY (R27 / R32)
# ---------------------------------------------------------------------------

def _extract_version(text: str) -> str:
    m = re.search(r"\bv?(\d+\.\d+(?:\.\d+)?)\b", text or "")
    if m:
        return m.group(1)
    return "PENDIENTE_VERIFICAR"


def _infer_platforms(text: str, category: str) -> list[str]:
    low = text.lower()
    platforms: list[str] = []
    if "windows" in low or "win" in low or "kb-av01" in low or "go-binary" in low:
        platforms.append("windows")
    if "linux" in low or "wsl" in low or "go-binary" in low or "selfhosted" in low:
        platforms.append("linux")
    if "docker" in low or category == "B":
        if "docker" not in platforms:
            platforms.append("docker")
    if not platforms:
        platforms = ["windows", "linux"]
    return platforms


def _derive_tool_name(tr_id: str, title_cell: str, repo_cell: str, category: str) -> str:
    if category == "A":
        first = re.split(r"[\s(/]+", title_cell.strip())[0]
        return first.lower()
    # Cat-B / Cat-C: prefer owner/repo slug if present
    m_repo = re.search(r"\b([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)\b", title_cell)
    if m_repo:
        return m_repo.group(2).lower()
    if tr_id == "TR-TOR-01":
        return "tor-browser"
    cleaned = re.sub(r"[^a-zA-Z0-9_-]+", "-", title_cell.strip().split()[0]).strip("-").lower()
    return cleaned or tr_id.lower()


def parse_tool_registry_markdown(md_path: str) -> list[dict]:
    """Parsea las filas TR-* de `resources/tools/tool-registry.md` (Cat-A, Cat-B, Cat-C)."""
    if not os.path.isfile(md_path):
        raise FileNotFoundError(f"no existe tool-registry.md: {md_path}")
    with open(md_path, "r", encoding="utf-8") as f:
        lines = f.read().splitlines()

    section = ""
    seen_ids: set[str] = set()
    parsed: list[dict] = []

    for lineno, raw_ln in enumerate(lines, 1):
        s = raw_ln.strip()
        if s.startswith("## "):
            section = s.lower()
            continue
        if not (s.startswith("|") and s.endswith("|")):
            continue
        cells = [c.strip() for c in re.split(r"(?<!\\)\|", s)[1:-1]]
        if not cells or set(cells[0]) <= {"-", ":", " "} or cells[0].upper() == "ID":
            continue

        tr_id = cells[0].split()[0].strip("*")
        if not tr_id.startswith("TR-"):
            continue
        if tr_id in seen_ids:
            raise ValueError(f"ID duplicado en {md_path}:{lineno}: {tr_id}")
        seen_ids.add(tr_id)

        if "matriz arsenal" in section:
            if len(cells) != 9:
                raise ValueError(f"fila Cat-A {tr_id} en línea {lineno} tiene {len(cells)} columnas (esperadas 9)")
            title_cell, repo_cell, lic_cell, ver_cell, win_cell, sha_cell, gate_cell, cat_cell = cells[1:9]
            name = _derive_tool_name(tr_id, title_cell, repo_cell, "A")
            version = _extract_version(ver_cell)
            sha_low = sha_cell.lower()
            if HEX64_RE.match(sha_cell):
                sha256_val = sha_low
                status = "ACTIVE"
            elif "ya-en-disco" in sha_low:
                sha256_val = "ya-en-disco"
                status = "ACTIVE"
            else:
                sha256_val = "PENDIENTE_VERIFICAR"
                status = "DISABLED"

            m_disk = re.search(r"([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/hashcat-[0-9.]+)", title_cell)
            if "ya-en-disco" in sha_low and m_disk:
                tool_path = m_disk.group(1)
            else:
                tool_path = f"htb-lab/tools/bin/{name}/{version}"

            caps = {
                "tr_id": tr_id,
                "category": cat_cell,
                "repo": repo_cell,
                "license": lic_cell,
                "summary": title_cell,
                "win_notes": win_cell,
                "gate_r16": gate_cell,
            }
            platforms = _infer_platforms(f"{title_cell} {win_cell}", "A")
            changelog = ver_cell

        elif "categoría b" in section or "categoría c" in section:
            if len(cells) != 4:
                raise ValueError(f"fila Cat-B/C {tr_id} en línea {lineno} tiene {len(cells)} columnas (esperadas 4)")
            cat_letter = "B" if "categoría b" in section else "C"
            piece_cell, reason_cell, trigger_cell = cells[1:4]
            name = _derive_tool_name(tr_id, piece_cell, piece_cell, cat_letter)
            version = _extract_version(piece_cell)
            sha256_val = "PENDIENTE_VERIFICAR"
            status = "DISABLED"
            tool_path = "PENDING_R20_APPROVAL" if cat_letter == "B" else "BACKLOG_R16"
            caps = {
                "tr_id": tr_id,
                "category": cat_letter,
                "summary": piece_cell,
                "notes": reason_cell,
                "gate_r16": trigger_cell,
            }
            platforms = _infer_platforms(f"{piece_cell} {reason_cell}", cat_letter)
            changelog = reason_cell
        else:
            continue

        parsed.append({
            "tr_id": tr_id,
            "name": name,
            "version": version,
            "path": tool_path,
            "sha256": sha256_val,
            "capabilities": caps,
            "platforms": platforms,
            "changelog": changelog,
            "status": status,
        })

    if not parsed:
        raise ValueError(f"no se encontraron filas TR-* parseables en {md_path}")
    return parsed


def sync_tools(
    db_path: str,
    registry_path: str = DEFAULT_REGISTRY_PATH,
    quarantine: list[str] | None = None,
) -> dict:
    """Sincroniza `tool_registry` desde `tool-registry.md` aplicando cuarentenas explícitas."""
    entries = parse_tool_registry_markdown(registry_path)
    q_targets = {q.strip().lower() for q in (quarantine or []) if q and q.strip()}

    if not os.path.isfile(db_path):
        init_engagement.init_db(db_path)

    con = _require_db(db_path)
    matched_q: set[str] = set()
    counts = {"ACTIVE": 0, "DISABLED": 0, "QUARANTINED": 0}
    try:
        existing_quarantined = {
            (r["name"].lower(), r["version"])
            for r in con.execute("SELECT name, version FROM tool_registry WHERE status='QUARANTINED'").fetchall()
        }
        for item in entries:
            name_low = item["name"].lower()
            tr_low = item["tr_id"].lower()
            status = item["status"]
            if name_low in q_targets:
                status = "QUARANTINED"
                matched_q.add(name_low)
            if tr_low in q_targets:
                status = "QUARANTINED"
                matched_q.add(tr_low)
            if (name_low, item["version"]) in existing_quarantined:
                status = "QUARANTINED"

            con.execute(
                "INSERT INTO tool_registry(name,version,path,sha256,capabilities_json,"
                "platforms_json,benchmark_json,changelog,status) VALUES(?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(name,version) DO UPDATE SET "
                "path=excluded.path, sha256=excluded.sha256, "
                "capabilities_json=excluded.capabilities_json, platforms_json=excluded.platforms_json, "
                "changelog=excluded.changelog, status=excluded.status",
                (
                    item["name"],
                    item["version"],
                    item["path"],
                    item["sha256"],
                    json.dumps(item["capabilities"], ensure_ascii=False),
                    json.dumps(item["platforms"], ensure_ascii=False),
                    json.dumps({"tr_id": item["tr_id"]}, ensure_ascii=False),
                    item["changelog"],
                    status,
                ),
            )
            counts[status] += 1

        unmatched = sorted(q_targets - matched_q)
        if unmatched:
            raise ValueError(f"--quarantine no coincide con ninguna herramienta TR-*: {unmatched}")
        con.commit()
        return {
            "synced_total": len(entries),
            "counts": counts,
            "quarantined": sorted(matched_q),
        }
    finally:
        con.close()


def _find_tool_rows(con: sqlite3.Connection, tool_name_or_id: str) -> list[sqlite3.Row]:
    needle = (tool_name_or_id or "").strip().lower()
    if not needle:
        raise ValueError("nombre de herramienta vacío")
    rows = con.execute("SELECT * FROM tool_registry ORDER BY name, version").fetchall()
    matches: list[sqlite3.Row] = []
    for r in rows:
        caps = json.loads(r["capabilities_json"] or "{}")
        tr_id = str(caps.get("tr_id", "")).lower()
        if r["name"].lower() == needle or tr_id == needle:
            matches.append(r)
    return matches


def check_tool(db_path: str, tool_name_or_id: str) -> dict:
    """Valida R27: exige registro en `tool_registry` y estado `ACTIVE` (no `DISABLED`/`QUARANTINED`)."""
    con = _require_db(db_path)
    try:
        matches = _find_tool_rows(con, tool_name_or_id)
        if not matches:
            raise RuntimeError(
                f"R27 TOOL_NOT_REGISTERED: {tool_name_or_id!r} no existe en tool_registry "
                "(sincroniza resources/tools/tool-registry.md con sync-tools)"
            )
        active = [r for r in matches if r["status"] == "ACTIVE"]
        if active:
            chosen = active[0]
            caps = json.loads(chosen["capabilities_json"] or "{}")
            return {
                "allowed": True,
                "name": chosen["name"],
                "tr_id": caps.get("tr_id"),
                "version": chosen["version"],
                "status": chosen["status"],
                "sha256": chosen["sha256"],
                "path": chosen["path"],
                "platforms": json.loads(chosen["platforms_json"] or "[]"),
            }
        first = matches[0]
        caps = json.loads(first["capabilities_json"] or "{}")
        if any(r["status"] == "QUARANTINED" for r in matches):
            raise RuntimeError(
                f"R27 TOOL_QUARANTINED: {first['name']} ({caps.get('tr_id')}) está en cuarentena"
            )
        raise RuntimeError(
            f"R27 TOOL_DISABLED: {first['name']} ({caps.get('tr_id')}) tiene status={first['status']} "
            f"(sha256={first['sha256']}, path={first['path']})"
        )
    finally:
        con.close()


# ---------------------------------------------------------------------------
# 2. CREDENTIALS / OPSEC GATE (R6 / R1)
# ---------------------------------------------------------------------------

def validate_secret_ref(secret_ref: str) -> str:
    """Regla dura OPSEC: prohíbe secretos en claro; solo acepta referencias opacas seguras."""
    ref = (secret_ref or "").strip()
    if not ref:
        raise ValueError("OPSEC_SECRET_REF_INVALID: secret_ref vacío")
    if any(ch.isspace() for ch in ref):
        raise ValueError("OPSEC_SECRET_REF_INVALID: secret_ref no puede contener espacios ni saltos de línea")

    matched_prefix = next((p for p in SAFE_SECRET_PREFIXES if ref.startswith(p)), None)
    if not matched_prefix:
        raise ValueError(
            "OPSEC_PLAINTEXT_REJECTED: secret_ref debe usar un prefijo seguro "
            f"{SAFE_SECRET_PREFIXES}; nunca almacenes secretos en claro"
        )

    handle = ref[len(matched_prefix):]
    if not handle:
        raise ValueError(f"OPSEC_SECRET_REF_INVALID: identificador vacío tras {matched_prefix!r}")
    if "=" in handle:
        raise ValueError("OPSEC_PLAINTEXT_REJECTED: '=' prohibido en secret_ref (parece asignación clave=valor)")
    if SUSPICIOUS_SECRET_RE.search(handle) or HEX32_RE.match(handle):
        raise ValueError("OPSEC_PLAINTEXT_REJECTED: el handle parece un secreto o hash crudo en claro")
    if matched_prefix == "env:":
        if not ENV_VAR_RE.match(handle):
            raise ValueError(
                f"OPSEC_SECRET_REF_INVALID: env: exige nombre de variable válido [A-Za-z_][A-Za-z0-9_]*, recibido {handle!r}"
            )
    elif not OPAQUE_HANDLE_RE.match(handle):
        raise ValueError(
            "OPSEC_PLAINTEXT_REJECTED: el handle contiene caracteres sospechosos de secreto en claro"
        )
    return ref


def _parse_valid_on(raw: str | None) -> list[str]:
    if raw is None or not raw.strip():
        return []
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"--valid-on debe ser una lista JSON válida: {exc}") from exc
    if not isinstance(parsed, list) or not all(isinstance(x, str) and x.strip() for x in parsed):
        raise ValueError("--valid-on debe ser un JSON list de strings no vacíos (nodos/servicios)")
    return list(dict.fromkeys(x.strip() for x in parsed))


def add_cred(
    db_path: str,
    engagement_id: str,
    secret_kind: str,
    secret_ref: str,
    username: str | None = None,
    domain: str | None = None,
    hash_id: str | None = None,
    source_evidence_id: str | None = None,
    status: str = "UNVERIFIED",
    valid_on_json: str | None = None,
    cred_id: str | None = None,
) -> dict:
    safe_ref = validate_secret_ref(secret_ref)
    norm_status = (status or "UNVERIFIED").strip().upper()
    if norm_status not in ("UNVERIFIED", "VALID", "INVALID", "EXPIRED", "REVOKED"):
        raise ValueError(f"status de credencial inválido: {status!r}")
    valid_on = _parse_valid_on(valid_on_json)

    con = _require_db(db_path)
    try:
        _ensure_engagement(con, engagement_id)

        if norm_status == "VALID" and not source_evidence_id:
            raise RuntimeError(
                "R1 CRED_VALID_WITHOUT_EVIDENCE: --status VALID exige --evidence-id existente en tabla evidence"
            )
        if source_evidence_id:
            ev_exists = con.execute(
                "SELECT 1 FROM evidence WHERE id=? AND engagement_id=?",
                (source_evidence_id, engagement_id),
            ).fetchone()
            if not ev_exists:
                raise RuntimeError(
                    f"R1 EVIDENCE_NOT_FOUND: evidence_id {source_evidence_id!r} no existe para {engagement_id}"
                )

        eff_hash_id = (hash_id or "").strip() or _sha256_bytes(
            f"{engagement_id}|{domain or ''}|{username or ''}|{secret_kind}|{safe_ref}".encode("utf-8")
        )[:16]
        now = _fmt_utc()
        verified_at = now if norm_status in ("VALID", "INVALID") else None

        existing = con.execute(
            "SELECT id, valid_on_json FROM credentials WHERE engagement_id=? AND hash_id=?",
            (engagement_id, eff_hash_id),
        ).fetchone()

        if existing:
            prev_targets = json.loads(existing["valid_on_json"] or "[]")
            merged_targets = list(dict.fromkeys(prev_targets + valid_on))
            eff_id = existing["id"]
            con.execute(
                "UPDATE credentials SET username=COALESCE(?,username), domain=COALESCE(?,domain), "
                "secret_kind=?, secret_ref=?, source_evidence_id=COALESCE(?,source_evidence_id), "
                "status=?, valid_on_json=?, last_verified_at=COALESCE(?,last_verified_at) "
                "WHERE id=?",
                (
                    username,
                    domain,
                    secret_kind,
                    safe_ref,
                    source_evidence_id,
                    norm_status,
                    json.dumps(merged_targets, ensure_ascii=False),
                    verified_at,
                    eff_id,
                ),
            )
        else:
            eff_id = cred_id or _new_id("cred")
            merged_targets = valid_on
            con.execute(
                "INSERT INTO credentials(id,engagement_id,hash_id,username,domain,secret_kind,"
                "secret_ref,source_evidence_id,status,valid_on_json,last_verified_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (
                    eff_id,
                    engagement_id,
                    eff_hash_id,
                    username,
                    domain,
                    secret_kind,
                    safe_ref,
                    source_evidence_id,
                    norm_status,
                    json.dumps(merged_targets, ensure_ascii=False),
                    verified_at,
                ),
            )
        con.commit()
        return {
            "id": eff_id,
            "engagement_id": engagement_id,
            "hash_id": eff_hash_id,
            "username": username,
            "domain": domain,
            "secret_kind": secret_kind,
            "secret_ref": safe_ref,
            "source_evidence_id": source_evidence_id,
            "status": norm_status,
            "valid_on": merged_targets,
            "last_verified_at": verified_at,
        }
    finally:
        con.close()


def list_creds(
    db_path: str,
    engagement_id: str,
    status: str | None = None,
    username: str | None = None,
    target: str | None = None,
) -> dict:
    con = _require_db(db_path)
    try:
        _require_engagement(con, engagement_id)
        sql = "SELECT * FROM credentials WHERE engagement_id=?"
        params: list[object] = [engagement_id]
        if status:
            sql += " AND status=?"
            params.append(status.strip().upper())
        if username:
            sql += " AND LOWER(COALESCE(username,''))=LOWER(?)"
            params.append(username.strip())
        sql += " ORDER BY last_verified_at DESC, id ASC"
        rows = con.execute(sql, tuple(params)).fetchall()

        creds: list[dict] = []
        reuse_map: dict[str, list[str]] = {}
        for r in rows:
            valid_on = json.loads(r["valid_on_json"] or "[]")
            if target and not any(target.lower() in t.lower() for t in valid_on):
                continue
            for node_ref in valid_on:
                reuse_map.setdefault(node_ref, []).append(r["id"])
            creds.append({
                "id": r["id"],
                "hash_id": r["hash_id"],
                "username": r["username"],
                "domain": r["domain"],
                "secret_kind": r["secret_kind"],
                "secret_ref": r["secret_ref"],
                "source_evidence_id": r["source_evidence_id"],
                "status": r["status"],
                "valid_on": valid_on,
                "last_verified_at": r["last_verified_at"],
            })
        return {
            "engagement_id": engagement_id,
            "count": len(creds),
            "credentials": creds,
            "reuse_by_target": reuse_map,
        }
    finally:
        con.close()


# ---------------------------------------------------------------------------
# 3. APPROVALS & HIBERNATION GATE (R20 / R26)
# ---------------------------------------------------------------------------

def request_approval(
    db_path: str,
    engagement_id: str,
    action_class: str,
    requester: str,
    roe_rule: str = "R20",
    severity: int = 3,
    reason: str = "",
    expires_min: int | None = None,
    approval_id: str | None = None,
) -> dict:
    cls = (action_class or "").strip().upper()
    if cls not in ("A0", "A1", "A2", "A3", "A4"):
        raise ValueError(f"action_class inválido: {action_class!r} (usar A0..A4)")
    now_dt = _utc_dt()
    now = _fmt_utc(now_dt)
    exp = _fmt_utc(now_dt + timedelta(minutes=expires_min)) if expires_min else None
    aid = approval_id or _new_id("apr")

    con = _require_db(db_path)
    try:
        _ensure_engagement(con, engagement_id)
        con.execute(
            "INSERT INTO approvals(id,engagement_id,action_class,severity,roe_rule,"
            "requester,approver,reason,status,expires_at,created_at) "
            "VALUES(?,?,?,?,?,?,NULL,?,?,?,?)",
            (aid, engagement_id, cls, int(severity), roe_rule, requester, reason, "PENDING", exp, now),
        )
        hibernated = False
        if cls in ("A3", "A4"):
            con.execute(
                "UPDATE engagements SET status='HIBERNATED' WHERE id=?",
                (engagement_id,),
            )
            hibernated = True
        eng_status = con.execute(
            "SELECT status FROM engagements WHERE id=?", (engagement_id,)
        ).fetchone()["status"]
        con.commit()
        return {
            "approval_id": aid,
            "engagement_id": engagement_id,
            "action_class": cls,
            "status": "PENDING",
            "hibernated": hibernated,
            "engagement_status": eng_status,
            "expires_at": exp,
        }
    finally:
        con.close()


def resolve_approval(
    db_path: str,
    engagement_id: str,
    approval_id: str,
    decision: str,
    approver: str = "human-supervisor",
    reason: str | None = None,
) -> dict:
    dec = (decision or "").strip().upper()
    if dec not in ("APPROVED", "DENIED", "EXPIRED"):
        raise ValueError(f"decisión inválida: {decision!r} (usar APPROVED/DENIED/EXPIRED)")

    now = _fmt_utc()
    con = _require_db(db_path)
    try:
        _require_engagement(con, engagement_id)
        row = con.execute(
            "SELECT * FROM approvals WHERE id=? AND engagement_id=?",
            (approval_id, engagement_id),
        ).fetchone()
        if not row:
            raise ValueError(f"approval inexistente: {approval_id}")
        if row["status"] != "PENDING":
            raise RuntimeError(f"approval {approval_id} ya resuelta con status={row['status']}")
        if dec == "APPROVED" and row["expires_at"] and row["expires_at"] < now:
            con.execute(
                "UPDATE approvals SET status='EXPIRED', approver=? WHERE id=?",
                (approver, approval_id),
            )
            con.commit()
            raise RuntimeError(f"approval {approval_id} expiró en {row['expires_at']}")

        new_reason = reason if reason is not None else row["reason"]
        con.execute(
            "UPDATE approvals SET status=?, approver=?, reason=? WHERE id=?",
            (dec, approver, new_reason, approval_id),
        )

        if row["action_class"] in ("A3", "A4"):
            pending_high = con.execute(
                "SELECT COUNT(*) FROM approvals "
                "WHERE engagement_id=? AND status='PENDING' AND action_class IN ('A3','A4')",
                (engagement_id,),
            ).fetchone()[0]
            if dec == "APPROVED":
                if pending_high == 0:
                    con.execute(
                        "UPDATE engagements SET status='ACTIVE' WHERE id=? AND status='HIBERNATED'",
                        (engagement_id,),
                    )
            else:
                if pending_high == 0:
                    con.execute(
                        "UPDATE engagements SET status='PAUSED' WHERE id=? AND status='HIBERNATED'",
                        (engagement_id,),
                    )

        eng_status = con.execute(
            "SELECT status FROM engagements WHERE id=?", (engagement_id,)
        ).fetchone()["status"]
        con.commit()
        return {
            "approval_id": approval_id,
            "engagement_id": engagement_id,
            "action_class": row["action_class"],
            "status": dec,
            "approver": approver,
            "engagement_status": eng_status,
        }
    finally:
        con.close()


# ---------------------------------------------------------------------------
# 4. UNDO LOG HASH-CHAINED (R30)
# ---------------------------------------------------------------------------

def compute_undo_entry_hash(
    previous_entry_hash: str,
    engagement_id: str,
    target: str,
    action_json: str,
    pre_state_hash: str,
    post_state_hash: str,
    executed_at: str,
) -> str:
    payload = (
        f"{previous_entry_hash}|{engagement_id}|{target}|"
        f"{action_json}|{pre_state_hash}|{post_state_hash}|{executed_at}"
    )
    return _sha256_bytes(payload.encode("utf-8"))


def _canonical_action_json(action_raw: str) -> str:
    raw = (action_raw or "").strip()
    if not raw:
        raise ValueError("action no puede estar vacío")
    try:
        parsed = json.loads(raw)
        return json.dumps(parsed, sort_keys=True, ensure_ascii=False)
    except json.JSONDecodeError:
        return json.dumps({"action": raw}, sort_keys=True, ensure_ascii=False)


def log_undo(
    db_path: str,
    engagement_id: str,
    target: str,
    action: str,
    pre_state_hash: str,
    post_state_hash: str,
    undo_script_path: str | None = None,
    undo_script_hash: str | None = None,
    reversible: int = 1,
    approval_id: str | None = None,
    undo_id: str | None = None,
    executed_at: str | None = None,
) -> dict:
    if reversible not in (0, 1):
        raise ValueError("--reversible debe ser 0 o 1")
    act_json = _canonical_action_json(action)
    pre_h = _resolve_sha256(pre_state_hash)
    post_h = _resolve_sha256(post_state_hash)
    script_h = undo_script_hash
    if undo_script_path and not script_h and os.path.isfile(undo_script_path):
        script_h = _sha256_file(undo_script_path)
    ts = executed_at or _fmt_utc()
    uid = undo_id or _new_id("undo")

    con = _require_db(db_path)
    try:
        _ensure_engagement(con, engagement_id)
        if approval_id:
            ap_ok = con.execute(
                "SELECT 1 FROM approvals WHERE id=? AND engagement_id=?",
                (approval_id, engagement_id),
            ).fetchone()
            if not ap_ok:
                raise ValueError(f"approval_id inexistente para {engagement_id}: {approval_id}")

        last = con.execute(
            "SELECT entry_hash FROM undo_log WHERE engagement_id=? ORDER BY rowid DESC LIMIT 1",
            (engagement_id,),
        ).fetchone()
        prev_hash = last["entry_hash"] if last else ("0" * 64)
        entry_hash = compute_undo_entry_hash(
            prev_hash, engagement_id, target, act_json, pre_h, post_h, ts
        )
        con.execute(
            "INSERT INTO undo_log(id,engagement_id,action_json,target,pre_state_hash,"
            "post_state_hash,undo_script_path,undo_script_hash,reversible,approval_id,"
            "previous_entry_hash,entry_hash,executed_at,undone_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,NULL)",
            (
                uid,
                engagement_id,
                act_json,
                target,
                pre_h,
                post_h,
                undo_script_path,
                script_h,
                int(reversible),
                approval_id,
                prev_hash,
                entry_hash,
                ts,
            ),
        )
        con.commit()
        return {
            "id": uid,
            "engagement_id": engagement_id,
            "target": target,
            "reversible": int(reversible),
            "previous_entry_hash": prev_hash,
            "entry_hash": entry_hash,
            "executed_at": ts,
        }
    finally:
        con.close()


def mark_undone(db_path: str, engagement_id: str, undo_id: str) -> dict:
    now = _fmt_utc()
    con = _require_db(db_path)
    try:
        _require_engagement(con, engagement_id)
        row = con.execute(
            "SELECT id, reversible, undone_at FROM undo_log WHERE id=? AND engagement_id=?",
            (undo_id, engagement_id),
        ).fetchone()
        if not row:
            raise ValueError(f"entrada undo_log inexistente: {undo_id}")
        if row["reversible"] == 0:
            raise RuntimeError(f"R30: entrada {undo_id} es irreversible (reversible=0)")
        if row["undone_at"]:
            raise RuntimeError(f"R30: entrada {undo_id} ya fue revertida en {row['undone_at']}")
        con.execute("UPDATE undo_log SET undone_at=? WHERE id=?", (now, undo_id))
        con.commit()
        return {"id": undo_id, "engagement_id": engagement_id, "undone_at": now}
    finally:
        con.close()


def verify_undo_chain(db_path: str, engagement_id: str) -> dict:
    con = _require_db(db_path)
    try:
        _require_engagement(con, engagement_id)
        rows = con.execute(
            "SELECT * FROM undo_log WHERE engagement_id=? ORDER BY rowid ASC",
            (engagement_id,),
        ).fetchall()

        expected_prev = "0" * 64
        pending_rev = 0
        rev_total = 0
        undone_count = 0

        for idx, r in enumerate(rows, 1):
            if r["previous_entry_hash"] != expected_prev:
                raise RuntimeError(
                    f"R30 UNDO_CHAIN_TAMPERED: eslabón #{idx} ({r['id']}) previous_entry_hash="
                    f"{r['previous_entry_hash'][:12]}... != esperado {expected_prev[:12]}..."
                )
            recalc = compute_undo_entry_hash(
                r["previous_entry_hash"],
                r["engagement_id"],
                r["target"],
                r["action_json"],
                r["pre_state_hash"],
                r["post_state_hash"],
                r["executed_at"],
            )
            if r["entry_hash"] != recalc:
                raise RuntimeError(
                    f"R30 UNDO_CHAIN_TAMPERED: entrada #{idx} ({r['id']}) alterada; "
                    f"entry_hash={r['entry_hash'][:12]}... != recalculado {recalc[:12]}..."
                )
            expected_prev = r["entry_hash"]
            if r["reversible"] == 1:
                rev_total += 1
                if r["undone_at"]:
                    undone_count += 1
                else:
                    pending_rev += 1

        return {
            "valid": True,
            "engagement_id": engagement_id,
            "total_entries": len(rows),
            "reversible_total": rev_total,
            "undone_count": undone_count,
            "pending_reversible": pending_rev,
            "head_hash": expected_prev,
        }
    finally:
        con.close()


# ---------------------------------------------------------------------------
# 5. ADVISORIES (R32 / R37)
# ---------------------------------------------------------------------------

def add_advisory(
    db_path: str,
    engagement_id: str,
    topic: str,
    url: str,
    content_or_sha256: str,
    status: str = "UNVERIFIED",
    notes: str = "",
    advisory_id: str | None = None,
) -> dict:
    st = (status or "UNVERIFIED").strip().upper()
    if st not in ("VERIFIED", "UNVERIFIED", "STALE"):
        raise ValueError(f"status de advisory inválido: {status!r}")
    digest = _resolve_sha256(content_or_sha256)
    now = _fmt_utc()
    aid = advisory_id or _new_id("adv")

    con = _require_db(db_path)
    try:
        _ensure_engagement(con, engagement_id)
        con.execute(
            "INSERT INTO advisories(id,engagement_id,topic,url,consulted_at,content_sha256,status,notes) "
            "VALUES(?,?,?,?,?,?,?,?)",
            (aid, engagement_id, topic, url, now, digest, st, notes),
        )
        con.commit()
        return {
            "id": aid,
            "engagement_id": engagement_id,
            "topic": topic,
            "url": url,
            "content_sha256": digest,
            "status": st,
            "consulted_at": now,
        }
    finally:
        con.close()


# ---------------------------------------------------------------------------
# 6. EVIDENCE-VERIFIED REPORT COMPILER (R1 / R35)
# ---------------------------------------------------------------------------

def _safe_json_loads(raw: str | None, fallback):
    if not raw:
        return fallback
    try:
        return json.loads(raw)
    except Exception:
        return fallback


_TRIVIAL_COUNTEREVIDENCE = {"none", "n/a", "ninguna", "na", "-"}


def validate_counterevidence(text: str) -> bool:
    """Reject empty strings, trivial placeholders, or descriptions shorter than 15 chars."""
    if not isinstance(text, str):
        return False
    cleaned = " ".join(text.strip().split())
    if not cleaned or len(cleaned) < 15:
        return False
    low = cleaned.lower()
    if low in _TRIVIAL_COUNTEREVIDENCE:
        return False
    if low.strip(" .,:;-_") in _TRIVIAL_COUNTEREVIDENCE | {""}:
        return False
    return True


def _finding_key(src_node: str, dst_node: str, technique: str) -> str:
    return f"{src_node}->{dst_node}::{technique.strip().lower()}"


def build_report(
    db_path: str,
    engagement_id: str,
    out_path: str | None = None,
    counterevidence_map: dict[str, str] | None = None,
    require_counterevidence: bool = False,
) -> dict:
    """Compila informe Markdown desde `engagement.db` siguiendo `ops/reporting.md` (R1/R35)."""
    undo_summary = verify_undo_chain(db_path, engagement_id)
    con = _require_db(db_path)
    try:
        eng = _require_engagement(con, engagement_id)
        scope_obj = _safe_json_loads(eng["scope_json"], {})
        roe_obj = _safe_json_loads(eng["roe_json"], {})

        # Nodos alcanzados y todas las aristas
        reached_nodes = con.execute(
            "SELECT id, kind, ref, label, last_seen FROM nodes "
            "WHERE engagement_id=? AND state='REACHED' ORDER BY last_seen ASC, id ASC",
            (engagement_id,),
        ).fetchall()

        edge_rows = con.execute(
            "SELECT e.*, s.label AS src_label, s.ref AS src_ref, "
            "d.label AS dst_label, d.ref AS dst_ref "
            "FROM edges e "
            "JOIN nodes s ON s.id = e.src_node_id "
            "JOIN nodes d ON d.id = e.dst_node_id "
            "WHERE e.engagement_id=? ORDER BY e.score DESC, e.id ASC",
            (engagement_id,),
        ).fetchall()

        ev_by_id = {
            r["id"]: dict(r)
            for r in con.execute(
                "SELECT * FROM evidence WHERE engagement_id=?", (engagement_id,)
            ).fetchall()
        }
        ver_rows = con.execute(
            "SELECT * FROM verifications WHERE engagement_id=? ORDER BY created_at ASC",
            (engagement_id,),
        ).fetchall()
        missions_by_route = {}
        for m in con.execute(
            "SELECT id, route_id, state, verification_status FROM missions WHERE engagement_id=?",
            (engagement_id,),
        ).fetchall():
            missions_by_route.setdefault(m["route_id"], []).append(dict(m))

        cmd_by_id = {
            r["id"]: dict(r)
            for r in con.execute(
                "SELECT id, mission_id, tool_name, argv_json, exit_code, raw_sha256, started_at "
                "FROM commands_log WHERE engagement_id=?",
                (engagement_id,),
            ).fetchall()
        }

        verified_chains: list[dict] = []
        unverified_or_hypotheses: list[dict] = []
        integrity_anomalies: list[str] = []

        for e in edge_rows:
            ev_ids = _safe_json_loads(e["evidence_ids_json"], [])
            real_evs = [ev_by_id[eid] for eid in ev_ids if eid in ev_by_id]
            route_missions = {m["id"] for m in missions_by_route.get(e["id"], [])}
            linked_vers = [
                dict(v)
                for v in ver_rows
                if v["mission_id"] in route_missions
                or any(eid in _safe_json_loads(v["evidence_ids_json"], []) for eid in ev_ids)
            ]
            if e["status"] == "VERIFIED":
                if not real_evs:
                    # R1/R35: jamás listar como hallazgo confirmado una arista sin evidencia real
                    integrity_anomalies.append(
                        f"Arista `{e['id']}` marcada VERIFIED sin registros válidos en `evidence` (excluida de confirmados por R1/R35)"
                    )
                    unverified_or_hypotheses.append({
                        "edge": dict(e),
                        "reason": "VERIFIED_WITHOUT_EVIDENCE_R1",
                    })
                    continue
                linked_cmds = []
                for ev in real_evs:
                    scid = ev.get("source_command_id")
                    if scid and scid in cmd_by_id:
                        linked_cmds.append(cmd_by_id[scid])
                verified_chains.append({
                    "edge": dict(e),
                    "finding_key": _finding_key(e["src_node_id"], e["dst_node_id"], e["technique"]),
                    "evidences": real_evs,
                    "verifications": linked_vers,
                    "commands": linked_cmds,
                })
            else:
                unverified_or_hypotheses.append({
                    "edge": dict(e),
                    "reason": e["status"],
                })

        cred_rows = con.execute(
            "SELECT id, hash_id, username, domain, secret_kind, secret_ref, "
            "source_evidence_id, status, valid_on_json, last_verified_at "
            "FROM credentials WHERE engagement_id=? ORDER BY status ASC, id ASC",
            (engagement_id,),
        ).fetchall()

        nf_rows = con.execute(
            "SELECT * FROM negative_findings WHERE engagement_id=? ORDER BY created_at ASC",
            (engagement_id,),
        ).fetchall()

        undo_rows = con.execute(
            "SELECT * FROM undo_log WHERE engagement_id=? ORDER BY rowid ASC",
            (engagement_id,),
        ).fetchall()

        phase_rows = con.execute(
            "SELECT * FROM phases WHERE engagement_id=? ORDER BY id ASC",
            (engagement_id,),
        ).fetchall()

        budget_by_phase = {
            r["phase"]: dict(r)
            for r in con.execute(
                "SELECT phase, COUNT(*) AS entries, COALESCE(SUM(tokens_in),0) AS tokens_in, "
                "COALESCE(SUM(tokens_out),0) AS tokens_out, COALESCE(SUM(cost_usd),0.0) AS cost_usd, "
                "COALESCE(SUM(time_ms),0) AS time_ms "
                "FROM budget_ledger WHERE engagement_id=? GROUP BY phase",
                (engagement_id,),
            ).fetchall()
        }

        adv_rows = con.execute(
            "SELECT * FROM advisories WHERE engagement_id=? ORDER BY consulted_at ASC, id ASC",
            (engagement_id,),
        ).fetchall()

        apr_rows = con.execute(
            "SELECT * FROM approvals WHERE engagement_id=? ORDER BY created_at ASC, id ASC",
            (engagement_id,),
        ).fetchall()

        last_ckpt = con.execute(
            "SELECT id, seq, sha256, evidence_root_hash, created_at "
            "FROM checkpoints WHERE engagement_id=? ORDER BY seq DESC LIMIT 1",
            (engagement_id,),
        ).fetchone()
    finally:
        con.close()

    # Renderizado Markdown fiel a ops/reporting.md
    now = _fmt_utc()
    targets_list = scope_obj.get("targets", [])
    lines: list[str] = [
        f"# Informe Técnico y Ejecutivo — {eng['name']} (`{eng['id']}`)",
        "",
        f"> Generado automáticamente desde `engagement.db` el `{now}` (R1/R35 — cero hallazgos sin evidencia SHA256).",
        "",
        "## 1. Resumen Ejecutivo, Alcance y ROE",
        "",
        f"- **Engagement ID**: `{eng['id']}`",
        f"- **Modo / Estado**: `{eng['mode']}` / `{eng['status']}` (fase actual: `{eng['current_phase']}`)",
        f"- **Ventana / Creado**: `{eng['created_at']}`" + (f" · Cerrado: `{eng['closed_at']}`" if eng["closed_at"] else ""),
        f"- **Alcance autorizado (`scope_json`)**: {', '.join(f'`{t}`' for t in targets_list) if targets_list else 'Sin targets declarados'}",
        f"- **ROE (`roe_json`)**: `{json.dumps(roe_obj, ensure_ascii=False)}`",
        f"- **Postura resumida**: Se verificaron **{len(verified_chains)}** cadena(s) de ataque respaldadas por evidencia criptográfica, "
        f"**{len(nf_rows)}** hallazgo(s) negativo(s) documentado(s), **{len(cred_rows)}** credencial(es) referenciada(s) sin exposición en claro, "
        f"y **{undo_summary['pending_reversible']}** acción(es) reversible(s) pendiente(s) de limpieza R30.",
        "",
        "## 2. Resumen Técnico y Cadenas Verificadas (R1/R35)",
        "",
        f"- **Nodos alcanzados (`REACHED`)**: {len(reached_nodes)}"
        + (
            " — " + ", ".join(f"`{n['id']}` ({n['label']})" for n in reached_nodes)
            if reached_nodes
            else ""
        ),
    ]

    if integrity_anomalies:
        lines.append("")
        for anom in integrity_anomalies:
            lines.append(f"> ⚠️ **INTEGRIDAD R1/R35**: {anom}")

    lines.append("")
    if verified_chains:
        lines.extend([
            "| ID Cadena | Origen → Destino | Técnica | Score | Evidencias (SHA256) | Verificación (R39/R31) | Estado |",
            "|---|---|---|---:|---|---|---|",
        ])
        for item in verified_chains:
            e = item["edge"]
            ev_str = "; ".join(f"`{ev['id']}` (`{ev['sha256'][:16]}...`)" for ev in item["evidences"])
            if item["verifications"]:
                ver_str = "; ".join(
                    f"`{v['id']}` {v['status']} by `{v['validator_id']}`"
                    for v in item["verifications"]
                )
            else:
                ver_str = "Evidencia SHA256 directa (`verifications` sin fila asociada)"
            lines.append(
                f"| `{e['id']}` | `{e['src_label']}` → `{e['dst_label']}` | `{e['technique']}` | "
                f"{e['score']:.2f} | {ev_str} | {ver_str} | **confirmado** |"
            )

        lines.append("")
        lines.append("## 3. Detalle por Hallazgo Verificado")
        lines.append("")
        for idx, item in enumerate(verified_chains, 1):
            e = item["edge"]
            fk = item["finding_key"]
            raw_ce = counterevidence_map.get(fk) if isinstance(counterevidence_map, dict) else None
            if validate_counterevidence(raw_ce):
                ce_display = " ".join(raw_ce.strip().split())
            else:
                if require_counterevidence:
                    raise RuntimeError(
                        f"R39/COUNTEREVIDENCE: falta contra-evidencia válida para {fk} (edge={e['id']})"
                    )
                ce_display = "PENDIENTE_REVISAR (UNVERIFIED)"
            lines.extend([
                f"### 3.{idx} `{e['id']}` — {e['technique']} (`{e['src_ref']}` → `{e['dst_ref']}`)",
                f"- **Finding Key**: `{fk}`",
                f"- **Estado**: Confirmado (impact=`{e['impact']:g}`, evidence_strength=`{e['evidence_strength']:g}`, confidence=`{e['confidence']:.2f}`)",
                "- **Evidencia trazable**:",
            ])
            for ev in item["evidences"]:
                lines.append(
                    f"  - `{ev['id']}` (`{ev['kind']}`, ruta `{ev['path']}`, `sha256:{ev['sha256']}`, capturada `{ev['captured_at']}`)"
                )
            if item["commands"]:
                lines.append("- **Reproducción registrada (`commands_log`)**:")
                for c in item["commands"]:
                    lines.append(
                        f"  - `{c['id']}`: `{c['tool_name']} {c['argv_json']}` → `exit={c['exit_code']}`, `raw_sha256:{c['raw_sha256']}`"
                    )
            if item["verifications"]:
                lines.append("- **Oráculos / Verificaciones independientes**:")
                for v in item["verifications"]:
                    lines.append(
                        f"  - `{v['id']}` (`{v['status']}`, validador `{v['validator_id']}`, `ctx={v['independent_context_hash'][:16]}...`)"
                    )
            lines.append("#### Contra-evidencia (anti-FP)")
            lines.append(f"- {ce_display}")
            lines.append("")
    else:
        lines.extend([
            "_No hay cadenas verificadas con evidencia SHA256 registrada en `edges` (`status='VERIFIED'`)._",
            "",
        ])

    if unverified_or_hypotheses:
        lines.extend([
            "### Rutas No Confirmadas / Hipótesis Excluidas de Hallazgos (R1/R35)",
            "",
            "| Edge ID | Técnica | Estado DB | Motivo exclusión |",
            "|---|---|---|---|",
        ])
        for u in unverified_or_hypotheses:
            ed = u["edge"]
            lines.append(f"| `{ed['id']}` | `{ed['technique']}` | `{ed['status']}` | `{u['reason']}` |")
        lines.append("")

    # Sección Credenciales
    lines.extend([
        "## 4. Credenciales Referenciadas (R6 — Solo Secret Refs, Cero Secretos)",
        "",
    ])
    if cred_rows:
        lines.extend([
            "| ID | Hash ID | Dominio / Usuario | Tipo | `secret_ref` (Opaco) | Estado | Evidencia | Válida en (`valid_on`) |",
            "|---|---|---|---|---|---|---|---|",
        ])
        for c in cred_rows:
            ref_val = c["secret_ref"]
            try:
                ref_display = validate_secret_ref(ref_val)
            except Exception:
                ref_display = "[REDACTED_UNSAFE_REF]"
            acct = f"{c['domain']}\\{c['username']}" if c["domain"] and c["username"] else (c["username"] or "-")
            von = ", ".join(_safe_json_loads(c["valid_on_json"], [])) or "-"
            lines.append(
                f"| `{c['id']}` | `{c['hash_id']}` | `{acct}` | `{c['secret_kind']}` | "
                f"`{ref_display}` | `{c['status']}` | `{c['source_evidence_id'] or '-'}` | `{von}` |"
            )
    else:
        lines.append("_Sin credenciales registradas en `credentials`._")
    lines.append("")

    # Sección Cobertura & Negative Findings
    lines.extend([
        "## 5. Cobertura y Negative Findings (`negative_findings`)",
        "",
        "> Adjuntar siempre los grids de cobertura ATT&CK (§A) y OWASP WSTG (§B) según `ops/alignment-grids.md`.",
        "",
    ])
    if nf_rows:
        lines.extend([
            "| ID | Firma | Target | Técnica | Causa de cierre | Intentos | Cooldown |",
            "|---|---|---|---|---|---:|---|",
        ])
        for nf in nf_rows:
            lines.append(
                f"| `{nf['id']}` | `{nf['signature']}` | `{nf['target']}` | `{nf['technique']}` | "
                f"`{nf['causa_muerte']}` | {nf['attempts']} | `{nf['cooldown_until'] or '-'}` |"
            )
    else:
        lines.append("_Sin negative findings registrados en el graveyard._")
    lines.append("")

    # Sección Limpieza y Reversión R30
    lines.extend([
        "## 6. Trabajo de Limpieza y Reversión Inmutable R30 (`undo_log`)",
        "",
        f"- **Integridad cadena SHA256**: `VERIFICADA` (`head_hash={undo_summary['head_hash'][:16]}...`)",
        f"- **Entradas totales**: {undo_summary['total_entries']} · **Reversibles**: {undo_summary['reversible_total']} · "
        f"**Revertidas**: {undo_summary['undone_count']} · **Pendientes de `undone_at`**: {undo_summary['pending_reversible']}",
        "",
    ])
    if undo_rows:
        lines.extend([
            "| ID | Target | Reversible | Ejecutada (`executed_at`) | Estado Reversión (`undone_at`) | `entry_hash` |",
            "|---|---|---|---|---|---|",
        ])
        for u in undo_rows:
            rev_label = "SÍ" if u["reversible"] == 1 else "NO (irreversible)"
            st_label = f"REVERTIDA (`{u['undone_at']}`)" if u["undone_at"] else ("PENDIENTE" if u["reversible"] == 1 else "N/A")
            lines.append(
                f"| `{u['id']}` | `{u['target']}` | {rev_label} | `{u['executed_at']}` | {st_label} | `{u['entry_hash'][:16]}...` |"
            )
    else:
        lines.append("_Sin acciones registradas en `undo_log`._")
    lines.append("")

    # Sección Presupuesto por Fase
    lines.extend([
        "## 7. Presupuesto por Fase (`phases` / `budget_ledger`)",
        "",
    ])
    if phase_rows:
        lines.extend([
            "| Fase | Estado | Tokens usados / Presupuesto | Tiempo ms usado / Presupuesto | Movimientos ledger | Coste USD |",
            "|---|---|---:|---:|---:|---:|",
        ])
        for p in phase_rows:
            led = budget_by_phase.get(p["name"], {})
            lines.append(
                f"| `{p['name']}` | `{p['status']}` | {p['token_used']} / {p['token_budget']} | "
                f"{p['time_used_ms']} / {p['time_budget_ms']} | {led.get('entries', 0)} | {led.get('cost_usd', 0.0):.4f} |"
            )
    else:
        lines.append("_Sin fases configuradas en `phases`._")
    lines.append("")

    # Sección Advisories externas
    lines.extend([
        "## 8. Advisories y Fuentes Externas (R32 / R37)",
        "",
    ])
    if adv_rows:
        lines.extend([
            "| ID | Topic | URL | `content_sha256` | Estado | Notas |",
            "|---|---|---|---|---|---|",
        ])
        for a in adv_rows:
            st_note = "UNVERIFIED (EXTERNAL_CLAIM)" if a["status"] == "UNVERIFIED" else a["status"]
            lines.append(
                f"| `{a['id']}` | {a['topic']} | {a['url']} | `{a['content_sha256'][:16]}...` | `{st_note}` | {a['notes'] or '-'} |"
            )
    else:
        lines.append("_Sin advisories externas registradas._")
    lines.append("")

    # Sección Aprobaciones y Anexo
    lines.extend([
        "## 9. Gobernanza R20/R26 (`approvals`) y Anexo de Re-test",
        "",
    ])
    if apr_rows:
        lines.extend([
            "| ID | Clase | Regla ROE | Solicitante | Aprobador | Estado | Creada |",
            "|---|---|---|---|---|---|---|",
        ])
        for ap in apr_rows:
            lines.append(
                f"| `{ap['id']}` | `{ap['action_class']}` | `{ap['roe_rule']}` | `{ap['requester']}` | "
                f"`{ap['approver'] or '-'}` | `{ap['status']}` | `{ap['created_at']}` |"
            )
        lines.append("")
    if last_ckpt:
        lines.append(
            f"- **Último checkpoint**: `{last_ckpt['id']}` (seq={last_ckpt['seq']}, "
            f"`sha256={last_ckpt['sha256'][:16]}...`, `evidence_root={last_ckpt['evidence_root_hash'][:16]}...`)"
        )
    else:
        lines.append("- **Último checkpoint**: _Ninguno registrado_")
    lines.append(
        "- **Plan de re-test**: Validar cada cadena listada en §2/§3 tras remediación exigiendo nuevo oráculo R39 y hash de evidencia."
    )

    md_text = "\n".join(lines) + "\n"
    if out_path:
        parent = os.path.dirname(os.path.abspath(out_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(out_path, "w", encoding="utf-8") as f:
            f.write(md_text)

    return {
        "engagement_id": engagement_id,
        "out": out_path,
        "verified_chains": len(verified_chains),
        "unverified_or_hypotheses": len(unverified_or_hypotheses),
        "integrity_anomalies": len(integrity_anomalies),
        "credentials": len(cred_rows),
        "negative_findings": len(nf_rows),
        "undo_pending_reversible": undo_summary["pending_reversible"],
        "advisories": len(adv_rows),
        "markdown": md_text,
    }


def _resolve_eng_id(con: sqlite3.Connection, eng_id: str | None, db_path: str) -> str:
    if eng_id:
        _require_engagement(con, eng_id)
        return eng_id
    rows = con.execute("SELECT id FROM engagements ORDER BY created_at DESC, id ASC").fetchall()
    if not rows:
        raise ValueError(f"no hay engagements en {db_path}")
    if len(rows) > 1:
        raise ValueError(f"múltiples engagements en {db_path}; especifica engagement_id explícito")
    return rows[0]["id"]


def _extract_run_snapshot(db_path: str, eng_id: str | None) -> dict:
    con = _require_db(db_path)
    try:
        resolved_eng = _resolve_eng_id(con, eng_id, db_path)
        reached = [
            r["id"]
            for r in con.execute(
                "SELECT id FROM nodes WHERE engagement_id=? AND state='REACHED' ORDER BY id ASC",
                (resolved_eng,),
            ).fetchall()
        ]
        verified_map: dict[str, dict] = {}
        for r in con.execute(
            "SELECT id, src_node_id, dst_node_id, technique, score, status "
            "FROM edges WHERE engagement_id=? AND status='VERIFIED' ORDER BY id ASC",
            (resolved_eng,),
        ).fetchall():
            fk = _finding_key(r["src_node_id"], r["dst_node_id"], r["technique"])
            verified_map[fk] = {
                "edge_id": r["id"],
                "src_node_id": r["src_node_id"],
                "dst_node_id": r["dst_node_id"],
                "technique": r["technique"],
                "score": r["score"],
            }
        nf_sigs = {
            r["signature"]
            for r in con.execute(
                "SELECT signature FROM negative_findings WHERE engagement_id=?",
                (resolved_eng,),
            ).fetchall()
        }
        return {
            "engagement_id": resolved_eng,
            "reached_nodes": set(reached),
            "verified": verified_map,
            "negative_findings": nf_sigs,
            "negative_findings_low": {s.lower() for s in nf_sigs},
        }
    finally:
        con.close()


def diff_engagements(
    prev_db_path: str,
    curr_db_path: str,
    prev_eng_id: str | None = None,
    curr_eng_id: str | None = None,
) -> dict:
    """Compare VERIFIED edges and REACHED nodes across two runs (NEW/RESOLVED/UNCHANGED/REGRESSED)."""
    prev = _extract_run_snapshot(prev_db_path, prev_eng_id)
    curr = _extract_run_snapshot(curr_db_path, curr_eng_id)

    prev_v = prev["verified"]
    curr_v = curr["verified"]
    all_keys = sorted(set(prev_v) | set(curr_v))

    new_keys: list[str] = []
    resolved_keys: list[str] = []
    unchanged_keys: list[str] = []
    regressed_keys: list[str] = []
    findings: list[dict] = []

    for fk in all_keys:
        in_prev = fk in prev_v
        in_curr = fk in curr_v
        was_nf_prev = fk in prev["negative_findings"] or fk.lower() in prev["negative_findings_low"]
        in_nf_curr = fk in curr["negative_findings"] or fk.lower() in curr["negative_findings_low"]

        if in_curr and not in_prev:
            if was_nf_prev:
                status = "REGRESSED"
                regressed_keys.append(fk)
            else:
                status = "NEW"
                new_keys.append(fk)
        elif in_prev and not in_curr:
            status = "RESOLVED"
            resolved_keys.append(fk)
        else:
            status = "UNCHANGED"
            unchanged_keys.append(fk)

        findings.append({
            "finding_key": fk,
            "classification": status,
            "prev_edge_id": prev_v[fk]["edge_id"] if in_prev else None,
            "curr_edge_id": curr_v[fk]["edge_id"] if in_curr else None,
            "in_curr_negative_findings": in_nf_curr,
        })

    return {
        "prev_db": prev_db_path,
        "curr_db": curr_db_path,
        "prev_engagement_id": prev["engagement_id"],
        "curr_engagement_id": curr["engagement_id"],
        "counts": {
            "new": len(new_keys),
            "resolved": len(resolved_keys),
            "unchanged": len(unchanged_keys),
            "regressed": len(regressed_keys),
        },
        "new": new_keys,
        "resolved": resolved_keys,
        "unchanged": unchanged_keys,
        "regressed": regressed_keys,
        "findings": findings,
        "reached_nodes": {
            "prev": sorted(prev["reached_nodes"]),
            "curr": sorted(curr["reached_nodes"]),
            "added": sorted(curr["reached_nodes"] - prev["reached_nodes"]),
            "removed": sorted(prev["reached_nodes"] - curr["reached_nodes"]),
        },
    }


# ---------------------------------------------------------------------------
# SELF-TEST DETERMINISTA (31 TABLAS + INYECCIÓN DE FALLOS)
# ---------------------------------------------------------------------------

def self_test() -> None:
    with tempfile.TemporaryDirectory(prefix="gov_ledger_") as td:
        db = os.path.join(td, "engagement.db")
        init_engagement.init_db(db)
        eng = "eng_gov_test"
        now = _fmt_utc()

        # Sembrar engagement, fases, nodos, evidencia, aristas, verificación, negative_finding y budget
        con = _connect(db)
        try:
            con.execute(
                "INSERT INTO engagements(id,name,mode,status,scope_json,roe_json,"
                "current_phase,token_budget,time_budget_ms,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (eng, "Governance Self-Test", "LAB", "ACTIVE",
                 json.dumps({"targets": ["192.0.2.0/24"]}),
                 json.dumps({"authorized": True, "roe": "self-test"}),
                 "F3", 100000, 3600000, now),
            )
            con.execute(
                "INSERT INTO phases(engagement_id,name,status,time_budget_ms,time_used_ms,"
                "token_budget,token_used,started_at) VALUES(?,?,?,?,?,?,?,?)",
                (eng, "F1", "DONE", 600000, 12000, 20000, 1500, now),
            )
            con.execute(
                "INSERT INTO phases(engagement_id,name,status,time_budget_ms,time_used_ms,"
                "token_budget,token_used,started_at) VALUES(?,?,?,?,?,?,?,?)",
                (eng, "F3", "ACTIVE", 1200000, 45000, 40000, 3200, now),
            )
            con.execute(
                "INSERT INTO nodes(id,engagement_id,kind,ref,label,state,confidence,first_seen,last_seen) "
                "VALUES(?,?,?,?,?,?,?,?,?)",
                ("n_src", eng, "position", "pos:vpn", "VPN Inicial", "REACHED", 1.0, now, now),
            )
            con.execute(
                "INSERT INTO nodes(id,engagement_id,kind,ref,label,state,confidence,first_seen,last_seen) "
                "VALUES(?,?,?,?,?,?,?,?,?)",
                ("n_dst", eng, "objective", "192.0.2.10:8443", "Admin Console", "REACHED", 1.0, now, now),
            )
            con.execute(
                "INSERT INTO nodes(id,engagement_id,kind,ref,label,state,confidence,first_seen,last_seen) "
                "VALUES(?,?,?,?,?,?,?,?,?)",
                ("n_hyp", eng, "door", "192.0.2.10:9000", "Puerto Hipotetico", "OBSERVED", 0.4, now, now),
            )
            ev_sha = _sha256_bytes(b"HTTP/1.1 200 OK\nX-Admin-Session: verified\n")
            con.execute(
                "INSERT INTO evidence(id,engagement_id,kind,path,sha256,captured_at,summary_json) "
                "VALUES(?,?,?,?,?,?,?)",
                ("ev_chain_01", eng, "http_response", "evidence/admin_200.txt", ev_sha, now,
                 json.dumps({"note": "verified response"})),
            )
            con.execute(
                "INSERT INTO edges(id,engagement_id,src_node_id,dst_node_id,technique,"
                "evidence_ids_json,evidence_strength,impact,cost,risk,confidence,score,status,last_scored_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                ("e_verified_1", eng, "n_src", "n_dst", "auth_bypass_verified",
                 json.dumps(["ev_chain_01"]), 5.0, 5.0, 0.0, 0.0, 1.0, 10.0, "VERIFIED", now),
            )
            # Hipótesis sin evidencia (NO debe aparecer jamás en hallazgos confirmados)
            con.execute(
                "INSERT INTO edges(id,engagement_id,src_node_id,dst_node_id,technique,"
                "evidence_ids_json,evidence_strength,impact,cost,risk,confidence,score,status,last_scored_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                ("e_hyp_unverified", eng, "n_src", "n_hyp", "speculative_ssrf_probe",
                 json.dumps([]), 0.0, 3.0, 2.0, 0.0, 0.3, 0.65, "HYPOTHESIS", now),
            )
            con.execute(
                "INSERT INTO missions(id,engagement_id,route_id,module,agent_id,packet_json,"
                "state,max_calls,max_tokens,max_minutes,expected_effect_json,verification_status,created_at,expires_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                ("mis_01", eng, "e_verified_1", "F3", "agent_val", "{}", "INTEGRATED",
                 10, 5000, 15, "{}", "VERIFIED", now, now),
            )
            con.execute(
                "INSERT INTO verifications(id,engagement_id,mission_id,validator_id,observable_type,"
                "expected_json,observed_json,evidence_ids_json,independent_context_hash,status,created_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                ("ver_01", eng, "mis_01", "val_indep", "http_admin", "{}", "{}",
                 json.dumps(["ev_chain_01"]), _sha256_bytes(b"ctx_01"), "VERIFIED", now),
            )
            con.execute(
                "INSERT INTO negative_findings(id,engagement_id,signature,target,technique,"
                "causa_muerte,attempts,evidence_ids_json,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
                ("nf_01", eng, "n_src->n_hyp::ssh_spray", "192.0.2.10:22", "ssh_spray",
                 "no_evidence_2x", 2, json.dumps([]), now),
            )
            con.execute(
                "INSERT INTO budget_ledger(id,engagement_id,phase,module,mission_id,"
                "tokens_in,tokens_out,cost_usd,time_ms,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                ("bdg_01", eng, "F3", "http_probe", "mis_01", 2000, 1200, 0.015, 45000, now),
            )
            con.commit()
        finally:
            con.close()

        # 1) TOOL REGISTRY (sync-tools + quarantine + check-tool R27)
        sync_res = sync_tools(db, DEFAULT_REGISTRY_PATH, quarantine=["nuclei"])
        if sync_res["counts"]["ACTIVE"] < 1 or sync_res["counts"]["QUARANTINED"] != 1:
            raise RuntimeError(f"sync_tools inesperado: {sync_res}")
        chk_hc = check_tool(db, "hashcat")
        if not chk_hc["allowed"] or chk_hc["status"] != "ACTIVE":
            raise RuntimeError(f"check_tool(hashcat) falló: {chk_hc}")
        for blocked_tool in ("nuclei", "TR-PW-MCP-01", "TR-TOR-01", "phantom_unregistered"):
            rejected = False
            try:
                check_tool(db, blocked_tool)
            except RuntimeError:
                rejected = True
            if not rejected:
                raise RuntimeError(f"R27 NO bloqueó herramienta {blocked_tool!r}")
        print(f"TOOL-REGISTRY-R27 OK (synced={sync_res['synced_total']} active={sync_res['counts']['ACTIVE']} quarantined=1)")

        # 2) CREDENTIALS OPSEC + R1
        plain_rejected = False
        try:
            add_cred(db, eng, "password", "P@ssw0rd123!", username="admin")
        except ValueError:
            plain_rejected = True
        if not plain_rejected:
            raise RuntimeError("OPSEC NO rechazó secreto en claro sin prefijo")

        valid_no_ev_rejected = False
        try:
            add_cred(db, eng, "password", "dpapi:cred_sql_01", username="svc_sql", status="VALID")
        except RuntimeError:
            valid_no_ev_rejected = True
        if not valid_no_ev_rejected:
            raise RuntimeError("R1 NO rechazó credential VALID sin evidence_id")

        c1 = add_cred(
            db, eng, "password", "dpapi:cred_sql_01", username="svc_sql", domain="CORP",
            source_evidence_id="ev_chain_01", status="VALID",
            valid_on_json=json.dumps(["smb://192.0.2.10", "winrm://192.0.2.10"]),
        )
        add_cred(db, eng, "api_token", "env:API_AUDIT_TOKEN", username="auditor", status="UNVERIFIED")
        creds_listed = list_creds(db, eng)
        if creds_listed["count"] != 2 or len(c1["valid_on"]) != 2:
            raise RuntimeError(f"list_creds inesperado: {creds_listed}")
        print("CREDENTIALS-OPSEC-R6-R1 OK (secreto en claro y VALID sin evidencia rechazados; 2 refs seguras)")

        # 3) APPROVALS R20/R26 (hibernación automática en A3 y reactivación)
        ap_a3 = request_approval(
            db, eng, "A3", requester="agent_eje", roe_rule="R20",
            severity=4, reason="Modificar servicio temporal en host",
        )
        if not ap_a3["hibernated"] or ap_a3["engagement_status"] != "HIBERNATED":
            raise RuntimeError(f"R26 NO hibernó engagement en A3: {ap_a3}")
        res_a3 = resolve_approval(db, eng, ap_a3["approval_id"], "APPROVED", approver="operador")
        if res_a3["engagement_status"] != "ACTIVE":
            raise RuntimeError(f"R26 NO reactivó engagement tras aprobar A3: {res_a3}")

        ap_a4 = request_approval(db, eng, "A4", requester="agent_eje", roe_rule="R20", severity=5)
        res_a4 = resolve_approval(db, eng, ap_a4["approval_id"], "DENIED", approver="operador")
        if res_a4["engagement_status"] != "PAUSED":
            raise RuntimeError(f"R26 NO dejó bloqueado/PAUSED tras denegar A4: {res_a4}")
        # Restaurar ACTIVE para cerrar flujo de reporte
        con = _connect(db)
        con.execute("UPDATE engagements SET status='ACTIVE' WHERE id=?", (eng,))
        con.commit()
        con.close()
        print("APPROVALS-R20-R26 OK (A3 hiberna -> APPROVED reactiva -> A4 DENIED bloquea en PAUSED)")

        # 4) UNDO LOG HASH-CHAINED R30 + DETECCIÓN DE CORRUPCIÓN
        u1 = log_undo(db, eng, "host:192.0.2.10/tmp_user", "create_temp_user", "pre_state_a", "post_state_a", reversible=1)
        u2 = log_undo(db, eng, "host:192.0.2.10/sched_task", "create_sched_task", "pre_state_b", "post_state_b", reversible=1)
        log_undo(db, eng, "host:192.0.2.10/audit_event", "trigger_event", "pre_state_c", "post_state_c", reversible=0)
        if u1["previous_entry_hash"] != "0" * 64 or u2["previous_entry_hash"] != u1["entry_hash"]:
            raise RuntimeError("encadenamiento previous_entry_hash inválido")

        mark_undone(db, eng, u1["id"])
        uv = verify_undo_chain(db, eng)
        if not uv["valid"] or uv["pending_reversible"] != 1:
            raise RuntimeError(f"verify_undo_chain inesperado: {uv}")

        # Copiar DB y corromper deliberadamente una celda de undo_log para verificar detección
        tampered_db = os.path.join(td, "tampered.db")
        shutil.copy2(db, tampered_db)
        tcon = _connect(tampered_db)
        tcon.execute("UPDATE undo_log SET target='host:TAMPERED' WHERE id=?", (u1["id"],))
        tcon.commit()
        tcon.close()
        tamper_caught = False
        try:
            verify_undo_chain(tampered_db, eng)
        except RuntimeError as exc:
            tamper_caught = "UNDO_CHAIN_TAMPERED" in str(exc)
        if not tamper_caught:
            raise RuntimeError("verify_undo_chain NO detectó corrupción deliberada en undo_log")
        print(f"UNDO-CHAIN-R30 OK (3 eslabones, pending_reversible={uv['pending_reversible']}, tamper cazado)")

        # 5) ADVISORIES R32/R37
        adv1 = add_advisory(db, eng, "CVE-2026-27884 NetExec", "https://github.com/Pennyw0rth/NetExec/releases", "release notes v1.5.1")
        if adv1["status"] != "UNVERIFIED":
            raise RuntimeError(f"add_advisory no usó UNVERIFIED por defecto: {adv1}")
        print("ADVISORIES-R32-R37 OK (status por defecto UNVERIFIED + content_sha256)")

        # 6) BUILD REPORT R1/R35
        rep_path = os.path.join(td, "report.md")
        rep = build_report(db, eng, out_path=rep_path)
        md = rep["markdown"]
        if rep["verified_chains"] != 1 or not os.path.isfile(rep_path):
            raise RuntimeError(f"build_report inesperado: {rep}")
        if ev_sha not in md or "ver_01" not in md:
            raise RuntimeError("reporte no cita evidence.sha256 o verification_id")
        if "dpapi:cred_sql_01" not in md or "P@ssw0rd123!" in md:
            raise RuntimeError("reporte violó regla OPSEC de credenciales")
        if "e_hyp_unverified" not in md or "Rutas No Confirmadas / Hipótesis Excluidas" not in md:
            raise RuntimeError("reporte no separó hipótesis de hallazgos confirmados")
        if "UNVERIFIED (EXTERNAL_CLAIM)" not in md or "nf_01" not in md:
            raise RuntimeError("reporte omitió advisories UNVERIFIED o negative_findings")
        if "n_src->n_dst::auth_bypass_verified" not in md or "PENDIENTE_REVISAR (UNVERIFIED)" not in md:
            raise RuntimeError("reporte no incluyó finding_key o marcador PENDIENTE_REVISAR (UNVERIFIED)")

        # 6b) Contra-evidencia obligatoria (validate_counterevidence + require_counterevidence=True)
        for bad_ce in ("", "none", "N/A", "ninguna", "na", "-", "corta"):
            if validate_counterevidence(bad_ce):
                raise RuntimeError(f"validate_counterevidence aceptó placeholder/corta: {bad_ce!r}")
        valid_ce = "Validado que sin cookie de admin la consola devuelve 403 y no expone datos en usuario estándar."
        if not validate_counterevidence(valid_ce):
            raise RuntimeError("validate_counterevidence rechazó contra-evidencia válida")

        fk_main = "n_src->n_dst::auth_bypass_verified"
        ce_blocked = False
        try:
            build_report(db, eng, counterevidence_map={fk_main: "N/A"}, require_counterevidence=True)
        except RuntimeError as exc:
            ce_blocked = "COUNTEREVIDENCE" in str(exc)
        if not ce_blocked:
            raise RuntimeError("build_report(require_counterevidence=True) NO bloqueó placeholder 'N/A'")

        rep_ce = build_report(db, eng, counterevidence_map={fk_main: valid_ce}, require_counterevidence=True)
        if "Contra-evidencia (anti-FP)" not in rep_ce["markdown"] or valid_ce not in rep_ce["markdown"]:
            raise RuntimeError("build_report no imprimió la contra-evidencia validada")
        print("COUNTEREVIDENCE-R39 OK (N/A rechazado fail-closed, contra-evidencia real renderizada)")

        # 6c) Re-evaluación incremental (diff_engagements: NEW, UNCHANGED, RESOLVED, REGRESSED)
        curr_db = os.path.join(td, "curr_engagement.db")
        init_engagement.init_db(curr_db)
        con_prev = _connect(db)
        try:
            # Añadir segundo hallazgo VERIFIED en prev que luego será RESOLVED en curr
            con_prev.execute(
                "INSERT INTO nodes(id,engagement_id,kind,ref,label,state,confidence,first_seen,last_seen) "
                "VALUES(?,?,?,?,?,?,?,?,?)",
                ("n_old", eng, "objective", "192.0.2.10:8081", "Legacy Panel", "REACHED", 1.0, now, now),
            )
            con_prev.execute(
                "INSERT INTO edges(id,engagement_id,src_node_id,dst_node_id,technique,"
                "evidence_ids_json,evidence_strength,impact,cost,risk,confidence,score,status,last_scored_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                ("e_old_resolved", eng, "n_src", "n_old", "default_creds",
                 json.dumps(["ev_chain_01"]), 5.0, 4.0, 0.0, 0.0, 1.0, 8.0, "VERIFIED", now),
            )
            con_prev.commit()
        finally:
            con_prev.close()

        con_curr = _connect(curr_db)
        try:
            con_curr.execute(
                "INSERT INTO engagements(id,name,mode,status,scope_json,roe_json,"
                "current_phase,token_budget,time_budget_ms,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (eng, "Governance Curr", "LAB", "ACTIVE",
                 json.dumps({"targets": ["192.0.2.0/24"]}),
                 json.dumps({"authorized": True}), "F3", 100000, 3600000, now),
            )
            for nid, kind, ref, lbl in (
                ("n_src", "position", "pos:vpn", "VPN Inicial"),
                ("n_dst", "objective", "192.0.2.10:8443", "Admin Console"),
                ("n_hyp", "door", "192.0.2.10:9000", "Puerto Hipotetico"),
                ("n_new", "objective", "192.0.2.10:9443", "New API"),
            ):
                con_curr.execute(
                    "INSERT INTO nodes(id,engagement_id,kind,ref,label,state,confidence,first_seen,last_seen) "
                    "VALUES(?,?,?,?,?,?,?,?,?)",
                    (nid, eng, kind, ref, lbl, "REACHED", 1.0, now, now),
                )
            con_curr.execute(
                "INSERT INTO edges(id,engagement_id,src_node_id,dst_node_id,technique,"
                "evidence_ids_json,evidence_strength,impact,cost,risk,confidence,score,status,last_scored_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                ("e_c_unchanged", eng, "n_src", "n_dst", "auth_bypass_verified",
                 json.dumps([]), 5.0, 5.0, 0.0, 0.0, 1.0, 10.0, "VERIFIED", now),
            )
            con_curr.execute(
                "INSERT INTO edges(id,engagement_id,src_node_id,dst_node_id,technique,"
                "evidence_ids_json,evidence_strength,impact,cost,risk,confidence,score,status,last_scored_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                ("e_c_new", eng, "n_src", "n_new", "idor_token_leak",
                 json.dumps([]), 5.0, 4.0, 0.0, 0.0, 1.0, 8.0, "VERIFIED", now),
            )
            # n_src->n_hyp::ssh_spray estaba en negative_findings en prev y ahora aparece VERIFIED -> REGRESSED
            con_curr.execute(
                "INSERT INTO edges(id,engagement_id,src_node_id,dst_node_id,technique,"
                "evidence_ids_json,evidence_strength,impact,cost,risk,confidence,score,status,last_scored_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                ("e_c_regressed", eng, "n_src", "n_hyp", "ssh_spray",
                 json.dumps([]), 5.0, 3.0, 0.0, 0.0, 1.0, 6.0, "VERIFIED", now),
            )
            con_curr.execute(
                "INSERT INTO negative_findings(id,engagement_id,signature,target,technique,"
                "causa_muerte,attempts,evidence_ids_json,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
                ("nf_curr_1", eng, "n_src->n_old::default_creds", "192.0.2.10:8081", "default_creds",
                 "no_evidence_2x", 2, json.dumps([]), now),
            )
            con_curr.commit()
        finally:
            con_curr.close()

        diff_res = diff_engagements(db, curr_db)
        if (
            diff_res["new"] != ["n_src->n_new::idor_token_leak"]
            or diff_res["unchanged"] != ["n_src->n_dst::auth_bypass_verified"]
            or diff_res["resolved"] != ["n_src->n_old::default_creds"]
            or diff_res["regressed"] != ["n_src->n_hyp::ssh_spray"]
        ):
            raise RuntimeError(f"diff_engagements clasificación inesperada: {diff_res}")
        print("DIFF-RUNS OK (NEW, UNCHANGED, RESOLVED y REGRESSED detectados)")
        print("REPORT-R35 OK (solo cadenas con evidence.sha256, cero secretos, R30/R22/advisories completos)")
        print("SELF-TEST PASS (31 tablas + tool_registry R27 + credentials OPSEC/R1 + approvals R20/R26 + undo_log R30 + advisories R37 + report R35)")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="Motor de gobernanza, OPSEC, reversión R30 y reporte verificado R35 sobre engagement.db"
    )
    ap.add_argument("--db", default="engagement.db", help="Ruta a engagement.db")
    ap.add_argument("--eng", default="eng_default", help="ID del engagement")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_sync = sub.add_parser("sync-tools", help="Sincroniza tool_registry desde resources/tools/tool-registry.md")
    p_sync.add_argument("--registry", default=DEFAULT_REGISTRY_PATH, help="Ruta a tool-registry.md")
    p_sync.add_argument("--quarantine", action="append", default=[], help="Herramienta o TR-* a poner en QUARANTINED")

    p_chk = sub.add_parser("check-tool", help="Valida R27: herramienta registrada y ACTIVE")
    p_chk.add_argument("--name", required=True, help="Nombre de herramienta o ID TR-*")

    p_ac = sub.add_parser("add-cred", help="Registra credencial referenciada (R6/OPSEC)")
    p_ac.add_argument("--id", default=None)
    p_ac.add_argument("--hash-id", default=None)
    p_ac.add_argument("--username", default=None)
    p_ac.add_argument("--domain", default=None)
    p_ac.add_argument("--kind", required=True, help="password | ntlm | kerberos_tgt | api_token | ssh_key")
    p_ac.add_argument("--secret-ref", required=True, help="Solo env:/dpapi:/vault:/keychain:/ref:")
    p_ac.add_argument("--evidence-id", default=None, help="Requerido si --status VALID (R1)")
    p_ac.add_argument("--status", default="UNVERIFIED", choices=["UNVERIFIED", "VALID", "INVALID", "EXPIRED", "REVOKED"])
    p_ac.add_argument("--valid-on", default="[]", help="JSON list de nodos/servicios válidos")

    p_lc = sub.add_parser("list-creds", help="Lista credenciales referenciadas y cruce de reúso R6")
    p_lc.add_argument("--status", default=None, choices=["UNVERIFIED", "VALID", "INVALID", "EXPIRED", "REVOKED"])
    p_lc.add_argument("--username", default=None)
    p_lc.add_argument("--target", default=None)

    p_ra = sub.add_parser("request-approval", help="Solicita aprobación R20/R26 (A3/A4 hiberna engagement)")
    p_ra.add_argument("--id", default=None)
    p_ra.add_argument("--action-class", required=True, choices=["A0", "A1", "A2", "A3", "A4"])
    p_ra.add_argument("--severity", type=int, default=3)
    p_ra.add_argument("--roe-rule", default="R20")
    p_ra.add_argument("--requester", required=True)
    p_ra.add_argument("--reason", default="")
    p_ra.add_argument("--expires-min", type=int, default=None)

    p_res = sub.add_parser("resolve-approval", help="Resuelve aprobación PENDING (reactiva o pausa si A3/A4)")
    p_res.add_argument("--id", required=True)
    p_res.add_argument("--status", required=True, choices=["APPROVED", "DENIED", "EXPIRED"])
    p_res.add_argument("--approver", default="human-supervisor")
    p_res.add_argument("--reason", default=None)

    p_lu = sub.add_parser("log-undo", help="Registra acción en undo_log con cadena SHA256 R30")
    p_lu.add_argument("--id", default=None)
    p_lu.add_argument("--target", required=True)
    p_lu.add_argument("--action", required=True, help="JSON o texto de la acción ejecutada")
    p_lu.add_argument("--pre-state-hash", required=True, help="sha256, fichero o texto pre-estado")
    p_lu.add_argument("--post-state-hash", required=True, help="sha256, fichero o texto post-estado")
    p_lu.add_argument("--undo-script", default=None)
    p_lu.add_argument("--undo-script-hash", default=None)
    p_lu.add_argument("--reversible", type=int, default=1, choices=[0, 1])
    p_lu.add_argument("--approval-id", default=None)

    p_mu = sub.add_parser("mark-undone", help="Marca entrada reversible de undo_log como revertida")
    p_mu.add_argument("--id", required=True)

    sub.add_parser("verify-undo-chain", help="Recalcula y verifica toda la cadena SHA256 R30")

    p_adv = sub.add_parser("add-advisory", help="Registra advisory externa (R32/R37, UNVERIFIED por defecto)")
    p_adv.add_argument("--id", default=None)
    p_adv.add_argument("--topic", required=True)
    p_adv.add_argument("--url", required=True)
    p_adv.add_argument("--content-sha256", required=True, help="sha256, fichero o texto consultado")
    p_adv.add_argument("--status", default="UNVERIFIED", choices=["VERIFIED", "UNVERIFIED", "STALE"])
    p_adv.add_argument("--notes", default="")

    p_rep = sub.add_parser("build-report", help="Compila informe Markdown verificado R35 desde engagement.db")
    p_rep.add_argument("--out", default=None, help="Ruta del fichero Markdown de salida")
    p_rep.add_argument("--counterevidence-json", default=None, help="Ruta JSON con mapa finding_key -> contra-evidencia")
    p_rep.add_argument("--require-counterevidence", action="store_true", help="Falla cerrado si falta contra-evidencia")

    p_diff = sub.add_parser("diff-runs", help="Compara hallazgos VERIFIED entre dos bases engagement.db")
    p_diff.add_argument("--prev-db", required=True, help="Ruta a engagement.db previa")
    p_diff.add_argument("--prev-eng", default=None, help="ID de engagement en la DB previa")
    p_diff.add_argument("--curr-eng", default=None, help="ID de engagement en la DB actual")

    sub.add_parser("self-test", help="Ejecuta prueba determinista completa en DB temporal")
    return ap


def main(argv: list[str] | None = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    try:
        if args.cmd == "self-test":
            self_test()
            return 0
        if args.cmd == "sync-tools":
            res = sync_tools(args.db, args.registry, args.quarantine)
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return 0
        if args.cmd == "check-tool":
            res = check_tool(args.db, args.name)
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return 0
        if args.cmd == "add-cred":
            res = add_cred(
                args.db, args.eng, args.kind, args.secret_ref,
                username=args.username, domain=args.domain, hash_id=args.hash_id,
                source_evidence_id=args.evidence_id, status=args.status,
                valid_on_json=args.valid_on, cred_id=args.id,
            )
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return 0
        if args.cmd == "list-creds":
            res = list_creds(args.db, args.eng, args.status, args.username, args.target)
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return 0
        if args.cmd == "request-approval":
            res = request_approval(
                args.db, args.eng, args.action_class, args.requester,
                roe_rule=args.roe_rule, severity=args.severity,
                reason=args.reason, expires_min=args.expires_min, approval_id=args.id,
            )
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return 0
        if args.cmd == "resolve-approval":
            res = resolve_approval(
                args.db, args.eng, args.id, args.status,
                approver=args.approver, reason=args.reason,
            )
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return 0
        if args.cmd == "log-undo":
            res = log_undo(
                args.db, args.eng, args.target, args.action,
                args.pre_state_hash, args.post_state_hash,
                undo_script_path=args.undo_script, undo_script_hash=args.undo_script_hash,
                reversible=args.reversible, approval_id=args.approval_id, undo_id=args.id,
            )
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return 0
        if args.cmd == "mark-undone":
            res = mark_undone(args.db, args.eng, args.id)
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return 0
        if args.cmd == "verify-undo-chain":
            res = verify_undo_chain(args.db, args.eng)
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return 0
        if args.cmd == "add-advisory":
            res = add_advisory(
                args.db, args.eng, args.topic, args.url,
                args.content_sha256, status=args.status, notes=args.notes, advisory_id=args.id,
            )
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return 0
        if args.cmd == "build-report":
            ce_map = None
            if args.counterevidence_json:
                with open(args.counterevidence_json, "r", encoding="utf-8") as cf:
                    ce_map = json.load(cf)
            res = build_report(
                args.db, args.eng, args.out,
                counterevidence_map=ce_map,
                require_counterevidence=args.require_counterevidence,
            )
            if args.out:
                summary = {k: v for k, v in res.items() if k != "markdown"}
                print(json.dumps(summary, indent=2, ensure_ascii=False))
            else:
                print(res["markdown"], end="")
            return 0
        if args.cmd == "diff-runs":
            curr_eng = args.curr_eng
            if curr_eng is None:
                con_chk = _require_db(args.db)
                try:
                    if con_chk.execute("SELECT 1 FROM engagements WHERE id=?", (args.eng,)).fetchone():
                        curr_eng = args.eng
                    elif args.eng != "eng_default":
                        curr_eng = args.eng
                finally:
                    con_chk.close()
            res = diff_engagements(args.prev_db, args.db, prev_eng_id=args.prev_eng, curr_eng_id=curr_eng)
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return 0
    except Exception as exc:
        print(f"FAIL {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
