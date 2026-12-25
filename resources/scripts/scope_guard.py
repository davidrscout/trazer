#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Fail-closed authorization check shared by network CLIs.

This enforces the operator's local engagement scope before a network call. It
is a workflow guard, not a substitute for the target owner's authorization.
"""
from __future__ import annotations

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import route_rank  # noqa: E402
import engagement_runner  # noqa: E402


def require_active_scope(db_path: str, engagement_id: str, target: str) -> dict:
    """Return engagement/target details or raise before any active operation."""
    if not db_path:
        raise RuntimeError("R33 SCOPE_REQUIRED: indica --db con un engagement autorizado")
    if not engagement_id:
        raise RuntimeError("R33 ENGAGEMENT_REQUIRED: indica --eng con el ID del engagement")
    if not target or not target.strip():
        raise RuntimeError("R33 TARGET_REQUIRED: destino vacío")
    if not os.path.isfile(db_path):
        raise RuntimeError(f"R33 SCOPE_DB_MISSING: no existe la base de alcance: {db_path}")

    con = route_rank._connect(db_path)
    try:
        row = con.execute(
            "SELECT status, scope_json, roe_json FROM engagements WHERE id=?", (engagement_id,)
        ).fetchone()
        if not row:
            raise RuntimeError(f"R33 ENGAGEMENT_UNKNOWN: {engagement_id}")
        if row["status"] not in ("INIT", "ACTIVE"):
            raise RuntimeError(f"R33 ENGAGEMENT_INACTIVE: estado={row['status']}")
        try:
            scope_data = json.loads(row["scope_json"] or "{}")
        except (TypeError, json.JSONDecodeError) as exc:
            raise RuntimeError("R33 SCOPE_INVALID: scope_json no es JSON válido") from exc
        try:
            roe_data = json.loads(row["roe_json"] or "{}")
        except (TypeError, json.JSONDecodeError) as exc:
            raise RuntimeError("R33 ROE_INVALID: roe_json no es JSON válido") from exc
        allowed, reason = engagement_runner.evaluate_roe_target(target, scope_data, roe_data)
        if not allowed:
            raise RuntimeError(reason)
        return {"engagement_id": engagement_id, "status": row["status"], "target": target}
    finally:
        con.close()
