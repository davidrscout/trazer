#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Read an explicitly scoped SMB path using the BackupRequest create context."""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import os
import re
import sys
import tempfile

from scope_guard import require_active_scope


def unc_host(path: str) -> str:
    normalized = path.replace("/", "\\")
    match = re.match(r"^\\\\([^\\]+)\\([^\\]+)(?:\\.*)?$", normalized)
    if not match:
        raise ValueError("la ruta debe ser UNC completa: \\\\host\\share\\ruta")
    return match.group(1)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Lectura SMB con BackupRequest y compuerta de alcance R33"
    )
    parser.add_argument("unc_path", nargs="?", default=os.environ.get("SMB_PATH", ""), help="ruta UNC dentro del scope")
    parser.add_argument("local_out", nargs="?", default=os.environ.get("SMB_OUT", "smb_read_output.bin"))
    parser.add_argument("--db", default=os.environ.get("ENGAGEMENT_DB", "engagement.db"), help="DB de alcance")
    parser.add_argument("--eng", default=os.environ.get("ENGAGEMENT_ID", "eng_default"), help="ID del engagement activo")
    parser.add_argument("--self-test", action="store_true", help="comprueba el parser UNC sin red ni credenciales")
    return parser


def self_test() -> None:
    good = unc_host(r"\\lab.example\share\folder\file.txt")
    if good != "lab.example":
        raise RuntimeError(f"parser UNC inesperado: {good!r}")
    for bad in ("lab.example/share/file", r"\\lab.example", "\\\\lab.example\\"):
        try:
            unc_host(bad)
        except ValueError:
            continue
        raise RuntimeError(f"parser UNC aceptó ruta incompleta: {bad!r}")
    import engagement_runner
    with tempfile.TemporaryDirectory(prefix="smb_scope_test_") as td:
        db = os.path.join(td, "engagement.db")
        engagement_runner.start_engagement(
            db, "eng_smb_test", "SMB self-test", ["127.0.0.1"], mode="LAB"
        )
        with contextlib.redirect_stderr(io.StringIO()):
            rc = main([r"\\192.0.2.1\share\file.txt", os.path.join(td, "blocked.bin"),
                       "--db", db, "--eng", "eng_smb_test"])
        if rc != 2 or os.path.exists(os.path.join(td, "blocked.bin")):
            raise RuntimeError("R33 CLI SMB no bloqueó el destino fuera de alcance antes del acceso")
    print("UNC-PARSER OK (UNC válido aceptado; rutas incompletas rechazadas)")
    print("R33-SCOPE OK (destino fuera de alcance bloqueado antes de cargar smbclient)")
    print("SELF-TEST PASS (sin red ni credenciales)")


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.self_test:
        self_test()
        return 0
    if not args.unc_path:
        parser.error("indica una ruta UNC")
    try:
        target_host = unc_host(args.unc_path)
        configured_host = os.environ.get("SMB_HOST", "").strip()
        if configured_host and configured_host.lower().rstrip(".") != target_host.lower().rstrip("."):
            raise RuntimeError("SMB_HOST no coincide con el host de la ruta UNC")
        # The gate runs before importing the SMB client or opening a network session.
        require_active_scope(args.db, args.eng, target_host)
    except Exception as exc:
        print(f"FAIL {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2

    user = os.environ.get("SMB_USER", "").strip()
    password = os.environ.get("SMB_PASS", "")
    if not (user and password):
        print("Error: define SMB_USER y SMB_PASS en variables de entorno.", file=sys.stderr)
        return 2

    try:
        import smbclient
        import smbprotocol.open as sop
        from smbprotocol.create_contexts import SMB2CreateContextRequest
    except ImportError as exc:
        print(f"Error: falta la dependencia smbprotocol/smbclient: {exc}", file=sys.stderr)
        return 2

    original_create = sop.Open.create

    def create_with_backup(self, *args, **kwargs):
        ctx = SMB2CreateContextRequest()
        ctx["buffer_name"] = b"BackupRequest"
        ctx["buffer_data"] = b""
        kwargs["create_contexts"] = [ctx]
        return original_create(self, *args, **kwargs)

    if not os.environ.get("NOCTX"):
        sop.Open.create = create_with_backup
    smbclient.ClientConfig(username=user, password=password)

    out_path = os.path.abspath(args.local_out)
    created = False
    digest = hashlib.sha256()
    total = 0
    try:
        # Exclusive creation prevents accidental replacement of local evidence/data.
        with open(out_path, "xb") as fout:
            created = True
            with smbclient.open_file(args.unc_path, mode="rb", create_options=0x00004000) as fin:
                while True:
                    chunk = fin.read(1024 * 1024)
                    if not chunk:
                        break
                    fout.write(chunk)
                    digest.update(chunk)
                    total += len(chunk)
            fout.flush()
            os.fsync(fout.fileno())
    except Exception as exc:
        if created:
            try:
                os.remove(out_path)
            except OSError:
                pass
        print(f"FAIL {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1

    print(f"READ {total} bytes SHA256={digest.hexdigest()}")
    print("SAVED", out_path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
