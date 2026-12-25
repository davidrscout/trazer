#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Bounded TCP port scanner with a fail-closed engagement scope gate."""
from __future__ import annotations

import argparse
import concurrent.futures
import contextlib
import io
import os
import socket
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import engagement_runner  # noqa: E402
from scope_guard import require_active_scope  # noqa: E402

MAX_WORKERS = 128


def parse_ports(value: str) -> range:
    try:
        if "-" in value:
            first, last = value.split("-", 1)
            start, end = int(first), int(last)
        else:
            start = end = int(value)
    except (TypeError, ValueError) as exc:
        raise argparse.ArgumentTypeError("usa un puerto o rango como 22 o 1-1024") from exc
    if not (1 <= start <= end <= 65535):
        raise argparse.ArgumentTypeError("el rango debe estar entre 1 y 65535")
    return range(start, end + 1)


def scan_ports(host: str, ports: range, workers: int, timeout: float, on_open=None) -> list[int]:
    addresses = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    unique = []
    seen = set()
    for family, socktype, proto, _canonname, sockaddr in addresses:
        key = (family, sockaddr[0])
        if key not in seen:
            unique.append((family, socktype, proto, sockaddr))
            seen.add(key)
    if not unique:
        raise RuntimeError(f"no hay direcciones TCP para {host!r}")

    def check(port: int) -> int | None:
        for family, socktype, proto, base_addr in unique:
            addr = (base_addr[0], port, *base_addr[2:]) if family == socket.AF_INET6 else (base_addr[0], port)
            try:
                with socket.socket(family, socktype, proto) as sock:
                    sock.settimeout(timeout)
                    if sock.connect_ex(addr) == 0:
                        return port
            except OSError:
                continue
        return None

    found: list[int] = []
    chunk_size = max(workers * 4, 256)
    port_list = list(ports)
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        for idx in range(0, len(port_list), chunk_size):
            batch = port_list[idx:idx + chunk_size]
            futs = [pool.submit(check, p) for p in batch]
            for fut in concurrent.futures.as_completed(futs):
                res = fut.result()
                if res is not None:
                    found.append(res)
                    if on_open is not None:
                        on_open(res)
    return sorted(found)


def self_test() -> None:
    """Use loopback only; prove scope allow and deny paths without external traffic."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    with tempfile.TemporaryDirectory(prefix="portscan_scope_test_") as td:
        db = os.path.join(td, "engagement.db")
        engagement_runner.start_engagement(
            db, "eng_portscan_test", "portscan self-test", ["127.0.0.1"], mode="LAB"
        )
        require_active_scope(db, "eng_portscan_test", "127.0.0.1")
        with contextlib.redirect_stderr(io.StringIO()):
            denied = main(["192.0.2.1", "--ports", str(port), "--workers", "1",
                           "--db", db, "--eng", "eng_portscan_test"]) == 2
        if not denied:
            listener.close()
            raise RuntimeError("R33 CLI no bloqueó el destino fuera de alcance")
        found = scan_ports("127.0.0.1", range(port, port + 1), workers=1, timeout=0.5)
        listener.close()
        if found != [port]:
            raise RuntimeError(f"puerto loopback abierto no detectado: esperado={port}, hallado={found}")
        if not os.path.isfile(db):
            raise RuntimeError("self-test no dejó la DB aislada esperada")
    print("R33-SCOPE OK (loopback permitido; 192.0.2.1 bloqueado antes de conectar)")
    print("TCP-PORTSCAN OK (listener loopback detectado; no se envió tráfico externo)")
    print("SELF-TEST PASS")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Escáner TCP acotado con comprobación R33")
    parser.add_argument("host", nargs="?", help="IP o dominio incluido en el scope del engagement")
    parser.add_argument("--ports", required=False, type=parse_ports, help="puerto o rango explícito, ej. 22 o 1-1024")
    parser.add_argument("--workers", type=int, default=32, help=f"concurrencia (1-{MAX_WORKERS}; por defecto 32)")
    parser.add_argument("--timeout", type=float, default=0.7, help="timeout TCP por dirección (0.1-5 s)")
    parser.add_argument("--db", default="engagement.db", help="DB del engagement con scope registrado")
    parser.add_argument("--eng", default="eng_default", help="ID del engagement activo")
    parser.add_argument("--self-test", action="store_true", help="prueba local en loopback, sin tráfico externo")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.self_test:
        self_test()
        return 0
    if not args.host:
        parser.error("indica un host dentro del scope")
    if args.ports is None:
        parser.error("--ports es obligatorio; el rango no se amplía por defecto")
    if not 1 <= args.workers <= MAX_WORKERS:
        parser.error(f"--workers debe estar entre 1 y {MAX_WORKERS}")
    if not 0.1 <= args.timeout <= 5:
        parser.error("--timeout debe estar entre 0.1 y 5 segundos")
    try:
        # The gate runs before DNS resolution or any socket creation.
        require_active_scope(args.db, args.eng, args.host)
        results = scan_ports(
            args.host,
            args.ports,
            args.workers,
            args.timeout,
            on_open=lambda p: print(f"OPEN {p}", flush=True),
        )
    except Exception as exc:
        print(f"FAIL {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    print("DONE", results)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
