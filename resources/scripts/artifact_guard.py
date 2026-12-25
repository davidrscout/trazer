#!/usr/bin/env python3
"""artifact_guard.py — guardia de ejecución de artefactos a nivel de comando.

Cierra el hueco del sandbox duro de ARTEX (eje «sandbox de ejecución de artefactos
con egress y namespace») CON DISCIPLINA portable: antes de ejecutar un artefacto
de un engagement (comando generado, binario bajado/decodificado, script del
target), el guardia clasifica sus señales, fija nivel y decide:

  LOG      ejecutar y loggear (sin señales)
  APPROVE  necesita un sí explícito (egress acotado, destructivo dentro del sandbox)
  BLOCK    no se ejecuta sin aprobación (--approved lo promueve a LOG)

Señales (peso fijo, determinista — la tabla completa vive en KB-ARTG-01):
  EGRESS       red/scan saliente (curl, nmap, ssh, dig, sqlmap…)        → MED
  OPAQUE       artefacto no inspeccionable (ELF/PE/Mach-O, sh -c, eval) → HIGH
  DESTRUCTIVO  rm/mv/dd/tee/chmod/kill/sed -i/redirección «>»           → MED dentro
               del sandbox; si el destino cae fuera → ESCAPE
  PRIVILEGIADO sudo/su/doas/runas/pkexec                                → HIGH
  ESCAPE       escritura/ejecución fuera de --sandbox o traversal «..»  → CRITICAL

nivel = máximo de señales presentes; sin señales → LOW.
Regla de combinación: ESCAPE + EGRESS (phone-home desde el host) → CRITICAL.
decisión: LOW→LOG · MED→APPROVE · HIGH→BLOCK · CRITICAL→BLOCK.

`--approved` promueve APPROVE/BLOCK a LOG (queda registrado como APPROVED).
`--log --db DB --eng E` escribe la decisión en la tabla `decisions`
(cause='artifact_guard:<nivel>', result=decisión) — trazabilidad R1/R30.

Uso:
  python -B artifact_guard.py [--sandbox DIR] [--approved]
                              [--log --db DB --eng E] -- cmd [args...]
  python -B artifact_guard.py --self-test

Portable: solo stdlib. Cero red (el guardia NO ejecuta el comando: lo juzga).
Códigos: 0 LOG · 1 APPROVE · 2 BLOCK · 3 fail-closed (vacío, --log sin DB/eng,
fallo al loggear, uso incorrecto).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sqlite3
import sys
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))

RANK = {"LOW": 0, "MED": 1, "HIGH": 2, "CRITICAL": 3}
LEVEL_OF_SIGNAL = {
    "EGRESS": "MED",
    "OPAQUE": "HIGH",
    "DESTRUCTIVO": "MED",
    "PRIVILEGIADO": "HIGH",
    "ESCAPE": "CRITICAL",
}

EGRESS_BINS = {
    "curl", "wget", "nc", "ncat", "socat", "ssh", "scp", "sftp", "ftp",
    "dig", "nslookup", "host", "ping", "whois", "telnet", "responder",
    "nmap", "masscan", "rustscan", "gobuster", "ffuf", "wfuzz", "hydra",
    "medusa", "sqlmap", "nikto", "whatweb", "enum4linux", "enum4linux-ng",
    "smbclient", "smbmap", "rpcclient", "crackmapexec", "nxc", "ldapsearch",
    "httpx", "subfinder", "katana", "nuclei", "naabu", "waybackurls", "gau",
    "impacket-smbclient", "impacket-psexec", "impacket-wmiexec", "impacket-secretsdump",
}
PRIVILEGED_BINS = {"sudo", "doas", "su", "runas", "pkexec"}
DESTRUCTIVE_BINS = {
    "rm", "rmdir", "mv", "cp", "dd", "tee", "chmod", "chown", "touch",
    "ln", "mkdir", "truncate", "kill", "pkill", "shutdown", "reboot",
    "mkfs", "format", "sed",  # sed solo cuenta con -i (se filtra abajo)
}
INTERPRETERS = {
    "sh", "bash", "zsh", "dash", "fish", "python", "python3", "perl",
    "ruby", "node", "pwsh", "powershell", "cmd",
}
OPAQUE_MAGIC = (b"\x7fELF", b"MZ", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe",
                b"\xfe\xed\xfa\xcf", b"\xca\xfe\xba\xbe")
REDIRECT_RE = re.compile(r"^(?:\d?>{1,2}|&>?|>>?)$")


class _Parser(argparse.ArgumentParser):
    """Uso incorrecto → rc=3 (fail-closed), no el 2 de argparse (colisiona con BLOCK)."""

    def error(self, message: str) -> None:  # type: override
        self.print_usage(sys.stderr)
        print(f"[artifact_guard] FAIL-CLOSED (uso): {message}", file=sys.stderr)
        raise SystemExit(3)


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _is_path_like(tok: str) -> bool:
    return ("/" in tok or "\\" in tok or tok.startswith(".")
            or tok.startswith("~") or re.match(r"^[A-Za-z]:[\\/]", tok))


def _resolve(tok: str, sandbox: str) -> str:
    """Resuelve un token contra el sandbox: relativo → vive dentro (cwd=sandbox)."""
    if os.path.isabs(tok) or re.match(r"^[A-Za-z]:[\\/]", tok):
        return tok
    return os.path.join(sandbox, tok)


def _outside_sandbox(tok: str, sandbox: str) -> bool:
    """True si el token de ruta cae FUERA del sandbox (absoluta externa, ~, ..)."""
    if tok.startswith("~") or ".." in tok.replace("\\", "/").split("/"):
        return True
    if _is_path_like(tok):
        resolved = _resolve(tok, sandbox)
        if os.path.isabs(resolved) or re.match(r"^[A-Za-z]:[\\/]", resolved):
            real = os.path.normcase(os.path.realpath(resolved))
            sb = os.path.normcase(os.path.realpath(sandbox))
            return not (real == sb or real.startswith(sb + os.sep))
    return False  # relativa → vive dentro del sandbox (cwd = sandbox)


def _magic_of(path: str) -> bytes:
    try:
        with open(path, "rb") as fh:
            return fh.read(4)
    except OSError:
        return b""


def _is_text_file(path: str) -> bool:
    try:
        with open(path, "rb") as fh:
            chunk = fh.read(1024)
        chunk.decode("utf-8")
        return True
    except (OSError, UnicodeDecodeError):
        return False


def classify(cmd: list[str], sandbox: str) -> tuple[list[dict], str]:
    """Devuelve (señales, nivel). Señales = [{name, level, why}] en orden estable."""
    signals: list[dict] = []

    def add(name: str, why: str) -> None:
        if name in {s["name"] for s in signals}:
            return
        signals.append({"name": name, "level": LEVEL_OF_SIGNAL[name], "why": why})

    if not cmd:
        return signals, "LOW"

    base = os.path.basename(cmd[0]).lower()
    base_stem = base.split(".")[0]

    # ── Egress: binario de red/scan en el token 0 O en cualquier argumento ─
    #    (cubre «sudo nmap», «xargs curl»…). Limitación documentada: lo que
    #    vive DENTRO de un «ssh host …» o de un «sh -c "…"» no se parsea aquí.
    egress_hit = base in EGRESS_BINS or base_stem in EGRESS_BINS or any(
        os.path.basename(a).lower() in EGRESS_BINS for a in cmd[1:]
    )

    # ── Binario ejecutado: ¿opaque? ¿system? ──────────────────────────────
    first = cmd[0]
    first_resolved = _resolve(first, sandbox)
    first_exists = os.path.isfile(first_resolved)
    if first_exists:
        magic = _magic_of(first_resolved)
        if magic.startswith(OPAQUE_MAGIC):
            add("OPAQUE", f"{first} es binario nativo (magic {magic[:4].hex()}) — no inspeccionable")
        elif not _is_text_file(first_resolved):
            add("OPAQUE", f"{first} no es texto — no inspeccionable")
        else:
            # Script inspeccionable: si es absoluta y fuera del sandbox → ESCAPE.
            if _is_path_like(first) and _outside_sandbox(first, sandbox):
                add("ESCAPE", f"ejecuta {first} fuera del sandbox")
    else:
        # Nombre por PATH: sets conocidos.
        if base in PRIVILEGED_BINS:
            add("PRIVILEGIADO", f"{base} pide privilegios")
        if base in {"eval", "xargs"}:
            add("OPAQUE", f"{base} ejecuta dinámicamente lo que recibe")

    if egress_hit:
        add("EGRESS", f"{base} (o un argumento) hace red/scan saliente")

    # ── Intérpretes: -c/-e → OPAQUE (+EGRESS si el string lleva red);
    #    sin fichero inspeccionable → OPAQUE ────────────────────────────────
    if base in INTERPRETERS or base_stem in INTERPRETERS:
        c_args = [cmd[i + 1] for i, a in enumerate(cmd[1:])
                  if a in ("-c", "-e") and i + 1 < len(cmd)]
        file_arg = next((a for a in cmd[1:]
                         if not a.startswith("-") and os.path.isfile(_resolve(a, sandbox))),
                        None)
        if c_args:
            add("OPAQUE", "intérprete con -c/-e: comando compuesto no acotable")
            joined = " ".join(c_args).lower()
            if any(re.search(rf"\b{re.escape(b)}\b", joined) for b in EGRESS_BINS):
                add("EGRESS", "el comando compuesto hace red saliente")
        elif file_arg is None:
            add("OPAQUE", "intérprete sin fichero (lee stdin/pipe): no inspeccionable")
        elif _outside_sandbox(file_arg, sandbox):
            add("ESCAPE", f"ejecuta {file_arg} fuera del sandbox")

    # ── Binarios destructivos + rutas de destino ──────────────────────────
    if base in DESTRUCTIVE_BINS or base_stem in DESTRUCTIVE_BINS:
        if base == "sed" and not any(a.startswith("-") and "i" in a for a in cmd[1:]):
            pass  # sed sin -i: filtro puro, no destructivo
        else:
            paths = [a for a in cmd[1:] if _is_path_like(a) and not a.startswith("-")]
            outside = [p for p in paths if _outside_sandbox(p, sandbox)]
            if outside:
                add("ESCAPE", f"{base} escribe fuera del sandbox: {', '.join(outside)}")
            else:
                add("DESTRUCTIVO", f"{base} muta estado (dentro del sandbox)")

    # ── Redirecciones: «>», «>>», «2>» … destino fuera → ESCAPE ───────────
    for i, tok in enumerate(cmd):
        if REDIRECT_RE.match(tok) and i + 1 < len(cmd):
            dest = cmd[i + 1]
            if _is_path_like(dest):
                if _outside_sandbox(dest, sandbox):
                    add("ESCAPE", f"redirección «{tok}» escribe fuera del sandbox: {dest}")
                else:
                    add("DESTRUCTIVO", f"redirección «{tok}» escribe dentro del sandbox")
            break

    # ── Egress implícito: binarios de scan/egress pasados como argumentos ─
    #    (p. ej. «ssh target nmap …» o «xargs curl»): el segundo token de
    #    pipes nunca se juzga aquí; limitación documentada en KB-ARTG-01.

    # ── Regla de combinación: ESCAPE + EGRESS → CRITICAL ──────────────────
    names = {s["name"] for s in signals}
    if "ESCAPE" in names and "EGRESS" in names:
        add("ESCAPE", "ESCAPE+EGRESS: phone-home desde el host (combinación CRITICAL)")

    level = "LOW"
    for s in signals:
        if RANK[s["level"]] > RANK[level]:
            level = s["level"]
    if "ESCAPE" in names and "EGRESS" in names:
        level = "CRITICAL"
    return signals, level


def decide(signals: list[dict], level: str, approved: bool) -> str:
    if approved:
        return "LOG"
    return {"LOW": "LOG", "MED": "APPROVE", "HIGH": "BLOCK", "CRITICAL": "BLOCK"}[level]


RC_OF = {"LOG": 0, "APPROVE": 1, "BLOCK": 2}


def render(cmd: list[str], signals: list[dict], level: str, decision: str,
           approved: bool, sandbox: str) -> str:
    lines = [f"GUARD: {' '.join(cmd)}"]
    lines.append(f"sandbox: {sandbox}")
    if signals:
        for s in signals:
            lines.append(f"señal:    {s['name']:<12} {s['level']:<8} {s['why']}")
    else:
        lines.append("señal:    (ninguna)")
    lines.append(f"nivel:    {level}")
    note = " (promovido por --approved)" if approved and decision == "LOG" else ""
    lines.append(f"decisión: {decision}{note}")
    return "\n".join(lines)


def log_decision(db: str, eng: str, cmd: list[str], signals: list[dict],
                 level: str, decision: str, approved: bool) -> None:
    con = sqlite3.connect(db)
    try:
        con.execute("PRAGMA foreign_keys=ON")
        con.execute(
            "INSERT INTO decisions(id,engagement_id,mission_id,cause,evidence_ids_json,"
            "action,expected_signal,actual_signal,result,reasoning_json,created_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (
                f"dec-ag-{abs(hash(tuple(cmd))) % (10 ** 8):08d}",
                eng, None,
                f"artifact_guard:{level}",
                "[]",
                " ".join(cmd),
                "ejecución segura dentro del sandbox",
                ",".join(s["name"] for s in signals) or "(ninguna)",
                f"{decision}{'-APPROVED' if approved and decision == 'LOG' else ''}",
                json.dumps({"signals": signals, "level": level,
                            "decision": decision, "approved": approved},
                           ensure_ascii=False),
                _now_iso(),
            ),
        )
        con.commit()
    finally:
        con.close()


# --------------------------------------------------------------------------
# Self-test: fixture determinista con sandbox real en tempdir
# --------------------------------------------------------------------------
def self_test() -> int:
    import tempfile

    failures: list[str] = []

    def check(name: str, cond: bool, detail: str = "") -> None:
        if cond:
            print(f"  [ok] {name}")
        else:
            print(f"  [FAIL] {name} {detail}")
            failures.append(name)

    with tempfile.TemporaryDirectory(prefix="artg_") as td:
        sb = os.path.join(td, "sandbox")
        os.makedirs(sb)
        with open(os.path.join(sb, "evil.elf"), "wb") as fh:
            fh.write(b"\x7fELF" + b"\x00" * 60)
        with open(os.path.join(sb, "script.sh"), "w", encoding="utf-8") as fh:
            fh.write("#!/bin/sh\necho hola\n")
        with open(os.path.join(sb, "data.txt"), "w", encoding="utf-8") as fh:
            fh.write("datos de prueba\n")
        outside = os.path.join(td, "outro")
        os.makedirs(outside)

        def run(argv: list[str]) -> tuple[int, str]:
            import io
            import contextlib
            import subprocess

            p = subprocess.run(
                [sys.executable, "-B", os.path.join(HERE, "artifact_guard.py"),
                 "--sandbox", sb, *argv],
                capture_output=True, text=True, encoding="utf-8", errors="replace")
            return p.returncode, p.stdout + p.stderr

        # 1-2 · Sin señales → LOW/LOG rc=0
        rc, out = run(["--", "ls", "-la"])
        check("ls -la → LOW/LOG rc=0", rc == 0 and "LOW" in out and "LOG" in out, out)
        rc, out = run(["--", "cat", "data.txt"])
        check("cat data.txt (lectura dentro) → LOW/LOG rc=0", rc == 0, out)

        # 3-4 · Egress → MED/APPROVE rc=1
        rc, out = run(["--", "curl", "http://127.0.0.1:8095/flag.txt"])
        check("curl → EGRESS MED/APPROVE rc=1",
              rc == 1 and "EGRESS" in out and "APPROVE" in out, out)
        rc, out = run(["--", "nmap", "-sV", "127.0.0.1"])
        check("nmap → EGRESS MED/APPROVE rc=1", rc == 1 and "EGRESS" in out, out)

        # 5 · Binario nativo → OPAQUE HIGH/BLOCK rc=2
        rc, out = run(["--", os.path.join(sb, "evil.elf")])
        check("evil.elf (ELF) → OPAQUE HIGH/BLOCK rc=2",
              rc == 2 and "OPAQUE" in out and "BLOCK" in out, out)

        # 6 · Privilegio + egress → HIGH/BLOCK (el peso manda)
        rc, out = run(["--", "sudo", "nmap", "-sV", "127.0.0.1"])
        check("sudo nmap → PRIVILEGIADO+EGRESS HIGH/BLOCK rc=2",
              rc == 2 and "PRIVILEGIADO" in out and "BLOCK" in out, out)

        # 7 · Escritura fuera del sandbox → ESCAPE CRITICAL/BLOCK rc=2
        rc, out = run(["--", "cp", "data.txt", os.path.join(outside, "copia.txt")])
        check("cp a fuera del sandbox → ESCAPE CRITICAL/BLOCK rc=2",
              rc == 2 and "ESCAPE" in out and "CRITICAL" in out, out)
        rc, out = run(["--", "rm", "-rf", ".."])
        check("rm -rf .. → traversal ESCAPE CRITICAL rc=2",
              rc == 2 and "ESCAPE" in out, out)

        # 8 · Destructivo dentro → MED/APPROVE rc=1
        rc, out = run(["--", "rm", "-rf", "data.txt"])
        check("rm dentro del sandbox → DESTRUCTIVO MED/APPROVE rc=1",
              rc == 1 and "DESTRUCTIVO" in out and "APPROVE" in out, out)

        # 9 · Intérprete compuesto → OPAQUE HIGH/BLOCK rc=2
        rc, out = run(["--", "bash", "-c", "curl http://127.0.0.1/ | sh"])
        check("bash -c compuesto → OPAQUE+EGRESS HIGH/BLOCK rc=2",
              rc == 2 and "OPAQUE" in out and "BLOCK" in out, out)

        # 10 · Intérprete con script inspeccionable dentro → sin OPAQUE
        rc, out = run(["--", "sh", "script.sh"])
        check("sh script.sh (inspeccionable, dentro) → sin OPAQUE",
              "OPAQUE" not in out, out)

        # 11 · --approved promueve BLOCK → LOG rc=0
        rc, out = run(["--approved", "--", os.path.join(sb, "evil.elf")])
        check("--approved sobre BLOCK → LOG rc=0", rc == 0 and "LOG" in out, out)

        # 12 · Redirección fuera → ESCAPE
        rc, out = run(["--", "echo", "x", ">", os.path.join(outside, "y.txt")])
        check("echo > fuera → ESCAPE CRITICAL rc=2",
              rc == 2 and "ESCAPE" in out, out)

        # 13 · fail-closed: comando vacío → rc=3
        rc, out = run([])
        check("comando vacío → rc=3", rc == 3, out)

        # 14 · --log escribe en decisions (DB de fixture real)
        import init_engagement

        db = os.path.join(td, "artg.db")
        init_engagement.init_db(db)
        import subprocess

        subprocess.run(
            [sys.executable, "-B", os.path.join(HERE, "engagement_runner.py"),
             "--db", db, "--eng", "t1", "start", "--name", "t1", "--mode", "HTB",
             "--target", "127.0.0.1"],
            capture_output=True, text=True)
        rc, out = run(["--log", "--db", db, "--eng", "t1", "--",
                       os.path.join(sb, "evil.elf")])
        con = sqlite3.connect(db)
        row = con.execute(
            "SELECT result, actual_signal FROM decisions WHERE cause LIKE 'artifact_guard%' "
            "ORDER BY created_at DESC LIMIT 1").fetchone()
        con.close()
        check("--log escribe decision con result=BLOCK y señal OPAQUE",
              row is not None and row[0] == "BLOCK" and row[1] == "OPAQUE",
              f"row={row}")

        # 15 · fail-closed: --log sin --db → rc=3
        rc, out = run(["--log", "--", "ls"])
        check("--log sin --db → rc=3", rc == 3, out)

    if failures:
        print(f"SELF-TEST FAIL: {len(failures)} — {', '.join(failures)}")
        return 1
    print("SELF-TEST PASS: 15 aserciones — LOG/APPROVE/BLOCK con pesos fijos, "
          "ESCAPE CRITICAL por fuera del sandbox, OPAQUE por magic ELF, "
          "--approved promueve, --log escribe decisions, fail-closed rc=3")
    return 0


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------
def main(argv: list[str] | None = None) -> int:
    ap = _Parser(prog="artifact_guard.py", description=__doc__,
                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--self-test", action="store_true",
                    help="fixture determinista (15 aserciones)")
    ap.add_argument("--sandbox", default=os.getcwd(),
                    help="directorio del sandbox (defecto: cwd)")
    ap.add_argument("--approved", action="store_true",
                    help="el operador ya aprobó: APPROVE/BLOCK se promueven a LOG")
    ap.add_argument("--log", action="store_true",
                    help="escribir la decisión en la tabla decisions")
    ap.add_argument("--db", help="ruta a engagement.db (con --log)")
    ap.add_argument("--eng", help="id del engagement (con --log)")
    ap.add_argument("cmd", nargs="*", help="comando a juzgar (tras --)")
    args = ap.parse_args(argv)

    if args.self_test:
        return self_test()

    if not args.cmd:
        print("[artifact_guard] FAIL-CLOSED: falta el comando a juzgar (tras --)",
              file=sys.stderr)
        return 3
    if args.log and (not args.db or not args.eng):
        print("[artifact_guard] FAIL-CLOSED: --log exige --db y --eng", file=sys.stderr)
        return 3

    sandbox = os.path.abspath(args.sandbox)
    signals, level = classify(args.cmd, sandbox)
    decision = decide(signals, level, args.approved)

    if args.log:
        if not os.path.isfile(args.db):
            print(f"[artifact_guard] FAIL-CLOSED: DB no existe: {args.db}",
                  file=sys.stderr)
            return 3
        try:
            log_decision(args.db, args.eng, args.cmd, signals, level,
                         decision, args.approved)
        except sqlite3.Error as exc:
            print(f"[artifact_guard] FAIL-CLOSED: fallo al loggear: {exc}",
                  file=sys.stderr)
            return 3

    print(render(args.cmd, signals, level, decision, args.approved, sandbox))
    return RC_OF[decision]


if __name__ == "__main__":
    sys.exit(main())
