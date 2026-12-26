#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
bootstrap_portable.py — Verificador integral e instalador opt-in portable (pendrive / lab)

Por defecto (`--check`, modo seguro R20) NO modifica nada fuera de un directorio temporal:
  1. Compila todos los scripts de `resources/scripts/*.py` (`py_compile`).
  2. Ejecuta `doctrine_lint.py` sobre el árbol actual (coherencia R1-R52, escalas de scoring,
     paridad de recetas R48 y ausencia de IPs/credenciales fijas en scripts).
  3. Ejecuta `init_engagement.py self-test` (31 tablas SQLite WAL/FK + invariantes R42/R39).
  4. Ejecuta `route_rank.py self-test` (fórmula v2 + locks R24 + muerte 2x + backtracking R12).
  5. Ejecuta `read_ext4.py --self-test` (imagen ext4 sintética + verificación SHA256).
  6. Informa del estado de rutas esperadas en el host (`~/.config/opencode/skills/trazer`,
     `~/htb-lab`) y limpieza del árbol Git antes de copiar al pendrive.

Solo si el usuario pasa explícitamente `--install-skill` (respetando R20):
  - Sincroniza la skill hacia `~/.config/opencode/skills/trazer` con un manifiesto
    de archivos propios; conserva `.git`, secretos, loot, evidencias y archivos ajenos.
    Solo retira archivos que una instalación anterior registró como suyos.
  - Crea la estructura base `~/htb-lab/` si no existe.
"""
import argparse
import json
import os
import py_compile
import shutil
import stat
import subprocess
import sys
import tempfile

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))

INSTALL_MANIFEST = ".trazer-install-manifest.json"
PROTECTED_NAMES = {".git", "__pycache__", ".env", "loot", "evidence_local"}
PROTECTED_SUFFIXES = (".pyc", ".pyo", ".db", ".db-wal", ".db-shm", ".env", ".secret")
PM_FILENAME = "PROMPT_MAESTRO_GLM53_DEEPSEEK_ORQUESTADOR_HTB_WHITEHAT_v2.txt"


def _discover_default_pm() -> str | None:
    candidates = [
        os.path.join(os.path.expanduser("~"), "htb-lab", PM_FILENAME),
        os.path.join(os.path.dirname(REPO_ROOT), "htb-lab", PM_FILENAME),
    ]
    env_lab = os.environ.get("RTM_LAB_ROOT", "").strip()
    if env_lab:
        candidates.insert(0, os.path.join(env_lab, PM_FILENAME))
    for cand in candidates:
        if os.path.isfile(cand):
            return os.path.abspath(cand)
    return None


def _run_step(label: str, cmd: list[str], cwd: str = REPO_ROOT) -> tuple[bool, str]:
    proc = subprocess.run(
        cmd,
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    ok = proc.returncode == 0
    status = "PASS" if ok else f"FAIL (exit={proc.returncode})"
    print(f"[{status}] {label}")
    for ln in (proc.stdout or "").strip().splitlines():
        print(f"    {ln}")
    return ok, proc.stdout or ""


def _find_hexbrain_cli() -> str | None:
    """CLI del corpus externo HexBrain: $HEXBRAIN_HOME/hexbrain.py o junto a $HEXBRAIN_DB."""
    cands: list[str] = []
    home = os.environ.get("HEXBRAIN_HOME", "").strip()
    if home:
        cands.append(os.path.join(home, "hexbrain.py"))
    db = os.environ.get("HEXBRAIN_DB", "").strip()
    if db:
        d = os.path.dirname(os.path.abspath(db))
        cands.append(os.path.join(d, "hexbrain.py"))
        cands.append(os.path.join(os.path.dirname(d), "hexbrain.py"))
    for c in cands:
        if os.path.isfile(c):
            return c
    return None


def hexbrain_step() -> bool:
    """Corpus externo HexBrain (opcional por diseño): PASS si la CLI responde,
    SKIP honesto si no hay clon (el DB de ~80 MB no viaja en el pendrive)."""
    cli = _find_hexbrain_cli()
    if not cli:
        print("[SKIP] hexbrain corpus externo (sin clon — OK en pendrive): "
              "define HEXBRAIN_HOME o HEXBRAIN_DB para activarlo")
        return True
    cmd = [sys.executable, "-B", cli]
    db = os.environ.get("HEXBRAIN_DB", "").strip()
    if db:
        cmd.extend(["--db", db])
    cmd.extend(["check", "nginx"])
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True, encoding="utf-8", errors="replace")
    if proc.returncode in (0, 1):  # 1 = sin candidatos, también es CLI viva
        first = next((ln for ln in (proc.stdout or "").splitlines() if ln.strip()), "")
        print(f"[PASS] hexbrain corpus externo: {first[:96]}")
        return True
    print(f"[FAIL] hexbrain corpus externo: rc={proc.returncode} — {cli}")
    return False


def check_py_compile() -> bool:
    scripts = sorted(
        os.path.join(HERE, fn)
        for fn in os.listdir(HERE)
        if fn.endswith(".py")
    )
    for sp in scripts:
        try:
            py_compile.compile(sp, doraise=True)
        except py_compile.PyCompileError as exc:
            print(f"[FAIL] py_compile: {os.path.basename(sp)} -> {exc}")
            return False
    print(f"[PASS] py_compile ({len(scripts)} scripts en resources/scripts/)")
    return True


def inspect_host_paths(pm_path: str | None = None) -> None:
    home = os.path.expanduser("~")
    skill_dst = os.path.join(home, ".config", "opencode", "skills", "trazer")
    if not os.path.isdir(skill_dst):
        alt_dst = os.path.join(home, ".config", "opencode", "skill", "trazer")
        if os.path.isdir(alt_dst):
            skill_dst = alt_dst
    lab_dir = os.path.join(home, "htb-lab")
    orch_doc = os.path.join(REPO_ROOT, "ops", "orchestrator-doctrine.md")
    eff_pm = os.path.abspath(pm_path) if pm_path else _discover_default_pm()
    pm_exists = bool(eff_pm and os.path.isfile(eff_pm))
    pm_display = eff_pm if eff_pm else os.path.join(lab_dir, PM_FILENAME)

    print("\n--- Diagnóstico de entorno en este host (solo lectura, R20) ---")
    print(f"  Repo actual        : {REPO_ROOT}")
    print(f"  Skill instalada    : {'SÍ' if os.path.isfile(os.path.join(skill_dst, 'SKILL.md')) else 'NO'} ({skill_dst})")
    print(f"  Doctrina R21-R35   : {'SÍ (en-repo autocontenida)' if os.path.isfile(orch_doc) else 'NO'} ({orch_doc})")
    print(f"  Carpeta ~/htb-lab  : {'SÍ' if os.path.isdir(lab_dir) else 'NO'} ({lab_dir})")
    print(f"  PM externo (--pm)  : {'SÍ' if pm_exists else 'NO (opcional; cubierto en-repo)'} ({pm_display})")

    if shutil.which("git") and os.path.isdir(os.path.join(REPO_ROOT, ".git")):
        safe_repo = REPO_ROOT.replace("\\", "/")
        proc = subprocess.run(
            ["git", "-c", f"safe.directory={safe_repo}", "status", "--porcelain"],
            cwd=REPO_ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        if proc.returncode != 0:
            first_err = ((proc.stdout or "").strip().splitlines() or ["error git"])[0]
            print(f"  Estado Git local   : no verificable ({first_err})")
        else:
            dirty = [ln for ln in (proc.stdout or "").splitlines() if ln.strip()]
            if dirty:
                print(f"  Estado Git local   : {len(dirty)} cambio(s) sin commit (haz commit antes de copiar al pendrive)")
            else:
                print("  Estado Git local   : limpio (listo para pendrive)")


def install_skill(target_root: str | None = None, create_lab_skeleton: bool = True) -> None:
    home = os.path.expanduser("~")
    dst = os.path.abspath(target_root or os.path.join(home, ".config", "opencode", "skills", "trazer"))
    if os.path.abspath(dst) == REPO_ROOT:
        raise RuntimeError("El repositorio actual ya está ubicado en la ruta destino de la skill.")

    os.makedirs(dst, exist_ok=True)
    dst_real = os.path.realpath(dst)
    manifest_path = os.path.join(dst, INSTALL_MANIFEST)

    # The installer owns only files listed in its manifest. Untracked user data,
    # evidence, secrets and .git are preserved. A conflicting untracked path
    # aborts before any copy so an installation cannot silently overwrite it.
    old_managed: set[str] = set()
    if os.path.exists(manifest_path):
        if os.path.islink(manifest_path):
            raise RuntimeError(f"Manifiesto de instalación es un enlace simbólico: {manifest_path}")
        try:
            with open(manifest_path, "r", encoding="utf-8") as f:
                manifest = json.load(f)
            if not isinstance(manifest, dict) or manifest.get("schema") != 1 or not isinstance(manifest.get("files"), list):
                raise ValueError("formato de manifiesto no reconocido")
            for rel_path in manifest["files"]:
                if not isinstance(rel_path, str) or not rel_path or os.path.isabs(rel_path):
                    raise ValueError("ruta inválida en manifiesto")
                normalized = os.path.normpath(rel_path)
                if normalized == ".." or normalized.startswith(".." + os.sep):
                    raise ValueError("ruta fuera del destino en manifiesto")
                parts = normalized.split(os.sep)
                if any(part.lower() in PROTECTED_NAMES for part in parts):
                    raise ValueError("el manifiesto incluye una ruta protegida")
                old_managed.add(normalized)
        except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
            raise RuntimeError(f"No puedo confiar en el manifiesto {manifest_path}: {exc}") from exc

    source_files: list[tuple[str, str]] = []
    for root, dirs, files in os.walk(REPO_ROOT):
        dirs[:] = sorted(d for d in dirs if d.lower() not in PROTECTED_NAMES)
        for filename in sorted(files):
            if filename.lower() == INSTALL_MANIFEST or filename.lower().endswith(PROTECTED_SUFFIXES):
                continue
            src = os.path.join(root, filename)
            rel_path = os.path.normpath(os.path.relpath(src, REPO_ROOT))
            if rel_path.split(os.sep)[0] == ".git":
                continue
            source_files.append((rel_path, src))
    new_managed = {rel_path for rel_path, _ in source_files}

    def checked_destination(rel_path: str) -> str:
        target = os.path.abspath(os.path.join(dst, rel_path))
        if os.path.commonpath((dst_real, os.path.realpath(os.path.dirname(target)))) != dst_real:
            raise RuntimeError(f"Ruta de destino escapa del directorio de instalación: {rel_path}")
        walk = dst
        for part in rel_path.split(os.sep)[:-1]:
            walk = os.path.join(walk, part)
            if os.path.islink(walk):
                raise RuntimeError(f"Directorio de destino es un enlace simbólico: {walk}")
        if os.path.islink(target):
            raise RuntimeError(f"Archivo de destino es un enlace simbólico: {target}")
        return target

    destinations = {rel_path: checked_destination(rel_path) for rel_path, _ in source_files}
    # Preflight every collision before writing anything. An untracked file is
    # adopted only when byte-identical; otherwise require a deliberate backup
    # or a clean destination instead of replacing user content.
    for rel_path, src in source_files:
        target = destinations[rel_path]
        if os.path.isdir(target):
            raise RuntimeError(f"Conflicto: se necesita un archivo, pero hay un directorio: {target}")
        if os.path.isfile(target) and rel_path not in old_managed:
            with open(src, "rb") as source, open(target, "rb") as existing:
                if source.read() != existing.read():
                    raise RuntimeError(
                        f"Conflicto con archivo ajeno al instalador: {target}. "
                        "Haz copia y retíralo del destino antes de instalar."
                    )
    for rel_path in old_managed - new_managed:
        target = checked_destination(rel_path)
        if os.path.isfile(target):
            os.chmod(target, stat.S_IWRITE | stat.S_IREAD)
            os.remove(target)

    for rel_path, src in source_files:
        target = destinations[rel_path]
        os.makedirs(os.path.dirname(target), exist_ok=True)
        if os.path.isfile(target):
            os.chmod(target, stat.S_IWRITE | stat.S_IREAD)
        shutil.copy2(src, target)

    manifest_data = json.dumps(
        {"schema": 1, "files": sorted(new_managed)}, ensure_ascii=False, indent=2
    ) + "\n"
    fd, tmp_manifest = tempfile.mkstemp(prefix=".rtm-manifest-", dir=dst, text=True)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write(manifest_data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_manifest, manifest_path)
    finally:
        if os.path.exists(tmp_manifest):
            os.remove(tmp_manifest)
    print(f"[INSTALL OK] Skill sincronizada en: {dst} (datos ajenos y .git preservados)")

    if create_lab_skeleton:
        lab_dir = os.path.join(home, "htb-lab")
        for sub in ("engagements", "regression"):
            os.makedirs(os.path.join(lab_dir, sub), exist_ok=True)
        print(f"[INSTALL OK] Estructura base verificada en: {lab_dir}")
    print(f"  Para revertir en este host: revisa el manifiesto {manifest_path} y elimina solo sus archivos.")


def run_e2e_cli_pipeline() -> bool:
    """Prueba E2E real lanzando los binarios CLI en cadena sobre la misma engagement.db."""
    import json
    import tempfile

    py = sys.executable
    with tempfile.TemporaryDirectory(prefix="rtm_e2e_") as td:
        db = os.path.join(td, "engagement.db")
        rep_md = os.path.join(td, "report_e2e.md")
        eng = "eng_e2e_live"
        cmds = [
            [py, "-B", os.path.join(HERE, "engagement_runner.py"), "--db", db, "--eng", eng,
             "start", "--name", "E2E Pipeline", "--mode", "LAB", "--target", "192.0.2.0/24"],
            [py, "-B", os.path.join(HERE, "governance_ledger.py"), "--db", db, "--eng", eng,
             "sync-tools"],
            [py, "-B", os.path.join(HERE, "signal_matcher.py"), "--db", db, "--eng", eng,
             "--src-node", "n_pos_0", "--obs", "8080/tcp Apache-Coyote 401 Tomcat Manager login",
             "--obs", "6379 redis-server", "--seed-db"],
            [py, "-B", os.path.join(HERE, "engagement_runner.py"), "--db", db, "--eng", eng,
             "acquire-next", "--agent", "eje_alpha", "--target-host", "192.0.2.15"],
            [py, "-B", os.path.join(HERE, "engagement_runner.py"), "--db", db, "--eng", eng,
             "record-step", "--edge", "e_n_pos_0_r36_stupid_first", "--tool", "auth_check",
             "--arg", "pass1", "--output-text", "clean_reject_1", "--outcome", "no_evidence"],
            [py, "-B", os.path.join(HERE, "engagement_runner.py"), "--db", db, "--eng", eng,
             "acquire-next", "--agent", "eje_alpha", "--target-host", "192.0.2.15"],
            [py, "-B", os.path.join(HERE, "engagement_runner.py"), "--db", db, "--eng", eng,
             "record-step", "--edge", "e_n_pos_0_r36_stupid_first", "--tool", "auth_check",
             "--arg", "pass2", "--output-text", "clean_reject_2", "--outcome", "no_evidence"],
            [py, "-B", os.path.join(HERE, "engagement_runner.py"), "--db", db, "--eng", eng,
             "acquire-next", "--agent", "eje_alpha", "--target-host", "192.0.2.15"],
            [py, "-B", os.path.join(HERE, "engagement_runner.py"), "--db", db, "--eng", eng,
             "record-step", "--edge", "e_n_pos_0_web_apps_tomcat_manager_war", "--tool", "http_verify",
             "--arg", "8080", "--output-text", "HTTP/1.1 200 OK\nServer: Apache-Coyote",
             "--outcome", "verified", "--validator", "val_e2e"],
            [py, "-B", os.path.join(HERE, "governance_ledger.py"), "--db", db, "--eng", eng,
             "add-cred", "--kind", "session", "--secret-ref", "env:E2E_SESSION_REF", "--status", "UNVERIFIED"],
            [py, "-B", os.path.join(HERE, "governance_ledger.py"), "--db", db, "--eng", eng,
             "log-undo", "--id", "undo_e2e_1", "--target", "host:192.0.2.15/artifact",
             "--action", "temp_marker", "--pre-state-hash", "pre_0", "--post-state-hash", "post_1", "--reversible", "1"],
            [py, "-B", os.path.join(HERE, "governance_ledger.py"), "--db", db, "--eng", eng,
             "mark-undone", "--id", "undo_e2e_1"],
            [py, "-B", os.path.join(HERE, "governance_ledger.py"), "--db", db, "--eng", eng,
             "verify-undo-chain"],
            [py, "-B", os.path.join(HERE, "governance_ledger.py"), "--db", db, "--eng", eng,
             "add-advisory", "--topic", "E2E Advisory", "--url", "https://example.org/advisory",
             "--content-sha256", "advisory_payload"],
            [py, "-B", os.path.join(HERE, "engagement_runner.py"), "--db", db, "--eng", eng,
             "checkpoint", "--trigger", "e2e_verified"],
            [py, "-B", os.path.join(HERE, "engagement_runner.py"), "--db", db, "--eng", eng,
             "resume"],
            [py, "-B", os.path.join(HERE, "governance_ledger.py"), "--db", db, "--eng", eng,
             "build-report", "--out", rep_md],
            [py, "-B", os.path.join(HERE, "route_rank.py"), "--db", db, "--eng", eng,
             "rank", "--all", "--format", "markdown"],
            [py, "-B", os.path.join(HERE, "passat1_eval.py"), "--db", db,
             "add-machine", "--id", "e2e_vm_1", "--name", "E2E VM 1", "--difficulty", "EASY"],
            [py, "-B", os.path.join(HERE, "passat1_eval.py"), "--db", db,
             "create-batch", "--batch", "B-e2e"],
            [py, "-B", os.path.join(HERE, "passat1_eval.py"), "--db", db,
             "record-card", "--batch", "B-e2e", "--machine", "e2e_vm_1",
             "--verdict", "TRUE", "--time-ms", "45000", "--oraculo", "sha256:e2e"],
            [py, "-B", os.path.join(HERE, "passat1_eval.py"), "--db", db,
             "seal-batch", "--batch", "B-e2e"],
        ]
        last_out = ""
        for cmd in cmds:
            proc = subprocess.run(
                cmd,
                cwd=REPO_ROOT,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            if proc.returncode != 0:
                print(f"[FAIL] E2E pipeline en {' '.join(cmd[2:7])}:\n{proc.stdout}")
                return False
            last_out = proc.stdout
        if not os.path.isfile(rep_md):
            print("[FAIL] E2E no generó report_e2e.md")
            return False
        sealed = json.loads(last_out)
        if sealed.get("pass@1") != 1.0:
            print(f"[FAIL] E2E pass@1 inesperado: {sealed}")
            return False
    print("[PASS] E2E CLI pipeline (31 tablas: runner -> signals -> 2x graveyard -> verify -> gov/undo/report -> checkpoint/resume -> pass@1)")
    return True


def run_all_checks(pm_path: str | None = None) -> int:
    py = sys.executable
    all_ok = True
    if not check_py_compile():
        all_ok = False

    resolved_pm = os.path.abspath(pm_path) if pm_path else _discover_default_pm()
    lint_cmd = [py, "-B", os.path.join(HERE, "doctrine_lint.py"), "--path", REPO_ROOT]
    if resolved_pm and (pm_path is not None or os.path.isfile(resolved_pm)):
        lint_cmd.extend(["--pm", resolved_pm])

    steps = [
        ("doctrine_lint.py", lint_cmd),
        ("regression_harness.py --self-test", [py, "-B", os.path.join(HERE, "regression_harness.py"), "--self-test"]),
        ("init_engagement.py self-test", [py, "-B", os.path.join(HERE, "init_engagement.py"), "self-test"]),
        ("route_rank.py self-test", [py, "-B", os.path.join(HERE, "route_rank.py"), "self-test"]),
        ("signal_matcher.py --self-test", [py, "-B", os.path.join(HERE, "signal_matcher.py"), "--self-test"]),
        ("engagement_runner.py self-test", [py, "-B", os.path.join(HERE, "engagement_runner.py"), "self-test"]),
        ("governance_ledger.py self-test", [py, "-B", os.path.join(HERE, "governance_ledger.py"), "self-test"]),
        ("output_sanitizer.py --self-test", [py, "-B", os.path.join(HERE, "output_sanitizer.py"), "--self-test"]),
        ("session_manager.py --self-test", [py, "-B", os.path.join(HERE, "session_manager.py"), "--self-test"]),
        ("http_workbench.py --self-test", [py, "-B", os.path.join(HERE, "http_workbench.py"), "--self-test"]),
        ("proof_capsule.py --self-test", [py, "-B", os.path.join(HERE, "proof_capsule.py"), "--self-test"]),
        ("passat1_eval.py self-test", [py, "-B", os.path.join(HERE, "passat1_eval.py"), "self-test"]),
        ("read_ext4.py --self-test", [py, "-B", os.path.join(HERE, "read_ext4.py"), "--self-test"]),
        ("telnet_client.py --self-test", [py, "-B", os.path.join(HERE, "telnet_client.py"), "--self-test"]),
        ("portscan.py --self-test", [py, "-B", os.path.join(HERE, "portscan.py"), "--self-test"]),
        ("smb_backup_read.py --self-test", [py, "-B", os.path.join(HERE, "smb_backup_read.py"), "--self-test"]),
        ("spa_harvest.py --self-test", [py, "-B", os.path.join(HERE, "spa_harvest.py"), "--self-test"]),
        ("smuggle_probe.py --self-test", [py, "-B", os.path.join(HERE, "smuggle_probe.py"), "--self-test"]),
        ("patrol.py --self-test", [py, "-B", os.path.join(HERE, "patrol.py"), "--self-test"]),
        ("metrics.py --self-test", [py, "-B", os.path.join(HERE, "metrics.py"), "--self-test"]),
        ("artifact_guard.py --self-test", [py, "-B", os.path.join(HERE, "artifact_guard.py"), "--self-test"]),
        ("vector_matrix.py --self-test", [py, "-B", os.path.join(HERE, "vector_matrix.py"), "--self-test"]),
        ("platform_gov.py self-test", [py, "-B", os.path.join(HERE, "platform_gov.py"), "self-test"]),
        ("source_auditor.py self-test", [py, "-B", os.path.join(HERE, "source_auditor.py"), "self-test"]),
        ("systems_invariant_auditor.py self-test", [py, "-B", os.path.join(HERE, "systems_invariant_auditor.py"), "self-test"]),
        ("taint_tracer.py self-test", [py, "-B", os.path.join(HERE, "taint_tracer.py"), "self-test"]),
        ("graphql_authz_matrix.py self-test", [py, "-B", os.path.join(HERE, "graphql_authz_matrix.py"), "self-test"]),
        ("client_surface_auditor.py self-test", [py, "-B", os.path.join(HERE, "client_surface_auditor.py"), "self-test"]),
        ("diff_analyzer.py self-test", [py, "-B", os.path.join(HERE, "diff_analyzer.py"), "self-test"]),
        ("bounty_pipeline.py self-test", [py, "-B", os.path.join(HERE, "bounty_pipeline.py"), "self-test"]),
        ("pattern_memory.py self-test", [py, "-B", os.path.join(HERE, "pattern_memory.py"), "self-test"]),
        ("trazer_mcp.py --self-test", [py, "-B", os.path.join(HERE, "trazer_mcp.py"), "--self-test"]),
    ]
    for label, cmd in steps:
        ok, _ = _run_step(label, cmd)
        if not ok:
            all_ok = False

    if not hexbrain_step():
        all_ok = False

    if not run_e2e_cli_pipeline():
        all_ok = False

    inspect_host_paths(pm_path)
    print()
    if all_ok:
        print("✓ SUITE PORTABLE 100% VERDE: doctrina R1-R52, 31 tablas SQLite, 35 motores operativos, 19 guardianes R38 y E2E verificados.")
        return 0
    print("✗ SUITE PORTABLE CON FALLOS: revisar errores arriba.")
    return 1


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Suite portable de verificación e instalación opt-in de trazer"
    )
    ap.add_argument("--check", action="store_true", help="Ejecuta todas las verificaciones (modo por defecto)")
    ap.add_argument(
        "--install-skill",
        action="store_true",
        help="Instala la skill en ~/.config/opencode/skills/trazer (acción explícita R20)",
    )
    ap.add_argument("--dest", default=None, help="Ruta destino opcional para --install-skill")
    ap.add_argument("--no-lab-dir", action="store_true", help="No crear esqueleto ~/htb-lab al instalar")
    ap.add_argument("--pm", default=None, help="Ruta al PROMPT_MAESTRO v2 para validar R21-R35")
    args = ap.parse_args(argv)

    rc = run_all_checks(pm_path=args.pm)
    if rc != 0:
        return rc
    if args.install_skill:
        install_skill(target_root=args.dest, create_lab_skeleton=not args.no_lab_dir)
    return 0


if __name__ == "__main__":
    sys.exit(main())
