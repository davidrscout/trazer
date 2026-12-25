#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
doctrine_lint.py — Compilador de coherencia doctrinal (auditoría Kimi 2026-12-01)

Nace del hallazgo: la fórmula de scoring v1 sobrevivió en 3 archivos tras ser
corregida en PROMPT_MAESTRO v2. La doctrina distribuida necesita un linter.

Checks:
  1. FÓRMULA PROHIBIDA: ninguna versión del score v1 (coste multiplicando)
     puede aparecer en ningún archivo de doctrina, salvo citada como
     corregida/histórica (marcada con 'fallo #9', 'v1', 'estaba MAL',
     'síntoma', 'prohibida' o similar en la MISMA línea).
  2. REGLAS DEFINIDAS: SKILL.md define R1..R52 (capa piloto + promocionadas
     V2.x/V3.0, ver required_in_skill); ops/orchestrator-doctrine.md define
     SIEMPRE R21..R35 en-repo (y PM v2 externo si existe o se pasa --pm).
     Faltantes o duplicados de cabecera = error.
  3. ARCHIVOS REFERENCIADOS: todo `modules/x.md`, `ops/y.md`,
     `resources/...` citado en SKILL.md existe en disco.
  4. ÍNDICE ACTUALIZADO: toda regla activa del SKILL tiene fila en
     ops/doctrine-index.md.
  5. MAPEO DE MÓDULOS: cada módulo citado en el mapa de archivos
     está referenciado en la tabla señal→módulo de FASE 2 cuando aplica.

Salida: OK en verde / lista de errores con archivo:línea. Exit 1 si hay errores.
Uso: python doctrine_lint.py [--path RAIZ_SKILL] [--pm RUTA_PROMPT_MAESTRO]
"""
import io
import os
import re
import sys

sys.stdout.reconfigure(encoding="utf-8") if hasattr(sys.stdout, "reconfigure") else None

_LOCAL_REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if os.path.isfile(os.path.join(_LOCAL_REPO, "SKILL.md")):
    DEFAULT_ROOT = _LOCAL_REPO
elif os.path.isfile(os.path.join(os.path.expanduser("~"), ".config", "opencode", "skills", "trazer", "SKILL.md")):
    DEFAULT_ROOT = os.path.join(os.path.expanduser("~"), ".config", "opencode", "skills", "trazer")
else:
    DEFAULT_ROOT = os.path.join(os.path.expanduser("~"), ".config", "opencode", "skill", "trazer")
DEFAULT_PM = os.path.join(os.path.expanduser("~"), "htb-lab",
                          "PROMPT_MAESTRO_GLM53_DEEPSEEK_ORQUESTADOR_HTB_WHITEHAT_v2.txt")

# Resolución portable: repo local del script -> ~/.claude/skills/trazer -> ../htb-lab (o RTM_LAB_ROOT).
if not os.path.exists(DEFAULT_PM):
    _env_lab = os.environ.get("RTM_LAB_ROOT", "").strip()
    _sib_pm = os.path.join(
        os.path.dirname(_LOCAL_REPO),
        "htb-lab",
        "PROMPT_MAESTRO_GLM53_DEEPSEEK_ORQUESTADOR_HTB_WHITEHAT_v2.txt",
    )
    if _env_lab and os.path.isfile(os.path.join(_env_lab, "PROMPT_MAESTRO_GLM53_DEEPSEEK_ORQUESTADOR_HTB_WHITEHAT_v2.txt")):
        DEFAULT_PM = os.path.join(_env_lab, "PROMPT_MAESTRO_GLM53_DEEPSEEK_ORQUESTADOR_HTB_WHITEHAT_v2.txt")
    elif os.path.exists(_sib_pm):
        DEFAULT_PM = _sib_pm

# --- Patrón de la fórmula PROHIBIDA (score v1, coste multiplicando) ---
# Acepta variantes con espacios, x mayúsculas/minúsculas, × o *:
RE_FORMULA_V1 = re.compile(
    r"[(\[]?\s*(?:Evid(?:encia)?|EVIDENCIA?)[^)\n]{0,40}?[)\]]"
    r"\s*[*×xX]\s*[(\[]?\s*(?:Coste?(?:o)?|\+1)",
    re.IGNORECASE,
)
# Contextos que PERMITEN mencionarla (citas históricas/correcciones):
ALLOW_CONTEXTS = (
    "fallo #9", "fallo # 9", "estaba mal", "incorrecta", "prohibida",
    "corregid", "síntoma", "sintoma", "vieja", "antigua", "heredada",
    "(v1)", "de v1", "en v1", "versión anterior", "nace tras",
    "cambió", "cambio exacto", "corrige", "detectó como", "detectado como",
    "v1",  # toda mención del score antiguo en doctrina cita su origen v1
)

TEXT_FILES_EXT = (".md", ".txt")
RE_ORCH_HEADER = re.compile(r"^(?:#+\s*)?(R(\d+)(?:\s*[—−]\s*|\s+-\s+))")

ROOT = DEFAULT_ROOT
PM_PATH = DEFAULT_PM
PM_EXPLICIT = False

errors: list[str] = []
warnings: list[str] = []


def err(path, lineno, msg):
    errors.append(f"{rel(path)}:{lineno}: {msg}")


def warn(path, lineno, msg):
    warnings.append(f"{rel(path)}:{lineno}: {msg}")


def rel(p):
    try:
        return os.path.relpath(p, ROOT)
    except Exception:
        return p


def read_lines(path):
    with io.open(path, "r", encoding="utf-8-sig", errors="replace") as f:
        return f.read().splitlines()


def iter_text_files(root):
    for dirpath, _dirs, files in os.walk(root):
        # No lintear backups ni el propio git
        if ".git" in dirpath or "_backup" in dirpath or "__pycache__" in dirpath:
            continue
        for fn in files:
            if fn.endswith(TEXT_FILES_EXT):
                yield os.path.join(dirpath, fn)


def check_formula_v1(root):
    """Check 1: fórmula prohibida solo citada como histórica."""
    prev_lows = {}
    for path in iter_text_files(root):
        for i, line in enumerate(read_lines(path), 1):
            m = RE_FORMULA_V1.search(line)
            if m:
                low = line.lower()
                ctx = low + prev_lows.get(path, "")
                if not any(k in ctx for k in ALLOW_CONTEXTS):
                    err(path, i,
                        f"posible fórmula scoring v1 PROHIBIDA sin marca histórica: ...{m.group(0)}...")
            prev_lows[path] = line.lower()
    # También el Prompt Maestro si existe
    pm = PM_PATH
    if os.path.isfile(pm):
        prev_low = ""
        for i, line in enumerate(read_lines(pm), 1):
            m = RE_FORMULA_V1.search(line)
            if m:
                low = line.lower()
                ctx = low + prev_low
                if not (any(k in ctx for k in ALLOW_CONTEXTS) or "fallo" in ctx or "scoring v2" in ctx):
                    err(pm, i,
                        f"posible fórmula scoring v1 PROHIBIDA sin marca histórica: ...{m.group(0)}...")
            prev_low = line.lower()


def _check_orchestrator_rules_file(doc_path, label, strict_range=False):
    """Valida cabeceras R21..R35 sin duplicados ni faltantes en un documento orquestador."""
    found = {}
    for i, line in enumerate(read_lines(doc_path), 1):
        m = RE_ORCH_HEADER.match(line.strip())
        if not m:
            continue
        rid = int(m.group(2))
        if not strict_range and not (21 <= rid <= 35):
            continue
        if rid in found:
            err(doc_path, i, f"duplicado cabecera regla R{rid} en {label} (ya en línea {found[rid]})")
        else:
            found[rid] = i
    for n in range(21, 36):
        if n not in found:
            err(doc_path, 0, f"falta cabecera 'R{n} —' en {label}")
    if strict_range:
        unexpected = set(found) - set(range(21, 36))
        if unexpected:
            err(
                doc_path,
                0,
                f"cabeceras fuera de rango R21-R35 en {label}: "
                f"{', '.join(f'R{n}' for n in sorted(unexpected))}",
            )


def check_rules_defined(root):
    """Check 2: R1..R20 + promocionadas en SKILL.md; R21..R35 en ops/orchestrator-doctrine.md (y PM si aplica).
    Diseño de capas (ops/doctrine-index.md): la skill define la capa piloto
    (R1-R20 + lo promocionado V2.x/V3.0); ops/orchestrator-doctrine.md define R21-R35 en-repo."""
    skill_path = os.path.join(ROOT, "SKILL.md")
    if not os.path.isfile(skill_path):
        err(skill_path, 0, "SKILL.md no encontrado")
        return {}
    found_skill = {}
    for i, line in enumerate(read_lines(skill_path), 1):
        m = re.match(r"-?\s*\*{2}(R(\d+))\b", line.strip())
        if m:
            rid = int(m.group(2))
            if rid <= 52:  # 51 = random-identity-discipline (V2.7) · 52 = anti-word-salad (V3.0)
                if rid in found_skill:
                    err(skill_path, i, f"duplicado cabecera regla {m.group(1)} (ya en línea {found_skill[rid][0]})")
                else:
                    found_skill[rid] = (i, m.group(1))
    required_in_skill = set(range(1, 21)) | {36, 37, 38, 39, 40, 48, 51, 52}   # capa piloto + promocionadas V2.x/V3.0 (51=V2.7, 52=V3.0)
    for n in sorted(required_in_skill):
        if n not in found_skill:
            err(skill_path, 0, f"falta definición **R{n}** en SKILL.md")
    unexpected = set(found_skill) - required_in_skill
    if unexpected:
        warn(skill_path, 0, f"reglas definidas en SKILL fuera de capa-piloto/esperadas: "
                           f"{', '.join(f'R{n}' for n in sorted(unexpected))} (¿promoción sin actualizar doctrine-index/linter?)")

    # Especificación canónica portable en-repo (obligatoria siempre)
    orch_path = os.path.join(ROOT, "ops", "orchestrator-doctrine.md")
    if not os.path.isfile(orch_path):
        err(orch_path, 0, "ops/orchestrator-doctrine.md no encontrado — especificación canónica R21-R35 obligatoria")
    else:
        _check_orchestrator_rules_file(orch_path, "ops/orchestrator-doctrine.md", strict_range=True)

    # PROMPT_MAESTRO v2 externo (opcional salvo que --pm se pase explícitamente)
    if os.path.isfile(PM_PATH):
        _check_orchestrator_rules_file(PM_PATH, "PROMPT_MAESTRO v2", strict_range=False)
    elif PM_EXPLICIT:
        err(PM_PATH, 0, "PROMPT_MAESTRO v2 indicado por --pm no encontrado")
    return found_skill


def check_referenced_files(root):
    """Check 3: archivos internos (modules/, ops/, resources/) citados en CUALQUIER .md existen."""
    refs = re.compile(r"`((?:modules|ops|resources)/[\w\-./]+\.(?:md|py|sql|sh|cypher|json))`")
    loose_script_rx = re.compile(r"resources/scripts/:\s*([\w\-./]+\.(?:md|py|sql|sh|cypher|json))")
    seen_any = False
    for md_path in iter_text_files(root):
        if not md_path.endswith(".md"):
            continue
        for i, line in enumerate(read_lines(md_path), 1):
            for m in refs.finditer(line):
                ref_str = m.group(1)
                if "*" in ref_str or "{" in ref_str:
                    continue
                seen_any = True
                target = os.path.join(ROOT, ref_str.replace("/", os.sep))
                if not os.path.isfile(target):
                    err(md_path, i, f"archivo referenciado INEXISTENTE: {ref_str}")
            for m2 in loose_script_rx.finditer(line):
                cand = os.path.join(ROOT, "resources", "scripts", m2.group(1))
                if not os.path.isfile(cand):
                    err(md_path, i, f"asset citado en resources/scripts/ INEXISTENTE: {m2.group(1)}")
    if not seen_any:
        warn(os.path.join(ROOT, "SKILL.md"), 0, "no se detectaron referencias a modules//ops//resources/")


def check_master_index(root, rules_in_skill):
    """Check 4b (V3.0): índice maestro CONTIGUO R1-R52 single-source-of-truth.
    - La sección '## ÍNDICE MAESTRO R1-R51' existe.
    - Filas R1..R51 exactas: cero huecos, cero duplicados, estados legales.
    - Toda regla definida en SKILL debe figurar ACTIVA aquí; R21-R35 NORMATIVA-PM.
    """
    idx_path = os.path.join(ROOT, "ops", "doctrine-index.md")
    if not os.path.isfile(idx_path):
        return
    lines = read_lines(idx_path)
    start = None
    for i, ln in enumerate(lines):
        if ln.strip().startswith("## ÍNDICE MAESTRO R1-R52"):
            start = i
            break
    if start is None:
        err(idx_path, 0, "falta sección '## ÍNDICE MAESTRO R1-R52' (single-source-of-truth contiguo)")
        return
    end = len(lines)
    for j in range(start + 1, len(lines)):
        if lines[j].startswith("## "):
            end = j
            break
    rows = {}
    for k in range(start, end):
        m = re.match(r"\|\s*R(\d+)\s*\|\s*([A-Z-]+)\s*\|", lines[k])
        if m:
            n, state = int(m.group(1)), m.group(2)
            if n in rows:
                err(idx_path, k + 1, f"R{n} duplicada en índice maestro (ya en línea {rows[n][0]})")
            rows[n] = (k + 1, state)
    missing = [n for n in range(1, 53) if n not in rows]
    if missing:
        err(idx_path, start + 1, f"índice maestro NO contiguo — faltan: {', '.join(f'R{n}' for n in missing)}")
    legal = {"ACTIVA", "BACKLOG", "NORMATIVA-PM"}
    for n, (ln_no, st) in rows.items():
        if st not in legal:
            err(idx_path, ln_no, f"R{n}: estado ilegal {st!r} (usar ACTIVA/BACKLOG/NORMATIVA-PM)")
    for n in range(21, 36):
        if n in rows and rows[n][1] != "NORMATIVA-PM":
            err(idx_path, rows[n][0], f"R{n} debe ser NORMATIVA-PM en índice maestro")
    for n in rules_in_skill:
        if n in rows and rows[n][1] != "ACTIVA":
            err(idx_path, rows[n][0], f"R{n} definida en SKILL pero no ACTIVA en índice maestro")


def check_index(root, rules_in_skill):
    """Check 4: toda regla activa en SKILL tiene fila en doctrine-index."""
    idx_path = os.path.join(ROOT, "ops", "doctrine-index.md")
    if not os.path.isfile(idx_path):
        err(idx_path, 0, "ops/doctrine-index.md no encontrado — índice anti-divergencia obligatorio")
        return
    idx_text = "\n".join(read_lines(idx_path))
    # Tag presente si aparece como primera-celda-de-fila con frontera de palabra
    # (evita falsos R3-dentro-de-R13): buscamos \bR{n}( |\*) en filas de tabla.
    table_rows = [ln for ln in idx_text.splitlines() if ln.lstrip().startswith("|")]
    def _has_row(tag):
        rx = re.compile(rf"\|\s*\**{tag}\b")
        return any(rx.search(ln) for ln in table_rows)
    missing = [f"R{n}" for n in sorted(rules_in_skill) if not _has_row(f"R{n}")]
    if missing:
        err(idx_path, 0, f"reglas SIN fila en índice doctrine-index: {', '.join(missing)}")


def check_module_mapping(root):
    """Check 5: cada modules/*.md en MAPA DE ARCHIVOS está enrutado en FLUJO MAESTRO."""
    skill_path = os.path.join(ROOT, "SKILL.md")
    if not os.path.isfile(skill_path):
        return
    text = "\n".join(read_lines(skill_path))
    parts = text.split("## 📁 MAPA DE ARCHIVOS", 1)
    if len(parts) < 2:
        return
    flow_part = parts[0].split("## 🧬 REGLAS DEL MOTOR", 1)[0]
    mapa_part = parts[1].split("\n## ", 1)[0]
    mod_rx = re.compile(r"`(modules/[\w\-]+\.md)`")
    for m in mod_rx.finditer(mapa_part):
        mod_ref = m.group(1)
        if mod_ref not in flow_part:
            err(skill_path, 0, f"módulo en MAPA DE ARCHIVOS no enrutado en FLUJO MAESTRO: {mod_ref}")


def check_route_planner_scale(root):
    """Check 6: ops/route-planner.md mantiene las 6 columnas v2 y escala Coste no invertida."""
    rp_path = os.path.join(ROOT, "ops", "route-planner.md")
    if not os.path.isfile(rp_path):
        err(rp_path, 0, "ops/route-planner.md no encontrado")
        return
    lines = read_lines(rp_path)
    header_line = None
    header_no = 0
    for i, ln in enumerate(lines, 1):
        if ln.lstrip().startswith("|") and "Ruta" in ln and "Score" in ln:
            header_line = ln
            header_no = i
            break
    if not header_line:
        err(rp_path, 0, "no se encontró cabecera de tabla de rutas en ops/route-planner.md")
        return
    required_cols = ("Evid", "Impact", "Conf", "Coste", "Riesgo", "BackwardBonus", "Score")
    missing_cols = [c for c in required_cols if c.lower() not in header_line.lower()]
    if missing_cols:
        err(rp_path, header_no, f"faltan columnas de la fórmula v2 en cabecera: {', '.join(missing_cols)}")
    if re.search(r"0\s*=\s*horas", header_line, re.IGNORECASE):
        err(rp_path, header_no, "escala de Coste INVERTIDA ('0=horas') en cabecera frente a fórmula que divide")


def check_recipes_and_scripts_hygiene(root):
    """Check 7: paridad recetas R48 (README <-> KB-*.md) y cero secretos/IPs fijas en scripts."""
    recipes_dir = os.path.join(ROOT, "resources", "recipes")
    readme_path = os.path.join(recipes_dir, "README.md")
    if os.path.isfile(readme_path):
        readme_text = "\n".join(read_lines(readme_path))
        indexed_ids = set(re.findall(r"\|\s*(KB-[A-Z0-9\-]+)\s*\|", readme_text))
        disk_ids = {
            fn[:-3]
            for fn in os.listdir(recipes_dir)
            if fn.startswith("KB-") and fn.endswith(".md")
        }
        for miss in sorted(indexed_ids - disk_ids):
            err(readme_path, 0, f"receta en README sin archivo en disco: {miss}.md")
        for extra in sorted(disk_ids - indexed_ids):
            err(readme_path, 0, f"receta en disco no registrada en resources/recipes/README.md: {extra}.md")

        req_section_groups = (
            ("estado:",),
            ("## ¿cuándo?",),
            ("## precondiciones",),
            ("## ejecución", "## causa-raíz"),
            ("## parser/salida", "## remedios"),
            ("## prueba positiva",),
            ("## gotchas/confusiones",),
            ("## historial versión",),
        )
        for kb in sorted(disk_ids):
            kb_path = os.path.join(recipes_dir, f"{kb}.md")
            kb_low = "\n".join(read_lines(kb_path)).lower()
            for group in req_section_groups:
                if not any(sec in kb_low for sec in group):
                    err(kb_path, 0, f"falta sección obligatoria R48: {' o '.join(repr(s) for s in group)}")

    scripts_dir = os.path.join(ROOT, "resources", "scripts")
    if os.path.isdir(scripts_dir):
        rx_lab_ip = re.compile(r"""['"](?:10\.129\.\d+\.\d+|10\.10\.\d+\.\d+)['"]""")
        rx_hard_pass = re.compile(r"""^\s*(?:PASS|PASSWORD|SECRET)\s*=\s*['"][^'"]+['"]""")
        rx_phys_drive = re.compile(r"""^\s*DISK_PATH\s*=\s*[rR]?['"]\\\\\.\\PhysicalDrive\d+['"]""")
        for fn in sorted(os.listdir(scripts_dir)):
            if not fn.endswith(".py") or fn == "doctrine_lint.py":
                continue
            sp = os.path.join(scripts_dir, fn)
            for i, ln in enumerate(read_lines(sp), 1):
                stripped = ln.strip()
                if stripped.startswith("#"):
                    continue
                if rx_lab_ip.search(ln):
                    err(sp, i, "IP fija de laboratorio detectada en código; usar CLI o variable de entorno")
                if rx_hard_pass.search(ln):
                    err(sp, i, "credencial fija en claro detectada en código; mover a variable de entorno")
                if rx_phys_drive.search(ln):
                    err(sp, i, "disco físico del host hardcodeado en script (riesgo R20); parametrizar por CLI")


def check_tool_registry_g8(root):
    """Check 8 (G8): integridad estructural de resources/tools/tool-registry.md."""
    tr_path = os.path.join(ROOT, "resources", "tools", "tool-registry.md")
    if not os.path.isfile(tr_path):
        err(tr_path, 0, "resources/tools/tool-registry.md no encontrado")
        return
    section = ""
    seen_ids = set()
    hex64_rx = re.compile(r"^[0-9a-fA-F]{64}$")
    for i, ln in enumerate(read_lines(tr_path), 1):
        s = ln.strip()
        if s.startswith("## "):
            section = s.lower()
            continue
        if not (s.startswith("|") and s.endswith("|")):
            continue
        cells = [c.strip() for c in re.split(r"(?<!\\)\|", s)[1:-1]]
        if not cells or set(cells[0]) <= {"-", ":", " "} or cells[0].upper() == "ID":
            continue
        tid = cells[0].split()[0].strip("*")
        if not tid.startswith("TR-"):
            err(tr_path, i, f"ID de herramienta inválido en tool-registry: {cells[0]!r}")
        if tid in seen_ids:
            err(tr_path, i, f"ID duplicado en tool-registry: {tid}")
        seen_ids.add(tid)

        if "matriz arsenal" in section:
            if len(cells) != 9:
                err(tr_path, i, f"fila Cat-A {tid} tiene {len(cells)} columnas (esperadas 9)")
                continue
            sha_cell = cells[6]
            if not (
                hex64_rx.match(sha_cell)
                or "PENDIENTE_VERIFICAR" in sha_cell
                or "ya-en-disco" in sha_cell
            ):
                err(tr_path, i, f"fila {tid} SHA256 inválido (usar hex64 o PENDIENTE_VERIFICAR): {sha_cell!r}")
        elif "categoría b" in section or "categoría c" in section:
            if len(cells) != 4:
                err(tr_path, i, f"fila Cat-B/C {tid} tiene {len(cells)} columnas (esperadas 4)")
    if not seen_ids:
        err(tr_path, 0, "tool-registry.md sin filas TR-* parseables")


def check_utf8_cleanliness(root):
    """Check 9: detecta corrupción UTF-8/cp1252 (mojibake o U+FFFD) en todos los .md."""
    bad_markers = ("\ufffd", "Ã¡", "Ã©", "Ã­", "Ã³", "Ãº", "Ã±", "â€”", "â†’")
    for md_path in iter_text_files(root):
        for i, ln in enumerate(read_lines(md_path), 1):
            for bm in bad_markers:
                if bm in ln:
                    err(md_path, i, f"posible corrupción de encoding (mojibake {bm!r}) detectada")
                    break


def check_lf_line_endings(root):
    """Check 10: verifica finales de línea LF (sin CRLF) en todo el árbol textual para paridad Windows/WSL."""
    lf_exts = (".py", ".sql", ".sh", ".md", ".json", ".txt")
    lf_names = (".gitattributes", ".gitignore")
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in (".git", "_backup", "__pycache__"))
        for fn in sorted(files):
            if fn.endswith(lf_exts) or fn in lf_names:
                p = os.path.join(dirpath, fn)
                with open(p, "rb") as f:
                    data = f.read()
                if b"\r\n" in data:
                    err(p, 0, "finales de línea CRLF detectados; normalizar a LF para compatibilidad dual Windows/WSL")


def main():
    global ROOT, PM_PATH, PM_EXPLICIT
    args = sys.argv[1:]
    if "--path" in args:
        ROOT = os.path.abspath(args[args.index("--path") + 1])
    else:
        ROOT = DEFAULT_ROOT
    if "--pm" in args:
        PM_PATH = os.path.abspath(args[args.index("--pm") + 1])
        PM_EXPLICIT = True
    else:
        PM_PATH = DEFAULT_PM
        PM_EXPLICIT = False

    pm_label = PM_PATH if (PM_EXPLICIT or os.path.isfile(PM_PATH)) else "(opcional ausente; canónica en ops/orchestrator-doctrine.md)"
    print(f"[doctrine_lint] raíz skill : {ROOT}")
    print(f"[doctrine_lint] prompt-maestro: {pm_label}")
    print()

    check_formula_v1(ROOT)
    rules_in_skill = check_rules_defined(ROOT)
    check_referenced_files(ROOT)
    check_master_index(ROOT, rules_in_skill)
    check_index(ROOT, rules_in_skill)
    check_module_mapping(ROOT)
    check_route_planner_scale(ROOT)
    check_recipes_and_scripts_hygiene(ROOT)
    check_tool_registry_g8(ROOT)
    check_utf8_cleanliness(ROOT)
    check_lf_line_endings(ROOT)

    for w in warnings:
        print(f"WARN {w}")
    if errors:
        print()
        for e in errors:
            print(f"ERROR {e}")
        print(f"\n✗ {len(errors)} error(es) de doctrina. CORREGIR antes de commit.")
        sys.exit(1)
    print("✓ Doctrina coherente: fórmula única, reglas completas, referencias vivas, índice al día.")


if __name__ == "__main__":
    main()
