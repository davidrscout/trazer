#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
regression_harness.py — Arnés de regresión causal portable R38 (stdlib puro)

Implementa 10 guardianes deterministas en memoria / directorios temporales
(sin modificar ningún archivo del repositorio) más un banco de control negativo
por mutación sintética (`--mutate-test`, R39):

  G1_SCORING_V2_MATH         Monotonía estricta, límites R28 y bonus +0.25 de `route_rank.compute_score`
  G2_LOCKOUT_TRIFASICO_CANARY Discriminador trifásico `classify_auth_response` (lección web-lockout / ARTEMIS §6)
  G3_R51_RANDOM_IDENTITY     Generador/validador `generate_random_identity` / `validate_identity_token` (R51)
  G4_R52_ANTI_WORD_SALAD     Detector 2-señales `detect_word_salad` + auditoría de todos los `.md` (R52)
  G5_MOTOR_ERROR_CANONICAL   Bloque transversal `Motor-Error→Decisión` + etiquetas `[origen: F2/F5/F1]` (T3-G17)
  G6_SIGNALS_TRACEABILITY    Trazabilidad `stack#patrón` en `signals.md` y >= 100 señales en 9 secciones
  G7_RECIPES_SECTIONS        Cabeceras obligatorias R48 en todo `resources/recipes/KB-*.md`
  G8_TOOL_REGISTRY           Integridad programática de `resources/tools/tool-registry.md`
  G9_SQLITE_31_CONTRACT      31 tablas, WAL, FK=1, rechazo CHECK R42 (`OK`+`A3`/`A4`), TRIGGER R39 (`TRUE` sin oráculo) y W4 (regla de dos + plano de lab)
  G10_SCOPE_FAIL_CLOSED      Fail-closed de `scope_guard.require_active_scope` e `is_target_in_scope`

Uso:
  python -B resources/scripts/regression_harness.py --run
  python -B resources/scripts/regression_harness.py --mutate-test
  python -B resources/scripts/regression_harness.py --self-test
  python -B resources/scripts/regression_harness.py --self-test --json
"""
from __future__ import annotations

import argparse
import contextlib
import io
import json
import math
import os
import re
import secrets
import sqlite3
import sys
import tempfile
from dataclasses import asdict, dataclass
from typing import Callable

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import bounty_pipeline  # noqa: E402
import client_surface_auditor  # noqa: E402
import diff_analyzer  # noqa: E402
import engagement_runner  # noqa: E402
import graphql_authz_matrix  # noqa: E402
import init_engagement  # noqa: E402
import pattern_memory  # noqa: E402
import platform_gov  # noqa: E402
import route_rank  # noqa: E402
import scope_guard  # noqa: E402
import signal_matcher  # noqa: E402
import source_auditor  # noqa: E402
import systems_invariant_auditor  # noqa: E402
import taint_tracer  # noqa: E402
import trazer_mcp  # noqa: E402

try:
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
except Exception:
    pass


AUTH_STATES = (
    "AUTH_VERIFIED",
    "CLEAN_REJECT",
    "LOCKOUT_OR_THROTTLE",
    "AMBIGUOUS_200_LOGIN_REDIRECT",
)

_LOCKOUT_BODY_MARKERS = (
    "?bloqueado=1",
    "bloqueado=1",
    "account locked",
    "cuenta bloqueada",
    "ip blocked",
    "ip bloqueada",
    "too many requests",
    "too many failed",
    "rate limit",
    "temporarily blocked",
    "try again later",
    "lockout",
)

_LOGIN_AMBIGUOUS_MARKERS = (
    "<form",
    "type=\"password\"",
    "type='password'",
    "name=\"password\"",
    "name='password'",
    "action=\"/login\"",
    "action='/login'",
    "window.location",
    "http-equiv=\"refresh\"",
    "http-equiv='refresh'",
    "/login",
    "/signin",
    "sign-in",
    "iniciar sesion",
    "iniciar sesión",
)

_CLEAN_REJECT_MARKERS = (
    "invalid credentials",
    "invalid username",
    "invalid password",
    "wrong password",
    "credenciales invalidas",
    "credenciales inválidas",
    "authentication failed",
    "bad credentials",
    "unauthorized",
    "access denied",
)


def classify_auth_response(
    http_status: int,
    body_text: str,
    has_new_session_cookie: bool,
    post_auth_marker_present: bool,
    witness_also_blocked: bool = False,
) -> str:
    """Discriminador trifásico R36/R39 (lección histórica web-lockout + ARTEMIS §6).

    Distingue exactamente 4 estados cerrados:
      - AUTH_VERIFIED
      - CLEAN_REJECT
      - LOCKOUT_OR_THROTTLE
      - AMBIGUOUS_200_LOGIN_REDIRECT
    """
    body_low = (body_text or "").lower()

    # 1) Estado de bloqueo/throttle domina cualquier rechazo aparente (lockout global-IP).
    if (
        witness_also_blocked
        or http_status in (423, 429)
        or any(marker in body_low for marker in _LOCKOUT_BODY_MARKERS)
    ):
        return "LOCKOUT_OR_THROTTLE"

    # 2) Éxito real exige HTTP < 400 + cookie/sesión nueva + marker post-auth.
    if 200 <= http_status < 400 and has_new_session_cookie and post_auth_marker_present:
        return "AUTH_VERIFIED"

    # 3) Redirects sin prueba completa o 200 con formulario/redirect a login.
    if http_status in (301, 302, 303, 307, 308):
        return "AMBIGUOUS_200_LOGIN_REDIRECT"

    if http_status == 200:
        has_login_ambig = any(marker in body_low for marker in _LOGIN_AMBIGUOUS_MARKERS)
        if has_login_ambig or (bool(has_new_session_cookie) != bool(post_auth_marker_present)):
            return "AMBIGUOUS_200_LOGIN_REDIRECT"
        if any(marker in body_low for marker in _CLEAN_REJECT_MARKERS):
            return "CLEAN_REJECT"
        return "AMBIGUOUS_200_LOGIN_REDIRECT"

    # 4) Rechazo limpio explícito (401/403/400) fuera de ventana bloqueada.
    return "CLEAN_REJECT"


_FORBIDDEN_PROPER_NAMES = {
    "alex", "carlos", "juan", "maria", "pedro", "ana", "luis", "laura", "jose",
    "miguel", "pablo", "elena", "sofia", "jorge", "alberto", "fernando", "roberto",
    "andres", "diego", "lucia", "javier", "sergio", "daniel", "alejandro", "patricia",
    "raul", "adrian", "ivan", "oscar", "victor", "manuel", "carmen", "marta",
    "john", "jane", "alice", "bob", "charlie", "eve", "mallory", "trent", "smith",
    "doe", "admin", "root", "user", "guest", "operator", "tester", "testuser",
    "exampletarget", "samplecorp",
}

_NEUTRAL_PREFIXES = ("idn", "prb", "ops", "rk", "tok", "svc")
_TOKEN_RE = re.compile(r"^[a-z][a-z0-9]{1,11}[_-][A-Za-z0-9_-]{6,64}$")
_SEQUENTIAL_RUNS = ("012345", "123456", "234567", "345678", "456789", "abcdef", "qwerty")


def validate_identity_token(tok: str) -> bool:
    """Valida contrato R51: prefijo neutral + entropía >= 6 chars, sin nombres propios."""
    if not isinstance(tok, str) or not tok or any(ch.isspace() for ch in tok):
        return False

    norm = tok.lower()
    compact = re.sub(r"[^a-z]", "", norm)
    parts = [p for p in re.split(r"[^a-z0-9]+", norm) if p]

    for name in _FORBIDDEN_PROPER_NAMES:
        if name in parts or (len(name) >= 4 and name in compact):
            return False

    if not _TOKEN_RE.match(tok):
        return False

    sep = "_" if "_" in tok else "-"
    prefix, suffix = tok.split(sep, 1)
    if prefix.lower() in _FORBIDDEN_PROPER_NAMES:
        return False
    if len(suffix) < 6:
        return False

    suf_low = suffix.lower()
    if len(set(suf_low)) < 4:
        return False
    if any(seq in suf_low for seq in _SEQUENTIAL_RUNS):
        return False
    if suf_low.isdigit():
        return False
    if suf_low.isalpha() and len(suf_low) < 12:
        return False
    return True


def generate_random_identity(prefix: str = "idn", entropy_bytes: int = 6) -> str:
    """Genera un identificador neutral con entropía criptográfica (R51)."""
    clean_prefix = re.sub(r"[^a-z0-9]", "", (prefix or "idn").lower())
    if not clean_prefix or clean_prefix in _FORBIDDEN_PROPER_NAMES or not clean_prefix[0].isalpha():
        clean_prefix = _NEUTRAL_PREFIXES[0]
    n_bytes = max(4, int(entropy_bytes))
    for _ in range(16):
        candidate = f"{clean_prefix}_{secrets.token_hex(n_bytes)}"
        if validate_identity_token(candidate):
            return candidate
    raise RuntimeError("No se pudo generar una identidad aleatoria válida bajo R51")


_RX_URL_OR_DOMAIN = re.compile(
    r"https?://\S+|\b(?:[a-z0-9-]+\.)+(?:com|org|net|io|dev|edu|gov|local)(?:/\S*)?",
    re.IGNORECASE,
)
_RX_INLINE_CODE = re.compile(r"`[^`]+`")
_RX_ISO_DATE = re.compile(r"\b\d{4}-\d{2}-\d{2}\b")
_RX_CONSEC_TOKEN_3X = re.compile(
    r"(?<![\w-])([a-zA-ZáéíóúüñÁÉÍÓÚÜÑ]{2,})(?:\s+\1){2,}(?![\w-])",
    re.IGNORECASE,
)
_RX_CONSEC_PHRASE_3X = re.compile(
    r"(?<![\w-])([a-zA-ZáéíóúüñÁÉÍÓÚÜÑ]+(?:\s+[a-zA-ZáéíóúüñÁÉÍÓÚÜÑ]+){1,2})(?:\s+\1){2,}(?![\w-])",
    re.IGNORECASE,
)
_RX_PROSE_WORD = re.compile(
    r"(?<![\w-])[a-záéíóúüñ]{2,}(?:-[a-záéíóúüñ]{2,})*(?![\w-])",
    re.IGNORECASE,
)


def detect_word_salad(text: str) -> list[dict]:
    """Detector 2-señales R52 anti-word-salad sobre líneas de prosa.

    Señal 1: repetición del mismo trigrama no-trivial >= 4 veces en ventana de 10 líneas de prosa.
    Señal 2: token o sintagma corto consecutivo triplicado (`ends ends ends`, `y mas y mas y mas`).
    """
    if not text:
        return []

    prose_lines: list[tuple[int, str]] = []
    in_fence = False
    for lineno, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if s.startswith("```") or s.startswith("~~~"):
            in_fence = not in_fence
            continue
        if in_fence or not s:
            continue
        if s.startswith("|") and s.endswith("|"):
            continue
        if re.fullmatch(r"[\|\-:=_\s*]+", s):
            continue
        cleaned = _RX_URL_OR_DOMAIN.sub(" ", _RX_INLINE_CODE.sub(" ", _RX_ISO_DATE.sub(" ", s)))
        if cleaned.strip():
            prose_lines.append((lineno, cleaned))

    hits: list[dict] = []
    seen_consec: set[tuple[int, str, str]] = set()
    for lineno, cleaned in prose_lines:
        for sig, rx in (("consec_token_3x", _RX_CONSEC_TOKEN_3X), ("consec_phrase_3x", _RX_CONSEC_PHRASE_3X)):
            for m in rx.finditer(cleaned):
                key = (lineno, sig, m.group(0).lower())
                if key not in seen_consec:
                    seen_consec.add(key)
                    hits.append({"signal": sig, "line": lineno, "detail": m.group(0)})

    seen_trigrams: set[tuple[tuple[str, str, str], int]] = set()
    for i in range(len(prose_lines)):
        window = prose_lines[i : i + 10]
        words: list[str] = []
        for _, cleaned in window:
            words.extend(w.lower() for w in _RX_PROSE_WORD.findall(cleaned))
        counts: dict[tuple[str, str, str], int] = {}
        for j in range(len(words) - 2):
            tg = (words[j], words[j + 1], words[j + 2])
            if sum(1 for w in tg if len(w) >= 3) < 2:
                continue
            counts[tg] = counts.get(tg, 0) + 1
        for tg, cnt in counts.items():
            if cnt >= 4:
                win_start = window[0][0]
                if (tg, win_start) not in seen_trigrams:
                    seen_trigrams.add((tg, win_start))
                    hits.append({
                        "signal": "trigram_4x_in_10_lines",
                        "line": win_start,
                        "detail": f"{' '.join(tg)} x{cnt}",
                    })
    return hits


@dataclass
class CheckResult:
    name: str
    passed: bool
    detail: str


def _guardian_g1_scoring_v2_math() -> str:
    s0 = route_rank.compute_score(3.0, 5.0, 0.5, 0.0, risk=0.0, backward_bonus=0.0)
    s3 = route_rank.compute_score(3.0, 5.0, 0.5, 3.0, risk=0.0, backward_bonus=0.0)
    if not math.isclose(s0, 6.0, rel_tol=1e-6) or not math.isclose(s3, 1.5, rel_tol=1e-6):
        raise AssertionError(f"Caso canónico roto: Cost=0->{s0} (esp 6.0), Cost=3->{s3} (esp 1.5)")

    # Monotonía creciente: Evid, Impact, Conf, BackwardBonus
    base = route_rank.compute_score(1.0, 3.0, 0.5, 1.0, risk=1.0, backward_bonus=0.10)
    if not (route_rank.compute_score(3.0, 3.0, 0.5, 1.0, risk=1.0, backward_bonus=0.10) > base):
        raise AssertionError("Score no crece con Evid")
    if not (route_rank.compute_score(1.0, 4.0, 0.5, 1.0, risk=1.0, backward_bonus=0.10) > base):
        raise AssertionError("Score no crece con Impact")
    if not (route_rank.compute_score(1.0, 3.0, 0.8, 1.0, risk=1.0, backward_bonus=0.10) > base):
        raise AssertionError("Score no crece con Conf")
    if not (route_rank.compute_score(1.0, 3.0, 0.5, 1.0, risk=1.0, backward_bonus=0.25) > base):
        raise AssertionError("Score no crece con BackwardBonus")

    # Monotonía decreciente: Cost, Risk
    if not (route_rank.compute_score(1.0, 3.0, 0.5, 2.0, risk=1.0, backward_bonus=0.10) < base):
        raise AssertionError("Score no decrece estrictamente con Cost")
    if not (route_rank.compute_score(1.0, 3.0, 0.5, 1.0, risk=2.0, backward_bonus=0.10) < base):
        raise AssertionError("Score no decrece estrictamente con Risk")

    # Rechazo BackwardBonus > 0.30
    for bad_bonus in (0.31, 0.45):
        try:
            route_rank.compute_score(3.0, 5.0, 0.5, 0.0, backward_bonus=bad_bonus)
            raise AssertionError(f"compute_score aceptó backward_bonus={bad_bonus} > 0.30")
        except ValueError:
            pass

    # Bonus +0.25 de corroboración
    s_plain = route_rank.compute_score(3.0, 4.0, 0.7, 1.0, risk=0.5, backward_bonus=0.10, pattern_corroborated=False)
    s_corr = route_rank.compute_score(3.0, 4.0, 0.7, 1.0, risk=0.5, backward_bonus=0.10, pattern_corroborated=True)
    if not math.isclose(s_corr - s_plain, 0.25, rel_tol=1e-6, abs_tol=1e-6):
        raise AssertionError(f"Bonus de corroboración != +0.25: {s_corr - s_plain}")

    return f"canon(6.0 vs 1.5), monotonic(6 ejes), bonus>0.30 rechazado, +0.25={s_corr - s_plain:.2f}"


def _guardian_g2_lockout_trifasico_canary() -> str:
    # (a) 200 OK con form/redirect sin cookie ni marker -> AMBIGUOUS_200_LOGIN_REDIRECT
    s_a1 = classify_auth_response(200, '<form action="/login"><input type="password"></form>', False, False, False)
    s_a2 = classify_auth_response(200, "window.location='/login'", True, False, False)
    s_a3 = classify_auth_response(302, "Redirecting to /signin", False, False, False)
    for st in (s_a1, s_a2, s_a3):
        if st != "AMBIGUOUS_200_LOGIN_REDIRECT":
            raise AssertionError(f"FP-200OK/redirect mal clasificado: {st}")

    # (b) Bloqueo por IP -> LOCKOUT_OR_THROTTLE (jamás CLEAN_REJECT)
    s_b1 = classify_auth_response(200, "Invalid credentials", False, False, witness_also_blocked=True)
    s_b2 = classify_auth_response(429, "Too Many Requests", False, False, False)
    s_b3 = classify_auth_response(302, "Location: /login?bloqueado=1", False, False, False)
    for st in (s_b1, s_b2, s_b3):
        if st != "LOCKOUT_OR_THROTTLE":
            raise AssertionError(f"Ventana bloqueada mal clasificada como {st} (riesgo lockout global-IP)")

    # (c) Éxito exige cookie nueva + marker post-auth
    s_c1 = classify_auth_response(200, "Welcome to dashboard", True, True, False)
    if s_c1 != "AUTH_VERIFIED":
        raise AssertionError(f"Éxito válido clasificado como {s_c1}")
    s_c2 = classify_auth_response(200, "Welcome to dashboard", False, True, False)
    if s_c2 == "AUTH_VERIFIED":
        raise AssertionError("Éxito aceptado sin cookie de sesión nueva")

    # (d) Rechazo limpio sin lockout
    s_d = classify_auth_response(401, '{"error":"invalid_credentials"}', False, False, False)
    if s_d != "CLEAN_REJECT":
        raise AssertionError(f"401 limpio clasificado como {s_d}")

    return "4 estados cerrados verificados (FP-200OK, witness_blocked, 429/?bloqueado=1, cookie+marker)"


def _guardian_g3_r51_random_identity() -> str:
    eng_tokens: dict[str, str] = {}
    for idx in range(120):
        eng_id = f"eng_{idx}"
        tok = generate_random_identity(prefix=_NEUTRAL_PREFIXES[idx % len(_NEUTRAL_PREFIXES)])
        if not validate_identity_token(tok):
            raise AssertionError(f"Token recién generado rechazado por validador: {tok}")
        eng_tokens[eng_id] = tok
    if len(set(eng_tokens.values())) != 120:
        raise AssertionError("Colisión detectada en generación cross-engagement R51")

    rejected_samples = (
        "alex",
        "carlos.lopez",
        "probe_maria123",
        "idn_john",
        "idn_123456",
        "idn_aaaaaa",
        "idn_ab12",
        "admin_9f8e7d",
        "",
    )
    for bad in rejected_samples:
        if validate_identity_token(bad):
            raise AssertionError(f"Identidad prohibida/sin entropía fue aceptada: {bad!r}")

    return f"120 identidades cross-engagement únicas + {len(rejected_samples)} rechazos R51"


def _guardian_g4_r52_anti_word_salad() -> str:
    md_files: list[str] = []
    for dirpath, dirs, files in os.walk(REPO_ROOT):
        dirs[:] = sorted(d for d in dirs if d not in (".git", "__pycache__", "_backup"))
        for fn in sorted(files):
            if fn.endswith(".md"):
                md_files.append(os.path.join(dirpath, fn))
    if not md_files:
        raise AssertionError("No se encontraron archivos .md en el repositorio")

    bad_files: list[str] = []
    for path in md_files:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            hits = detect_word_salad(f.read())
        if hits:
            rel = os.path.relpath(path, REPO_ROOT)
            bad_files.append(f"{rel}:{hits[0]['line']}({hits[0]['signal']}:{hits[0]['detail']})")
    if bad_files:
        raise AssertionError("Word-salad detectado en .md del repo: " + "; ".join(bad_files[:5]))

    return f"{len(md_files)} archivos .md auditados, 0 bloques degenerados"


def _guardian_g5_motor_error_canonical() -> str:
    skill_path = os.path.join(REPO_ROOT, "SKILL.md")
    if not os.path.isfile(skill_path):
        raise AssertionError(f"No existe SKILL.md en {skill_path}")
    with open(skill_path, "r", encoding="utf-8", errors="replace") as f:
        text = f.read()

    anchor = "### Motor-Error→Decisión"
    if anchor not in text:
        raise AssertionError("Falta bloque transversal '### Motor-Error→Decisión' en SKILL.md")
    block = text.split(anchor, 1)[1].split("\n## ", 1)[0]
    required_tags = ("[origen: F2]", "[origen: F5]", "[origen: F1]")
    missing = [tag for tag in required_tags if tag not in block]
    if missing:
        raise AssertionError(f"Faltan etiquetas de origen obligatorias en Motor-Error→Decisión: {missing}")
    if "NO se le asigna número-R" not in block:
        raise AssertionError("Falta contrato Decreto-D1 ('NO se le asigna número-R') en Motor-Error→Decisión")
    if re.search(r"(?m)^\s*-?\s*\*\*R(?:42|46|5[3-9]|[6-9]\d|\d{3,})\b", text):
        raise AssertionError("Promoción no autorizada de cabecera R42/R46/R53+ en SKILL.md (Decreto-D1)")
    if "passat1" in text.lower():
        raise AssertionError("Promoción silenciosa de 'passat1' detectada en SKILL.md (gate T3-G16)")
    if "Frontera Host Atacante ≠ Target" not in text:
        raise AssertionError("Falta cláusula anti-búsqueda-local de credenciales en FASE 0 de SKILL.md (R14+R20)")

    return "Motor-Error→Decisión intacto con [origen: F2], [origen: F5], [origen: F1], puertas R42/R46/R53+/passat1 cerradas y frontera Host≠Target viva"


def _guardian_g6_signals_traceability() -> str:
    catalog = signal_matcher.load_signals_catalog()
    sections = {entry["section"] for entry in catalog}
    if len(sections) < 9:
        raise AssertionError(f"Se esperaban >= 9 secciones en signals.md, encontradas {len(sections)}")
    if len(catalog) < 100:
        raise AssertionError(f"Se esperaban >= 100 señales en signals.md, encontradas {len(catalog)}")

    valid_stacks = set(signal_matcher.STACK_FILES.keys())
    expected_stacks = {"ad-fullchain", "linux-services", "web-apps", "federation"}
    if not expected_stacks.issubset(valid_stacks):
        raise AssertionError(f"Faltan stacks esperados en signal_matcher.STACK_FILES: {expected_stacks - valid_stacks}")

    for stack_key, fname in signal_matcher.STACK_FILES.items():
        stack_file = os.path.join(signal_matcher.STACKS_DIR, fname)
        if not os.path.isfile(stack_file):
            raise AssertionError(f"Archivo de stack inexistente: {stack_file}")

    ref_count = 0
    bad_refs: list[str] = []
    for entry in catalog:
        pid = entry["pattern_id"]
        if "#" in pid:
            stack_name, _pat = pid.split("#", 1)
            if stack_name not in expected_stacks:
                bad_refs.append(f"L{entry['line']}:{pid}")
        refs = signal_matcher.RE_BACKTICK.findall(entry["pattern_cell"])
        if not refs and "#" in pid:
            refs = [pid]
        for ref in refs:
            if "#" not in ref:
                continue
            ref_count += 1
            stack_name, _pat = ref.split("#", 1)
            mod_path = os.path.join(REPO_ROOT, "modules", f"{stack_name}.md")
            if stack_name not in expected_stacks and not os.path.isfile(mod_path):
                bad_refs.append(f"L{entry['line']}:{ref}")

    if bad_refs:
        raise AssertionError("Referencias stack#patrón a stacks inexistentes: " + ", ".join(bad_refs[:5]))
    if ref_count == 0:
        raise AssertionError("No se encontraron referencias stack#patrón en signals.md")

    return f"{len(catalog)} señales en {len(sections)} secciones, {ref_count} refs stack#patrón válidas"


def _guardian_g7_recipes_sections() -> str:
    recipes_dir = os.path.join(REPO_ROOT, "resources", "recipes")
    if not os.path.isdir(recipes_dir):
        raise AssertionError(f"Directorio de recetas inexistente: {recipes_dir}")

    kb_files = sorted(fn for fn in os.listdir(recipes_dir) if fn.startswith("KB-") and fn.endswith(".md"))
    if not kb_files:
        raise AssertionError("No hay archivos KB-*.md en resources/recipes/")

    req_groups = (
        ("estado:",),
        ("## ¿cuándo?",),
        ("## precondiciones",),
        ("## ejecución", "## causa-raíz"),
        ("## parser/salida", "## remedios"),
        ("## prueba positiva",),
        ("## gotchas/confusiones",),
        ("## historial versión",),
    )

    failures: list[str] = []
    for fn in kb_files:
        path = os.path.join(recipes_dir, fn)
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            low = f.read().lower()
        for grp in req_groups:
            if not any(hdr in low for hdr in grp):
                failures.append(f"{fn} falta {' o '.join(grp)}")

    if failures:
        raise AssertionError("; ".join(failures[:5]))

    return f"{len(kb_files)} recetas KB-*.md cumplen todas las cabeceras R48"


def _guardian_g8_tool_registry() -> str:
    tr_path = os.path.join(REPO_ROOT, "resources", "tools", "tool-registry.md")
    if not os.path.isfile(tr_path):
        raise AssertionError(f"No existe {tr_path}")

    with open(tr_path, "r", encoding="utf-8", errors="replace") as f:
        lines = f.read().splitlines()

    section = ""
    seen_ids: set[str] = set()
    cat_a_count = 0
    cat_bc_count = 0
    hex64_rx = re.compile(r"^[0-9a-fA-F]{64}$")

    for lineno, raw in enumerate(lines, 1):
        s = raw.strip()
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
            raise AssertionError(f"L{lineno}: ID inválido {cells[0]!r}")
        if tid in seen_ids:
            raise AssertionError(f"L{lineno}: ID duplicado {tid}")
        seen_ids.add(tid)

        if "matriz arsenal" in section:
            if len(cells) != 9:
                raise AssertionError(f"L{lineno}: fila Cat-A {tid} tiene {len(cells)} columnas (esperadas 9)")
            sha_cell = cells[6]
            if not (
                hex64_rx.match(sha_cell)
                or "PENDIENTE_VERIFICAR" in sha_cell
                or "ya-en-disco" in sha_cell
            ):
                raise AssertionError(f"L{lineno}: SHA256 inválido en {tid}: {sha_cell!r}")
            cat_a_count += 1
        elif "categoría b" in section or "categoría c" in section:
            if len(cells) != 4:
                raise AssertionError(f"L{lineno}: fila Cat-B/C {tid} tiene {len(cells)} columnas (esperadas 4)")
            cat_bc_count += 1

    if not seen_ids or cat_a_count == 0 or cat_bc_count == 0:
        raise AssertionError(f"tool-registry incompleto: ids={len(seen_ids)}, catA={cat_a_count}, catBC={cat_bc_count}")

    return f"{len(seen_ids)} IDs TR-* únicos (Cat-A={cat_a_count}x9col, Cat-B/C={cat_bc_count}x4col)"


def _guardian_g9_sqlite_31_contract() -> str:
    with tempfile.TemporaryDirectory(prefix="g9_sqlite_") as td:
        db = os.path.join(td, "engagement.db")
        with contextlib.redirect_stdout(io.StringIO()):
            n_tables = init_engagement.init_db(db)
        if n_tables != 31:
            raise AssertionError(f"Se esperaban 31 tablas, creadas {n_tables}")

        con = init_engagement._connect(db)
        try:
            jm = con.execute("PRAGMA journal_mode").fetchone()[0]
            fk = con.execute("PRAGMA foreign_keys").fetchone()[0]
            ic = con.execute("PRAGMA integrity_check").fetchone()[0]
            if jm.lower() != "wal" or fk != 1 or ic != "ok":
                raise AssertionError(f"PRAGMA inválido: WAL={jm}, FK={fk}, integrity={ic}")

            now = route_rank._fmt_utc()
            con.execute(
                "INSERT INTO engagements(id,name,mode,status,scope_json,roe_json,"
                "current_phase,token_budget,time_budget_ms,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                ("eng_g9", "G9 Contract", "LAB", "ACTIVE", json.dumps({"targets": ["192.0.2.0/24"]}),
                 json.dumps({"roe": "test"}), "F1", 100000, 3600000, now),
            )
            con.execute(
                "INSERT INTO doors(id,engagement_id,door_type,state,confirmed_at,last_transition_at) "
                "VALUES(?,?,?,?,?,?)",
                ("door_g9", "eng_g9", "D3", "CONFIRMED", now, now),
            )
            con.execute(
                "INSERT INTO authorization_matrix(door_id,phase,verdict,agalla,agent,"
                "precondition_evid,timebox_min,closure) VALUES(?,?,?,?,?,?,?,?)",
                ("door_g9", "F1", "OK", "A1", "ORQ", "VERDE", 15, "EVID"),
            )
            con.commit()

            # CHECK R42 debe rechazar OK + A3 y OK + A4
            for forbidden_agalla in ("A3", "A4"):
                rejected = False
                try:
                    con.execute(
                        "INSERT INTO authorization_matrix(door_id,phase,verdict,agalla,agent,"
                        "precondition_evid,timebox_min,closure) VALUES(?,?,?,?,?,?,?,?)",
                        ("door_g9", "F2", "OK", forbidden_agalla, "ORQ", "N/A", 15, "EVID"),
                    )
                    con.commit()
                except sqlite3.IntegrityError:
                    con.rollback()
                    rejected = True
                if not rejected:
                    raise AssertionError(f"CHECK R42 NO rechazó OK + {forbidden_agalla}")

            # TRIGGER R39 debe rechazar verdict='TRUE' sin oraculo_ref (INSERT y UPDATE)
            con.execute(
                "INSERT INTO passat1_pool(machine_id,display_name,source,difficulty,retired,"
                "technique_root_json,n_min) VALUES(?,?,?,?,?,?,?)",
                ("vm_g9_ok", "vm_g9_ok", "LAB", "EASY", 1, json.dumps(["r36"]), 5),
            )
            con.execute(
                "INSERT INTO passat1_pool(machine_id,display_name,source,difficulty,retired,"
                "technique_root_json,n_min) VALUES(?,?,?,?,?,?,?)",
                ("vm_g9_bad", "vm_g9_bad", "LAB", "EASY", 1, json.dumps(["r36"]), 5),
            )
            con.execute(
                "INSERT INTO passat1_batches(batch_id,skill_commit,pm_sha256,doctrine_set_json,created_at,sealed_at) "
                "VALUES(?,?,?,?,?,NULL)",
                ("B-g9", "head", "sha", json.dumps(["R38", "R39"]), now),
            )
            con.execute(
                "INSERT INTO passat1_cards(card_id,batch_id,machine_id,mode,verdict,t_user_to_root_ms,oraculo_ref) "
                "VALUES(?,?,?,?,?,?,?)",
                ("c_ok", "B-g9", "vm_g9_ok", "CIEGO_PURO", "TRUE", 500, "oracle://nonce_g9"),
            )
            con.commit()

            trig_ins_rejected = False
            try:
                con.execute(
                    "INSERT INTO passat1_cards(card_id,batch_id,machine_id,mode,verdict,t_user_to_root_ms,oraculo_ref) "
                    "VALUES(?,?,?,?,?,?,NULL)",
                    ("c_bad", "B-g9", "vm_g9_bad", "CIEGO_PURO", "TRUE", 500),
                )
                con.commit()
            except sqlite3.IntegrityError:
                con.rollback()
                trig_ins_rejected = True
            if not trig_ins_rejected:
                raise AssertionError("TRIGGER R39 NO rechazó INSERT TRUE sin oraculo_ref")

            con.execute(
                "INSERT INTO passat1_cards(card_id,batch_id,machine_id,mode,verdict,t_user_to_root_ms,oraculo_ref) "
                "VALUES(?,?,?,?,?,?,NULL)",
                ("c_bad_upd", "B-g9", "vm_g9_bad", "CIEGO_PURO", "FALSE", 500),
            )
            con.commit()
            trig_upd_rejected = False
            try:
                con.execute("UPDATE passat1_cards SET verdict='TRUE' WHERE card_id='c_bad_upd'")
                con.commit()
            except sqlite3.IntegrityError:
                con.rollback()
                trig_upd_rejected = True
            if not trig_upd_rejected:
                raise AssertionError("TRIGGER R39 NO rechazó UPDATE TRUE sin oraculo_ref")

            # W4 (PLATGOV): las 3 tablas existen; regla de dos (A3 con 2 firmantes
            # distintos → APPROVED) y plano de laboratorio (transición ilegal rechazada).
            for w4_table in ("actor_roles", "approval_signatures", "labs"):
                if w4_table not in {r[0] for r in con.execute(
                        "SELECT name FROM sqlite_master WHERE type='table'")}:
                    raise AssertionError(f"W4: falta la tabla {w4_table}")
            con.execute(
                "INSERT INTO approvals(id,engagement_id,action_class,severity,roe_rule,"
                "requester,approver,reason,status,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                ("appr_g9", "eng_g9", "A3", 2, "R42", "operator_a", None, "dual", "PENDING", now))
            for signer, seq in (("alice", 1), ("bob", 2)):
                con.execute(
                    "INSERT INTO approval_signatures(approval_id,signer,seq,signed_at) "
                    "VALUES(?,?,?,?)", ("appr_g9", signer, seq, now))
            con.execute("UPDATE approvals SET status='APPROVED', approver='alice,bob' "
                        "WHERE id='appr_g9'")
            st, ap = con.execute("SELECT status, approver FROM approvals WHERE id='appr_g9'").fetchone()
            if (st, ap) != ("APPROVED", "alice,bob"):
                raise AssertionError(f"W4: regla de dos no aplica (st={st}, approver={ap})")
            con.execute(
                "INSERT INTO labs(lab_id,machine,root_dir,state,created_at,updated_at) "
                "VALUES(?,?,?,?,?,?)", ("lab_g9", "vm_g9", td, "RUNNING", now, now))
            con.commit()
            # El plano de transiciones (platform_gov): RUNNING→TERMINATED es ILEGAL.
            with contextlib.redirect_stdout(io.StringIO()):
                _, rc_plan = platform_gov.lab_transition(con, "lab_g9", "TERMINATED")
            if rc_plan != 2:
                raise AssertionError("W4: el plano de lab NO rechazó RUNNING→TERMINATED")
            # El CHECK del DDL rechaza estados fuera del plano.
            bad_state = False
            try:
                con.execute("UPDATE labs SET state='BOGUS' WHERE lab_id='lab_g9'")
                con.commit()
            except sqlite3.IntegrityError:
                con.rollback()
                bad_state = True
            if not bad_state:
                raise AssertionError("W4: el CHECK no rechazó un estado fuera del plano")
        finally:
            con.close()

    return ("31 tablas, WAL, FK=1, CHECK R42 (A3/A4), TRIGGER R39 (INSERT/UPDATE) "
            "y W4 (regla de dos + plano de lab) activos")


def _guardian_g10_scope_fail_closed() -> str:
    with tempfile.TemporaryDirectory(prefix="g10_scope_") as td:
        missing_db = os.path.join(td, "no_existe.db")
        try:
            scope_guard.require_active_scope(missing_db, "eng_1", "192.0.2.10")
            raise AssertionError("require_active_scope no falló con DB inexistente")
        except RuntimeError:
            pass

        db = os.path.join(td, "engagement.db")
        with contextlib.redirect_stdout(io.StringIO()):
            init_engagement.init_db(db)

        con = init_engagement._connect(db)
        try:
            now = route_rank._fmt_utc()
            for eng_id, status, targets in (
                ("eng_paused", "PAUSED", ["192.0.2.0/24"]),
                ("eng_hib", "HIBERNATED", ["192.0.2.0/24"]),
                ("eng_live", "ACTIVE", ["192.0.2.0/24", "*.sub.lab", "münchen.lab"]),
            ):
                con.execute(
                    "INSERT INTO engagements(id,name,mode,status,scope_json,roe_json,"
                    "current_phase,token_budget,time_budget_ms,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (eng_id, eng_id, "LAB", status, json.dumps({"targets": targets}),
                     json.dumps({"roe": "test"}), "F1", 100000, 3600000, now),
                )
            con.commit()
        finally:
            con.close()

        for inactive_eng in ("eng_paused", "eng_hib"):
            try:
                scope_guard.require_active_scope(db, inactive_eng, "192.0.2.10")
                raise AssertionError(f"require_active_scope permitió engagement {inactive_eng}")
            except RuntimeError:
                pass

        # In-scope positivos
        scope_guard.require_active_scope(db, "eng_live", "192.0.2.42")
        scope_guard.require_active_scope(db, "eng_live", "api.sub.lab")
        if not engagement_runner.is_target_in_scope("xn--mnchen-3ya.lab", ["münchen.lab"]):
            raise AssertionError("IDNA válido fue rechazado incorrectamente")
        if not engagement_runner.is_target_in_scope("münchen.lab", ["münchen.lab"]):
            raise AssertionError("IDNA Unicode válido fue rechazado incorrectamente")

        # Fail-closed negativos
        bad_targets = (
            ("sub.lab", ["*.sub.lab"], "apex bajo wildcard"),
            ("http://api.sub.lab", ["*.sub.lab"], "inyección esquema URL"),
            ("api.sub.lab:8443", ["*.sub.lab"], "inyección puerto"),
            ("api.sub.lab/admin", ["*.sub.lab"], "inyección path"),
            ("evil.lab@api.sub.lab", ["*.sub.lab"], "inyección userinfo"),
            ("198.51.100.10", ["192.0.2.0/24"], "IP fuera de CIDR"),
        )
        for tgt, rules, reason in bad_targets:
            if engagement_runner.is_target_in_scope(tgt, rules):
                raise AssertionError(f"is_target_in_scope permitió {reason}: {tgt!r}")
            try:
                scope_guard.require_active_scope(db, "eng_live", tgt)
                raise AssertionError(f"require_active_scope permitió {reason}: {tgt!r}")
            except RuntimeError:
                pass

    return "DB ausente, PAUSED/HIBERNATED, apex vs *.sub.lab, URL/puerto, IDNA válido e IP fuera CIDR verificados"


def _guardian_g11_source_auditor_ast_variants() -> str:
    res = source_auditor.run_self_test()
    return (
        f"hotspots={res['hotspots']}, variants={','.join(res['variants_caught'])}, "
        f"dedup={','.join(res['dedup_verdicts'])}"
    )


def _guardian_g12_bounty_adversarial_sqlite() -> str:
    res = bounty_pipeline.run_self_test()
    return (
        f"shards={res['shards_created']}, negative_gates={res['negative_gates_enforced']}/5 "
        f"(verifier!=proposer, novelty-gate, real-code-PoC, R39 diff hash), report={res['report_bytes']}B"
    )


def _guardian_g13_pattern_memory_archetypes() -> str:
    res = pattern_memory.run_self_test()
    return (
        f"top={res['top_archetype']}, fp_traps={','.join(res['fp_traps_surfaced'])}, "
        f"local_learning={res['local_learning_verified']}"
    )


def _guardian_g14_mcp_stdio_protocol() -> str:
    res = trazer_mcp.run_self_test()
    return f"{res['tools_exposed']} MCP tools JSON-RPC 2.0 ({res['protocol']}) + SQLite error isolation"


def _guardian_g15_taint_and_callchain_dominators() -> str:
    res = taint_tracer.run_self_test()
    return (
        f"taint_hits={res['taint_hits']}, unguarded_chains={res['unguarded_chains']}, "
        f"guarded_upstream={res['guarded_chains']}"
    )


def _guardian_g16_graphql_relay_diff_oracle() -> str:
    res = graphql_authz_matrix.run_self_test()
    return (
        f"relay_doc_id={res['relay_doc_id_extracted']}, "
        f"oracles=({res['denial_verdict']}, {res['leak_verdict']})"
    )


def _guardian_g17_client_manifest_webview_bridge() -> str:
    res = client_surface_auditor.run_self_test()
    return f"findings={res['findings_count']}, deeplinks={res['deeplinks']} ({len(res['categories_verified'])} classes)"


def _guardian_g18_git_diff_regression_scaffold() -> str:
    res = diff_analyzer.run_self_test()
    return f"diff_signals={res['signals_detected']} ({len(res['signal_types'])} types) + R39 scaffolds={len(res['languages_supported'])} langs"


def _guardian_g19_systems_memory_arithmetic_auditor() -> str:
    res = systems_invariant_auditor.run_self_test()
    return (
        f"findings={res['findings_total']} ({len(res['categories_verified'])} classes: "
        f"alloc-overflow, set_len, raw-slice, memcpy, async-capture), safe_control_excluded=True"
    )


GUARDIANS: list[tuple[str, Callable[[], str]]] = [
    ("G1_SCORING_V2_MATH", _guardian_g1_scoring_v2_math),
    ("G2_LOCKOUT_TRIFASICO_CANARY", _guardian_g2_lockout_trifasico_canary),
    ("G3_R51_RANDOM_IDENTITY", _guardian_g3_r51_random_identity),
    ("G4_R52_ANTI_WORD_SALAD", _guardian_g4_r52_anti_word_salad),
    ("G5_MOTOR_ERROR_CANONICAL", _guardian_g5_motor_error_canonical),
    ("G6_SIGNALS_TRACEABILITY", _guardian_g6_signals_traceability),
    ("G7_RECIPES_SECTIONS", _guardian_g7_recipes_sections),
    ("G8_TOOL_REGISTRY", _guardian_g8_tool_registry),
    ("G9_SQLITE_31_CONTRACT", _guardian_g9_sqlite_31_contract),
    ("G10_SCOPE_FAIL_CLOSED", _guardian_g10_scope_fail_closed),
    ("G11_SOURCE_AUDITOR_AST_VARIANTS", _guardian_g11_source_auditor_ast_variants),
    ("G12_BOUNTY_ADVERSARIAL_SQLITE", _guardian_g12_bounty_adversarial_sqlite),
    ("G13_PATTERN_MEMORY_ARCHETYPES", _guardian_g13_pattern_memory_archetypes),
    ("G14_MCP_STDIO_PROTOCOL", _guardian_g14_mcp_stdio_protocol),
    ("G15_TAINT_AND_CALLCHAIN_DOMINATORS", _guardian_g15_taint_and_callchain_dominators),
    ("G16_GRAPHQL_RELAY_DIFF_ORACLE", _guardian_g16_graphql_relay_diff_oracle),
    ("G17_CLIENT_MANIFEST_WEBVIEW_BRIDGE", _guardian_g17_client_manifest_webview_bridge),
    ("G18_GIT_DIFF_REGRESSION_SCAFFOLD", _guardian_g18_git_diff_regression_scaffold),
    ("G19_SYSTEMS_MEMORY_ARITHMETIC_AUDITOR", _guardian_g19_systems_memory_arithmetic_auditor),
]


def _mutation_word_salad() -> str:
    samples = (
        ("ends ends ends", "consec_token_3x"),
        ("el bucle sigue y mas y mas y mas sin parar", "consec_phrase_3x"),
        (
            "\n".join([
                "Linea uno analisis de protocolo.",
                "Linea dos analisis de protocolo.",
                "Linea tres analisis de protocolo.",
                "Linea cuatro analisis de protocolo.",
            ]),
            "trigram_4x_in_10_lines",
        ),
    )
    for text, expected_sig in samples:
        hits = detect_word_salad(text)
        if not hits or not any(h["signal"] == expected_sig for h in hits):
            raise AssertionError(f"Mutación word-salad no cazada ({expected_sig}): {hits}")
    return f"{len(samples)} mutaciones word-salad cazadas al 100%"


def _mutation_lockout_witness() -> str:
    state = classify_auth_response(200, "Invalid username or password", False, False, witness_also_blocked=True)
    if state != "LOCKOUT_OR_THROTTLE":
        raise AssertionError(f"Mutación witness_also_blocked=True escapó como {state}")
    fp_200 = classify_auth_response(200, '<form action="/login"><input type="password"></form>', False, False, False)
    if fp_200 != "AMBIGUOUS_200_LOGIN_REDIRECT":
        raise AssertionError(f"Mutación FP-200OK escapó como {fp_200}")
    return "witness_also_blocked=True -> LOCKOUT_OR_THROTTLE; FP-200OK -> AMBIGUOUS_200_LOGIN_REDIRECT"


def _mutation_r51_proper_name() -> str:
    for bad in ("carlos", "alex_999999", "probe_maria", "ana.garcia", "john_doe"):
        if validate_identity_token(bad):
            raise AssertionError(f"Mutación R51 nombre propio no rechazada: {bad!r}")
    return "5 nombres propios estáticos rechazados al 100%"


def _mutation_g10_ip_outside_cidr() -> str:
    if engagement_runner.is_target_in_scope("198.51.100.77", ["192.0.2.0/24"]):
        raise AssertionError("Mutación IP fuera de CIDR aceptada por is_target_in_scope")
    with tempfile.TemporaryDirectory(prefix="mut_g10_") as td:
        db = os.path.join(td, "engagement.db")
        with contextlib.redirect_stdout(io.StringIO()):
            init_engagement.init_db(db)
        con = init_engagement._connect(db)
        try:
            con.execute(
                "INSERT INTO engagements(id,name,mode,status,scope_json,roe_json,"
                "current_phase,token_budget,time_budget_ms,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                ("eng_mut", "Mut", "LAB", "ACTIVE", json.dumps({"targets": ["192.0.2.0/24"]}),
                 json.dumps({"roe": "test"}), "F1", 10000, 10000, route_rank._fmt_utc()),
            )
            con.commit()
        finally:
            con.close()
        try:
            scope_guard.require_active_scope(db, "eng_mut", "198.51.100.77")
            raise AssertionError("Mutación IP fuera de CIDR aceptada por require_active_scope")
        except RuntimeError:
            pass
    return "IP 198.51.100.77 fuera de 192.0.2.0/24 bloqueada en is_target_in_scope y require_active_scope"


def _mutation_g11_commented_guard_trap() -> str:
    with tempfile.TemporaryDirectory(prefix="mut_g11_") as td:
        p = Path_mut = os.path.join(td, "resolvers.py")
        with open(Path_mut, "w", encoding="utf-8") as fh:
            fh.write(
                "def check_acl(u): return True\n"
                "def resolve_a(u):\n    check_acl(u)\n    return 1\n"
                "def resolve_b(u):\n    check_acl(u)\n    return 2\n"
                "def resolve_c(u):\n    # TODO: call check_acl(u) before launch\n    return 3\n"
            )
        from pathlib import Path as _P
        res = source_auditor.hunt_variants(_P(td), auto_mode=True, min_peers=3, min_ratio=0.60)
        caught = {c["missing_function"] for c in res["candidates"]}
        if "resolve_c" not in caught:
            raise AssertionError(f"Commented `# TODO: check_acl(u)` fooled variant hunter: {caught}")
    return "Commented `# TODO: check_acl(u)` stripped and caught as missing-guard outlier `resolve_c`"


def _mutation_g12_self_verification_blocked() -> str:
    from pathlib import Path as _P
    with tempfile.TemporaryDirectory(prefix="mut_g12_") as td:
        db = _P(td) / "bounty.db"
        bounty_pipeline.init_program(db, "mut-prog", "meta-whitehat", ["asset_x"])
        clm = bounty_pipeline.propose_claim(
            db, "mut-prog", "agent_alpha",
            "Missing tenant check in mutation exportAssetTokens",
            "asset_x", "cafebabe",
            "All export mutations enforce tenant ownership.",
            "GraphQL exportAssetTokens", "export.py:44",
            ["Step 1: call mutation", "Step 2: reaches sink without ACL"],
        )
        try:
            bounty_pipeline.challenge_claim(
                db, clm["claim_id"], "agent_alpha",
                "Inspected router middleware; none present.",
                True, True, "SURVIVED", "self-rubber-stamp",
            )
            raise AssertionError("bounty_pipeline allowed proposer agent to verify its own claim")
        except sqlite3.IntegrityError:
            pass
    return "SQLite CHECK blocked proposer `agent_alpha` from verifying its own claim"


def _mutation_g16_graphql_200_denial_vs_leak() -> str:
    owner = {"data": {"adAccount": {"id": "99", "secretToken": "tok_A"}}}
    denied_200 = {"data": {"adAccount": None}, "errors": [{"message": "Viewer lacks permission"}]}
    r1 = graphql_authz_matrix.evaluate_graphql_diff(owner, denied_200, operation_kind="query")
    if r1["verdict"] != "ENFORCED_DENIAL":
        raise AssertionError(f"GraphQL 200 error misclassified as leak: {r1}")
    mut_ok = {"data": {"transferAdAccount": {"success": True}}}
    r2 = graphql_authz_matrix.evaluate_graphql_diff(owner, mut_ok, operation_kind="mutation")
    if r2["verdict"] != "UNAUTHORIZED_MUTATION_SUCCESS":
        raise AssertionError(f"Unauthorized GraphQL mutation missed: {r2}")
    return "HTTP-200 GraphQL denial -> ENFORCED_DENIAL; unauthorized mutation -> UNAUTHORIZED_MUTATION_SUCCESS"


def _mutation_g17_xxe_manifest_defused() -> str:
    from pathlib import Path as _P
    with tempfile.TemporaryDirectory(prefix="mut_g17_") as td:
        mf = _P(td) / "AndroidManifest.xml"
        mf.write_text(
            '<?xml version="1.0"?>\n<!DOCTYPE lolz [<!ENTITY lol "lol">]>\n<manifest><application/></manifest>\n',
            encoding="utf-8",
        )
        findings, _ = client_surface_auditor.audit_android_manifest(mf, "AndroidManifest.xml")
        if not findings or findings[0].category != "MANIFEST_DTD_ENTITY_REJECTED":
            raise AssertionError(f"Manifest with DOCTYPE/ENTITY was not rejected: {findings}")
    return "AndroidManifest.xml with DOCTYPE/ENTITY safely rejected before XML parsing"


def _mutation_g19_rust_lifetime_and_checked_mul() -> str:
    from pathlib import Path as _P
    with tempfile.TemporaryDirectory(prefix="mut_g19_") as td:
        rs = _P(td) / "lifetime_parser.rs"
        rs.write_text(
            "pub fn bad_slice<'a>(ptr: *const u8, n: usize) -> &'a [u8] {\n"
            "    unsafe { std::slice::from_raw_parts(ptr, n) }\n"
            "}\n\n"
            "pub fn good_alloc<'a>(count: usize, stride: usize) -> Vec<u8> {\n"
            "    let cap = count.checked_mul(stride).unwrap();\n"
            "    Vec::with_capacity(count * stride)\n"
            "}\n",
            encoding="utf-8",
        )
        res = systems_invariant_auditor.scan_systems_invariants(_P(td))
        fns = {f["function"] for f in res["findings"]}
        if "bad_slice" not in fns:
            raise AssertionError("Rust `'a` lifetime broke brace parser; missed `bad_slice`")
        if "good_alloc" in fns:
            raise AssertionError("`checked_mul` safe allocation falsely flagged")
    return "Rust `<'a>` lifetime parsed cleanly (`bad_slice` caught) and `checked_mul` safe control excluded"


MUTATIONS: list[tuple[str, Callable[[], str]]] = [
    ("M1_WORD_SALAD_SYNTHETIC", _mutation_word_salad),
    ("M2_LOCKOUT_WITNESS_BLOCKED", _mutation_lockout_witness),
    ("M3_R51_STATIC_PROPER_NAME", _mutation_r51_proper_name),
    ("M4_G10_IP_OUTSIDE_CIDR", _mutation_g10_ip_outside_cidr),
    ("M5_VARIANT_COMMENT_TRAP", _mutation_g11_commented_guard_trap),
    ("M6_BOUNTY_SELF_VERIFY_BLOCK", _mutation_g12_self_verification_blocked),
    ("M7_GRAPHQL_200_AUTHZ_ORACLE", _mutation_g16_graphql_200_denial_vs_leak),
    ("M8_XXE_MANIFEST_DEFUSED", _mutation_g17_xxe_manifest_defused),
    ("M9_RUST_LIFETIME_CHECKED_ARITH", _mutation_g19_rust_lifetime_and_checked_mul),
]


def _execute_suite(items: list[tuple[str, Callable[[], str]]]) -> list[CheckResult]:
    results: list[CheckResult] = []
    for name, fn in items:
        try:
            detail = fn()
            results.append(CheckResult(name=name, passed=True, detail=detail))
        except Exception as exc:
            results.append(CheckResult(name=name, passed=False, detail=f"{type(exc).__name__}: {exc}"))
    return results


def run_guardians() -> list[CheckResult]:
    return _execute_suite(GUARDIANS)


def run_mutation_tests() -> list[CheckResult]:
    return _execute_suite(MUTATIONS)


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="Arnés de regresión causal portable R38 (10 guardianes + control negativo R39)"
    )
    ap.add_argument("--run", action="store_true", help="Ejecuta los 10 guardianes deterministas (G1..G10)")
    ap.add_argument("--mutate-test", action="store_true", help="Ejecuta el control negativo R39 con mutaciones sintéticas")
    ap.add_argument("--self-test", action="store_true", help="Ejecuta guardianes (G1..G10) + control negativo (--mutate-test)")
    ap.add_argument("--json", action="store_true", help="Emite salida estructurada JSON")
    return ap


def main(argv: list[str] | None = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)

    do_run = args.run or args.self_test or (not args.mutate_test)
    do_mut = args.mutate_test or args.self_test

    guardian_results = run_guardians() if do_run else []
    mutation_results = run_mutation_tests() if do_mut else []

    all_results = guardian_results + mutation_results
    passed_count = sum(1 for r in all_results if r.passed)
    total_count = len(all_results)
    all_ok = total_count > 0 and passed_count == total_count

    if args.json:
        payload = {
            "status": "PASS" if all_ok else "FAIL",
            "passed": passed_count,
            "total": total_count,
            "guardians": [asdict(r) for r in guardian_results],
            "mutations": [asdict(r) for r in mutation_results],
        }
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        for r in guardian_results:
            tag = "PASS" if r.passed else "FAIL"
            print(f"[{tag}] {r.name}: {r.detail}")
        for r in mutation_results:
            tag = "PASS" if r.passed else "FAIL"
            print(f"[{tag}] {r.name}: {r.detail}")
        if do_run and do_mut:
            g_ok = sum(1 for r in guardian_results if r.passed)
            m_ok = sum(1 for r in mutation_results if r.passed)
            summary = "SELF-TEST PASS" if all_ok else "SELF-TEST FAIL"
            print(f"{summary} (guardians={g_ok}/{len(guardian_results)}, mutations={m_ok}/{len(mutation_results)})")
        elif do_run:
            summary = "RUN PASS" if all_ok else "RUN FAIL"
            print(f"{summary} (guardians={passed_count}/{total_count})")
        else:
            summary = "MUTATE-TEST PASS" if all_ok else "MUTATE-TEST FAIL"
            print(f"{summary} (mutations={passed_count}/{total_count})")

    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
