#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
signal_matcher.py — Puente determinista Observaciones → signals.md → Grafo SQLite (R11/R16/R17/R36)

Automatiza el paso que faltaba entre el reconocimiento y `route_rank.py`:
  1. Parsea en vivo las 9 secciones de `resources/patterns-library/signals.md` y enlaza las
     notas anti-falso-positivo (`CONFUSIONES`) de `resources/patterns-library/stacks/*.md`.
  2. Evalúa observaciones (texto libre, JSON o nodos/evidencias ya guardados en `engagement.db`)
     contra indicadores técnicos discriminantes (puertos, cabeceras, rutas, artefactos FS/AD).
  3. Aplica la regla de corroboración de `patterns-library/README.md`: `+0.25` al Score v2
     SOLO si `prior >= 0.60` y las señales del patrón están confirmadas.
  4. Inyecta automáticamente la comprobación inicial R36 (checklist de acceso por defecto con
     discriminador trifásico anti-lockout) cuando detecta puerta de login confirmada.
  5. Con `--seed-db`, crea los nodos puerta y las aristas puntuadas en `engagement.db`
     respetando `negative_findings` (no resucita rutas muertas).

Stdlib puro. Portable Windows/Linux.
"""
import argparse
import json
import os
import re
import sys
import tempfile
import unicodedata

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import init_engagement  # noqa: E402
import route_rank  # noqa: E402

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

SIGNALS_MD = os.path.join(REPO_ROOT, "resources", "patterns-library", "signals.md")
STACKS_DIR = os.path.join(REPO_ROOT, "resources", "patterns-library", "stacks")

STACK_FILES = {
    "ad-fullchain": "ad-fullchain.md",
    "linux-services": "linux-services-privesc.md",
    "web-apps": "web-app-stacks.md",
    "federation": "federation-chat-integrations.md",
}

STOPWORDS = {
    "para", "como", "con", "sin", "por", "una", "uno", "unos", "unas", "del", "las", "los",
    "que", "sobre", "tras", "entre", "desde", "hasta", "solo", "cuando", "donde", "este",
    "esta", "estos", "estas", "pero", "mas", "muy", "todo", "toda", "todos", "todas", "otro",
    "otra", "otros", "otras", "puede", "pueden", "antes", "despues", "mismo", "misma", "tipo",
    "via", "ver", "nota", "ambos", "ambas", "cada", "cualquier", "algun", "alguna", "ser",
    "hay", "son", "fue", "han", "the", "and", "with", "from", "that", "this", "for", "not",
}

# Indicadores de alta especificidad extraídos de las celdas de señales
RE_BACKTICK = re.compile(r"`([^`]{2,80})`")
RE_PORT = re.compile(r"(?:(?<=:)|(?<=\bport\s)|(?<=\bpuerto\s)|(?<=\bpuertos\s))(\d{2,5})\b", re.IGNORECASE)
RE_BARE_PORT_LIST = re.compile(r"\b(88|389|445|464|636|1099|1433|2181|2375|2376|3306|3389|5432|5985|6379|6443|8009|8080|8083|8443|9091|10250|15672)\b")
RE_PATH_TOKEN = re.compile(r"(?:/[\w.\-{}+*]+){1,5}")
RE_PRIOR_FLOAT = re.compile(r"\b(0\.\d+|1\.0)\b")


def _norm(text: str) -> str:
    nfkd = unicodedata.normalize("NFKD", text.lower())
    return "".join(c for c in nfkd if not unicodedata.combining(c))


def _slug(text: str, max_len: int = 36) -> str:
    s = re.sub(r"[^a-z0-9]+", "_", _norm(text)).strip("_")
    return s[:max_len] or "sig"


def _parse_prior(prior_cell: str) -> tuple[float | None, float | None, float | None]:
    nums = [float(m.group(1)) for m in RE_PRIOR_FLOAT.finditer(prior_cell)]
    if not nums:
        low = _norm(prior_cell)
        if "maxima" in low:
            return 0.85, 0.85, 0.85
        if "prior-gate" in low or "gate" in low:
            return 0.80, 0.80, 0.80
        return None, None, None
    lo, hi = min(nums), max(nums)
    return lo, hi, round((lo + hi) / 2.0, 3)


def _extract_indicators(signal_cell: str) -> tuple[set[str], set[str], set[str]]:
    """Extrae (puertos, literales_clave, tokens_léxicos) de la columna de señal."""
    ports = set(RE_PORT.findall(signal_cell)) | set(RE_BARE_PORT_LIST.findall(signal_cell))
    literals: set[str] = set()
    for bt in RE_BACKTICK.findall(signal_cell):
        cleaned = bt.strip().rstrip(".*")
        if "{" in cleaned and "}" in cleaned:
            prefix = cleaned.split("{", 1)[0].rstrip("/")
            if len(prefix) >= 4:
                literals.add(_norm(prefix))
            inner = cleaned.split("{", 1)[1].split("}", 1)[0]
            for opt in inner.split(","):
                opt_c = opt.strip()
                if prefix and opt_c:
                    literals.add(_norm(f"{prefix}/{opt_c}"))
            continue
        if len(cleaned) >= 3 and len(cleaned.split()) <= 3:
            literals.add(_norm(cleaned))
    for pt in RE_PATH_TOKEN.findall(signal_cell):
        base_pt = pt.split("{", 1)[0].replace("/*", "").rstrip(".*")
        if len(base_pt) >= 4 and base_pt not in ("/etc", "/var", "/tmp", "/run", "/usr"):
            literals.add(_norm(base_pt))

    words = {
        w for w in re.findall(r"[a-z0-9_.\-]{3,}", _norm(signal_cell))
        if len(w) >= 4 and w not in STOPWORDS and not w.isdigit()
    }
    for extra_kw in ("swagger.json", "openapi.yaml", "bearer", "eyj", "rO0AB", "docker.sock", "graphql"):
        if _norm(extra_kw) in _norm(signal_cell):
            literals.add(_norm(extra_kw))
    return ports, literals, words


def _load_stack_confusions(stacks_dir: str = STACKS_DIR) -> dict[str, list[tuple[str, str]]]:
    """Carga pares (heading_norm, confusion_text) por familia de stack para enriquecer matches."""
    out: dict[str, list[tuple[str, str]]] = {}
    if not os.path.isdir(stacks_dir):
        return out
    for stack_key, fname in STACK_FILES.items():
        fpath = os.path.join(stacks_dir, fname)
        if not os.path.isfile(fpath):
            continue
        entries: list[tuple[str, str]] = []
        cur_heading = ""
        with open(fpath, "r", encoding="utf-8", errors="replace") as f:
            for ln in f:
                s = ln.strip()
                if s.startswith("##"):
                    cur_heading = _norm(s.lstrip("#").strip())
                elif "CONFUSIONES" in s.upper() and cur_heading:
                    conf_txt = re.sub(r"^-\s*\**CONFUSIONES[^:]*\**:\s*", "", s, flags=re.IGNORECASE)
                    entries.append((cur_heading, conf_txt[:240]))
        out[stack_key] = entries
    return out


def _lookup_confusion(pattern_id: str, conf_map: dict[str, list[tuple[str, str]]]) -> str:
    if "#" not in pattern_id:
        return ""
    stack_key, slug = pattern_id.split("#", 1)
    candidates = conf_map.get(stack_key, [])
    slug_tokens = [t for t in _slug(slug).split("_") if len(t) >= 3]
    best_txt = ""
    best_hits = 0
    for heading_norm, conf_txt in candidates:
        hits = sum(1 for t in slug_tokens if t in heading_norm)
        if hits > best_hits:
            best_hits = hits
            best_txt = conf_txt
    return best_txt


def load_signals_catalog(signals_path: str = SIGNALS_MD) -> list[dict]:
    """Parsea `signals.md` en una lista estructurada de reglas señal→patrón→prior."""
    if not os.path.isfile(signals_path):
        raise FileNotFoundError(f"No existe signals.md en: {signals_path}")
    conf_map = _load_stack_confusions()
    catalog: list[dict] = []
    cur_section = "GENERAL"

    with open(signals_path, "r", encoding="utf-8", errors="replace") as f:
        lines = f.read().splitlines()

    for lineno, raw in enumerate(lines, 1):
        s = raw.strip()
        if s.startswith("## "):
            cur_section = s[3:].strip()
            continue
        if not (s.startswith("|") and s.endswith("|")):
            continue
        cells = [c.strip() for c in s.strip("|").split("|")]
        if len(cells) < 3:
            continue
        c0_low = _norm(cells[0])
        if set(cells[0]) <= {"-", ":", " "} or c0_low in ("senal observada", "combinacion de senales"):
            continue

        sig_cell, pat_cell, prior_cell = cells[0], cells[1], cells[2]
        bt_refs = RE_BACKTICK.findall(pat_cell)
        pattern_id = bt_refs[0] if bt_refs else _slug(pat_cell, 40)
        p_min, p_max, p_mid = _parse_prior(prior_cell)
        ports, literals, words = _extract_indicators(sig_cell)

        catalog.append({
            "line": lineno,
            "section": cur_section,
            "signal_text": sig_cell,
            "pattern_id": pattern_id,
            "pattern_cell": pat_cell,
            "prior_raw": prior_cell,
            "prior_min": p_min,
            "prior_max": p_max,
            "prior_mid": p_mid,
            "ports": sorted(ports),
            "literals": sorted(literals),
            "words": sorted(words),
            "confusion_note": _lookup_confusion(pattern_id, conf_map),
        })
    return catalog


def _estimate_route_params(entry: dict, port_hits: list[str], lit_hits: list[str], word_hits: list[str]) -> dict:
    """Traduce un hit de señal en parámetros conservadores y reproducibles del Score v2."""
    strong_count = len(port_hits) + len(lit_hits)
    evidence_strength = 3.0 if (strong_count >= 2 or (len(lit_hits) >= 1 and len(word_hits) >= 2)) else 1.0

    pat_low = _norm(entry["pattern_id"] + " " + entry["section"])
    if any(k in pat_low for k in ("docker", "dcsync", "adcs", "delegaciones", "redis", "postgresql", "tomcat", "deser", "ssti", "cron", "systemd")):
        impact = 5.0
    elif any(k in pat_low for k in ("jwt", "idor", "bola", "saml", "oauth", "keycloak", "slack", "teams", "matrix", "upload", "kerberoast", "asreproast", "relay", "laps")):
        impact = 4.0
    else:
        impact = 3.0

    base_prior = entry["prior_mid"] if entry["prior_mid"] is not None else 0.45
    match_boost = min(0.15, 0.05 * strong_count + 0.02 * len(word_hits))
    confidence = round(min(0.95, max(0.35, base_prior + match_boost)), 2)

    # Rutas de verificación rápida o configuración directa cuestan menos que cracking/cadenas largas
    if any(k in pat_low for k in ("kerberoast", "asreproast", "deser", "viewstate", "werkzeug")):
        cost = 2.0
    elif base_prior >= 0.70:
        cost = 0.5
    else:
        cost = 1.0

    corroborated = bool((entry["prior_max"] or 0.0) >= 0.60 and evidence_strength >= 3.0)
    score = route_rank.compute_score(
        evidence_strength=evidence_strength,
        impact=impact,
        confidence=confidence,
        cost=cost,
        risk=0.5,
        backward_bonus=0.0,
        pattern_corroborated=corroborated,
    )
    return {
        "evidence_strength": evidence_strength,
        "impact": impact,
        "confidence": confidence,
        "cost": cost,
        "risk": 0.5,
        "pattern_corroborated": corroborated,
        "score": score,
    }


def match_observations(observations: list[str], catalog: list[dict] | None = None, top_n: int = 12) -> list[dict]:
    """Cruza una lista de observaciones contra `signals.md` y devuelve rutas candidatas ordenadas."""
    cat = catalog if catalog is not None else load_signals_catalog()
    combined_raw = "\n".join(observations)
    combined_norm = _norm(combined_raw)
    obs_ports = set(re.findall(r"\b(\d{2,5})(?:/tcp|/udp|\b)", combined_norm))
    obs_words = set(re.findall(r"[a-z0-9_.\-]{3,}", combined_norm))

    by_pattern: dict[str, dict] = {}
    for entry in cat:
        port_hits = [p for p in entry["ports"] if p in obs_ports]
        lit_hits = [lit for lit in entry["literals"] if len(lit) >= 4 and lit in combined_norm]
        word_hits = [w for w in entry["words"] if w in obs_words]

        # Puntuación de relevancia de matching (evita falsos disparos por una sola palabra genérica)
        relevance = 2.5 * len(port_hits) + 3.0 * len(lit_hits) + 0.8 * len(word_hits)
        if relevance < 2.4:
            continue
        if not port_hits and not lit_hits and len(word_hits) < 3:
            continue

        params = _estimate_route_params(entry, port_hits, lit_hits, word_hits)
        candidate = {
            "pattern_id": entry["pattern_id"],
            "section": entry["section"],
            "line": entry["line"],
            "prior_raw": entry["prior_raw"],
            "prior_max": entry["prior_max"],
            "relevance": round(relevance, 2),
            "matched_ports": port_hits,
            "matched_literals": lit_hits[:6],
            "matched_words": word_hits[:8],
            "confusion_note": entry["confusion_note"],
            **params,
        }
        prev = by_pattern.get(entry["pattern_id"])
        if prev is None or (candidate["score"], candidate["relevance"]) > (prev["score"], prev["relevance"]):
            by_pattern[entry["pattern_id"]] = candidate

    # Regla estructural R36: si hay formulario/portal de login confirmado, anteponer checklist R36 (coste 0, 2 min)
    # Excluir menciones negadas ("sin login", "no login", "without login", "sin autenticacion") para evitar falsos disparos
    sanitized_for_login = re.sub(
        r"\b(?:sin|no|without|not|zero|ningun|ninguna)\s+(?:un\s+|una\s+)?(?:login|signin|sign-in|autenticacion|auth(?:\s+form)?)\b",
        " ",
        combined_norm,
    )
    login_markers = ("login", "signin", "sign-in", "wp-login", "autenticacion", "401 unauthorized", "auth form")
    if any(m in sanitized_for_login for m in login_markers) and "R36-stupid-first" not in by_pattern:
        r36_score = route_rank.compute_score(3.0, 5.0, 0.80, 0.0, risk=0.0)
        by_pattern["R36-stupid-first"] = {
            "pattern_id": "R36-stupid-first",
            "section": "R36 GATE ESTRUCTURAL",
            "line": 161,
            "prior_raw": "gate-estructural (~6.3+)",
            "prior_max": 0.90,
            "relevance": 10.0,
            "matched_ports": [],
            "matched_literals": ["login_portal"],
            "matched_words": ["login"],
            "confusion_note": "MAX 10 defaults en <=2 min; PROHIBIDO diccionario/fuerza bruta SSH o >10 intentos (R15). Discriminador trifásico obligatorio.",
            "evidence_strength": 3.0,
            "impact": 5.0,
            "confidence": 0.80,
            "cost": 0.0,
            "risk": 0.0,
            "pattern_corroborated": False,
            "score": r36_score,
        }

    results = sorted(
        by_pattern.values(),
        key=lambda x: (-x["score"], -x["relevance"], x["pattern_id"]),
    )
    return results[:top_n]


def seed_routes_into_db(
    db_path: str,
    engagement_id: str,
    src_node_id: str,
    matches: list[dict],
    src_label: str = "Posición actual",
) -> dict:
    """Siembra en `engagement.db` los nodos puerta y las aristas rankeadas desde `matches`."""
    route_rank.add_node(
        db_path=db_path,
        engagement_id=engagement_id,
        node_id=src_node_id,
        kind="position",
        ref=f"pos:{src_node_id}",
        label=src_label,
        state="REACHED",
        confidence=1.0,
    )
    seeded_edges: list[dict] = []
    for m in matches:
        pat_slug = _slug(m["pattern_id"], 28)
        dst_id = f"door_{pat_slug}"
        edge_id = f"e_{_slug(src_node_id, 10)}_{pat_slug}"
        port_hint = f":{','.join(m['matched_ports'])}" if m["matched_ports"] else ""
        route_rank.add_node(
            db_path=db_path,
            engagement_id=engagement_id,
            node_id=dst_id,
            kind="door",
            ref=f"pattern:{m['pattern_id']}{port_hint}",
            label=f"Puerta {m['pattern_id']}{port_hint}",
            state="OBSERVED",
            confidence=m["confidence"],
            metadata={"confusion_note": m["confusion_note"], "prior_raw": m["prior_raw"]},
        )
        res = route_rank.add_edge(
            db_path=db_path,
            engagement_id=engagement_id,
            edge_id=edge_id,
            src_node_id=src_node_id,
            dst_node_id=dst_id,
            technique=m["pattern_id"],
            evidence_strength=m["evidence_strength"],
            impact=m["impact"],
            confidence=m["confidence"],
            cost=m["cost"],
            risk=m["risk"],
            backward_bonus=0.0,
            status="READY" if m["evidence_strength"] >= 3.0 else "HYPOTHESIS",
            pattern_corroborated=m["pattern_corroborated"],
        )
        seeded_edges.append(res)
    ranking = route_rank.rank_routes(db_path, engagement_id, top_n=max(10, len(seeded_edges)))
    return {"seeded_count": len(seeded_edges), "seeded_edges": seeded_edges, "ranking": ranking}


def collect_db_observations(db_path: str, engagement_id: str) -> list[str]:
    """Extrae texto observable ya persistido en `nodes` y `evidence` para re-evaluar señales."""
    con = route_rank._connect(db_path)
    try:
        obs: list[str] = []
        for r in con.execute(
            "SELECT ref, label, metadata_json FROM nodes WHERE engagement_id=? AND archived=0",
            (engagement_id,),
        ):
            obs.append(f"{r['ref']} {r['label']} {r['metadata_json']}")
        for r in con.execute(
            "SELECT kind, path, summary_json FROM evidence WHERE engagement_id=?",
            (engagement_id,),
        ):
            obs.append(f"{r['kind']} {r['path']} {r['summary_json']}")
        return obs
    finally:
        con.close()


def self_test() -> None:
    cat = load_signals_catalog()
    if len(cat) < 50:
        raise RuntimeError(f"catálogo signals.md incompleto: solo {len(cat)} filas parseadas")
    sections = {c["section"] for c in cat}
    if len(sections) < 9:
        raise RuntimeError(f"se esperaban las 9 secciones de signals.md, detectadas {len(sections)}")
    print(f"CATALOG-PARSE OK ({len(cat)} señales indexadas en {len(sections)} secciones)")

    # Caso 1: Web + JWT + Tomcat Manager + login portal (verifica prior>=0.60 -> +0.25 y gate R36)
    obs_web = [
        "8080/tcp open http Apache-Coyote banner 401 Tomcat Manager Application login form",
        "API /api/v1/users swagger.json Authorization: Bearer eyJhbGciOiJIUzI1NiJ9",
    ]
    m_web = match_observations(obs_web, cat)
    pids = [m["pattern_id"] for m in m_web]
    for expected_pat in ("R36-stupid-first", "web-apps#tomcat-manager-war", "web-apps#jwt-claims-table"):
        if expected_pat not in pids:
            raise RuntimeError(f"no detectó patrón esperado {expected_pat} en {pids}")

    jwt_hit = next(m for m in m_web if m["pattern_id"] == "web-apps#jwt-claims-table")
    if not jwt_hit["pattern_corroborated"]:
        raise RuntimeError("patrón con prior 0.85 y evidencia directa NO activó bonus +0.25")

    # Caso 1b: Observación negada ("sin login") NO debe disparar R36-stupid-first
    m_nologin = match_observations(["8080/tcp open http Panel sin login, /api/scan /api/drain, 22/tcp OpenSSH_9.6p1"], cat)
    if any(m["pattern_id"] == "R36-stupid-first" for m in m_nologin):
        raise RuntimeError("falso disparo de R36-stupid-first ante observación 'sin login'")

    # Caso 2: Siembra automática en engagement.db + respeto a negative_findings
    with tempfile.TemporaryDirectory(prefix="sig_match_") as td:
        db = os.path.join(td, "engagement.db")
        init_engagement.init_db(db)
        seeded = seed_routes_into_db(db, "eng_sig_01", "n_foothold", m_web, src_label="Recon inicial")
        top1 = seeded["ranking"]["routes"][0]
        if top1["technique"] != "R36-stupid-first":
            raise RuntimeError(f"R36 no quedó como ruta #1 inicial: {top1}")

        # Matar R36 tras 2 intentos sin evidencia y comprobar que re-sembrar NO la revive
        r36_edge = top1["edge_id"]
        route_rank.record_attempt(db, "eng_sig_01", r36_edge, outcome="no_evidence", action="r36_pass_1")
        route_rank.record_attempt(db, "eng_sig_01", r36_edge, outcome="no_evidence", action="r36_pass_2")
        reseeded = seed_routes_into_db(db, "eng_sig_01", "n_foothold", m_web, src_label="Recon inicial")
        new_top1 = reseeded["ranking"]["routes"][0]
        if new_top1["technique"] == "R36-stupid-first":
            raise RuntimeError("re-seed resucitó una ruta que ya estaba en negative_findings (GRAVEYARD)")
        print(f"DB-SEED + GRAVEYARD-RESPECT OK (tras agotar R36, nueva #1 = {new_top1['technique']} score={new_top1['score']:.2f})")

    print("SELF-TEST PASS (parseo signals.md 9 secciones + matching + bonus +0.25 + siembra SQLite + respeto a graveyard)")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="Cruza observaciones contra signals.md y siembra rutas puntuadas en engagement.db"
    )
    ap.add_argument("--obs", action="append", default=[], help="Observación textual (repetible)")
    ap.add_argument("--obs-file", default=None, help="Fichero de texto o JSON con observaciones")
    ap.add_argument("--from-db", action="store_true", help="Leer observaciones ya guardadas en nodes/evidence")
    ap.add_argument("--seed-db", action="store_true", help="Sembrar nodos y aristas en --db")
    ap.add_argument("--db", default="engagement.db", help="Ruta a engagement.db")
    ap.add_argument("--eng", default="eng_default", help="ID del engagement")
    ap.add_argument("--src-node", default="n_pos_0", help="ID del nodo posición actual para --seed-db")
    ap.add_argument("--top", type=int, default=10)
    ap.add_argument("--format", default="table", choices=["table", "markdown", "json"])
    ap.add_argument("--self-test", action="store_true", help="Ejecuta batería completa de autoverificación")
    return ap


def main(argv: list[str] | None = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    try:
        if args.self_test:
            self_test()
            return 0

        obs_list = list(args.obs)
        if args.obs_file:
            with open(args.obs_file, "r", encoding="utf-8", errors="replace") as f:
                raw = f.read().strip()
            if raw.startswith("["):
                obs_list.extend(str(x) for x in json.loads(raw))
            else:
                obs_list.extend(ln for ln in raw.splitlines() if ln.strip())
        if args.from_db:
            obs_list.extend(collect_db_observations(args.db, args.eng))
        if not obs_list:
            ap.error("pasa --obs <texto>, --obs-file <ruta>, --from-db o --self-test")

        matches = match_observations(obs_list, top_n=args.top)
        if args.seed_db:
            out = seed_routes_into_db(args.db, args.eng, args.src_node, matches)
            if args.format == "markdown":
                print(route_rank.render_markdown(out["ranking"]))
            elif args.format == "json":
                print(json.dumps(out, indent=2, ensure_ascii=False))
            else:
                print(route_rank.render_table(out["ranking"]))
            return 0

        if args.format == "json":
            print(json.dumps(matches, indent=2, ensure_ascii=False))
        else:
            print(f"MATCHES={len(matches)}")
            for idx, m in enumerate(matches, 1):
                bonus_tag = "+0.25" if m["pattern_corroborated"] else "base"
                print(
                    f"{idx:<2} [{m['score']:>5.2f} {bonus_tag:<5}] {m['pattern_id']:<40} "
                    f"prior={m['prior_raw']}  ports={m['matched_ports']} lits={m['matched_literals']}"
                )
                if m["confusion_note"]:
                    print(f"     CONFUSIONES: {m['confusion_note']}")
        return 0
    except Exception as exc:
        print(f"FAIL {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
