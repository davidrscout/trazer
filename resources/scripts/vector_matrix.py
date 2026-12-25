#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
vector_matrix.py — Matriz de vectores de entrada: fingerprint → vectores COMPLETOS por servicio

Complemento inverso de `signal_matcher.py`: allí la señal observada dispara el patrón
con prior; aquí el SERVICIO DETECTADO dispara la lista COMPLETA de vectores Known de
`resources/patterns-library/vectors.md`, rankeados por prior honesto. La garantía
«entrar en cualquier lado» es mecánica: ningún servicio se explora solo con los
vectores que tienen señal — todos los suyos se enumeran, y con `--db` cada uno queda
marcado con su estado en el grafo (VERIFIED/…/LIBRE). Lo que no tiene arista es
LIBRE explícito: sin explotar o sin registrar, nunca silencio.

Modos:
  --obs "<fingerprint>"                  servicios detectados + vectores completos (prior desc)
  --obs ... --db DB --eng E              + estado de grafo por vector (LIBRE si no hay arista)
  --json                                 salida maquina
  --self-test                            fixture determinista con DB temporal
  --vectors PATH                         override del paths.md (solo pruebas)

Códigos de salida: 0 = ok (con o sin cobertura) · 1 = obs sin servicio detectado
(valido: fingerprint sin puertos/servicios conocidos) · 2 = fail-closed
(vectors.md ilegible, --db sin --eng o al revés, DB inexistente, engagement ausente,
uso incorrecto).
"""
import argparse
import json
import os
import re
import sqlite3
import sys
import tempfile
import unicodedata

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_VECTORS = os.path.join(HERE, os.pardir, "patterns-library", "vectors.md")

# Estado de arista → ranking (mayor = más vivo). LIBRE = sin arista (no es un estado).
BEST_STATUS = {
    "VERIFIED": 6, "READY": 5, "HYPOTHESIS": 4, "LOCKED": 3,
    "OUT_OF_SCOPE": 2, "FAILED": 1, "GRAVEYARD": 0,
}

# Puerto → secciones (una seccion puede recibir varios puertos: 8080 es WEB y JAVA).
PORT_TO_SECTIONS = {
    22: ["SSH"], 23: ["TELNET"], 21: ["FTP"], 69: ["FTP"], 25: ["SMTP"],
    445: ["SMB"], 139: ["SMB"], 111: ["NFS"], 2049: ["NFS"],
    161: ["SNMP"], 162: ["SNMP"],
    389: ["LDAP"], 636: ["LDAP"], 88: ["LDAP"], 749: ["LDAP"], 135: ["ADCS"],
    53: ["DNS"], 123: ["NTP"],
    1433: ["MSSQL"], 3306: ["MYSQL"], 5432: ["POSTGRESQL"],
    6379: ["REDIS"], 27017: ["MONGODB"], 1521: ["ORACLE"],
    3389: ["RDP"], 5985: ["RDP"], 5986: ["RDP"], 5900: ["RDP"],
    80: ["WEB"], 443: ["WEB"], 8080: ["WEB", "JENKINS"], 8000: ["WEB"],
    3000: ["WEB"], 5000: ["WEB"], 8443: ["WEB"],
    2375: ["DOCKER"], 2376: ["DOCKER"], 2379: ["DOCKER"],
    6443: ["DOCKER"], 10250: ["DOCKER"], 10255: ["DOCKER"],
    8005: ["JENKINS"], 8009: ["JENKINS"], 1099: ["JENKINS"], 4848: ["JENKINS"],
}

# Palabra observada → prefijo de seccion (normalizado sin acentos).
SECTION_KEYWORDS = [
    ("SSH", ["ssh", "openssh", "dropbear"]),
    ("TELNET", ["telnet"]),
    ("FTP", ["ftp", "tftp", "vsftpd", "proftpd"]),
    ("SMTP", ["smtp", "postfix", "exim", "kerio"]),
    ("SMB", ["smb", "netbios", "cifs", "samba"]),
    ("NFS", ["nfs", "rpcbind", "portmap", "mountd", "showmount"]),
    ("SNMP", ["snmp", "snmpd"]),
    ("LDAP", ["ldap", "kerberos", "kdc"]),
    ("ADCS", ["adcs", "certsrv", "certificate"]),
    ("DNS", ["dns", "zone", "axfr", "bind", "named"]),
    ("NTP", ["ntp", "monlist", "chrony"]),
    ("MSSQL", ["mssql", "sqlserver"]),
    ("MYSQL", ["mysql", "mariadb"]),
    ("POSTGRESQL", ["postgres", "postgresql", "psql"]),
    ("REDIS", ["redis"]),
    ("MONGODB", ["mongo", "mongodb"]),
    ("ORACLE", ["oracle", "tns", "listener"]),
    ("RDP", ["rdp", "winrm", "vnc", "freerdp", "xrdp"]),
    ("WEB", ["http", "https", "www", "web", "nginx", "apache", "iis",
             "wordpress", "joomla", "django", "laravel", "react", "angular", "vue"]),
    ("DOCKER", ["docker", "k8s", "kubernetes", "kubelet", "imds", "ec2",
                "gcp", "aws", "s3", "container"]),
    ("JENKINS", ["jenkins", "tomcat", "java", "actuator", "ajp", "rmi", "jdwp"]),
    ("MOVIL", ["apk", "ipa", "firmware", "uart", "llm", "gpt", "mobile",
               "android", "ios", "gui", "prompt"]),
]


def _norm(text: str) -> str:
    """Minusculas + sin acentos + solo [a-z0-9 ] — para casar secciones y palabras."""
    decomposed = unicodedata.normalize("NFD", text.lower())
    return "".join(c for c in decomposed if unicodedata.category(c) != "Mn")


def _section_key(title: str) -> str:
    """Clave normalizada de una seccion de vectors.md: titulo sin parentesis."""
    title = re.sub(r"\(.*?\)", "", title)
    return _norm(title).strip()


def load_vectors(path: str) -> list[dict] | None:
    """Parsea vectors.md → [{title, key, ports, vectors:[{vector, tecnica, prior, origen}]}].

    None si el fichero no existe o no tiene secciones con tabla.
    """
    if not os.path.isfile(path):
        return None
    with open(path, "r", encoding="utf-8") as f:
        text = f.read()

    sections: list[dict] = []
    cur: dict | None = None
    in_table = False
    for line in text.splitlines():
        if line.startswith("## "):
            title = line[3:].strip()
            key = _section_key(title)
            ports = set()
            paren = re.search(r"\(([^)]*)\)", title)
            if paren:
                for tok in re.split(r"[/\s,]+", paren.group(1)):
                    if tok.isdigit():
                        ports.add(int(tok))
            cur = {"title": title, "key": key, "ports": ports, "vectors": []}
            sections.append(cur)
            in_table = False
            continue
        if cur is None:
            continue
        stripped = line.strip()
        if stripped.startswith("|"):
            cells = [c.strip() for c in stripped.strip("|").split("|")]
            if len(cells) < 6:
                in_table = False
                continue
            if cells[0].lower().startswith("vector") and cells[1].lower().startswith("t"):
                in_table = True  # fila de cabecera
                continue
            if set("".join(cells)) <= set("-: "):
                continue  # separador
            if not in_table:
                continue
            # Anclado a la DERECHA: origen=celda[-1], prior=celda[-2]; el núcleo
            # (celdas intermedias) puede contener pipes escapadas o no sin romper.
            try:
                prior = float(cells[-2])
            except ValueError:
                continue
            cur["vectors"].append({
                "vector": cells[0], "tecnica": cells[1],
                "prior": prior, "origen": cells[-1],
            })
        elif stripped == "":
            in_table = False
    if not sections or not any(s["vectors"] for s in sections):
        return None
    return sections


def match_sections(sections: list[dict], obs: str) -> list[dict]:
    """Secciones cuyo puerto o palabra clave aparece en el fingerprint.

    Tres vías de match, en orden: (a) puertos listed en el propio encabezado de la
    sección, (b) mapa global puerto→sección (cubre 162/749/5986/8443/… que ningún
    encabezado lista), (c) aliases de palabra (openssh→SSH, kubelet→DOCKER, …).
    Un puerto puede abrir varias secciones (8080 → WEB y JENKINS): a más vectores
    a la vista, mejor — el operador elige, la matriz no filtra en silencio.
    """
    tokens = set(re.findall(r"[a-z0-9]+", _norm(obs)))
    numbers = {int(t) for t in re.findall(r"\b\d{1,5}\b", obs)}
    matched: list[dict] = []
    for sec in sections:
        hit = any(port in numbers for port in sec["ports"])
        if not hit:
            for port in numbers:
                for prefix in PORT_TO_SECTIONS.get(port, []):
                    if prefix.lower() in sec["key"].split():
                        hit = True
                        break
                if hit:
                    break
        if not hit:
            for prefix, words in SECTION_KEYWORDS:
                if prefix.lower() not in sec["key"].split():
                    continue
                if tokens & set(words):
                    hit = True
                    break
        if hit:
            matched.append(sec)
    return matched


def graph_states(db: str, eng: str) -> dict[str, str] | None:
    """technique → mejor estado de arista. None si el engagement no existe."""
    if not os.path.isfile(db):
        return None
    con = sqlite3.connect(db)
    con.row_factory = sqlite3.Row
    try:
        if not con.execute("SELECT 1 FROM engagements WHERE id=?", (eng,)).fetchone():
            return None
        best: dict[str, str] = {}
        for row in con.execute(
            "SELECT technique, status FROM edges WHERE engagement_id=?", (eng,)
        ):
            tech, status = row["technique"], row["status"]
            if status not in BEST_STATUS:
                continue
            if tech not in best or BEST_STATUS[status] > BEST_STATUS[best[tech]]:
                best[tech] = status
        return best
    finally:
        con.close()


def build_report(sections: list[dict], obs: str, states: dict[str, str] | None) -> dict:
    servicios = []
    for sec in match_sections(sections, obs):
        vectors = sorted(sec["vectors"], key=lambda v: (-v["prior"], v["tecnica"]))
        out_vectors = []
        for v in vectors:
            estado = states.get(v["tecnica"], "LIBRE") if states is not None else None
            out_vectors.append({**v, "estado": estado})
        servicios.append({
            "seccion": sec["title"], "puertos": sorted(sec["ports"]),
            "vectores": out_vectors,
        })
    total = sum(len(s["vectores"]) for s in servicios)
    covered = sum(
        1 for s in servicios for v in s["vectores"] if v["estado"] not in (None, "LIBRE")
    )
    return {
        "fingerprint": obs,
        "con_grafo": states is not None,
        "servicios": servicios,
        "total": {"vectores": total, "en_grafo": covered, "libre": total - covered},
    }


def render(report: dict) -> str:
    lines = [f"VECTOR MATRIX — fingerprint: «{report['fingerprint']}»"]
    if not report["servicios"]:
        lines.append("SIN SERVICIOS: el fingerprint no casa con ninguna sección de vectors.md")
        return "\n".join(lines)
    names = ", ".join(s["seccion"] for s in report["servicios"])
    lines.append(f"Servicios detectados ({len(report['servicios'])}): {names}")
    for sec in report["servicios"]:
        cov = ""
        if report["con_grafo"]:
            cob = sum(1 for v in sec["vectores"] if v["estado"] != "LIBRE")
            cov = f" · COBERTURA {cob}/{len(sec['vectores'])} ({len(sec['vectores']) - cob} LIBRE)"
        lines.append("")
        lines.append(f"## {sec['seccion']} — {len(sec['vectores'])} vectores{cov}")
        for v in sec["vectores"]:
            estado = f" → {v['estado']}" if report["con_grafo"] else ""
            lines.append(
                f"  {v['prior']:.2f} [{v['origen']}] {v['tecnica']:<24} "
                f"{v['vector']}{estado}"
            )
    t = report["total"]
    if report["con_grafo"]:
        lines.append("")
        lines.append(
            f"TOTAL: {t['vectores']} vectores · {t['en_grafo']} en grafo · "
            f"{t['libre']} LIBRE (sin explotar o sin registrar)"
        )
    return "\n".join(lines)


def _fail(msg: str) -> int:
    print(f"vector_matrix: {msg}", file=sys.stderr)
    return 2


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    ap.add_argument("--obs", help="fingerprint en texto libre (puertos, banners, servicios)")
    ap.add_argument("--db", help="engagement.db para el estado por vector")
    ap.add_argument("--eng", help="engagement id (requiere --db)")
    ap.add_argument("--json", action="store_true", help="salida maquina")
    ap.add_argument("--vectors", default=DEFAULT_VECTORS, help="override del vectors.md")
    ap.add_argument("--self-test", action="store_true", help="fixture determinista")
    args = ap.parse_args(argv)

    if args.self_test:
        return self_test()

    if not args.obs:
        return _fail("--obs es obligatorio (o --self-test)")
    if bool(args.db) != bool(args.eng):
        return _fail("--db y --eng se usan juntos o no se usan")

    sections = load_vectors(args.vectors)
    if sections is None:
        return _fail(f"vectors.md ilegible o sin tablas: {args.vectors}")

    states = None
    if args.db:
        states = graph_states(args.db, args.eng)
        if states is None:
            return _fail(f"DB o engagement inexistente: {args.db} / {args.eng}")

    report = build_report(sections, args.obs, states)
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(render(report))
    if not report["servicios"]:
        return 1
    return 0


# ─────────────────────────────────────────────────────────────────────────────
# Self-test: fixture determinista (tempdir + DB real) — 15 aserciones
# ─────────────────────────────────────────────────────────────────────────────

def _insert(con: sqlite3.Connection, sql: str, params: tuple) -> None:
    con.execute(sql, params)


def self_test() -> int:
    failures: list[str] = []

    def check(name: str, cond: bool, detail: str = "") -> None:
        if cond:
            print(f"  [ok] {name}")
        else:
            print(f"  [FAIL] {name} {detail}")
            failures.append(name)

    sections = load_vectors(DEFAULT_VECTORS)
    check("A01 vectors.md parsea con secciones", sections is not None and len(sections) >= 20,
          f"secciones={len(sections) if sections else 0}")
    if sections is None:
        return 1

    total = sum(len(s["vectors"]) for s in sections)
    check("A02 catalogo completo (>=100 vectores)", total >= 100, f"total={total}")

    tecnicas = {v["tecnica"] for s in sections for v in s["vectors"]}
    esperadas = ["ssh-key", "smb-null", "web-default-creds", "redis-noauth",
                 "jenkins-groovy", "llm-injection", "telnet-default", "ftp-anon-write",
                 "nfs-no-root-squash", "snmp-public", "ldap-anon", "dns-axfr",
                 "mssql-sa", "mysql-creds", "pg-copy-program", "oracle-java",
                 "winrm-shell", "k8s-docker-sock", "tomcat-war", "spring-actuator",
                 "mobile-apk", "firmware-extract", "gui-snapshot", "web-smuggle",
                 "web-xss", "web-idor", "adcs-certauth", "smtp-user-enum",
                 "web-cmd-injection"]
    faltan = [t for t in esperadas if t not in tecnicas]
    check("A03 tokens canonicos presentes (29)", not faltan, f"faltan={faltan}")

    # A03b: recuento exacto por prefijo de sección — una fila corrompida en
    # vectors.md (pipe sin escapar, columna perdida) se descubre aquí, no en campo.
    por_prefijo: dict[str, int] = {}
    for s in sections:
        prefijo = s["key"].split()[0].upper() if s["key"].split() else "?"
        por_prefijo[prefijo] = por_prefijo.get(prefijo, 0) + len(s["vectors"])
    esperado = {"SSH": 6, "TELNET": 3, "FTP": 4, "SMTP": 4, "SMB": 6, "NFS": 3,
                "SNMP": 4, "LDAP": 6, "ADCS": 3, "DNS": 5, "MSSQL": 5, "MYSQL": 3,
                "POSTGRESQL": 4, "REDIS": 3, "ORACLE": 3, "RDP": 4, "WEB": 27,
                "DOCKER": 5, "JENKINS": 5, "MOVIL": 6}
    check("A03b recuento exacto por sección (109 vectores)",
          por_prefijo == esperado and total == 109,
          f"dif={ {k: (por_prefijo.get(k), v) for k, v in esperado.items() if por_prefijo.get(k) != v} }")

    # A04: puerto 22 → SSH y solo SSH; tope ssh-key 0.85 ordenado primero.
    rep = build_report(sections, "22/tcp open ssh OpenSSH 8.2p2 Ubuntu", None)
    ss = [s for s in rep["servicios"] if s["seccion"].startswith("SSH")]
    check("A04 obs 22/ssh → seccion SSH", len(ss) == 1, f"servicios={[s['seccion'] for s in rep['servicios']]}")
    check("A05 SSH orden prior desc, tope ssh-key 0.85",
          ss and ss[0]["vectores"][0]["tecnica"] == "ssh-key"
          and ss[0]["vectores"][0]["prior"] == 0.85,
          f"top={ss[0]['vectores'][0] if ss else None}")

    # A06: 445 → SMB con smb-null.
    rep = build_report(sections, "445 open microsoft-ds", None)
    check("A06 obs 445 → SMB", any(s["seccion"].startswith("SMB") for s in rep["servicios"]))

    # A07: 80/443 http → las 3 secciones WEB (auth + inyeccion + logica).
    rep = build_report(sections, "80 443 http nginx", None)
    webs = [s for s in rep["servicios"] if s["seccion"].startswith("WEB")]
    check("A07 obs http → 3 secciones WEB", len(webs) == 3, f"webs={len(webs)}")

    # A08: obs sin servicio → 0 secciones (rc=1 en main).
    rep = build_report(sections, "hola mundo que tal", None)
    check("A08 obs sin servicio → 0 secciones", rep["servicios"] == [])

    # A09: 8080 → WEB y JENKINS a la vez (dos secciones, mas vectores a la vista).
    rep = build_report(sections, "8080 tcp", None)
    keys = {s["seccion"] for s in rep["servicios"]}
    check("A09 obs 8080 → WEB + JENKINS",
          any(k.startswith("WEB") for k in keys) and any(k.startswith("JENKINS") for k in keys),
          f"keys={keys}")

    # A10-A15: fixture DB real — estados por vector.
    with tempfile.TemporaryDirectory(prefix="vecmtx_") as td:
        db = os.path.join(td, "vec.db")
        import init_engagement
        init_engagement.init_db(db)
        con = sqlite3.connect(db)
        try:
            _insert(con, "INSERT INTO engagements(id,name,mode,status,scope_json,roe_json,"
                     "current_phase,token_budget,time_budget_ms,created_at) "
                     "VALUES('t1','t1','HTB','ACTIVE','[]','[]','FASE1',0,0,'2026-01-01')", ())
            _insert(con, "INSERT INTO nodes(id,engagement_id,kind,ref,label,state,confidence,"
                     "metadata_json,first_seen,last_seen) VALUES "
                     "('n1','t1','service','tcp:22','SSH','OPEN',1.0,'{}','2026-01-01','2026-01-01')", ())
            _insert(con, "INSERT INTO nodes(id,engagement_id,kind,ref,label,state,confidence,"
                     "metadata_json,first_seen,last_seen) VALUES "
                     "('n2','t1','objective','flag','Flag','OPEN',1.0,'{}','2026-01-01','2026-01-01')", ())
            for eid, tech, status in (
                ("e1", "ssh-key", "VERIFIED"),
                ("e2", "ssh-cve", "GRAVEYARD"),
                ("e3", "fantasma-ghost", "VERIFIED"),  # tecnica fuera del catalogo
            ):
                _insert(con, "INSERT INTO edges(id,engagement_id,src_node_id,dst_node_id,"
                         "technique,preconditions_json,evidence_ids_json,evidence_strength,"
                         "impact,cost,risk,confidence,backward_bonus,score,status,last_scored_at) "
                         "VALUES(?, 't1','n1','n2',?,'[]','[]',3,3,1,1,0.7,0,3,?,'2026-01-01')",
                        (eid, tech, status))
            con.commit()
        finally:
            con.close()

        states = graph_states(db, "t1")
        check("A10 graph_states lee el fixture", states is not None
              and states.get("ssh-key") == "VERIFIED" and states.get("ssh-cve") == "GRAVEYARD",
              f"states={states}")

        rep = build_report(sections, "22/tcp open ssh", states)
        ssh = [s for s in rep["servicios"] if s["seccion"].startswith("SSH")][0]
        est = {v["tecnica"]: v["estado"] for v in ssh["vectores"]}
        check("A11 arista VERIFIED → estado VERIFIED", est.get("ssh-key") == "VERIFIED", str(est))
        check("A12 arista GRAVEYARD → estado GRAVEYARD", est.get("ssh-cve") == "GRAVEYARD", str(est))
        check("A13 sin arista → LIBRE explicito", est.get("ssh-banner") == "LIBRE", str(est))

    # A14: cobertura exacta sobre el mismo fixture (2 en grafo, 4 LIBRE en SSH).
    rep2 = build_report(sections, "22/tcp open ssh",
                        {"ssh-key": "VERIFIED", "ssh-cve": "GRAVEYARD"})
    ssh2 = [s for s in rep2["servicios"] if s["seccion"].startswith("SSH")][0]
    check("A14 cobertura SSH 2/6 y resto LIBRE",
          rep2["total"]["en_grafo"] == 2
          and sum(1 for v in ssh2["vectores"] if v["estado"] == "LIBRE") == 4,
          f"en_grafo={rep2['total']['en_grafo']}")

    # A15: fail-closed — engagement inexistente y DB sin archivo.
    check("A15a graph_states DB inexistente → None", graph_states("/no/existe.db", "t1") is None)
    rc_missing = main(["--obs", "ssh", "--db", "/no/existe.db", "--eng", "t1"])
    check("A15b main fail-closed rc=2", rc_missing == 2, f"rc={rc_missing}")
    rc_noombs = main([])
    check("A15c sin --obs rc=2", rc_noombs == 2, f"rc={rc_noombs}")

    print()
    if failures:
        print(f"SELF-TEST FAIL: {len(failures)} aserciones: {failures}")
        return 1
    print("SELF-TEST OK: 18 aserciones verdes (parseo, match, estados, cobertura, fail-closed).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
