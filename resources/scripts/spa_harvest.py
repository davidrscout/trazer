#!/usr/bin/env python3
"""spa_harvest.py — harvest estático de SPAs con shell vacía (plantilla de referencia).

Baja el HTML de entrada, encuentra los bundles <script src> y los manifests
webpack/Vite, baja los lazy-chunks (con tope) y extrae ENDPOINTS y RUTAS
cliente del JS SIN cargar los bundles en el contexto. Origen: armonizado de
ARTEX api-recon — la doctrina es la misma: los scripts son PLANTILLAS de
referencia, se adaptan al target y los resultados nunca se copian a ciegas.

Portable: solo stdlib (urllib/re/html). Cero dependencias.

Uso:
  python spa_harvest.py <BASE_URL> <OUTDIR> [opciones]
  python spa_harvest.py --self-test

Opciones:
  --max-chunks N       tope de chunks/bundles a bajar (defecto 40)
  --cookie "K=V"       cookie de sesión opcional (abre la shell tras login)
  --timeout S          timeout por petición en segundos (defecto 10)
  --endpoint-rx RX     regex adicional de endpoints (se SUMA a las internas)

Salida en OUTDIR:
  chunks/*.js          bundles y chunks descargados
  endpoints.txt        rutas API cuotadas, ordenadas y deduplicadas
  routes.txt           rutas cliente (path:/router/:param), deduplicadas
  stdout               resumen con recuentos — NUNCA vuelca bundles enteros
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.request
from html.parser import HTMLParser
from urllib.parse import urljoin

UA = "spa-harvest/1.0 (trazer portable)"

# Strings cuotados que parecen ruta (charset saneado, longitud razonable).
_RX_QUOTED_PATH = re.compile(r"""["'](/[^"'\s\\]{2,120})["']""")
# Endpoints API estrictos: /api..., /v2..., /rest..., /graphql, /ws...
_RX_API_STRICT = re.compile(r"^/(?:api|v\d|rest|graphql|ws)(?:/|$|\?)")
# Rutas cliente: path: "/x", path="/x", to="/x", y cuotadas con :param.
_RX_ROUTE_KV = re.compile(r"""(?:path|route|to|href)["']?\s*[:=]\s*["'](/[^"']+)["']""")
_RX_PARAM_ROUTE = re.compile(r"""["'](/[a-z0-9_\-./]*:[a-z][a-z0-9_]*)["']""", re.IGNORECASE)
# import("chunk.js") dentro de bundles (lazy routes de webpack/Vite).
_RX_IMPORT = re.compile(r"""import\(\s*["']([^"']+)["']\s*\)""")
_RX_CHUNK_NAME = re.compile(r"""["']([A-Za-z0-9_\-./]+\.js)["']""")


class _ScriptSrcParser(HTMLParser):
    """Recoge <script src> y <link rel=modulepreload/manifest> del HTML."""

    def __init__(self) -> None:
        super().__init__()
        self.scripts: list[str] = []
        self.preloads: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        d = dict(attrs)
        src = d.get("src") or d.get("href")
        if not src:
            return
        if tag == "script" and src.endswith(".js"):
            self.scripts.append(src)
        elif tag == "link" and (d.get("rel") or "").lower() in (
            "modulepreload", "preload", "manifest",
        ):
            self.preloads.append(src)


def fetch(url: str, cookie: str | None, timeout: float) -> tuple[bytes, str]:
    """GET crudo con UA y cookie opcionales. Devuelve (cuerpo, content-type)."""
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    if cookie:
        req.add_header("Cookie", cookie)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read(), (r.headers.get("Content-Type") or "")


def parse_html(src: str) -> tuple[list[str], list[str]]:
    p = _ScriptSrcParser()
    try:
        p.feed(src)
    except Exception:
        pass  # HTML roto: nos quedamos con lo parseado hasta ahí
    return p.scripts, p.preloads


def manifest_chunks(manifest_url: str, data: bytes, base: str, timeout: float,
                    cookie: str | None) -> list[str]:
    """Extrae URLs de chunks de un manifest webpack ({files:{...}}) o Vite.

    Heurística de plantilla de referencia: si el JSON tiene 'files'/'assets'/
    'chunks', los valores (nombres .js) se resuelven contra publicPath o el
    propio manifest. Si un valor ya es URL completa, se respeta.
    """
    urls: list[str] = []
    try:
        obj = json.loads(data.decode("utf-8", "replace"))
    except (ValueError, UnicodeDecodeError):
        return urls
    public_path = ""
    if isinstance(obj, dict):
        public_path = str(obj.get("publicPath") or "")
        for key in ("files", "assets", "chunks"):
            val = obj.get(key)
            if isinstance(val, dict):
                for v in val.values():
                    name = str(v)
                    if name.endswith(".js"):
                        urls.append(name if name.startswith("http") else
                                    urljoin(manifest_url, public_path + name))
            elif isinstance(val, list):
                for v in val:
                    if isinstance(v, str) and v.endswith(".js"):
                        urls.append(v if v.startswith("http") else
                                    urljoin(manifest_url, public_path + v))
    return urls


def harvest(base_url: str, outdir: str, max_chunks: int = 40,
            cookie: str | None = None, timeout: float = 10.0,
            extra_rx: str | None = None) -> dict:
    """Cosecha estática completa. Devuelve el resumen (también impreso)."""
    chunks_dir = os.path.join(outdir, "chunks")
    os.makedirs(chunks_dir, exist_ok=True)

    html, _ = fetch(base_url, cookie, timeout)
    html_text = html.decode("utf-8", "replace")
    scripts, preloads = parse_html(html_text)

    # Semillas: script src + preloads + manifest.json si se referencia o existe.
    seeds: list[str] = [urljoin(base_url, s) for s in scripts + preloads if s]
    for cand in ("manifest.json", "assets/manifest.json", ".vite/manifest.json"):
        u = urljoin(base_url, cand)
        if u not in seeds:
            seeds.append(u)

    downloaded: dict[str, bytes] = {}
    queue: list[str] = list(seeds)
    seen_q: set[str] = set(queue)
    manifest_urls: list[str] = []

    while queue and len(downloaded) < max_chunks:
        u = queue.pop(0)
        if u in downloaded:
            continue
        try:
            body, ctype = fetch(u, cookie, timeout)
        except Exception as e:  # 404/timeout: se reporta, no aborta la cosecha
            print(f"[skip] {u} ({e})", file=sys.stderr)
            continue
        downloaded[u] = body
        if "json" in ctype or u.endswith(".json"):
            for cu in manifest_chunks(u, body, base_url, timeout, cookie):
                if cu not in seen_q and len(downloaded) + len(queue) < max_chunks:
                    seen_q.add(cu)
                    queue.append(cu)
                    manifest_urls.append(cu)
        elif u.endswith(".js") or "javascript" in ctype:
            txt = body.decode("utf-8", "replace")
            for imp in _RX_IMPORT.findall(txt):
                cu = urljoin(u, imp)
                if cu not in seen_q and len(downloaded) + len(queue) < max_chunks:
                    seen_q.add(cu)
                    queue.append(cu)

    # Escribir chunks + extraer endpoints y rutas de TODO el JS bajado.
    endpoints: set[str] = set()
    endpoints_relaxed: set[str] = set()
    routes: set[str] = set()
    js_text_all: list[str] = []
    for u, body in downloaded.items():
        txt = body.decode("utf-8", "replace")
        js_text_all.append(txt)
        fname = re.sub(r"[^A-Za-z0-9._-]", "_", u.rsplit("/", 1)[-1])[:80] or "chunk.js"
        with open(os.path.join(chunks_dir, fname), "wb") as f:
            f.write(body)

    extra = re.compile(extra_rx) if extra_rx else None
    for txt in js_text_all:
        for m in _RX_QUOTED_PATH.finditer(txt):
            p = m.group(1)
            if _RX_API_STRICT.match(p):
                endpoints.add(p)
            else:
                endpoints_relaxed.add(p)
        for m in _RX_ROUTE_KV.finditer(txt):
            routes.add(m.group(1))
        for m in _RX_PARAM_ROUTE.finditer(txt):
            routes.add(m.group(1))
        if extra:
            for m in extra.finditer(txt):
                endpoints.add(m.group(1))

    # Tier relajado solo si el estricto dio muy poco (bundle sin /api literal).
    final_endpoints = endpoints
    tier = "strict"
    if len(final_endpoints) < 3:
        final_endpoints = endpoints | {p for p in endpoints_relaxed
                                       if re.fullmatch(r"/[a-z0-9_\-./:{}]{2,}", p)}
        tier = "relaxed"

    ep_path = os.path.join(outdir, "endpoints.txt")
    rt_path = os.path.join(outdir, "routes.txt")
    with open(ep_path, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(sorted(final_endpoints)) + ("\n" if final_endpoints else ""))
    with open(rt_path, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(sorted(routes)) + ("\n" if routes else ""))

    summary = {
        "chunks_downloaded": len(downloaded),
        "manifest_chunks": len(manifest_urls),
        "endpoints": len(final_endpoints),
        "endpoint_tier": tier,
        "routes": len(routes),
        "endpoints_file": ep_path,
        "routes_file": rt_path,
    }
    print(f"[spa_harvest] chunks={summary['chunks_downloaded']} "
          f"endpoints={summary['endpoints']} ({tier}) routes={summary['routes']} "
          f"-> {ep_path} / {rt_path}")
    return summary


# ────────────────────────────── self-test ──────────────────────────────

def self_test() -> int:
    """Fixture sintética en loopback: shell + manifest + 2 chunks + lazy import."""
    import http.server
    import tempfile
    import threading

    index_js = (
        b'fetch("/api/user/list");axios.get(\'/api/v2/orders\');'
        b'router.add({path:"/dashboard/:id"});'
        b'const lazy=()=>import("./login-xyz.js");'
    )
    login_js = b'fetch("/api/auth/login");export default {path:"/login"};'
    manifest = json.dumps({
        "publicPath": "/assets/",
        "files": {"main": "index-abc123.js", "chunk-login": "login-xyz.js"},
    }).encode()
    html = (
        b'<!doctype html><div id="app"></div>'
        b'<script src="/assets/index-abc123.js"></script>'
    )

    routes_map = {
        "/": (html, "text/html"),
        "/assets/index-abc123.js": (index_js, "application/javascript"),
        "/assets/login-xyz.js": (login_js, "application/javascript"),
        "/assets/manifest.json": (manifest, "application/json"),
        "/manifest.json": (manifest, "application/json"),
    }

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body, ctype = routes_map.get(self.path, (b"not found", "text/plain"))
            self.send_response(200 if body != b"not found" else 404)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"

    with tempfile.TemporaryDirectory(prefix="spa_harvest_") as td:
        s = harvest(base, td, max_chunks=10, timeout=5)
        eps = open(s["endpoints_file"], encoding="utf-8").read().split()
        rts = open(s["routes_file"], encoding="utf-8").read().split()

        failures = []
        for need in ("/api/user/list", "/api/v2/orders", "/api/auth/login"):
            if need not in eps:
                failures.append(f"endpoint faltante: {need}")
        for need in ("/dashboard/:id", "/login"):
            if need not in rts:
                failures.append(f"route faltante: {need}")
        if s["chunks_downloaded"] < 3:
            failures.append(f"chunks esperados >=3, obtuve {s['chunks_downloaded']}")
        if s["endpoint_tier"] != "strict":
            failures.append(f"tier esperado strict, obtuve {s['endpoint_tier']}")

        srv.shutdown()
        if failures:
            print("SELF-TEST FAIL:")
            for f_ in failures:
                print("  -", f_)
            return 1
        print(f"SELF-TEST PASS: chunks={s['chunks_downloaded']} "
              f"endpoints={s['endpoints']} (strict) routes={s['routes']}; "
              f"3 endpoints API + 2 rutas cliente + lazy-import cazados")
        return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="spa_harvest.py",
        description="Harvest estático de SPAs: chunks + endpoints + rutas cliente.",
    )
    p.add_argument("base_url", nargs="?", help="URL de entrada (shell de la SPA)")
    p.add_argument("outdir", nargs="?", help="Directorio de salida (chunks/, endpoints.txt, routes.txt)")
    p.add_argument("--max-chunks", type=int, default=40, help="Tope de chunks (defecto 40)")
    p.add_argument("--cookie", default=None, help="Cookie de sesión opcional")
    p.add_argument("--timeout", type=float, default=10.0, help="Timeout por petición (defecto 10s)")
    p.add_argument("--endpoint-rx", default=None, help="Regex extra de endpoints (se suma)")
    p.add_argument("--self-test", action="store_true", help="Fixture sintética en loopback")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.self_test:
        return self_test()
    if not args.base_url or not args.outdir:
        print("error: base_url y outdir son obligatorios (o usa --self-test)", file=sys.stderr)
        return 2
    harvest(args.base_url, args.outdir, max_chunks=args.max_chunks,
            cookie=args.cookie, timeout=args.timeout, extra_rx=args.endpoint_rx)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
