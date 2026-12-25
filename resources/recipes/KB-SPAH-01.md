# KB-SPAH-01 — Harvest estático de SPAs con shell vacía (chunks → endpoints + rutas cliente)
Estado: ✅ verificada con `--self-test` | Origen: armonizado de ARTEX `api-recon` (plantilla de referencia) | Fecha-última-prueba: 2026-12-24

## ¿cuándo? (señal-disparo exacta)
Cuando el HTML inicial de un objetivo autorizado es un shell vacío (`<div id="app">`, `<div id="root">`, bundles `index-*.js` >100KB) y el crawling normal no descubre NADA porque rutas, menús y llamadas API se montan en JavaScript. También cuando se necesita mapear la superficie cliente (endpoints + rutas) de una SPA ANTES de autenticar, sin credenciales, para construir la matriz de parámetros de la capa runtime.

## Precondiciones verificables
1. Python 3.10+ stdlib puro (`urllib`, `html.parser`, `json`, `re`) — sin dependencias externas; portable entre Windows y Linux.
2. URL de entrada de la shell (la que devuelve el HTML vacío) accesible desde la máquina del operador.
3. `resources/scripts/spa_harvest.py` intacto; en engagement real, scope del objetivo registrado en `engagement.db` (R33 aplica a todo lo que se emita).
4. Doctrina de la sección «SPA con shell vacía — recon en DOS capas» de `modules/web-app.md` presente: el script es la PLANTILLA de la capa estática, no sustituye a las tres puertas de auth ni a la matriz de parámetros.

## Ejecución exacta
```bash
# Auto-prueba (fixture sintética en loopback: shell + manifest + 2 chunks + lazy-import)
python -B resources/scripts/spa_harvest.py --self-test

# Cosecha real sobre un objetivo autorizado
python -B resources/scripts/spa_harvest.py https://objetivo.example/ out_spa --max-chunks 40
# Con sesión abierta (post-login) para ver chunks tras el render gate:
python -B resources/scripts/spa_harvest.py https://objetivo.example/ out_spa --cookie "session=..."
# Regex propio que se SUMA a las internas (cuotadas, tipo "/mi-api/..."):
python -B resources/scripts/spa_harvest.py https://objetivo.example/ out_spa --endpoint-rx '/internal/[a-z/]+'
```
Salida en `OUTDIR`: `chunks/*.js` (todo lo bajado), `endpoints.txt` (API estricta ordenada/dedup; tier relajado automático si estricta da <3), `routes.txt` (rutas cliente con `:param`), y resumen en stdout con recuentos — NUNCA vuelca bundles enteros al contexto.

## Parser/salida esperada
Salida real verificada de `python -B resources/scripts/spa_harvest.py --self-test`:
```text
SELF-TEST PASS: chunks=4 endpoints=3 (strict) routes=2; 3 endpoints API + 2 rutas cliente + lazy-import cazados
```
El resumen de la cosecha real imprime `[spa_harvest] chunks=N endpoints=M (strict|relaxed) routes=R -> .../endpoints.txt .../routes.txt`. El código de salida es `0` en éxito, `2` si faltan argumentos sin `--self-test`; los chunks que devuelven 404/timeout se reportan en stderr como `[skip]` y NO abortan la cosecha.

## Prueba positiva (¿cómo sabrás que funcionó ESTA vez?)
1. `--self-test` termina con código `0` e imprime `SELF-TEST PASS` con los cinco checks internos (3 endpoints API, 2 rutas cliente, lazy-import, manifest resuelto, tier strict).
2. En el target real: `wc -l out_spa/endpoints.txt` ≥ 3 Y aparece al menos un endpoint de negocio (no solo `/api/locale`, `/api/bootstrap`) — si solo hay bootstrap, la regex quedó corta o falta la capa runtime.
3. `routes.txt` contiene rutas con parámetro (`:id`, `:slug`) o rutas de módulo — cero rutas = probable hash routing o manifest no encontrado: revisar `[skip]` en stderr y re-correr.
4. Chunk counts coherentes: `chunks_downloaded` ≥ bundles del HTML + 1 (manifest) — menos = tope `--max-chunks` alcanzado o seeds mal descubiertas.

## Gotchas/confusiones
- **El script es plantilla, no oráculo**: las regex cubren `import()` y strings cuotados; routers con paths en variables o templates literales (>100 endpoints sin aparecer) exigen abrir la ventana ancla a mano (grep del path ±120/200 chars, ver web-app.md).
- **`endpoints_relaxed` no es evidencia**: el tier relajado es red de seguridad cuando la API no usa literal `/api`; en el informe citar solo lo que se VALIDÓ contra runtime (llega la respuesta real).
- **Cookie ≠ bypass de render gate**: pasar `--cookie` baja chunks tras login, pero las tres puertas de auth (render/interceptor/content) se siguen tratando en la capa runtime — el harvest estático no entra en la shell, la mapea.
- **404 de manifest es normal** (`.vite/manifest.json` a menudo no existe): aparece como `[skip]`; no es fallo, es heurística de plantilla.
- **Sin scope guard interno**: el script no consulta `engagement.db`; la disciplina R33 la aporta el operador (misma regla que `telnet_client.py`: alcance en DB, gate afuera).

## Historial versión
- v1 (2026-12-24): creación de `resources/scripts/spa_harvest.py` (plantilla armonizada de ARTEX `api-recon`/`harvest_static.py`) y documentación operativa R48 en `resources/recipes/KB-SPAH-01.md`. Self-test loopback en verde; pendiente primera cosecha en target real para promoción de heurísticas.
