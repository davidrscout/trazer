# KB-SIGNAL-01 — Cruce automático Observaciones → `signals.md` → Siembra en `engagement.db`
Estado: ✅ verificada con self-test sobre las 9 secciones reales de `signals.md` | Origen: Automatización FASE 1→FASE 2 (R11/R16/R17/R36) | Fecha-última-prueba: 2026-12-11

## ¿Cuándo? (señal-disparo exacta)
Inmediatamente tras cerrar cualquier batería de reconocimiento (FASE 1 o FASE 4 Pivot), para convertir puertos, banners, rutas o permisos observados en nodos y aristas puntuadas en `engagement.db` sin traducción manual.

## Precondiciones verificables
1. Python 3.10+ stdlib (`resources/scripts/signal_matcher.py`).
2. `resources/patterns-library/signals.md` y `stacks/*.md` presentes en el árbol de la skill.
3. Si se usa `--seed-db`: `engagement.db` inicializada con `init_engagement.py init`.

## Ejecución exacta
```powershell
$env:PYTHONIOENCODING='utf-8'
python resources/scripts/signal_matcher.py --self-test
python resources/scripts/signal_matcher.py --obs "8080/tcp open Apache-Coyote 401 Tomcat Manager login" --obs "Authorization: Bearer eyJhbGciOi..."
python resources/scripts/signal_matcher.py --db engagement.db --eng eng_01 --src-node n_pos_0 --obs "6379 redis-server" --seed-db --format markdown
```

## Parser/salida esperada
Salida real verificada de `--self-test`:
```
CATALOG-PARSE OK (106 señales indexadas en 9 secciones)
DB-SEED + GRAVEYARD-RESPECT OK (tras agotar R36, nueva #1 = web-apps#idor-bola-json-quirks score=4.15)
SELF-TEST PASS (parseo signals.md 9 secciones + matching + bonus +0.25 + siembra SQLite + respeto a graveyard)
```

## Prueba positiva (¿cómo sabrás que funcionó ESTA vez?) → oráculo R39
1. Indexa las 9 secciones de `signals.md` (≥100 filas) sin referencias rotas.
2. Solo aplica el bonus `+0.25` de corroboración cuando `prior >= 0.60` y hay evidencia directa (`Evid >= 3`).
3. Re-ejecutar `--seed-db` tras morir una ruta en `negative_findings` NO la devuelve a `READY`.

## Gotchas/confusiones (CONFUSIONES minadas)
- Una señal casada sugiere una **puerta candidata**, no prueba vulnerabilidad (R1/R16): leer siempre la línea `CONFUSIONES:` adjunta a cada match antes de invertir presupuesto.
- Ante cualquier portal de login detectado, el motor inserta automáticamente `R36-stupid-first` como ruta #1 inicial salvo que ya figure agotada en `negative_findings`.

## Historial versión
v1 (2026-12-11): creación del motor `signal_matcher.py` con parser en vivo de `signals.md` + `stacks/*.md` y siembra directa en `engagement.db`.
