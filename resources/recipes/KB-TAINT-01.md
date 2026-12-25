# KB-TAINT-01 — Taint AST en Python y Dominadores de Guardia en Grafo de Llamadas
Estado: ✅ VERIFICADA | Origen: Eliminación determinista de `FP-UPSTREAM-MIDDLEWARE-03` en Trazer v2.1 | Última prueba: 2026-12-26

## ¿Cuándo? (señal-disparo exacta)
Cuando `audit-src` señala un sumidero peligroso o una función sin guardia inline y necesitas comprobar mecánicamente si los parámetros no confiables llegan sin sanitizar o si un caller aguas arriba ya aplica el control de permisos/límites.

## Precondiciones verificables
- Repositorio fuente disponible en local (`resources/scripts/taint_tracer.py`, stdlib pura).

## Ejecución exacta (argv tipado)
```bash
python -B trazer.py taint taint-py <ruta_repo_local>
python -B trazer.py taint callchain <ruta_repo_local> --sink <nombre_funcion_o_archivo:linea> --max-depth 5
python -B trazer.py taint self-test
```

## Parser/salida esperada
- `taint-py`: lista `[HIGH | MEDIUM_GUARD_PRESENT] archivo:línea fn <nombre> params(<p>) -> <sink> [<categoría>]`.
- `callchain`: rutas inversas `entrypoint -> caller -> sink` clasificadas en `UNGUARDED_PATH` (prioridad máxima) o `GUARDED_UPSTREAM` (con las guardias exactas que dominan la ruta).

## Prueba positiva (oráculo R39) — 2026-12-26
`[PASS] taint_tracer self-test: taint_hits=1, unguarded=1, guarded=1`:
- Detecta `raw_blob -> payload -> pickle.loads(payload)` en `_internal_load_blob`.
- Distingue `resolve_unguarded_import -> _internal_load_blob` (`UNGUARDED_PATH`) frente al control negativo `resolve_safe_import -> _internal_load_blob` (`GUARDED_UPSTREAM` por `check_tenant_permission`), y descarta SQL precedido por `int(raw_id)`.

## Gotchas/confusiones
- El grafo de llamadas estático resuelve llamadas directas por símbolo; callbacks dinámicos, reflexión o inyección de dependencias por framework deben confirmarse leyendo el registro de rutas del framework en Fase D (`bounty challenge`).

## Historial versión
v1 (2026-12-26): lanzamiento en Trazer v2.1 con analizador AST Python + grafo inverso multi-lenguaje.
