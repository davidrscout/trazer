# KB-DIFF-01 — Analizador de Seguridad sobre `git diff` y Generador de Tests Duales R39
Estado: ✅ VERIFICADA | Origen: Caza continua de regresiones y fixes parciales en Trazer v2.1 | Última prueba: 2026-12-26

## ¿Cuándo? (señal-disparo exacta)
Al revisar los commits recientes de un repositorio en scope (incluso commits titulados `"refactor"` o `"feature"` que `git log --grep=security` pasaría por alto) o al crear el test unitario reproducible con control negativo (Fase F).

## Precondiciones verificables
- Clon `git` local para `scan`; cualquier entorno Python 3.10+ para `scaffold-test` (`resources/scripts/diff_analyzer.py`).

## Ejecución exacta (argv tipado)
```bash
python -B trazer.py diff-audit scan <ruta_repo_git> --commits 25
python -B trazer.py diff-audit scan <ruta_repo_git> --range HEAD~10..HEAD
python -B trazer.py diff-audit scaffold-test --lang rust --name lzma_dict_cap --out ./repro_test.rs
python -B trazer.py diff-audit self-test
```

## Parser/salida esperada
- `scan`: señales sobre líneas `+`/`-` de código fuente real (excluyendo `.md` y carpetas `tests/`):
  - `GUARD_REMOVED` (`CRITICAL`): guardia eliminada sin reemplazo en el hunk.
  - `NEW_UNGUARDED_ENDPOINT` (`HIGH`): nueva mutación/handler añadida sin guardia.
  - `NEW_TRUST_SINK` (`HIGH`, máx. 2 por fichero/categoría para evitar inundación): nuevo `unsafe`, alloc o deserializador.
  - `PARTIAL_FIX_VARIANT_LEAD` (`MEDIUM`): extrae el símbolo exacto añadido en un parche para pasarlo directo a `audit-src variants --guard <símbolo>`.
- `scaffold-test`: plantilla ejecutable con `test_control_<slug>_healthy` y `test_issue_<slug>_invariant_break` en `rust`, `python`, `go`, `cpp` o `ts`.

## Prueba positiva (oráculo R39) — 2026-12-26
`[PASS] diff_analyzer self-test: signals=4 (GUARD_REMOVED,NEW_TRUST_SINK,NEW_UNGUARDED_ENDPOINT,PARTIAL_FIX_VARIANT_LEAD)` y generación verificada del par `control`/`issue` en Rust.

## Gotchas/confusiones
- Una guardia movida de un handler a un middleware global aparecerá como `GUARD_REMOVED` en el handler: confírmalo inmediatamente con `trazer.py taint callchain <repo> --sink <handler>`.

## Historial versión
v1 (2026-12-26): lanzamiento en Trazer v2.1 con filtro estricto de extensiones de código, saturación anti-ruido por hunk y scaffolder R39 en 5 lenguajes.
