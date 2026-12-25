# KB-AUDIT-01 — Auditoría Estática AST, Caza Automática de Variantes y Deduplicación Local
Estado: ✅ VERIFICADA | Origen: Escalado Trazer v2.0 para Meta Whitehat & Google OSS VRP | Última prueba: 2026-12-26

## ¿Cuándo? (señal-disparo exacta)
Al auditar un repositorio local de código fuente (Python, Rust, Go, C/C++, TypeScript/JS, Java/Kotlin, PHP/Hack) en modo Bug Bounty / Source-First antes de que el LLM lea archivos al azar o antes de enviar un reporte (deduplicación).

## Precondiciones verificables
- Repositorio objetivo clonado localmente en disco (solo lectura; `source_auditor.py` jamás ejecuta código del target ni abre conexiones de red).
- Python 3.10+ disponible en el host operador (`resources/scripts/source_auditor.py`, stdlib pura).

## Ejecución exacta (argv tipado)
```bash
python -B trazer.py audit-src surface <ruta_repo_local> --top 20
python -B trazer.py audit-src variants <ruta_repo_local> --auto --min-peers 3 --min-ratio 0.60
python -B trazer.py audit-src variants <ruta_repo_local> --guard "check_permission|validate_bounds"
python -B trazer.py audit-src dedup <ruta_repo_local> --query "decode_frame bounds"
python -B trazer.py audit-src self-test
```

## Parser/salida esperada
- `surface`: resumen de políticas `SECURITY.md`, conteo de arneses de fuzzing detectados, desglose de archivos/LOC por lenguaje y ranking determinista `#1..#N` con `[score | UNFUZZED/fuzzed]`, categorías de frontera que cruzan y líneas exactas `L<n>`.
- `variants`: funciones hermanas dentro de la misma cohorte (`decorator:*`, `prefix:*` o módulo) donde `>=60 %` de los pares aplican una guardia de seguridad y el outlier la omite (`OMITS <guard>`).
- `dedup`: veredicto `CLEAR_LOCAL`, `REVIEW_CANDIDATES` o `HIGH_DUP_RISK` cruzado contra `git log`, `SECURITY.md` y changelogs.

## Prueba positiva (oráculo R39) — 2026-12-26
Ejecutado `python -B trazer.py audit-src self-test` sobre repositorio sintético multi-lenguaje (Python + Rust + `SECURITY.md`):
- `[PASS] source_auditor self-test: hotspots=2, variants=['decode_extension_frame', 'resolve_export_billing_tokens'], dedup=['HIGH_DUP_RISK', 'CLEAR_LOCAL']`
- Control anti-trampa verificado: un comentario `# BUG: forgot check_viewer_permission(ctx, org_id)!` dentro del cuerpo de la función **no** engaña al detector porque `_strip_comments_for_guard_scan` elimina comentarios antes de evaluar la presencia real de la guardia.

## Gotchas/confusiones
- **Outlier de variante ≠ vulnerabilidad confirmada todavía:** una función hermana puede omitir la guardia inline porque es pública por diseño o porque otra capa superior la protege (`FP-UPSTREAM-MIDDLEWARE-03`). Todo candidato de `variants` debe pasar obligatoriamente por `bounty challenge` (Fase D).
- **`CLEAR_LOCAL` no exime de mirar upstream:** `dedup` inspecciona el clon local; antes de reportar hay que contrastar PRs abiertos y GHSA publicados ese mismo día.
- Por defecto se excluyen carpetas `tests/`, `examples/` y `benches/` para concentrar señal en código de producción; añade `--include-tests` solo si auditas arneses de test.

## Historial versión
v1 (2026-12-26): creación del motor estático `source_auditor.py` (8 categorías de frontera de confianza, saturación por categoría para evitar ruido en esquemas largos, AST Python + extractor balanceado por llaves en 6 familias adicionales, limpieza de comentarios `# TODO` y deduplicador local).
