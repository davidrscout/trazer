# KB-SRC-01 — Auditoría de código fuente: segundo bug tras foothold y superficie OSS
Estado: ✅ VERIFICADA | Origen: Brecha HTB Insane/Pro + validación real sobre `ulikunitz/xz` (27.407 LOC) y `rkyv` | Última prueba: 2026-12-26

## ¿Cuándo? (señal-disparo exacta una-línea)
Cuando posees o clonas el código fuente de la aplicación/librería (tras un LFI/`.git` expuesto en lab, o al auditar un repositorio OSS en Bug Bounty) para localizar el sumidero real sin leer miles de líneas a ciegas.

## Precondiciones verificables
- Árbol de código fuente completo en disco local (clonado o extraído íntegro, excluyendo `vendor/` y `node_modules/`).
- Python 3.10+ en el operador con `resources/scripts/source_auditor.py` y `resources/scripts/taint_tracer.py`.

## Ejecución exacta (argv tipado)
```bash
python -B trazer.py audit-src surface <ruta_fuente> --top 15
python -B trazer.py audit-src variants <ruta_fuente> --auto
python -B trazer.py taint taint-py <ruta_fuente>
python -B trazer.py taint callchain <ruta_fuente> --sink <funcion_o_archivo:linea>
```

## Parser/salida esperada
Tabla rankeada de hotspots no fuzzeados (`[score | UNFUZZED]`), variantes hermanas sin guardia y rutas de taint `entrada -> sumidero`:
```text
#8  [score= 11 | UNFUZZED] lzma/literalcodec.go (125 LOC) -> UNBOUNDED_ALLOC_DOS
     L31: [UNBOUNDED_ALLOC_DOS] c.probs = make([]prob, 0x300<<uint(lc+lp))
```

## Prueba positiva (oráculo R39) — 2026-12-26
Ejecutado `python -B trazer.py audit-src surface` sobre el repositorio real `ulikunitz/xz` (59 ficheros Go, 27.407 LOC):
- Localizó automáticamente en el Top 8 `lzma/literalcodec.go:L31` (`make([]prob, 0x300<<uint(lc+lp))`), línea exacta del bug real `GHSA-gjv9-vwrp-2v82` (amplificación de memoria por divergencia frente a `liblzma` cuando `lc+lp > 4`).
- Control negativo sobre `taint_tracer.py`: las consultas SQL parametrizadas o precedidas por `int(raw_id)` quedan descartadas y no generan falsos positivos.

## Gotchas/confusiones
- **Un hit estático no es vulnerabilidad hasta verificar alcanzabilidad:** usa siempre `trazer.py taint callchain <repo> --sink <fn>` para comprobar si un caller superior ya valida la entrada (`GUARDED_UPSTREAM` vs `UNGUARDED_PATH`).
- Si el código proviene de un LFI en un lab, descarga el proyecto completo antes de analizar; auditar ficheros sueltos oculta los validadores de otros módulos.

## Historial versión
- v1 (2026-12-24): procedimiento manual con `grep` (estado pendiente).
- v2 (2026-12-26): promovida a `VERIFICADA` tras motorizarla con `source_auditor.py` y `taint_tracer.py` y validarla contra `ulikunitz/xz` y `rkyv`.
