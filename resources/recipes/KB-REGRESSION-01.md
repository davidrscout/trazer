# KB-REGRESSION-01 — Arnés de regresión causal portable R38 (10 guardianes + control negativo R39)
Estado: ✅ verificada con `--self-test` (10/10 guardianes + 4/4 mutaciones sintéticas) | Origen: R38 Harness de regresión causal / R39 / R36 / R51 / R52 | Fecha-última-prueba: 2026-12-12

## ¿Cuándo? (señal-disparo exacta)
Antes de promocionar cualquier cambio doctrinal, fórmula, esquema SQLite, receta `KB-*.md`, catálogo `signals.md` o módulo Python en cualquier host o pendrive, para verificar sus invariantes causales en memoria y directorios temporales sin tocar archivos del repositorio.

## Precondiciones verificables
1. Python 3.10+ stdlib puro (sin dependencias externas; portable Windows/Linux con `PYTHONIOENCODING=utf-8`).
2. Repositorio `trazer` completo con `SKILL.md`, `resources/scripts/init_engagement.sql`, `resources/patterns-library/signals.md`, `resources/tools/tool-registry.md` y `resources/recipes/KB-*.md`.
3. Permiso de lectura en el repositorio; la ejecución solo crea bases temporales efímeras en `tempfile.TemporaryDirectory` y nunca altera archivos del repo.

## Ejecución exacta
```powershell
$env:PYTHONIOENCODING='utf-8'
python -B -m py_compile resources/scripts/regression_harness.py
python -B resources/scripts/regression_harness.py --run
python -B resources/scripts/regression_harness.py --mutate-test
python -B resources/scripts/regression_harness.py --self-test
python -B resources/scripts/regression_harness.py --self-test --json
```

## Parser/salida esperada
Salida real verificada de `python -B resources/scripts/regression_harness.py --self-test`:
```
[PASS] G1_SCORING_V2_MATH: canon(6.0 vs 1.5), monotonic(6 ejes), bonus>0.30 rechazado, +0.25=0.25
[PASS] G2_LOCKOUT_TRIFASICO_CANARY: 4 estados cerrados verificados (FP-200OK, witness_blocked, 429/?bloqueado=1, cookie+marker)
[PASS] G3_R51_RANDOM_IDENTITY: 120 identidades cross-engagement únicas + 9 rechazos R51
[PASS] G4_R52_ANTI_WORD_SALAD: 48 archivos .md auditados, 0 bloques degenerados
[PASS] G5_MOTOR_ERROR_CANONICAL: Motor-Error→Decisión intacto con [origen: F2], [origen: F5], [origen: F1]
[PASS] G6_SIGNALS_TRACEABILITY: 106 señales en 9 secciones, 95 refs stack#patrón válidas
[PASS] G7_RECIPES_SECTIONS: 16 recetas KB-*.md cumplen todas las cabeceras R48
[PASS] G8_TOOL_REGISTRY: 12 IDs TR-* únicos (Cat-A=7x9col, Cat-B/C=5x4col)
[PASS] G9_SQLITE_31_CONTRACT: 31 tablas, WAL, FK=1, CHECK R42 (A3/A4), TRIGGER R39 (INSERT/UPDATE) y W4 (regla de dos + plano de lab) activos
[PASS] G10_SCOPE_FAIL_CLOSED: DB ausente, PAUSED/HIBERNATED, apex vs *.sub.lab, URL/puerto, IDNA válido e IP fuera CIDR verificados
[PASS] M1_WORD_SALAD_SYNTHETIC: 3 mutaciones word-salad cazadas al 100%
[PASS] M2_LOCKOUT_WITNESS_BLOCKED: witness_also_blocked=True -> LOCKOUT_OR_THROTTLE; FP-200OK -> AMBIGUOUS_200_LOGIN_REDIRECT
[PASS] M3_R51_STATIC_PROPER_NAME: 5 nombres propios estáticos rechazados al 100%
[PASS] M4_G10_IP_OUTSIDE_CIDR: IP 198.51.100.77 fuera de 192.0.2.0/24 bloqueada en is_target_in_scope y require_active_scope
SELF-TEST PASS (guardians=10/10, mutations=4/4)
```

## Prueba positiva (¿cómo sabrás que funcionó ESTA vez?) → oráculo R39
1. Código de salida `0` y línea final `SELF-TEST PASS (guardians=10/10, mutations=4/4)` (o `"status": "PASS"` con `"passed": 14, "total": 14` bajo `--json`).
2. Control negativo `--mutate-test` caza al 100 % las cuatro mutaciones sintéticas en memoria (`M1_WORD_SALAD_SYNTHETIC`, `M2_LOCKOUT_WITNESS_BLOCKED`, `M3_R51_STATIC_PROPER_NAME`, `M4_G10_IP_OUTSIDE_CIDR`).
3. `git status` del repositorio no muestra modificaciones en archivos preexistentes tras ejecutar la suite.

## Gotchas/confusiones (CONFUSIONES minadas)
- `G2_LOCKOUT_TRIFASICO_CANARY` (`classify_auth_response`) prioriza `witness_also_blocked=True`, `HTTP 429/423` y marcadores de bloqueo (`?bloqueado=1`) sobre cualquier texto de rechazo: una credencial probada con bloqueo activo jamás debe clasificarse como `CLEAN_REJECT`.
- Un `200 OK` que devuelve formulario o redirección a login sin cookie de sesión nueva ni marcador post-auth siempre se clasifica como `AMBIGUOUS_200_LOGIN_REDIRECT` (nunca `AUTH_VERIFIED`, evitando el FP-200OK de ARTEMIS §6).
- En `--json`, cualquier invocación interna a `init_engagement.init_db` debe silenciar `stdout` para mantener JSON válido en la salida estándar.

## Historial versión
v1 (2026-12-12): creación del arnés portable `resources/scripts/regression_harness.py` (10 guardianes R38 + 4 mutaciones de control negativo R39) y documentación de receta R48.
