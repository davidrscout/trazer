# KB-RUNNER-01 — Controlador de ciclo, compuertas R17/R22 RGBA/R33/R42 y checkpoints en código
Estado: ✅ verificada con self-test de ciclo completo e inyección de fallos | Origen: Motor operativo SQLite 31 tablas | Fecha-última-prueba: 2026-12-24

## ¿Cuándo? (señal-disparo exacta)
Durante todo el ciclo de ejecución del engagement para impedir en código acciones fuera de alcance (R33), desvíos de la ruta #1 (R17), comandos repetidos sin cambio de hipótesis (`DEDUP_GUARD`), excesos de presupuesto (R22) y pérdida de contexto entre sesiones (R23/R25/R19).

## Precondiciones verificables
1. Python 3.10+ stdlib (`resources/scripts/engagement_runner.py`).
2. Lista explícita de objetivos autorizados (`--target <IP/CIDR/dominio>`) al llamar a `start`.

## Ejecución exacta
```powershell
$env:PYTHONIOENCODING='utf-8'
python resources/scripts/engagement_runner.py self-test
python resources/scripts/engagement_runner.py --db engagement.db --eng eng_01 start --name "Lab Run" --mode LAB --target 192.0.2.0/24
python resources/scripts/engagement_runner.py --db engagement.db --eng eng_01 acquire-next --agent agent_eje_1 --ttl-min 10
python resources/scripts/engagement_runner.py --db engagement.db --eng eng_01 record-step --edge <edge_id> --tool http_check --arg "--head" --output-text "HTTP/1.1 200 OK" --outcome progress --tokens-in 120 --tokens-out 80
python resources/scripts/engagement_runner.py --db engagement.db --eng eng_01 checkpoint --trigger round_close
python resources/scripts/engagement_runner.py --db engagement.db --eng eng_01 resume
```

## Parser/salida esperada
Salida real verificada de `self-test`:
```
R33-SCOPE-GATE OK (CIDR/subdominio autorizados y externo bloqueado)
R17-TOP1 + R42-AUTHZ + R24-LEASE OK
DEDUP-GUARD + R1-SHA256 + R22-BUDGET-GATE + ADVANCE-PHASE OK
R22-RGBA-GATES OK (AMBER >=70% Evid>=3 y RED >=90% Evid>=4 verificados)
R23-CHECKPOINT + R25-INVARIANTS + R19-HANDOFF RESUME OK
SELF-TEST PASS (ciclo completo + fallos provocados R17/R22/R33/R42/DEDUP + recuperación en frío)
```

## Prueba positiva (¿cómo sabrás que funcionó ESTA vez?) → oráculo R39
1. `check-scope` devuelve `allowed=false` (exit 2) para cualquier IP/host fuera de `scope_json`.
2. `acquire-next --edge <ruta_no_top1>` aborta con `R17 TOP1_ENFORCEMENT`, aplica el semáforo R22 RGBA (`GREEN` `<70%`, `AMBER` `>=70%` exige `Evid>=3` con `R22 RGBA_AMBER_GATE`, `RED` `>=90%` exige `Evid>=4` con `R22 RGBA_RED_GATE`, `100%` bloquea con `R22 BUDGET_EXHAUSTED`) y devuelve `"rgba_state"` junto al lease R24 (`--ttl-min 10` por defecto).
3. `checkpoint` genera copia física `.db` verificada con `PRAGMA integrity_check='ok'` + manifiesto SHA256, y `resume` valida el hash en frío.

## Gotchas/confusiones (CONFUSIONES minadas)
- `record-step` exige un lease activo en `route_locks` (adquirido con `acquire-next`): nunca registrar pasos huérfanos sin misión.
- Si `DEDUP_GUARD` bloquea un comando repetido, aplica el método `depurar` (R5): cambia de hipótesis o argumento antes de forzar `--allow-retry`.

## Historial versión
v1 (2026-12-11): creación del controlador `engagement_runner.py` conectando `engagements`, `phases`, `doors`, `authorization_matrix`, `missions`, `route_locks`, `commands_log`, `evidence`, `verifications`, `budget_ledger`, `checkpoints`, `invariants` y `handoffs`.
v2 (2026-12-12): semáforo presupuestario R22 RGBA (`GREEN`/`AMBER`/`RED` + `BUDGET_EXHAUSTED`), campo `"rgba_state"` en `acquire-next` y lease R24 por defecto de `10` min (`600s`).
