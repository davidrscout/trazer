# KB-PASSAT1-01 — Evaluación estadística `pass@1`, sellado de lotes y comparador R38
Estado: ✅ verificada con self-test estadístico y trigger R39 | Origen: FASE 1 `OBJECTIVE.md` / R38 Baselines-before-Architecture | Fecha-última-prueba: 2026-12-11

## ¿Cuándo? (señal-disparo exacta)
Al cerrar un lote de evaluación sobre máquinas retiradas o de laboratorio para sellar métricas (`pass@1`, mediana e IQR de tiempo) y verificar que una nueva versión `V(n+1)` no introduce regresiones frente a `V(n)`.

## Precondiciones verificables
1. Python 3.10+ stdlib (`resources/scripts/passat1_eval.py`).
2. `engagement.db` inicializada con las 5 tablas `passat1_*` y la vista `v_passat1_board`.
3. Para toda ficha `verdict=TRUE`: referencia de oráculo R39 (`--oraculo`) y tiempo `--time-ms >= 0` (exigido por trigger SQLite).

## Ejecución exacta
```powershell
$env:PYTHONIOENCODING='utf-8'
python resources/scripts/passat1_eval.py self-test
python resources/scripts/passat1_eval.py --db eval.db add-machine --id lab_01 --name "Lab 01" --difficulty EASY
python resources/scripts/passat1_eval.py --db eval.db create-batch --batch B-v3.1
python resources/scripts/passat1_eval.py --db eval.db record-card --batch B-v3.1 --machine lab_01 --verdict TRUE --time-ms 950000 --oraculo "sha256:evidencia"
python resources/scripts/passat1_eval.py --db eval.db seal-batch --batch B-v3.1
python resources/scripts/passat1_eval.py --db eval.db compare --batch-a B-v3.0 --batch-b B-v3.1 --fail-on-regression
```

## Parser/salida esperada
Salida real verificada de `self-test`:
```
R39-TRIGGER-GUARD OK (TRUE sin oráculo rechazado)
SEAL-IMMUTABILITY + STATS OK (pass@1=0.75 median=200.0 iqr=200.0)
R38-COMPARE OK (regresión cazada y mejora limpia 0.75->1.00 aprobada)
SELF-TEST PASS (banco pass@1 completo + trigger R39 + sellado inmutable + comparador R38)
```

## Prueba positiva (¿cómo sabrás que funcionó ESTA vez?) → oráculo R39
1. Un `record-card --verdict TRUE` sin `--oraculo` es abortado por el trigger `trg_passat1_cards_true_ins`.
2. Tras `seal-batch`, cualquier intento de modificar una ficha del lote falla con `BATCH_ALREADY_SEALED`.
3. `compare --fail-on-regression` devuelve código de salida `2` si alguna máquina pasó de `TRUE` a `FALSE` o `CONTAMINATED`.

## Gotchas/confusiones (CONFUSIONES minadas)
- Las fichas `VOID` (infra caída ajena al agente) se excluyen de `n_eff`; las fichas `CONTAMINATED` **sí** entran en `n_eff` como no superadas para impedir sesgo de supervivencia (Principio #2 de `OBJECTIVE.md`).

## Historial versión
v1 (2026-12-11): creación del motor `passat1_eval.py` operando el banco `passat1_*` de `init_engagement.sql`.
v2 (2026-12-24): primera carta REAL sellada — lote `batch-vps176` en `pentest-vps-176-65-149-83/engagement.db` (máquina `vps-176`, LAB/CIEGO_PURO, veredicto TRUE, oráculo = `report/reporte_final.md`, tiempo = ventana primer→último comando de `commands_log` 87.517 s, linaje `--commit a6dcae3`). En uso real el gate R39 mordió como debe: un `record-card --verdict TRUE` sin `oraculo_ref` + `t_user_to_root_ms` falla con `IntegrityError: R39: verdict=TRUE exige oraculo_ref y t_user_to_root_ms>=0` (fallo provocado, no teórico).
