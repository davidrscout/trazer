# KB-CAPSULE-01 — Cápsulas de verificación reproducibles (Proof Capsules R31/R39)
Estado: ✅ verificada con self-test de 31 tablas, tamper-detection y control negativo R39 | Origen: Oráculos deterministas (`ops/verification-oracles.md` + R31/R32/R33/R39) | Fecha-última-prueba: 2026-12-24

## ¿Cuándo? (señal-disparo exacta una-línea)
Antes de promover cualquier hallazgo crítico o arista a `VERIFIED` y al entregar un PoC reproducible a validación independiente (`verifications`) exigiendo evidencia sellada, control negativo limpio y contra-evidencia no trivial.

## Precondiciones verificables
1. Python 3.10+ stdlib con `resources/scripts/proof_capsule.py` y módulos locales (`resources/scripts/init_engagement.py`, `resources/scripts/route_rank.py`, `resources/scripts/governance_ledger.py`, `resources/scripts/scope_guard.py`).
2. Base de datos SQLite inicializada con el esquema de 31 tablas (`resources/scripts/init_engagement.sql`) y al menos un registro válido en `evidence` para el `engagement_id`.
3. Si la cápsula declara `target_host`, el engagement debe estar `INIT` o `ACTIVE` y el destino autorizado en `engagements.scope_json` (R33).
4. En sesiones Windows PowerShell, configurar `$env:PYTHONIOENCODING = 'utf-8'`.

## Ejecución exacta (argv tipado completo, ruta fija, encoding/env vars)
```powershell
$env:PYTHONIOENCODING = "utf-8"
python -B -m py_compile resources/scripts/proof_capsule.py
python -B resources/scripts/proof_capsule.py --self-test

# 1) Crear y sellar cápsula reproducible (schema rtm.proof_capsule.v1)
python -B resources/scripts/proof_capsule.py create `
  --db engagement.db `
  --eng eng_01 `
  --finding-key "n_src->n_dst::auth_oracle_probe" `
  --evidence-id ev_01 `
  --title "Auth Oracle Probe" `
  --pre-state-oracle "pre_sha:baseline_clean" `
  --expected-marker "NONCE_OK_9182" `
  --neg-control-marker-absent "NONCE_OK_9182" `
  --counterevidence "Sonda neutra devuelve CLEAN_NO_EFFECT sin marcador ni cambios de estado." `
  --repro-argv '["python","-c","print(\"NONCE_OK_9182\")"]' `
  --neg-control-argv '["python","-c","print(\"CLEAN_NO_EFFECT\")"]' `
  --target-host "127.0.0.1" `
  --out capsule.json

# 2) Verificación estática (registra INCONCLUSIVE en verifications)
python -B resources/scripts/proof_capsule.py verify `
  --db engagement.db `
  --eng eng_01 `
  --capsule capsule.json `
  --validator-id val_indep_1

# 3) Verificación con replay positivo + control negativo (registra VERIFIED o DISCREPANCY)
python -B resources/scripts/proof_capsule.py verify `
  --db engagement.db `
  --eng eng_01 `
  --capsule capsule.json `
  --validator-id val_indep_1 `
  --replay
```

## Parser/salida esperada (formato + ejemplo REAL pegado de logs)
Salida real verificada de `python -B resources/scripts/proof_capsule.py --self-test`:
```text
INIT OK db=<TEMP>/proof_capsule_demo/engagement.db
TABLES=21 (canónico) + 10 add-only = 31 total
EXTENSIONS=doors,authorization_matrix,passat1_pool,passat1_batches,passat1_cards,passat1_attempts,passat1_metrics,actor_roles,approval_signatures,labs
JOURNAL=wal FOREIGN_KEYS=1 INTEGRITY=ok
CAPSULE-GATES OK
CAPSULE-TAMPER OK
CAPSULE-REPLAY-R39 OK
SELF-TEST PASS
```
El subcomando `verify --replay` devuelve JSON con `verification_id`, `mission_id`, `capsule_sha256`, `independent_context_hash` (SHA-256 hex64) y `status` en `{'VERIFIED', 'DISCREPANCY'}`. Sin `--replay`, el `status` registrado es `'INCONCLUSIVE'`.

## Prueba positiva (¿cómo sabrás que funcionó ESTA vez?) → oráculo R39
1. `create_capsule` rechaza contra-evidencia trivial (`"N/A"`, vacía o menor a 15 caracteres) y rechaza cualquier `evidence_id` ausente en `evidence` para ese engagement.
2. Alterar 1 byte de `capsule.json` hace que `verify_capsule` falle cerrado con `RuntimeError("R32 CAPSULE_TAMPERED: ...")` sin ejecutar ningún subproceso ni escribir en `verifications`.
3. Con `--replay`, un replay positivo con `expected_marker` presente y control negativo sin `neg_control_marker_absent` inserta fila `VERIFIED` en `verifications` con `independent_context_hash`; si el control negativo también emite el marcador, `status` cambia a `DISCREPANCY` atrapando el falso positivo.

## Gotchas/confusiones (CONFUSIONES minadas)
- `repro_argv` y `neg_control_argv` deben pasarse como listas de strings (`json` en CLI); `proof_capsule.py` ejecuta siempre con `shell=False` y rechaza strings planos para impedir inyección de shell.
- Cuando no se indica `--mission-id`, `verify_capsule` reutiliza la primera misión del engagement o crea una misión `val_capsule_*` junto a su arista/nodos ancla para satisfacer la clave foránea `verifications.mission_id -> missions(id)` y `missions.route_id -> edges(id)`.
- Si `target_host` está definido en la cápsula, `verify_capsule(..., replay=True)` exige `scope_guard.require_active_scope` antes de lanzar `repro_argv` o `neg_control_argv` (R33).

## Historial versión
v1 (2026-12-22): creación de `resources/scripts/proof_capsule.py` y receta `KB-CAPSULE-01` con sellado canónico `rtm.proof_capsule.v1`, detección de manipulación R32, gate de alcance R33, replay positivo/control negativo R39 y registro en `verifications`.
