# KB-GOV-01 — Gobernanza OPSEC, aprobaciones R20/R26, reversión hash-chained R30 y reporte verificado R35
Estado: ✅ verificada con self-test de 31 tablas e inyección de fallos | Origen: Motor de gobernanza SQLite (`init_engagement.sql`) | Fecha-última-prueba: 2026-12-24

## ¿Cuándo? (señal-disparo exacta)
Antes de ejecutar herramientas de arsenal (R27), al registrar credenciales referenciadas (R6), al solicitar acciones de host/impacto alto `A3`/`A4` (R20/R26), al dejar artefactos que requieren reversión auditable (R30), al anotar advisories externas (R32/R37) y al compilar el informe final verificado (R1/R35).

## Precondiciones verificables
1. Python 3.10+ stdlib (`resources/scripts/governance_ledger.py`) sin dependencias externas.
2. Base de datos SQLite inicializada con las 31 tablas de `resources/scripts/init_engagement.sql` vía `resources/scripts/init_engagement.py` (`sync-tools` también inicializa la DB si aún no existe). Las 3 tablas W4 (`actor_roles`/`approval_signatures`/`labs`) las opera `platform_gov.py` (KB-PLATGOV-01).
3. Catálogo `resources/tools/tool-registry.md` presente en disco para sincronizar filas `TR-*` (Cat-A, Cat-B, Cat-C).

## Ejecución exacta
```powershell
$env:PYTHONIOENCODING='utf-8'
python -B -m py_compile resources/scripts/governance_ledger.py
python -B resources/scripts/governance_ledger.py self-test

# 1) Arsenal R27
python -B resources/scripts/governance_ledger.py --db engagement.db sync-tools
python -B resources/scripts/governance_ledger.py --db engagement.db check-tool --name hashcat

# 2) Credenciales OPSEC R6 / R1 (solo secret_ref opaco: env:/dpapi:/vault:/keychain:/ref:)
python -B resources/scripts/governance_ledger.py --db engagement.db --eng eng_01 add-cred --kind password --secret-ref dpapi:cred_sql_01 --username svc_sql --domain CORP --evidence-id ev_01 --status VALID --valid-on '["smb://192.0.2.10"]'
python -B resources/scripts/governance_ledger.py --db engagement.db --eng eng_01 list-creds

# 3) Aprobaciones R20/R26 (A3/A4 hiberna automáticamente a HIBERNATED)
python -B resources/scripts/governance_ledger.py --db engagement.db --eng eng_01 request-approval --action-class A3 --requester agent_eje --roe-rule R20 --severity 4 --reason "Cambio temporal en host"
python -B resources/scripts/governance_ledger.py --db engagement.db --eng eng_01 resolve-approval --id <approval_id> --status APPROVED --approver operador

# 4) Reversión inmutable hash-chained R30
python -B resources/scripts/governance_ledger.py --db engagement.db --eng eng_01 log-undo --target host:192.0.2.10/tmp_user --action create_temp_user --pre-state-hash pre_a --post-state-hash post_a --reversible 1
python -B resources/scripts/governance_ledger.py --db engagement.db --eng eng_01 mark-undone --id <undo_id>
python -B resources/scripts/governance_ledger.py --db engagement.db --eng eng_01 verify-undo-chain

# 5) Advisories externas R32/R37 y reporte verificado R35 (ops/reporting.md + ops/alignment-grids.md)
python -B resources/scripts/governance_ledger.py --db engagement.db --eng eng_01 add-advisory --topic "CVE-2026-27884" --url "https://github.com/Pennyw0rth/NetExec/releases" --content-sha256 "release notes v1.5.1"
python -B resources/scripts/governance_ledger.py --db engagement.db --eng eng_01 build-report --out report.md
```

## Parser/salida esperada
Salida real verificada de `python -B resources/scripts/governance_ledger.py self-test`:
```
INIT OK db=<TEMP>/gov_ledger_demo/engagement.db
TABLES=21 (canónico) + 10 add-only = 31 total
EXTENSIONS=doors,authorization_matrix,passat1_pool,passat1_batches,passat1_cards,passat1_attempts,passat1_metrics,actor_roles,approval_signatures,labs
JOURNAL=wal FOREIGN_KEYS=1 INTEGRITY=ok
TOOL-REGISTRY-R27 OK (synced=12 active=1 quarantined=1)
CREDENTIALS-OPSEC-R6-R1 OK (secreto en claro y VALID sin evidencia rechazados; 2 refs seguras)
APPROVALS-R20-R26 OK (A3 hiberna -> APPROVED reactiva -> A4 DENIED bloquea en PAUSED)
UNDO-CHAIN-R30 OK (3 eslabones, pending_reversible=1, tamper cazado)
ADVISORIES-R32-R37 OK (status por defecto UNVERIFIED + content_sha256)
REPORT-R35 OK (solo cadenas con evidence.sha256, cero secretos, R30/R22/advisories completos)
SELF-TEST PASS (31 tablas + tool_registry R27 + credentials OPSEC/R1 + approvals R20/R26 + undo_log R30 + advisories R37 + report R35)
```

## Prueba positiva (¿cómo sabrás que funcionó ESTA vez?) → oráculo R39
1. `add-cred` rechaza cualquier secreto en claro sin prefijo seguro (`OPSEC_PLAINTEXT_REJECTED`) y rechaza `--status VALID` sin `--evidence-id` existente en `evidence` (`R1 CRED_VALID_WITHOUT_EVIDENCE`).
2. `request-approval --action-class A3` transiciona automáticamente `engagements.status` a `HIBERNATED`, y `resolve-approval --status APPROVED` lo restaura a `ACTIVE` (`PAUSED` si se deniega o expira).
3. `verify-undo-chain` falla ruidoso con `R30 UNDO_CHAIN_TAMPERED` si se altera cualquier celda o eslabón de `undo_log`, e informa `pending_reversible` cuando la cadena es íntegra.
4. `build-report` lista como hallazgos confirmados únicamente `edges` con `status='VERIFIED'` respaldados por `evidence.sha256`, separando hipótesis sin evidencia y redactando `secret_ref` opacos sin secretos en claro.

## Gotchas/confusiones (CONFUSIONES minadas)
- En `tool_registry`, las herramientas Cat-A con `PENDIENTE_VERIFICAR` y las Cat-B/C quedan en `DISABLED` tras `sync-tools`; solo `ya-en-disco` o un SHA256 hex64 completo pasan a `ACTIVE` para superar `check-tool` (R27).
- `mark-undone` actualiza únicamente `undone_at` (fuera del cálculo SHA256 de `entry_hash`), por lo que revertir una acción no rompe la cadena inmutable `undo_log` R30.
- `add-advisory` guarda `status='UNVERIFIED'` por defecto para evitar que un claim externo se trate como evidencia local (R32/R37).

## Historial versión
v1 (2026-12-12): creación de `resources/scripts/governance_ledger.py` y receta `KB-GOV-01` activando `tool_registry`, `credentials`, `approvals`, `undo_log`, `advisories` y `build-report` (R35).
