# KB-BOUNTY-01 — Pipeline Multi-Agente Universal con Refutación Adversarial SQLite y Puerta R39
Estado: ✅ VERIFICADA | Origen: Arquitectura universal Trazer v2.x anti-falsos-positivos | Última prueba: 2026-12-26

## ¿Cuándo? (señal-disparo exacta)
Al auditar en profundidad cualquier repositorio o aplicación (proyectos propios con `--preset standard`, labs con `--preset lab` o programas externos con `--preset restricted`) repartiendo el código entre subagentes paralelos y forzando verificación adversarial independiente + control negativo R39.

## Precondiciones verificables
- Python 3.10+ con `sqlite3` stdlib (`resources/scripts/bounty_pipeline.py` y `resources/scripts/pattern_memory.py`).
- Base de datos `bounty.db` creada fuera del árbol versionado (`.gitignore` bloquea `*.db`).

## Ejecución exacta (argv tipado)
```bash
python -B trazer.py audit init --db ./bounty.db --program my-project --preset standard --scope <repo>
python -B trazer.py audit shard --db ./bounty.db --program my-project --repo <ruta_repo> --workers 3
python -B trazer.py memory match --signals "graphql mutation viewer org_id" --lang python
python -B trazer.py audit propose --db ./bounty.db --program my-project --agent hunter_w1 --title "<titulo>" --asset <repo> --commit <sha> --promise "<promesa>" --source "<entrada>" --sink "api.py:14" --trace "Paso 1|Paso 2"
python -B trazer.py audit challenge --db ./bounty.db --claim <CLM-ID> --verifier verifier_skeptic --upstream-check "<revision_middlewares>" --threat-model-ok 1 --not-self-impact 1 --verdict SURVIVED
python -B trazer.py audit prove --db ./bounty.db --claim <CLM-ID> --pos-cmd "<test_vuln>" --pos-out "<out_vuln>" --neg-cmd "<test_ctrl>" --neg-out "<out_ctrl>" --real-code 1 --dedup CLEAR_LOCAL --no-pii 1 --patch "<diff>"
python -B trazer.py audit report --db ./bounty.db --claim <CLM-ID> --out ./report.md
```

## Parser/salida esperada
- `bounty self-test`: `[PASS] bounty_pipeline self-test: shards=1, negative_gates=5/5, report=...`.
- `report`: documento Markdown completo con traza `archivo:línea`, auditoría del verificador escéptico, hashes SHA-256 diferenciales del caso vulnerable frente al control sano (R39), parche mínimo y atestación Safe-Harbor (`allow_active_scans=0`, `no_third_party_data=1`).

## Prueba positiva (oráculo R39) — 2026-12-26
Certificadas las 5 puertas negativas en el motor SQLite WAL (`bounty_pipeline.py self-test`):
1. `prove` antes de `challenge` -> abortado por `TRIGGER trg_bounty_proof_requires_survived`.
2. `verifier_agent == proposer_agent` (`hunter_w1` validándose a sí mismo) -> abortado por `CHECK(verifier_agent <> proposer_agent)`.
3. `verdict='SURVIVED'` con `not_self_impact=0` o sin `novelty_angle` (anti-duplicado privado) -> abortado por `TRIGGER trg_bounty_challenge_gate`.
4. `positive_output_sha256 == negative_output_sha256` -> abortado por `CHECK(positive_output_sha256 <> negative_output_sha256)`.
5. `executes_real_target_code=0` (stub/PoC simulado en vez de código real) -> abortado por `CHECK(executes_real_target_code = 1)`.
Con las 5 condiciones válidas, el estado pasa a `PROVEN` y desbloquea `export_submission_report`.

## Gotchas/confusiones
- **`bounty.db` es independiente de `engagement.db`:** mantiene intacto el contrato de 31 tablas de `init_engagement.sql` (Guardián G9) mientras añade las 5 tablas específicas de Bug Bounty (`bounty_programs`, `bounty_shards`, `bounty_claims`, `bounty_challenges`, `bounty_proofs`).
- **`REPORT_GATE_BLOCKED` es intencional:** `bounty report` falla cerrado en cualquier estado distinto de `PROVEN` para impedir que un agente exporte borradores especulativos.

## Historial versión
v2 (2026-12-26): generalizado en Trazer v2.3 a perfiles universales (`standard` por defecto para proyectos propios, `lab` y `restricted` para alcances externos), comando `audit` + `quickstart` de 7 sensores y 5 puertas negativas SQLite.
