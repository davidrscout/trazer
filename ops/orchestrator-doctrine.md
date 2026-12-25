# DOCTRINA DEL ORQUESTADOR — Reglas R21–R35 y §SCORING

> **Declaración de procedencia (R32):** este documento es la especificación normativa canónica portable en-repo de la capa orquestador (`R21`–`R35` y `§SCORING`), derivada de `ops/doctrine-index.md`, del esquema SQLite `resources/scripts/init_engagement.sql` y de las compuertas ejecutables en `resources/scripts/` (`engagement_runner.py`, `route_rank.py`, `scope_guard.py`) y `ops/` (`route-planner.md`, `verification-oracles.md`, `reporting.md`, `alignment-grids.md`, `opsec.md`), para operación autónoma sin depender de rutas externas `~/htb-lab/`. Si además se proporciona un fichero externo `PROMPT_MAESTRO_v2.txt` mediante `--pm`, `resources/scripts/doctrine_lint.py` valida ambos de forma conjunta.

---

## Reglas normativas R21–R35

### R21 — Efecto externo observable (jamás exit-code)

- **Contrato operativo:** ningún hallazgo, credencial ni transición de ruta se da por válido a partir de un código de salida (`exit_code=0`), ausencia de error o respuesta genérica (`200 OK` / `302` a login). Toda afirmación de éxito exige un efecto externo observable propio capturado tras la acción (ver `ops/verification-oracles.md` y R39).
- **SQLite y scripts donde muerde:** `missions` (`expected_effect_json`, `verification_status`), `commands_log` (`exit_code`, `raw_sha256`), `evidence` (`id`, `sha256`, `source_command_id`), `verifications` (`observable_type`, `expected_json`, `observed_json`, `evidence_ids_json`, `status`). Cableado en `resources/scripts/engagement_runner.py` (`record_step`) y `resources/scripts/route_rank.py` (`record_attempt`).
- **Criterio de fallo cerrado:** intentar registrar resultado `verified` o `progress` sin `evidence_id` real en `evidence` o basándose únicamente en `exit_code` queda rechazado (`R1/R39` en `route_rank.py`) y la verificación permanece en `NOT_VERIFIED` o `INCONCLUSIVE`.

### R22 — Presupuesto vinculante (RGBA)

- **Contrato operativo:** todo engagement declara presupuesto global de tokens y tiempo, repartido de forma vinculante por fase (`F1`–`F5`) y acotado por misión (`max_calls`, `max_tokens`, `max_minutes`), reservando un `15%` intocable para reporting/cleanup (`pool_ofensivo = TOTAL - 15%`). Rigen los umbrales RGBA (`70% -> AMBER`, solo rutas `Evid >= 3`; `90% -> RED`, solo verificaciones o `Evid >= 4`; `100% -> stop fase`), `3 misiones consecutivas y 45 min sin evidencia nueva VERIFICADA -> kill/graveyard`, y `coste real > 2x estimado sin cambio de acceso -> PIVOT`.
- **SQLite y scripts donde muerde:** `engagements` (`token_budget`, `time_budget_ms`), `phases` (`name`, `status`, `time_budget_ms`, `time_used_ms`, `token_budget`, `token_used`), `missions` (`max_calls`, `max_tokens`, `max_minutes`, `calls_used`, `tokens_used`), `budget_ledger` (`phase`, `module`, `mission_id`, `tokens_in`, `tokens_out`, `cost_usd`, `time_ms`). Cableado en `resources/scripts/engagement_runner.py` (`start_engagement`, `acquire_next_route`, `record_step`, `advance_phase`).
- **Criterio de fallo cerrado:** al alcanzar `token_used >= token_budget` o `time_used_ms >= time_budget_ms`, la fase pasa a `BUDGET_EXHAUSTED` y `acquire_next_route` bloquea todo nuevo despacho (`R22 BUDGET_EXHAUSTED`) hasta transición formal de fase o reasignación autorizada.

### R23 — Checkpoints de supervivencia

- **Contrato operativo:** el estado del engagement se persiste mediante backup SQLite online cada `5 integraciones` o `10 min` (lo que ocurra primero) en modo WAL (`PRAGMA journal_mode=WAL`), con prueba real de restauración (`restore_tested`) cada `10 checkpoints` en directorio temporal con `PRAGMA integrity_check` y sellado `sha256` del snapshot más `evidence_root_hash`, garantizando reanudación limpia ante caída o relevo de sesión.
- **SQLite y scripts donde muerde:** `engagements` (`checkpoint_seq`), `checkpoints` (`id`, `engagement_id`, `seq`, `db_path`, `manifest_path`, `sha256`, `evidence_root_hash`, `trigger`, `restore_tested`, `created_at`). Cableado en `resources/scripts/engagement_runner.py` (`create_checkpoint`, `resume_engagement`).
- **Criterio de fallo cerrado:** si `PRAGMA integrity_check != 'ok'` al generar la copia o si al reanudar en frío el `sha256` real del snapshot difiere de `checkpoints.sha256` (`R23 SNAPSHOT_TAMPERED`), la ejecución aborta y prohíbe continuar sobre estado corrupto.

### R24 — Leases de exclusión mutua

- **Contrato operativo:** en ejecución concurrente o multi-agente, una arista del grafo solo puede ser trabajada por un único agente propietario a la vez mediante un lease exclusivo SQLite con TTL por defecto de `600s` (`10 min`) y heartbeat cada `60s`; los leases caducan tras 2 heartbeats ausentes y comprobación de proceso muerto para evitar rutas huérfanas o trabajo duplicado (enlazado con R19).
- **SQLite y scripts donde muerde:** `route_locks` (`route_id`, `engagement_id`, `owner_agent_id`, `mission_id`, `status`, `acquired_at`, `heartbeat_at`, `lease_expires_at`), `edges` (`status='LOCKED'`), `missions` (`state`, `expires_at`). Cableado en `resources/scripts/route_rank.py` (`lock_route`, `unlock_route`, `expire_stale_locks`) y `resources/scripts/engagement_runner.py` (`acquire_next_route`, `record_step`).
- **Criterio de fallo cerrado:** `lock_route` rechaza colisiones de otro agente (`R24 LEASE_CONFLICT`) y `record_step` falla cerrado si no existe un lease `ACTIVE` sobre la arista (`R24 NO_ACTIVE_LEASE`).

### R25 — Poda de contexto e invariantes con checksum

- **Contrato operativo:** el historial largo se comprime periódicamente (enlazado con R13) en un resumen determinista de invariantes de estado (`state_digest`: secuencia de checkpoint, fase activa, nodos alcanzados, siguiente ruta top-1, conteo de graveyard y raíz de evidencias) protegido con checksum SHA-256 para prevenir context-drift entre rondas o relevos.
- **SQLite y scripts donde muerde:** `invariants` (`engagement_id`, `key`, `value_json`, `checksum`, `updated_at`), `handoffs` (`state_snapshot_id`, `context_hash`, `evidence_ids_json`, `summary`, `uncertainties`). Cableado en `resources/scripts/engagement_runner.py` (`create_checkpoint`, `resume_engagement`) e `resources/scripts/init_engagement.py`.
- **Criterio de fallo cerrado:** al reanudar en frío, la ausencia de `state_digest` o cualquier discrepancia entre el SHA-256 recalculado de `value_json` y `invariants.checksum` (`R25 CHECKSUM_MISMATCH`) bloquea la reanudación automática.

### R26 — Hibernación unattended (A0–A4)

- **Contrato operativo:** durante operación desatendida, solo las acciones clasificadas de bajo riesgo y pre-autorizadas por el ROE (`A0`/`A1`) proceden sin pausa humana; las acciones condicionadas (`A2`) y obligatoriamente las de alto impacto, cambio de host (R20), fuerza bruta (R15) o efecto destructivo (`A3`/`A4`) requieren aprobación explícita vigente. Ante bloqueo de autorización sin rutas seguras abiertas, el orquestador persiste checkpoint (R23), sella invariantes (R25), libera leases (R24) e hiberna el engagement sin quemar presupuesto.
- **SQLite y scripts donde muerde:** `engagements` (`status IN ('INIT','ACTIVE','PAUSED','HIBERNATED','CLEANUP','CLOSED','STOPPED')`), `approvals` (`action_class IN ('A0','A1','A2','A3','A4')`, `severity`, `roe_rule`, `requester`, `approver`, `status IN ('PENDING','APPROVED','DENIED','EXPIRED')`, `expires_at`), `authorization_matrix` (`agalla IN ('A0','A1','A2','A3','A4','H','R')`, `CHECK(NOT (verdict='OK' AND agalla IN ('A3','A4')))`).
- **Criterio de fallo cerrado:** toda acción `A3`/`A4` (o `A2` sin cobertura ROE) sin fila `APPROVED` vigente en `approvals` queda bloqueada y fuerza transición a `PAUSED`/`HIBERNATED`; prohibido auto-aprobar o simular consentimiento.

### R27 — Herramientas registradas y cero flags inventados

- **Contrato operativo:** ninguna herramienta se ejecuta en engagement sin ficha previa en `resources/tools/tool-registry.md` (semver exacta, licencia, firma/vía Windows, SHA-256 calculada al descargar o `PENDIENTE_VERIFICAR`, puerta-check R16) y registro en DB cuando corresponda. Está prohibido inventar flags o asumir sintaxis de CLI por memoria: ante `TOOL_SCHEMA_MISMATCH` se consulta la documentación exacta de la versión instalada (`modules/intel-web.md`) o una receta validada en `resources/recipes/README.md` (R48), recurriendo a alternativas stdlib/Python si el binario no está disponible o es bloqueado por AV (R7).
- **SQLite y scripts donde muerde:** `tool_registry` (`name`, `version`, `path`, `sha256`, `capabilities_json`, `platforms_json`, `status IN ('ACTIVE','DISABLED','QUARANTINED')`), `commands_log` (`tool_name`, `tool_version`, `argv_json`, `dedup_signature`, `idempotency_key`). Validado estructuralmente por `resources/scripts/doctrine_lint.py` (`check_tool_registry_g8`).
- **Criterio de fallo cerrado:** herramienta ausente de `resources/tools/tool-registry.md`, en estado `DISABLED`/`QUARANTINED`, con hash divergente o con flags no verificados queda rechazada antes de invocar el subproceso.

### R28 — Backward induction (Bonus <= 0.30)

- **Contrato operativo:** la priorización del grafo razona desde el objetivo final hacia atrás: únicamente las rutas con conexión estructural o verificada hacia una puerta/objetivo confirmado pueden recibir `backward_bonus`, estrictamente acotado al intervalo `[0, 0.30]`. Ninguna ruta especulativa sin evidencia (`evidence_strength == 0`) puede inflar su score con bonus de retorno.
- **SQLite y scripts donde muerde:** `edges` (`backward_bonus REAL NOT NULL DEFAULT 0 CHECK(backward_bonus BETWEEN 0 AND 0.30)`). Cableado en `resources/scripts/route_rank.py` (`compute_score`, `evaluate_r16_warnings`).
- **Criterio de fallo cerrado:** valores fuera de `[0, 0.30]` fallan en el `CHECK` de SQLite y en `_validate_range`; asignar `backward_bonus > 0` con `evidence_strength == 0` dispara `R28_BONUS_WITHOUT_EVIDENCE` y bloquea la inserción bajo `--strict-r16`.

### R29 — Emulación adversaria condicionada por ROE

- **Contrato operativo:** el alcance técnico de explotación, persistencia, evasión, pivoting, tasa de peticiones y exfiltración simulada está subordinado al `mode` (`HTB`, `LAB`, `ENTERPRISE`) y al contrato `roe_json` cerrado en FASE 0 (`ops/alignment-grids.md` §D). En `ENTERPRISE` aplican obligatoriamente los límites por defecto (`2 req/s/host`, concurrencia `2`, ventanas ROE, password spraying deshabilitado por defecto —máx. `1 intento/cuenta/30 min` si se autoriza—) y los controles de `ops/opsec.md` (dummy de exfiltración `<= 1 KB`, cero impacto destructivo y reversión completa).
- **SQLite y scripts donde muerde:** `engagements` (`mode`, `roe_json`), `approvals` (`roe_rule`, `status`). Documentado en `ops/alignment-grids.md` §D y `ops/opsec.md`.
- **Criterio de fallo cerrado:** cualquier técnica incompatible con `roe_json`, fuera de ventana horaria o sin ROE formal declarado en FASE 0 queda denegada antes de ejecutarse (`ROE_VIOLATION` / `DENIED`).

### R30 — Reversión inmutable hash-chained (`undo_log`)

- **Contrato operativo:** toda acción que altere estado persistente en objetivo o infraestructura (cuentas creadas, tareas programadas, servicios, archivos subidos o mecanismos de persistencia temporal) debe quedar encadenada criptográficamente en `undo_log` (`previous_entry_hash` → `entry_hash`) con hashes antes/después, indicador `reversible`, referencia a procedimiento/script de reversión y `approval_id` cuando corresponda. Al pasar a fase de limpieza (`CLEANUP`), todo elemento reversible se revierte y registra `undone_at`.
- **SQLite y scripts donde muerde:** `undo_log` (`id`, `engagement_id`, `action_json`, `target`, `pre_state_hash`, `post_state_hash`, `undo_script_path`, `undo_script_hash`, `reversible`, `approval_id`, `previous_entry_hash`, `entry_hash`, `executed_at`, `undone_at`). Integrado con `ops/opsec.md` y `ops/reporting.md` (§5 Trabajo de limpieza).
- **Criterio de fallo cerrado:** rotura en el encadenamiento `previous_entry_hash`, acción persistente no registrada o intento de cerrar un engagement `ENTERPRISE` con entradas `reversible=1` y `undone_at IS NULL` sin aprobación explícita bloquea la transición a `CLOSED`.

### R31 — Validador independiente blindado

- **Contrato operativo:** todo hallazgo crítico o promoción de ruta a `VERIFIED` requiere validación por un contexto independiente blindado frente al sesgo del ejecutor o del investigador web (sin recibir URLs, snippets persuasivos ni conclusiones previas; registrado vía `independent_context_hash`). El validador contrasta expected vs observed mediante oráculos deterministas (complementado con el estándar triple-causal de `ops/verification-oracles.md`, R39).
- **SQLite y scripts donde muerde:** `verifications` (`validator_id`, `observable_type`, `expected_json`, `observed_json`, `evidence_ids_json`, `independent_context_hash`, `status IN ('VERIFIED','NOT_VERIFIED','INCONCLUSIVE','DISCREPANCY')`), `decisions` (`cause`, `evidence_ids_json`, `action`, `expected_signal`, `actual_signal`, `result`). Cableado en `resources/scripts/engagement_runner.py` (`record_step`) y `modules/intel-web.md`.
- **Criterio de fallo cerrado:** ausencia de `independent_context_hash`, contaminación de contexto entre investigador/ejecutor y validador o veredicto distinto de `VERIFIED` impiden promover el hallazgo o arista a estado confirmado.

### R32 — Integridad de evidencia (SHA-256) y etiqueta `UNVERIFIED`

- **Contrato operativo:** toda evidencia capturada, salida de comando y fuente externa consultada se sella con SHA-256 real calculado sobre los bytes observados; queda prohibido inventar hashes, versiones, flags o salidas por memoria. Cualquier dato volátil, externo (`EXTERNAL_CLAIM`) o pendiente de comprobación directa debe llevar etiqueta explícita `UNVERIFIED` (o `PENDIENTE_VERIFICAR` en `resources/tools/tool-registry.md`) y declarar con honestidad su procedencia.
- **SQLite y scripts donde muerde:** `evidence` (`sha256`, `path`, `source_command_id`), `commands_log` (`raw_sha256`), `advisories` (`url`, `consulted_at`, `content_sha256`, `status IN ('VERIFIED','UNVERIFIED','STALE')`), `credentials` (`status IN ('UNVERIFIED','VALID','INVALID','EXPIRED','REVOKED')`, `secret_ref`). Cableado en `resources/scripts/route_rank.py` (`add_evidence`), `resources/scripts/engagement_runner.py` (`record_step`) y `resources/scripts/doctrine_lint.py` (`check_tool_registry_g8`).
- **Criterio de fallo cerrado:** evidencia sin SHA-256 válido, digest discordante o afirmación no verificada presentada sin etiqueta `UNVERIFIED` se invalida de inmediato y bloquea la promoción del hallazgo.

### R33 — Scope-gate pre-cada-llamada

- **Contrato operativo:** antes de cada resolución DNS/CNAME, conexión de red, escaneo o pivot, todo cliente y controlador verifica explícitamente el destino contra `engagements.scope_json` con el engagement en estado `INIT` o `ACTIVE`. El gate normaliza IP/CIDR e IDNA FQDN, no extiende `*.dominio` al apex y nunca amplía el alcance automáticamente por respuestas CNAME, redirecciones HTTP o resultados de OSINT pasivo.
- **SQLite y scripts donde muerde:** `engagements` (`status`, `scope_json`), `edges` (`status='OUT_OF_SCOPE'`), `negative_findings` (`causa_muerte='scope_boundary'`). Cableado en `resources/scripts/scope_guard.py` (`require_active_scope`), `resources/scripts/engagement_runner.py` (`is_target_in_scope`, `check_scope`, `acquire_next_route`), `resources/scripts/portscan.py`, `resources/scripts/telnet_client.py` y `resources/scripts/smb_backup_read.py`.
- **Criterio de fallo cerrado:** falla cerrado antes de abrir socket o resolver si falta DB/engagement, el estado no es `INIT`/`ACTIVE`, `scope_json` está vacío/inválido, el destino está malformado o queda fuera de alcance (`R33 OUT_OF_SCOPE` / `R33 SCOPE_REQUIRED` / `R33 ENGAGEMENT_INACTIVE`).

### R34 — Reserva del 20% para rutas alternativas

- **Contrato operativo:** para impedir efecto túnel y rabbit-holes estructurales sobre una sola superficie o nodo padre, sobre `pool_ofensivo = TOTAL - 15% (reporting/cleanup)` la ruta `rank=1` puede consumir como máximo el `80%` y se garantiza el `20%` exclusivo para explorar rutas alternativas vivas (`rank>=2`, `READY`/`HYPOTHESIS`) mientras existan ramas abiertas.
- **SQLite y scripts donde muerde:** `edges` (`src_node_id`, `status`, `score`), `decisions` (`reasoning_json`). Cableado en `resources/scripts/route_rank.py` (`rank_routes`: cuando el total de intentos es `>= 4` y una única fuente concentra `>= 80%` habiendo otras ramas accionables, emite `R34_RESERVE_20PCT` indicando la alternativa mejor puntuada).
- **Criterio de fallo cerrado:** al alcanzar concentración `>= 80%` en un mismo nodo origen con alternativas vivas disponibles, se emite alerta `R34_RESERVE_20PCT` y el despachador prioriza diversificación o exige justificación documentada antes de continuar en la misma rama.

### R35 — Reporte con evidencia, CVSS4 y verificación

- **Contrato operativo:** ningún engagement termina sin el entregable estructurado definido en `ops/reporting.md` y los grids de cobertura de `ops/alignment-grids.md` (§A ATT&CK y §B WSTG). Todo hallazgo confirmado adjunta vector CVSS v4 razonado, pasos exactos de reproducción, evidencia verificada (R21/R31/R32/R39), negative findings, estado completo de limpieza (`undo_log`, R30) y plan de re-test. Cuando el ROE contemple notificación confidencial por canal fuera de banda (OOB/PGP bajo ROE), rigen los SLA `60 min` para hallazgo crítico (`CVSS v4 >= 9.0`, Domain Admin o equivalente) y `4 h` laborables para alto.
- **SQLite y scripts donde muerde:** `engagements` (`status='CLOSED'`, `closed_at`, `roe_json`), `evidence`, `verifications`, `negative_findings`, `undo_log`. Documentado en `ops/reporting.md` y `ops/alignment-grids.md`.
- **Criterio de fallo cerrado:** prohibido cerrar el engagement (`CLOSED`) si faltan evidencias verificables, vector CVSS v4, cobertura §A/§B, conciliación de `undo_log` o plan de re-test; cualquier hallazgo sin evidencia verificada debe degradarse a estado "probable", nunca "confirmado".

---

## §SCORING — Fórmula v2 normalizada

Alineada con `ops/route-planner.md` y calculada de forma determinista en `resources/scripts/route_rank.py` (`compute_score`):

```text
Score = ((Evid + Impact) * (0.5 + Conf/2) * (1 + BackwardBonus)) / (1 + Coste + 0.5*Riesgo)
```

- **Escalas cerradas (sin inversión de signo):**
  - `Evid ∈ {0, 1, 3, 5}` (fuerza de evidencia directa)
  - `Impact ∈ {0, 3, 4, 5}` (impacto hacia objetivo)
  - `Conf ∈ [0, 1]` (certeza técnica)
  - `Coste ∈ [0, 5]` (`0=<5min · 1=<15min · 2=<30min · 3=<1h · 4=<3h · 5=>=3h`, consistente con **Coste: 0=min, 3=horas, 5=días; divide** — mayor coste reduce el score)
  - `Riesgo ∈ [0, 5]` (ruido/bloqueo/OPSEC)
  - `BackwardBonus ∈ [0, 0.30]` (R28: solo rutas backward-conectadas con evidencia)
- **Corroboración por señal:** cuando `resources/scripts/signal_matcher.py` corrobora un patrón de `resources/patterns-library/signals.md` con `prior >= 0.60`, suma `+0.25` sobre el score base.
- **Desempate determinista cerrado:** `(1) menor coste (2) evidencia más reciente (captured_at) (3) edge.id lexicográfico`.
- **Graveyard y cooldown:** la causa `no_evidence_2x` aplica `cooldown_until = NOW()+6h` (`360 min`); la salida de graveyard exige evidencia nueva verificada (R21) que cambie la firma de precondiciones.
- **Invariante:** el cálculo manual queda prohibido en runlogs; la tabla viva se genera desde SQLite con `resources/scripts/route_rank.py`.
