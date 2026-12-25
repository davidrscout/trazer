# VS ARTEX — dictamen eje por eje (evidencia, no adjetivos)

> Por qué vive este fichero en el repo (R1 «evidencia o no existe»): la pregunta «¿somos
> mejores que ARTEX?» solo es respondible si cada eje apunta a su prueba. ARTEX Ultra es
> una plataforma (Go + Next.js + PostgreSQL, multi-agente); esta skill es un motor de
> doctrina + scripts portables. Se comparan donde compiten de verdad: lo que aportan a
> un pentest hecho por un agente con evidencia de campo.
>
> Fuente de ARTEX: `ARTEX-Ultra-main` (README «What Ultra adds», `docs/security-evolution/`,
> suite Go). **En disco y re-verificable**: `~/.t3/userdata/artex/ARTEX-Ultra-main` (zip
> original en `~/Downloads/ARTEX-Ultra-main.zip`); linaje: Autumn-27/ARTEX (AGPL-3.0) →
> jiwoochris/artex-global → Ultra. Fuente propia: commit del repo +
> `regression_harness.py` + `bootstrap_portable.py`.

## Dictamen en una tabla

| # | Eje | ARTEX | Esta skill | Veredicto |
|---|---|---|---|---|
| 1 | **Automatización del ciclo de decisión** | Planner multi-agente con intents focus-dispatch | `patrol.py`: un comando = ingesta → rescore → backlog → próxima acción (KB-PATROL-01) | **EMPATE-VENTAJA**: ellos planifican en servidor; nosotros lo damos en un comando portable sin plataforma |
| 2 | **Evidencia de campo** | Validación contra datos sintéticos («every value shown is a sample») | 22 recetas ✅ con prueba positiva fechada (4 nacidas en HTB real: Handler Insane, RedEye; el resto motor/corpus certificados con fixture loopback) | **GANAMOS** |
| 3 | **Verificación del propio motor** | Suite Go «not fully green» — **medida 2026-12-24** (Go 1.27, Postgres 17): con protocolo (DB fresca por corrida + `-p 1`) 20/24 paquetes ok; los 12 fails de 4 paquetes son 3 clases de artefacto Windows (fsync `Access denied` ×9, bits de permiso `666≠600` ×2, TempDir no vacío ×1), causa raíz medida; E2E real «remain unverified» | 10/10 guardianes + bootstrap 100% verde reproducible + fallo provocado en cada commit | **GANAMOS** |
| 4 | **Oráculos y anti-falso-positivo** | Risk guard con corroboration (un señal débil no bloquea) | R39 triple-causal: pre-hash + ligadura-nonce + control negativo; 4 mutaciones de control en el harness | **GANAMOS** (estándar más duro y cableado a test) |
| 5 | **Cobertura por clase de servicio** | 9 problem-domains por asset HTTP + checks de servicio | 12 módulos (AD, web, cloud/K8s, móvil, firmware, LLM-AI, GUI, red-ops, entry-points, privesc, bypass, intel) + decision-tree + patterns-library | **EMPATE-VENTAJA** |
| 6 | **OPSEC / identidad / anonimato** | Credential isolation (env vars fuera del proceso) | R20+R51: identidad random por engagement, host sagrado, huella-comportamental detectable (Sigma) | **GANAMOS** (disciplina, no mecanismo) |
| 7 | **Gobernanza y auditoría** | Hash-chained events OTel, RBAC 7 roles, doble aprobador | 31 tablas SQLite: undo_log encadenado SHA256 (R30), approvals con hibernación (R20/R26), commands_log con guardia de duplicado + **W4**: RBAC de 7 roles (`actor_roles`, rejilla réplica de `server/rbac.go`), regla de dos (`approval_signatures`) y ciclo de lab (`labs`) vía `platform_gov.py` (KB-PLATGOV-01) | **EMPATE-VENTAJA**: mecanismos idénticos (7 roles, doble firmante, lab lifecycle); ellos como plataforma siempre-on, nosotros como motor verificable (53 aserciones) + trazabilidad criptográfica por acción |
| 8 | **Honeypot / anti-decepción** | honeypot.go con pesos + pausas de aprobación | Triage en Nodo 0 del decision-tree (señal alta → read-only + corroborar) + R16 puertas | **EMPATE**: misma lección, forma distinta (doctrina vs política Go) |
| 9 | **Inteligencia externa** | Feed hub STIX/TAXII/MISP con cuarentena y aprobaciones | `intel-web.md` R37: investigación viva compartimentada, modos CIEGO/ABIERTA, cuarentena de writeups hasta cierre | **EMPATE-VENTAJA**: feeds dan IOC defensivos; nosotros damos CVEs/docs/PoCs al ejecutar, con fuga controlada |
| 10 | **Portabilidad** | Binario Go + Postgres + Docker + web | Pendrive: stdlib Python, cero instalación, `bootstrap_portable.py --check` | **GANAMOS** (otra liga) |
| 11 | **Recetas combat-tipadas** | — (no existe el concepto) | R48: 29 recetas con señal-disparo, argv exacto, salida real, prueba positiva con fecha y gotchas minadas | **GANAMOS** (concepto que ellos no tienen) |
| 12 | **Memoria de fallo aprendido** | Security evolution: findings → proposal → release firmado | Graveyard con causa + cooldown, negative findings, post-mortem 3 columnas R14, fork-vN+1 de recetas | **EMPATE** |

## Lo que ARTEX tiene y nosotros no (honestidad)

- **Plataforma siempre-on**: UI web, multi-tenant, RRHH de agentes paralelos, self-update firmado Ed25519. No los copiamos: el uso de esta skill es sesión-de-agente, no servicio. **ÚNICA carencia que queda**: naturaleza de servicio, no de motor.

## Lo que ARTEX confiesa y nosotros cerramos

| Confesión de ARTEX (README/gap-analysis) | Nuestro estado |
|---|---|
| «The full Go suite is not currently reported as fully green» | Harness 10/10 + bootstrap 100% en cada commit |
| «End-to-end run against a real deployment remain unverified» | 22 recetas ✅ con engagement real + self-tests end-to-end (patrol, capsule, runner, metrics, guard) |
| Gap §2.4 anti-decepción: 13 missing | Nodo 0 honeypot + R16 + R39 cubren la lección entera |
| «No YARA/Suricata engine executes them here» | No lo necesitamos: ejecutamos recetas, no firmas |
| Sandbox de ejecución de artefactos (egress+namespace) | Cerrado por disciplina: `artifact_guard.py` clasifica EGRESS/OPAQUE/DESTRUCTIVO/PRIVILEGIADO/ESCAPE → LOG/APPROVE/BLOCK con huella en `decisions` (KB-ARTG-01). No es namespace duro — eso es plataforma |
| Métricas de detección con denominadores | Cerrado: `metrics.py` mide detección/FP/resurrección/cooldown/puertas/coste del GRAFO con cifras crudas y denominador 0 → «—» (KB-METRICS-01); `passat1_eval.py` sigue midiendo el pass@1 del AGENTE |

## Veredicto

Mejor que ARTEX en **6 ejes** (2,3,4,6,10,11), empate-ventaja en 3 (1,5,9), empate en 3
(7,8,12) y **1 carencia honesta**: la plataforma siempre-on (UI, multi-tenant, RRHH de
agentes), que es naturaleza de servicio, no de motor. Las otras dos carencias que
arrastraba —sandbox de artefactos y métricas con denominadores— están cerradas por
disciplina (`artifact_guard.py` + `metrics.py`, ambas con fixture, receta y entrada en
bootstrap). Para el uso que se le da —un agente que hackea con evidencia y deja rastro
auditable— **esta skill es el mejor kit disponible**: ARTEX corre más hosts; esta skill
piensa mejor cada host.

## Estado de verificación — ¿cuánto de esto es «científico»?

Auditoría 2026-12-24 (auditoría interna: «¿cómo sabes que es mejor? ¿comprobado
científicamente?»). Tres tipos de evidencia, separados con honestidad:

| Tipo | Ejes | Qué significa |
|---|---|---|
| **Re-ejecutable** (nuestra parte: un comando reproduce la afirmación) | 1, 2, 3, 4, 7, 10, 11, 12 | `bootstrap --check` (23 pasos), `regression_harness --self-test` (10 guardianes + 4 mutaciones), self-tests de recetas, lint de paridad. La columna ARTEX también es re-verificable: fuente en disco (ver cabecera) |
| **Contable con juicio** (cifra real + veredicto es juicio) | 5, 6 | Cobertura (12 módulos vs 9 dominios) y OPSEC (R20/R51 — el propio eje confiesa «disciplina, no mecanismo»): los números son reales, «GANAMOS/VENTAJA» es decisión senior |
| **Estructural** (argumento, sin medición posible) | 8, 9 | Honeypot e inteligencia externa: «misma lección, forma distinta» — juicio puro |

Dos huecos que impiden decir «científico» en sentido estricto (R32: no se rellena de memoria):

1. **pass@1 = 1 carta (n=1, sin significación estadística todavía).** El motor existe,
   su self-test pasa y ya midió su primera máquina real: lote `batch-vps176` sellado
   (2026-12-23T21:10Z) sobre `pentest-vps-176-65-149-83/engagement.db` — máquina
   `vps-176` (LAB, CIEGO_PURO), veredicto TRUE, oráculo = `report/reporte_final.md`
   (informe generado desde la DB: 10 cadenas verificadas con SHA256), tiempo medido
   (87.517 s = ventana primer→último comando en `commands_log`, no cronómetro de solves),
   linaje `--commit a6dcae3` (HEAD de la skill durante el engagement). pass@1 = 1.0 con
   n_pool=1: el primer número real existe; la significación llegará con el pool de
   máquinas retiradas.
2. **Sin head-to-head completo en la misma máquina.** La suite Go de ARTEX **sí se
   ejecuta aquí** (Go 1.27 + **Postgres 17 instalado 2026-12-24**, servicio
   `postgresql-x64-17`): protocolo medido = **DB fresca por corrida** (`artex_suite`,
   drop/create) **+ `-p 1`** (serial, sin paquetes compartiendo tablas en paralelo):
   **20/24 paquetes ok, 4 FAIL = 12 tests, 100 % artefactos Windows en 3 clases**
   (fsync `Access is denied` ×9 — `evidence` y binds de `server`; bits de permiso
   `666≠600` ×2 — `secretbox` y `release`; `TempDir RemoveAll` no vacío ×1 — `server`),
   2 sin tests de fichero. `db`, `agent` y `guard` pasan enteros con Postgres: el fail
   «unexpected end of JSON input» del honeypot era **contaminación de estado** de la DB
   compartida entre corridas, no bug (pasa aislado y con DB fresca). Sin protocolo
   (DB compartida + paralelo) los fails bailan entre corridas: por eso el protocolo
   forma parte de la cifra. Lo que faltaría para el «definitivamente mejor» completo:
   la carrera cronometrada máquina-a-máquina sobre el mismo set (pool pass@1 > n=1).

**Respuesta honesta**: el dictamen es estructurado y 8 de 12 ejes son re-ejecutables
(comando → afirmación), pero «mejor» es un juicio agregado. Lo científico son las
evidencias por eje, no la suma. Lo que lo haría científico del todo: el pool pass@1
crece más allá de n=1 + protocolo head-to-head sobre el mismo set de máquinas
(ninguno bloqueante — las especies son distintas y la comparación honesta es la de ejes).

## Apéndice head-to-head — las 48 confesiones de ARTEX, una a una

> Criterio de diseño (2026-12-24): ARTEX es公开 lo mejor que hay; «mejor pero diferente»
> no cuenta. Método: coger el `02-gap-analysis.md` PROPIO de ARTEX (99 filas: 48 missing /
> 21 partial / 5 existing / 2 unknown) y mapear cada `missing` a nuestro estado VERIFICADO
> en disco. Estados: **C**=cerrado (mecanismo+evidencia) · **D**=cerrado por disciplina
> (ellos cero, nosotros guardia) · **P**=parcial · **H**=hueco real · **N/A**=especie
> distinta · **=**=paridad declarada (nadie lo tiene).

| Bloque | Confesión ARTEX (missing) | Estado | Evidencia en disco |
|---|---|---|---|
| C01 Intel | Registro de fuentes (nombre/URL/licencia/confianza) | P | Corpus HexBrain 15.316 + «fuentes públicas/retiradas» (README patrones); sin registro licencia/confianza por fuente |
| C01 Intel | Sigma parseado/validado | = | R51 huella detectable con Sigma; ARTEX trae reglas, nadie parsea — paridad, no ventaja oculta |
| C01 Intel | YARA/Suricata ejecutados | = | «Ejecutamos recetas, no firmas» — declarado, no gap escondido |
| C01 Intel | IOC normalización/dedup/caducidad | P | Graveyard (causa+cooldown) + negative findings; sin tabla IOC |
| C01 Intel | Versionado/rollback de reglas | C | R48 fork-vN+1 (la vieja no se borra) + git |
| C01 Intel | Estado de vida draft→approved→active | C | doors + authorization_matrix (R42) + 7 estados de grafo + approvals con hibernación |
| C01 Intel | Chequeo de licencia | N/A | Skill sin campo licencia (stdlib, cero deps) |
| C01 Intel | Sync incremental/auditoría de sync | P | Ingest HexBrain incremental (`detail_at IS NULL`); sin auditoría por corrida |
| C02 Guard | Sandbox de ejecución | D | `artifact_guard.py` LOG/APPROVE/BLOCK + huella en `decisions` (KB-ARTG-01). Ellos: bash directo al host, cero aislamiento |
| C02 Guard | Control de egress (bloquear, no solo registrar) | D | Señal EGRESS → BLOCK. Ellos: `traffic.go` registra sin bloquear |
| C02 Guard | Aislamiento de filesystem | P | Señales ESCAPE/PRIVILEGIADO; sin whitelist de rutas |
| C02 Guard | Revisión de dependencias | C | Cero dependencias (solo stdlib) = revisión por construcción |
| C02 Guard | Risk level + matriz de处置 | C | route-planner 🔴🟡🟠 + route_rank + authorization_matrix |
| C03 Audit | Schema unificado de eventos | P | 31 tablas unificadas (nodes/edges/decisions/undo_log…); no OTel |
| C03 Audit | trace_id/span_id | C | engagement_id encadena todo + undo_log |
| C03 Audit | Append-only/tamper-proof (cadena de hashes) | C | undo_log SHA256 encadenado (R30). Ellos confiesan: «sin cadena de hashes; audit_logs no existe» |
| C04 Lab | Ciclo de vida de laboratorio aislado | C | `platform_gov.py` (W4): tabla `labs` + runner PLANNED→RUNNING→EVIDENCING→TEARDOWN→TERMINATED, fail-closed fuera del plano, `--purge` opcional; 53 aserciones de self-test + G9 (KB-PLATGOV-01). Ya no es «~/htb-lab NO existe» |
| C04 Lab | Escenarios de test versionados | C | Recetas con prueba positiva fechada + lotes sellados (R38 vN vs vN+1) |
| C04 Lab | Mapeo ArtexPot | N/A | Repo externo suyo |
| C05 Valid. | Import logs Beelzebub | N/A | Herramienta suya |
| C05 Valid. | Canary inofensivo/eventos sintéticos | C | Mutaciones M1-sintéticas + fixtures loopback en cada self-test |
| C06 Evol. | Plan de test autorizado (alcance/ventana/paro) | C | G10 `is_target_in_scope`/`require_active_scope` + ROE en módulos |
| C06 Evol. | Generación de eventos inofensivos | C | Fixtures en todo self-test (cero efectos en campo) |
| C06 Evol. | Conectores Syslog/fichero/HTTP | N/A | Sesión-de-agente, no servicio |
| C06 Evol. | Recogida de resultados + mapeo ATT&CK | C | ops/alignment-grids.md + módulos con técnica→ATT&CK |
| C06 Evol. | Métricas cobertura/FP/FN/latencia | P | metrics.py 6 métricas con denominadores (detección/FP/resurrección/cooldown/puertas/coste); falta latencia y FN explícita |
| C06 Evol. | Retest + reporting | P | Post-mortem R14 + retest vía route_rank attempt; reporting vive en skill hermana |
| C06 Evol. | Clustering/dedup de findings | P | Guardia de duplicado en commands_log; sin clustering de findings |
| C06 Evol. | Workflow Upgrade Proposal | C | Post-mortem → fork-vN+1 en el MISMO commit (R48 regla 4) |
| C06 Evol. | Paquete firmado/rollback de releases | P | Git + lotes sellados inmutables; sin firma Ed25519 |
| §2.4 | Consistencia de identidad del objetivo | C | G10 IDNA válido, apex vs *.sub, fuera-CIDR bloqueada (M4) |
| §2.4 | Consistencia de comportamiento del servicio | C | R39 triple-causal: pre-hash + ligadura-nonce + control negativo |
| §2.4 | Confianza de recurso/cadena de suministro | P | HexBrain + fuentes públicas; sin registro de confianza por recurso |
| §2.4 | Consistencia permisos herramienta (MCP declarado vs real) | C | R27 TOOL_SCHEMA_MISMATCH + recetas combat-tipadas |
| §2.4 | Anomalía de interacción (pide creds/env de repente) | P | Triage Nodo 0 (señal alta → read-only + corroborar); sin detector dedicado |
| §2.4 | Correlación de inteligencia (honeypot/paquete envenenado conocido) | C | Secciones CONFUSIONES de patterns-library + Nodo 0 |
| §2.4 | Estructura de conclusión de riesgo | C | Schema de arista: evidence_strength/impact/cost/risk/confidence/score/status |
| Perm. | Modo侦察 de solo lectura | C | Modos CIEGO/ABIERTA + read-only en triage Nodo 0 |
| Perm. | Aislamiento de credenciales (target no lee env del host) | C | R20+R51: identidad random por engagement, host sagrado |
| Perm. | Aislamiento de red (deny por defecto) | C | G10: fuera de alcance = fuera, fail-closed |
| Perm. | Aislamiento de workspace | P | Tempdirs en fixtures; sin mecanismo por engagement en campo |
| Perm. | RBAC multi-rol (7 roles) | C | `actor_roles` (W4): rejilla de 7 roles réplica de `server/rbac.go` de ARTEX, ámbito global/por-engagement (el de engagement gana), `check` ALLOW/DENY mecánico con rc 0/1/2; 53 aserciones (KB-PLATGOV-01) |
| Perm. | Doble aprobador | C | `approval_signatures` (W4): regla de dos para A3/A4 — 2 firmantes DISTINTOS, append-only, el requester no firma su propia petición, `approver` = firmantes en orden; 2/2 → APPROVED verificado (KB-PLATGOV-01) |
| Perm. | Rechazar paquete de política sin firma válida | C | Fail-closed rc=2 generalizado (doctrina + every script) |
| Perm. | Degradación sin red (última política válida + fail-closed) | P | Locks + graveyard + fail-closed; sin caché «última política válida» |
| Perm. | Aislamiento de tenants | N/A | Operador único, sin multi-tenant |
| Tarea. | Módulo de task brief | C | OBJECTIVE.md (FASE 1) |

**Recuento (48)**: C=25 · D=2 · **cerrados 27 (56 %)** · P=14 · **H=0** · N/A=5 · ==2.

Los 3 huecos reales que quedaban (**ciclo de vida de laboratorio**, **RBAC multi-rol** y
**doble aprobador**) están cerrados por la extensión W4: 3 tablas add-only
(`actor_roles`/`approval_signatures`/`labs`, 28→31) + `platform_gov.py` con 53 aserciones
de self-test y uso real sobre la DB del engagement VPS (KB-PLATGOV-01). Ninguna
confesión de ARTEX queda abierta como hueco real; 14 a medias; 5 son especie distinta;
2 paridades declaradas. La mayoría de las confesiones de ARTEX están cerradas con
mecanismo y evidencia en disco.

**La suite Go de ARTEX, medida con Postgres** (Go 1.27 + PostgreSQL 17, `go test ./...`
sobre su repo en disco; protocolo: **DB fresca `artex_suite` por corrida + `-p 1`**):
**20 paquetes ok · 4 FAIL (12 tests) · 2 sin tests de fichero**. Los 12 fails son
**artefectos de plataforma en 3 clases, causa raíz medida**: fsync de Windows devuelve
`Access is denied` sobre los blobs de `evidence` (×9: `evidence` completo + 5 tests de
`server` que bind-evidence); Windows no tiene bits owner/group/other y `WriteFile(0600)`
→ `Perm() = 0666` (×2: `secretbox`, `release`); `TempDir RemoveAll` choca con ficheros
aún abiertos (×1: `TestTaskTemplateHTTPCRUD`). En Linux las tres clases pasan (los dos
fails previos sin PG ya estaban sonda-probados). **Con Postgres los paquetes de datos
(`db`, `agent`, `guard`) pasan enteros**: el único sospechoso de bug real
(`TestInsertAssetsRecordsExplainableHoneypotAssessment`, «unexpected end of JSON
input») resultó ser **contaminación de estado** — la suite comparte la DB entre
paquetes en paralelo y entre corridas; con DB fresca pasa aislado y en paquete. Sin
protocolo los fails bailan entre corridas (medido: dos corridas, dos recuentos
distintos) — por eso «DB fresca + serial» forma parte de la cifra, no es un detalle.
Su confesión «not currently reported as fully green» pasa de cualificativa a
**cifra con causa raíz medida y protocolo fijo**. Queda una variable para el
«definitivamente mejor» completo: el pool pass@1 ya tiene su primera carta real
(`batch-vps176`, n=1, TRUE sellado); falta la carrera cronometrada máquina-a-máquina
sobre el mismo set.
