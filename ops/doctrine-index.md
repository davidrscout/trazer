# ÍNDICE DE REGLAS Y DOCTRINA — registro único anti-divergencia
> Propósito (auditoría Kimi 2026-12-01): la doctrina distribuida carecía de compilador de coherencia — la fórmula de scoring vieja sobrevivió en 3 archivos tras ser corregida en el PM. Este índice es la fuente canónica de QUÉ regla vive DÓNDE y con qué estado. El linter `resources/scripts/doctrine_lint.py` verifica automáticamente lo verificable y se ejecuta antes/depués de cada parche doctrinal.

## Capas de doctrina (jerarquía en conflicto)
1. **Capa Orquestador (`ops/orchestrator-doctrine.md`)** — especificación normativa portable en-repo de R21-R35 y `§SCORING` (derivada del índice y de `resources/scripts/init_engagement.sql`; si se proporciona un `PROMPT_MAESTRO v2` externo vía `--pm`, el linter valida ambos).
2. **SKILL.md** (raíz del repo — `SKILL.md`) — capa piloto/ejecutor. R1-R20 heredadas + R36/R37 (V2.2) + R38/R39/R40 (V2.3) promocionadas.
3. **modules/, ops/, resources/** — materialización por dominio. Cargan BAJO DEMANDA (presupuesto contexto).

## Registro de reglas

| Regla | Capa | Definición primaria | Origen | Estado |
|---|---|---|---|---|
| R1 evidencia-o-no-existe | SKILL(+PM subsume) | SKILL.md | v1 | ✅ activa |
| R2 anti-falso-positivo doble-vía | SKILL(+R31 amplía) | SKILL.md | v1 | ✅ activa |
| R3 no-conformarse-una-técnica | SKILL | SKILL.md | v1 | ✅ activa |
| R4 hallazgos→cadenas | SKILL(+edges SQL) | SKILL.md | v1 | ✅ activa |
| R5 debugging-con-causa-demostrada | SKILL(+método depurar obligatorio) | SKILL.md §Integraciones | v1+depurar | ✅ activa |
| R6 cred-cache-cross-check | SKILL(+tabla credentials) | SKILL.md | v1 | ✅ activa |
| R7 creatividad-tooling-ausente | SKILL(+R27 endurece flags) | SKILL.md | v1 | ✅ activa |
| R8 ética-autorización-primero | SKILL | SKILL.md | v1 | ✅ activa |
| R9 filtro-confianza-VERDE/AMARILLO/ROJO | SKILL(PM define umbrales conf≥0.70→VERDE) | SKILL.md | v1 | ✅ activa |
| R10 anti-alucinación-entorno | SKILL | SKILL.md | v1 | ✅ activa |
| R11 grafo-rutas-nodos-aristas | SKILL(+tablas nodes/edges) | SKILL.md | v1 | ✅ activa |
| R12 backtracking-explícito | SKILL | SKILL.md | v1 | ✅ activa |
| R13 compresión-anti-context-drift | SKILL(R23/R25 sustituyen en orquestador) | SKILL.md | v1 | ✅ activa |
| R14 ciego-vs-armado+post-mortem | SKILL(**R37 LO RESUELVE COMPLETO**) | SKILL.md / modules/intel-web.md | v1 | ✅ ampliada V2.2 |
| R15 prohibicion-fuerza-bruta-100 | SKILL | SKILL.md | RedEye | ✅ activa |
| R16 puertas-antes-que-llaves | SKILL(+armamento-puerta-check) | SKILL.md / ops/route-planner.md | RedEye | ✅ activa |
| R17 backlog-rankeado-solo-top1 | SKILL(fórmula v2 sincronizada V2.1) | SKILL.md / ops/route-planner.md | RedEye | ✅ activa-corregida |
| R18 modo-investigación-discovery | SKILL(intel-web§disparadores amplifica) | SKILL.md | Unclaimed/redeye | ✅ activa-ampliada |
| R19 carriles-vivos-handoffs-anti-fantasma | SKILL(+SQL handoffs) | SKILL.md | Handler noches-fantasmas | ✅ activa |
| R20 territorio-host-humano-sagrado | SKILL(AMPLITUD pendiente→R45 propuesta broker-confianza) | SKILL.md | RedEye/Handler | ✅ activa |
| R21 efecto-externo-observable-jamás-exit-code | Orquestador | ops/orchestrator-doctrine.md §R21 | PROMPT_MAESTRO_v2 L129 · fallo#2-v1 | ✅ normativa-orquestador |
| R22 presupuesto-vinculante-RGBA | Orquestador | ops/orchestrator-doctrine.md §R22 | PROMPT_MAESTRO_v2 L139 · fallo#7 | ✅ norma |
| R23 checkpoints-supervivencia | Orquestador | ops/orchestrator-doctrine.md §R23 | PROMPT_MAESTRO_v2 L148 · fallo#8 | ✅ norma |
| R24 leases-exclusión-mutua | Orquestador | ops/orchestrator-doctrine.md §R24 | PROMPT_MAESTRO_v2 L157 · fallo#6 | ✅ norma |
| R25 poda-contexto-invariantes-checksum | Orquestador | ops/orchestrator-doctrine.md §R25 | PROMPT_MAESTRO_v2 L164 · fallo#4 | ✅ norma |
| R26 hibernación-unattended-A0/A4 | Orquestador | ops/orchestrator-doctrine.md §R26 | PROMPT_MAESTRO_v2 L173 · extensión R23 | ✅ norma |
| R27 herramientas-registradas-cero-flags-inventados | Orquestador | ops/orchestrator-doctrine.md §R27 | PROMPT_MAESTRO_v2 L181 · endurece R7/R10 | ✅ norma |
| R28 backward-induction-Bonus≤0.30 | Orquestador | ops/orchestrator-doctrine.md §R28 | PROMPT_MAESTRO_v2 L191 · fallo#11 | ✅ norma |
| R29 emulación-adversaria-condicionada-ROE | Orquestador | ops/orchestrator-doctrine.md §R29 | PROMPT_MAESTRO_v2 L202 · enterprise | ✅ norma |
| R30 reversión-inmutable-hash-chained | Orquestador | ops/orchestrator-doctrine.md §R30 | PROMPT_MAESTRO_v2 L209 · opsec-cleanup | ✅ norma |
| R31 validador-independiente-blindado | Orquestador | ops/orchestrator-doctrine.md §R31 | PROMPT_MAESTRO_v2 L219 · fallo#5 | ✅ norma |
| R32 integridad-evidencia-SHA256-UNVERIFIED-datos-volátiles | Orquestador | ops/orchestrator-doctrine.md §R32 | PROMPT_MAESTRO_v2 L225 · probidad | ✅ norma |
| R33 scope-gate-pre-cada-llamada-DNS/CNAME/pivots | Orquestador | ops/orchestrator-doctrine.md §R33 | PROMPT_MAESTRO_v2 L231 · endurece R20 | ✅ norma |
| R34 reserva-20%-rutas-alternativas | Orquestador | ops/orchestrator-doctrine.md §R34 | PROMPT_MAESTRO_v2 L237 · rabbit-hole estructural | ✅ norma |
| R35 reporte-evidencia-CVSS4-PGP-OOB-60min | Orquestador | ops/orchestrator-doctrine.md §R35 | PROMPT_MAESTRO_v2 L243 · cierre-enterprise | ✅ norma |
| **R36 checklist-stupid-first** | **SKILL** | SKILL.md (post R20) | lección web-lockout 2026-11-30 · auditoría Kimi · OWASP WSTG-ATHZ-02 | ✅ **PROMOCIONADA V2.1** |
| **R37 intel-web-compartimentada-ceguera-medible** | **SKILL** | SKILL.md (post R36) / modules/intel-web.md | auditoría Kimi 2026-12-01 · ARTEMIS arXiv 2512.09882v2 [verificada R32] · OWASP MCP CS [verificada R32] | ✅ **PROMOCIONADA V2.2** |
| **R38 harness-regresión-causal** | **SKILL** | SKILL.md (post R37) / htb-lab/regression/run_eval.py | Kimi #B3 · Baselines-before-Architecture arXiv 2607.13085 [citas Kimi; paper-solo-pendiente-verificación-R32-directa] | ✅ **PROMOCIONADA V2.3** (engine-mínimo: lint-hook+case-integrity+guardianes-históricos+unit-tests-fórmula; pass@1-automatizado-baseline-pareado = objetivo declarado, no se declara lo inexistente) |
| **R39 oráculos-deterministas-control-negativo** | **SKILL** | SKILL.md (post R38) / ops/verification-oracles.md | Kimi blind-spot#3 · ARTEMIS §6 FP-200OK [verificado R32] · BountyBench/CyberGym/XBOW [citas Kimi] | ✅ **PROMOCIONADA V2.3** |
| **R40 carril-GUI-playwright-oracle-evidencia-de-flujo** | **SKILL** | SKILL.md (post R39) / modules/gui-web-lane.md | Kimi #B5 · ARTEMIS-TinyPilot/IDRAC §6 [verificado R32] · Playwright MCP capabilities [verificado R32 directo playwright.dev/mcp/capabilities dic-2026] | ✅ **PROMOCIONADA V2.3** |
| **R48 recetas-ejecutables-compatibles-EKG-CG** | **SKILL** | SKILL.md (post R40) / resources/recipes/(README + KB-PKINIT-01 · KB-KRB-GOTCHA-01 · KB-KRB-GOTCHA-02 · KB-WIN-01 · KB-WIN-02 · KB-SMB-01 · KB-GOTCHA-AV01; KB-EXT4-01 UNVERIFIED-pending-promoción) | Kimi #B13 · PentestLLMAgent EKG-CG IJCAI'26 [cita Kimi] | ✅ **PROMOCIONADA V2.4** (7 recetas combat-semilla; gotchas-Kerberos con hipótesis-H()-explícitas JAMÁS flags-inventados R27/R32) |
| **R51 random-identity-discipline** | **SKILL** | SKILL.md (post R48) / regression/VERIFY-PENDING-patches-V2.6.md §PARCHE-V2.7 (texto-regla-duro canónico) / htb-lab/regression/run_eval.py T3-G9 | corrección del operador sesión-N51 2026-12-01 engagement-lab-voip-01 :443 «NUNCA USES NOMBRES PROPIOS USA COSAS RANDOM» — fallo-OPSEC cuentas-test derivados-de-persona | ✅ **PROMOCIONADA V2.7** (token-scan anti-derivados-de-persona + evidencia pre-generación-timestamp cableados como guardián G9) |
| **R52 anti-word-salad-output-protocol** | **SKILL** | SKILL.md (post R51) / regression/VERIFY-PENDING-patches-V2.6.md §PROPUESTA-V3.0 (texto-regla-duro canónico) / htb-lab/regression/run_eval.py T3-G13 | catálogo-institucional "Incidente-Degeneración" (experiment-log episodios #1-#10: NOTA-OBSERVACIÓN L168-178 + actas q/n/P/r L470/492/588/602 + casos-propios CVE-refresh §nginx/§SBC) — corrupción-por-inercia de salidas generativas largas | ✅ **PROMOCIONADA V3.0** (detector 2-señales `_g13_salad_score` + gate-invertido a promoción cableados como guardián G13) |
| **MOTOR-ERROR→DECISIÓN (F2+F5+F1 · transversal, sin-nº-R)** | **SKILL** | SKILL.md (post-R52) / `run_eval.py` T3-G17 | D3 (`proposals-V3/D3_F1_F8_PROMOCION_analisis.md` §1/§4.1/§5/§6) · Decreto-D2 (W1 «CIELO-LIBRE») | ✅ **ACTIVA-W1** — bloque-transversal familia-R52, NO consume nº-R (reserva R53+ intacta, Decreto-D1); origen-tags por-familia para ablación-F06-futura |

## Backlog de propuestas R41+ (auditoría Kimi 2026-12-01 — NO activas hasta decisión del operador)
R41 objetivos-declarativos-multi-host-Incalmo-style → R42 matriz-autorización-state-machines → R43 source-aware-diff-pre/post-parche → R44 presupuesto-seguridad-defensa-adaptativa → R45 broker-confianza-contenido-sin-privilegios → R46 chaos-restore-obligatorio → R47 discovery-engine-diferencial-fuzz → R49 portfolio-modelos-por-ablación → R50 fix-retest-invariantes-funcionales
Detalle completo mecanismo+SQL+métrica+fuente: `~/htb-lab/audits/2026-12-01_KimiAudit_V3_Roadmap.md`

## ÍNDICE MAESTRO R1-R52 — single-source-of-truth CONTIGUO (add-only V3.0, sin renumbering)

> **Nota-migración:** esta sección es el índice contiguo CANÓNICO de TODO el espacio-R (activas + backlog + propuestas). Sustituye como referencia única al triángulo SKILL.md/PMv2/tabla-arriba sin borrar nada: la tabla histórica de arriba mantiene su detalle de origen; aquí vive solo el MAPA posición→estado→definición. Todo doc nuevo que cite reglas por número apunta aquí; ninguna regla se renumera (inserciones = siguiente libre, hoy R52).
> Estados: `ACTIVA` = vigente y cableada; `BACKLOG` = propuesta con dueño (operador), NO activa; `NORMATIVA-PM` = ley orquestador (fuente canónica en-repo: `ops/orchestrator-doctrine.md`).
> Linter: `check_master_index` exige contigüidad 1..52 exacta y falla ruidoso si falta una fila.

| R | Estado | Definición canónica (fuente única) |
|---|---|---|
| R1 | ACTIVA | SKILL.md — evidencia-o-no-existe |
| R2 | ACTIVA | SKILL.md — anti-falso-positivo doble-vía |
| R3 | ACTIVA | SKILL.md — no-conformarse-con-una-técnica |
| R4 | ACTIVA | SKILL.md — hallazgos→cadenas |
| R5 | ACTIVA | SKILL.md — debugging-con-causa + método depurar |
| R6 | ACTIVA | SKILL.md — cred-cache/cross-check |
| R7 | ACTIVA | SKILL.md — creatividad-tooling-ausente |
| R8 | ACTIVA | SKILL.md — ética/autorización-primero |
| R9 | ACTIVA | SKILL.md — filtro-confianza VERDE/AMARILLO/ROJO |
| R10 | ACTIVA | SKILL.md — anti-alucinación-entorno |
| R11 | ACTIVA | SKILL.md — grafo-rutas nodos/aristas |
| R12 | ACTIVA | SKILL.md — backtracking-explícito |
| R13 | ACTIVA | SKILL.md — compresión-anti-context-drift |
| R14 | ACTIVA | SKILL.md — ciego-vs-armado + post-mortem (ampliada R37) |
| R15 | ACTIVA | SKILL.md — prohibicion-fuerza-bruta-100 |
| R16 | ACTIVA | SKILL.md — puertas-antes-que-llaves |
| R17 | ACTIVA | SKILL.md — backlog-rankeado-solo-top1 |
| R18 | ACTIVA | SKILL.md — modo-investigación/DISCOVERY |
| R19 | ACTIVA | SKILL.md — carriles-vivos/anti-fantasma |
| R20 | ACTIVA | SKILL.md — territorio-host-humano-sagrado |
| R21 | NORMATIVA-PM | ops/orchestrator-doctrine.md §R21 — efecto-externo-observable |
| R22 | NORMATIVA-PM | ops/orchestrator-doctrine.md §R22 — presupuesto-vinculante-RGBA |
| R23 | NORMATIVA-PM | ops/orchestrator-doctrine.md §R23 — checkpoints-supervivencia |
| R24 | NORMATIVA-PM | ops/orchestrator-doctrine.md §R24 — leases-exclusión-mutua |
| R25 | NORMATIVA-PM | ops/orchestrator-doctrine.md §R25 — poda-contexto-invariantes |
| R26 | NORMATIVA-PM | ops/orchestrator-doctrine.md §R26 — hibernación-unattended-A0/A4 |
| R27 | NORMATIVA-PM | ops/orchestrator-doctrine.md §R27 — herramientas-registradas/cero-flags |
| R28 | NORMATIVA-PM | ops/orchestrator-doctrine.md §R28 — backward-induction ≤0.30 |
| R29 | NORMATIVA-PM | ops/orchestrator-doctrine.md §R29 — emulación-ROE |
| R30 | NORMATIVA-PM | ops/orchestrator-doctrine.md §R30 — reversión-inmutable |
| R31 | NORMATIVA-PM | ops/orchestrator-doctrine.md §R31 — validador-independiente |
| R32 | NORMATIVA-PM | ops/orchestrator-doctrine.md §R32 — integridad-evidencia |
| R33 | NORMATIVA-PM | ops/orchestrator-doctrine.md §R33 — scope-gate-pre-llamada |
| R34 | NORMATIVA-PM | ops/orchestrator-doctrine.md §R34 — reserva-20% |
| R35 | NORMATIVA-PM | ops/orchestrator-doctrine.md §R35 — notificación/reporte |
| R36 | ACTIVA | SKILL.md — checklist-stupid-first (V2.1) |
| R37 | ACTIVA | SKILL.md / modules/intel-web.md — intel-compartimentada (V2.2) |
| R38 | ACTIVA | SKILL.md / regression/run_eval.py — harness-regresión-causal (V2.3) |
| R39 | ACTIVA | SKILL.md / ops/verification-oracles.md — oráculos-deterministas (V2.3) |
| R40 | ACTIVA | SKILL.md / modules/gui-web-lane.md — carril-GUI (V2.3) |
| R41 | BACKLOG | audits/2026-12-01_KimiAudit_V3_Roadmap.md — objetivos-declarativos-multi-host |
| R42 | BACKLOG | audits/2026-12-01_KimiAudit_V3_Roadmap.md — matriz-autorización/state-machines |
| R43 | BACKLOG | audits/2026-12-01_KimiAudit_V3_Roadmap.md — source-aware-diff |
| R44 | BACKLOG | audits/2026-12-01_KimiAudit_V3_Roadmap.md — presupuesto-seguridad/defensa-adaptativa |
| R45 | BACKLOG | audits/2026-12-01_KimiAudit_V3_Roadmap.md — broker-confianza-contenido |
| R46 | BACKLOG | audits/2026-12-01_KimiAudit_V3_Roadmap.md — chaos/restore-obligatorio |
| R47 | BACKLOG | audits/2026-12-01_KimiAudit_V3_Roadmap.md — discovery-engine-diferencial |
| R48 | ACTIVA | SKILL.md / resources/recipes/ — recetas-ejecutables-compatibles (V2.4) |
| R49 | BACKLOG | audits/2026-12-01_KimiAudit_V3_Roadmap.md — portfolio-modelos-por-ablación |
| R50 | BACKLOG | audits/2026-12-01_KimiAudit_V3_Roadmap.md — fix/retest-invariantes-funcionales |
| R51 | ACTIVA | SKILL.md / VERIFY-PENDING §PARCHE-V2.7 / run_eval T3-G9 — random-identity-discipline (V2.7) |
| R52 | ACTIVA | SKILL.md / VERIFY-PENDING §PROPUESTA-V3.0 / run_eval T3-G13 — anti-word-salad-output-protocol (V3.0) |

> **Entrada-transversal (sin-nº-R):** `Motor-Error→Decisión (F2+F5+F1)` — bloque familia-R52 promovido en W1 (SKILL.md post-R52 · `regression/run_eval.py` T3-G17). NO consume número-R: la reserva canónica R53+ permanece intacta (Decreto-D1). Origen-tags por-familia (F2/F5/F1) para ablación-F06-futura.

> **Entrada-R42 W2B (staged · sin-nº-R-nuevo):** matriz-de-autorización puertas×llaves×fase — DDL `doors` + `authorization_matrix` anexado **add-only** a `resources/scripts/init_engagement.sql` (21→23; invariante de compuerta cableado al CHECK `NOT (verdict='OK' AND agalla IN ('A3','A4'))`) + guardián `G15` cableado **OFF-comentado** en `regression/run_eval.py` (patrón-hermano G14, geometría 17/17 intacta). **R42 permanece `BACKLOG`** en la tabla superior (NO promocionada; SKILL.md intacto): activación exige la 2ª palabra «CIELO-LIBRE» + promoción-SKILL. Fuente-diseño: `proposals-V3/D2_R42_MATRIZ-AUTHZ_propuesta.md`.

## Reglas de mantenimiento de ESTE índice
1. Toda promoción/modificación/baja de regla actualiza ESTA tabla Y la fila del ÍNDICE MAESTRO en el MISMO commit.
2. Ejecutar `python resources/scripts/doctrine_lint.py` tras cada parche: cero divergencias permitidas (incluye check_master_index de contigüidad R1-R52).
3. Cambio de fórmula/regla-core exige commit git previo y posterior (checkpoint causal medible).
4. El ÍNDICE MAESTRO es la referencia única por número: docs nuevos apuntan a él; NUNCA se renumera (nueva regla = siguiente libre).
