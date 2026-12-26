# SOURCE-FIRST & APPLICATION LOGIC — Playbook Universal de Auditoría de Código y Apps (v2.3)

> **Cuándo cargar:** al auditar cualquier repositorio de código fuente, proyecto propio, SaaS/API/GraphQL, SDK, cliente móvil/escritorio, librería OSS o alcance externo (VRP/Bug Bounty). La postura se adapta **automáticamente según el prompt inicial del usuario**:
> - **Proyecto propio / código local (`--preset standard`, por defecto):** libertad completa para ejecutar los 7 sensores estáticos junto con tests dinámicos locales, servidores en local y parches en causa raíz si el usuario pidió corregirlos.
> - **Lab / VPS propio (`--preset lab`):** pruebas activas completas de extremo a extremo.
> - **Alcance externo restringido de terceros (`--preset restricted`):** activa Safe-Harbor (`allow_active_scans = 0`, cero `nmap --min-rate` o fuzzing masivo contra infraestructura ajena, cuentas de prueba propias aisladas y deduplicación `--online`).

---

## 1. Reglas Operativas según el Perfil del Objetivo

1. **Adaptación directa al prompt:**
   - Si el objetivo es un **proyecto personal o repositorio propio**, levanta o ejecuta sus tests/servicios en local sin trabas artificiales y demuestra los fallos sobre el código real (`--preset standard`).
   - Si el objetivo es un **programa externo de terceros** (`--preset restricted`), opera exclusivamente con cuentas de prueba propias aisladas (R51 tokens aleatorios neutrales), detente en la primera prueba mínima entre tu `Test Account A` y tu `Test Account B` y jamás toques datos de terceros ni lances barridos automatizados contra producción ajena.
2. **Estándar «Cero AI Slop» (100 % verificado o no cuenta):** ningún hallazgo se da por válido sin:
   - Traza exacta `entrada -> transformación -> sumidero (archivo:línea)` o flujo HTTP reproducible paso a paso.
   - Supervivencia a refutación por un segundo agente escéptico (`audit challenge`, `verifier != proposer`).
   - Prueba reproducible sobre código/flujo real con **control negativo R39** (`audit prove --real-code 1`, hashes SHA-256 distintos).
3. **Deduplicación inteligente:** en repos públicos o programas externos ejecuta `trazer.py audit-src dedup --online` (GHSA, PRs e issues remotos); en proyectos privados propios ejecuta `audit-src dedup` en modo local (`git log` y changelogs).

---

## 2. Las 4 Superficies de Mayor Retorno en Código y Aplicaciones Modernas

### Superficie 1 — Motores Nativos, Parsers, Backend y Librerías
Donde la combinación de los 7 sensores estáticos + reproducción unitaria local ofrece máxima señal:
- **C/C++, Rust y Go (memoria, aritmética, FFI y concurrencia):** overflows aritméticos o desplazamientos antes de reservar memoria (`UNBOUNDED_ALLOC_DOS` / `ALLOC_ARITHMETIC_OVERFLOW`), bloques `unsafe` (`set_len`, `from_raw_parts`), `memcpy` sin cota y capturas colgantes en tareas asíncronas.
- **Divergencias de validación y máquinas de estado:** discrepancias frente a la especificación o implementación de referencia (`ARCH-SPEC-ALLOC-01`), desincronización entre `validate()` y consumidores (`ARCH-VALIDATOR-GAP-02`) y llenado de colas acotadas (`ARCH-QUEUE-EVICT-03`).
- **Servicios Python / TS / Java / PHP:** deserialización insegura, path traversal en extracción/subida de archivos (`PATH_ARCHIVE_FS`), SSRF en webhooks/previews e inyecciones de comandos/consultas.

### Superficie 2 — Autorización Multi-Rol, Multi-Tenant y GraphQL / REST
En aplicaciones web y SaaS (propias o externas), los fallos más críticos suelen vivir en **asimetrías de permisos sobre objetos**:
- **Asimetría lectura vs. mutación / UI vs. API directa (`ARCH-GRAPHQL-VIEWER-04`):** la UI oculta la acción, pero una mutación GraphQL, operación persistida (`doc_id`) o endpoint hermano acepta un identificador secundario (`org_id`, `workspace_id`, `account_id`, `project_id`, `page_id`) validando solo sesión activa sin verificar propiedad o rol sobre ese recurso.
- **Permisos residuales tras revocación (`ARCH-STATE-REVOCATION-05`):** acceso persistente mediante tokens, webhooks, borradores programados o sesiones derivadas después de revocar un rol o invitación.

### Superficie 3 — Flujos OAuth/SSO, Móvil, WebViews y Puentes `postMessage`
- **Validaciones débiles de origen y redirección (`ARCH-CROSS-ORIGIN-BRIDGE-07`):** discrepancias de parser URL en `redirect_uri`, validación por `endsWith`/`includes` en `postMessage`, pérdida de ligadura `state`/PKCE, componentes exportados en `AndroidManifest.xml`/`Info.plist` y puentes JS/nativos expuestos en WebViews o React Native/JSI.

### Superficie 4 — Funciones con IA / LLM, Agentes, MCP y Conectores RAG
- Cruza siempre con `modules/llm-ai-security.md`: inyección indirecta desde datos externos no confiables que dispara herramientas con efectos de estado o filtra contexto privado entre usuarios/tenants (`ARCH-AI-TOOL-BOUNDARY-08`).

---

## 3. Pipeline Operativo Ejecutable v2.3 (6 Fases + 7 Sensores Deterministas)

### Fase A — Arranque en 1 Comando (`audit quickstart`), Arquitectura y Diff-Audit
1. Revisa la arquitectura del proyecto (y `SECURITY.md` si existe) para identificar sus fronteras de confianza e invariantes.
2. Lanza `audit quickstart` (o `/trazer <objetivo>` en OpenCode) eligiendo `--preset standard` (por defecto, proyectos propios/locales), `lab` o `restricted` (alcances externos): ejecuta de golpe los **7 sensores estáticos** y genera `WORKSPACE_BRIEF.md` + `shards/hunter_w*.md`:
   ```bash
   python -B ~/.config/opencode/skills/trazer/trazer.py audit quickstart --workspace ./audit-ws --repo <ruta_repo_local> --preset standard --workers 3
   python -B ~/.config/opencode/skills/trazer/trazer.py sys-audit scan <ruta_repo_local> --top 25
   ```

### Fase B — Escaneo Determinista de Superficie, Clientes y Taint
Filtra el código hasta los puntos calientes reales y verifica alcanzabilidad sin guardias aguas arriba:
```bash
python -B ~/.config/opencode/skills/trazer/trazer.py audit-src surface <ruta_repo_local> --top 20
python -B ~/.config/opencode/skills/trazer/trazer.py taint taint-py <ruta_repo_local>
python -B ~/.config/opencode/skills/trazer/trazer.py taint callchain <ruta_repo_local> --sink <funcion_o_archivo:linea>
python -B ~/.config/opencode/skills/trazer/trazer.py client-audit scan <ruta_repo_local>
```

### Fase C — Caza Automática de Variantes y Memoria de Arquetipos
1. Detecta funciones/endpoints hermanos donde la mayoría de pares aplican una guardia de seguridad pero un outlier la omite (AST en Python + bloques en Rust/Go/C++/TS/Java/PHP, inmune a comentarios `# TODO`):
   ```bash
   python -B ~/.config/opencode/skills/trazer/trazer.py audit-src variants <ruta_repo_local> --auto
   python -B ~/.config/opencode/skills/trazer/trazer.py audit-src variants <ruta_repo_local> --guard "check_permission|validate_bounds"
   ```
2. Cruza señales contra la memoria de arquetipos y **trampas de falsos positivos**:
   ```bash
   python -B ~/.config/opencode/skills/trazer/trazer.py memory match --signals "<sinks_y_keywords>" --lang <lenguaje>
   ```
3. En repositorios grandes (>50k LOC), reparte tajadas disjuntas en subagentes paralelos (`ops/multi-agent-bounty.md`):
   ```bash
   python -B ~/.config/opencode/skills/trazer/trazer.py audit shard --db ./audit-ws/bounty.db --program <program_id> --repo <ruta_repo_local> --workers 4
   ```

### Fase D — Propuesta + Refutación Adversarial Obligatoria en 2 Agentes
1. **Agente Investigador (`hunter_w1`):** registra la hipótesis con traza cerrada hasta `archivo:línea`:
   ```bash
   python -B ~/.config/opencode/skills/trazer/trazer.py audit propose --db ./audit-ws/bounty.db --program <program_id> --agent hunter_w1 \
     --title "<título preciso>" --asset <repo> --commit <sha> \
     --promise "<invariante violada>" --source "<entrada no confiable>" \
     --sink "<ruta/archivo:línea>" --trace "Paso 1|Paso 2|Paso 3"
   ```
2. **Agente Verificador Escéptico (`verifier_skeptic` != `hunter_w1`):** intenta refutar la traza revisando middlewares aguas arriba, tipos y modelo de amenazas (`CHECK(verifier_agent <> proposer_agent)` en SQLite):
   ```bash
   python -B ~/.config/opencode/skills/trazer/trazer.py audit challenge --db ./audit-ws/bounty.db --claim <CLM-ID> --verifier verifier_skeptic \
     --upstream-check "<middlewares/validadores revisados>" --threat-model-ok 1 --not-self-impact 1 \
     --verdict SURVIVED --notes "<por qué ninguna capa previa bloquea el flujo>"
   ```

### Fase E — Validación Multi-Rol en Web / API / GraphQL
1. Extrae operaciones GraphQL, `doc_id` persistidos e identificadores secundarios (`org_id`, `workspace_id`, `account_id`, `business_id`, `page_id`) desde esquemas o bundles JS:
   ```bash
   python -B ~/.config/opencode/skills/trazer/trazer.py graphql extract <ruta_bundles_o_repo>
   ```
2. Compara respuestas diferenciales entre roles/cuentas de prueba con `http_workbench.py diff` y `trazer.py graphql eval-diff --owner a.json --challenger b.json --kind mutation`.

### Fase F — Control Negativo R39, Test Dual, Deduplicación y Reporte / Parche
1. Genera test unitario dual (`control_*_healthy` vs `issue_*_invariant_break`) y verifica duplicados (`--online` si es repo público externo):
   ```bash
   python -B ~/.config/opencode/skills/trazer/trazer.py diff-audit scaffold-test --lang rust --name <slug> --out ./repro_test.rs
   python -B ~/.config/opencode/skills/trazer/trazer.py audit-src dedup <ruta_repo_local> --query "<palabras_clave_técnicas>"
   ```
2. Ejecuta ambos casos sobre el código real del proyecto y sella la evidencia diferencial:
   ```bash
   python -B ~/.config/opencode/skills/trazer/trazer.py audit prove --db ./audit-ws/bounty.db --claim <CLM-ID> \
     --pos-cmd "<cmd_caso_vulnerable>" --pos-out "<salida_real_vulnerable>" \
     --neg-cmd "<cmd_control_sano>" --neg-out "<salida_real_control>" \
     --real-code 1 --dedup CLEAR_LOCAL --no-pii 1 --patch "<diff_mínimo_en_raíz>"
   python -B ~/.config/opencode/skills/trazer/trazer.py audit report --db ./audit-ws/bounty.db --claim <CLM-ID> --out ./audit-ws/audit-report.md
   ```

---

## 4. Checklist Final de Calidad

- [ ] Frontera de confianza real violada (cero `FP-TRUSTED-CALLER-02`, cero `FP-SELF-IMPACT-01`).
- [ ] Refutación adversarial superada por un agente independiente (`SURVIVED` en `bounty_challenges`).
- [ ] Reproducción sobre código/entorno real + **control negativo R39** con hashes distintos (`PROVEN`).
- [ ] Parche mínimo en causa raíz verificado (aplicado si es proyecto propio y se pidió arreglar, o propuesto en el informe si es solo auditoría).
- [ ] Cero secretos reales o datos personales de terceros en logs o artefactos.
