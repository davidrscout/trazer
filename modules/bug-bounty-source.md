# BUG BOUNTY & SOURCE-FIRST — Playbook de Alta Señal (Meta Whitehat / Google VRP / OSS v2.0)

> **Cuándo cargar:** programas oficiales de Bug Bounty / VRP dentro de alcance explícito (especialmente **Meta Bug Bounty `whitehat`** y **Google OSS VRP**), o auditorías de código fuente open-source y aplicaciones SaaS complejas. En este modo **queda prohibido el escaneo activo agresivo** (`nmap --min-rate`, barridos de puertos, fuzzing masivo contra producción o DoS): el objetivo es demostrar **violaciones reales de fronteras de confianza** con precisión quirúrgica y cero falsos positivos.

---

## 1. Reglas de Hierro Safe-Harbor (Especial Meta Whitehat & Big-Tech VRP)

1. **Cuentas de prueba aisladas exclusivamente:** en productos vivos (Facebook, Instagram, Threads, Meta Business Suite, Quest/Horizon, WhatsApp test flows, OAuth apps), opera **únicamente con cuentas de prueba oficiales (*Whitehat Test Accounts*) o cuentas propias aisladas** con identificadores aleatorios neutrales (R51). **Detente en el primer instante** en que demuestres acceso cruzado entre tu `Test Account A` (víctima propia) y tu `Test Account B` (atacante propio). Jamás toques cuentas ni datos de terceros.
2. **Cero ruido automatizado contra infraestructura viva:** los WAFs y sistemas anti-abuso de Meta bloquean barridos automatizados. El análisis masivo se ejecuta **100 % en local** sobre repositorios clonados (`trazer.py audit-src`), SDKs/clientes y tests unitarios; contra endpoints vivos solo se envían peticiones diferenciales puntuales y manuales (`http_workbench.py diff`) entre tus propias cuentas de test.
3. **Estándar «Cero AI Slop» (100 % verificado o no sale):** Meta penaliza severamente reportes teóricos o generados sin validación real. Ningún hallazgo se exporta sin:
   - Traza exacta `entrada -> transformación -> sumidero (archivo:línea)` o flujo HTTP reproducible paso a paso.
   - Supervivencia a refutación por un segundo agente escéptico (`bounty challenge`, `verifier != proposer`).
   - Prueba reproducible con **control negativo R39** (`bounty prove`, hashes SHA-256 distintos).
4. **Doble filtro anti-duplicados:** ejecuta `trazer.py audit-src dedup` + revisión de GHSA, issues cerrados, PRs abiertos y commits recientes en `main` **antes** de profundizar y **el mismo día** del envío.

---

## 2. Las 4 Superficies de Mayor Retorno en Meta & VRP Modernos

### Superficie 1 — Repositorios Open-Source, Motores y Compiladores en Scope
Donde la combinación `source_auditor.py` + `bounty_pipeline.py` + ejecución local tiene ventaja máxima y cero fricción de red:
- **Motores JS, Bytecode, JSI y Bridges Nativos (C/C++/Rust):** decodificadores de bytecode, validación de cabeceras/offsets, conversión de tipos entre JS y objetos nativos (`HostObject`), aritmética de capacidades antes de reservar memoria (`UNBOUNDED_ALLOC_DOS` / `MEMORY_UNSAFE_FFI`), ciclo de vida en recargas o cierres asíncronos.
- **Infraestructura en Rust / Go / C++ (parsers, compresión, serialización, VCS/build, protocolos):** divergencias entre la especificación/librería de referencia y el parser propio (`ARCH-SPEC-ALLOC-01`), desincronización entre `validate()` e iteradores/consumidores `unsafe` (`ARCH-VALIDATOR-GAP-02`) y saturación de colas acotadas (`ARCH-QUEUE-EVICT-03`).
- **Stacks de IA, Cargadores de Modelos y Herramientas de Agentes (Python/C++/TS):** deserialización insegura de pesos/artefactos, traversals al extraer paquetes/archivos (`PATH_ARCHIVE_FS`), SSRF en conectores/webhooks y ejecución de herramientas con permisos excesivos.

### Superficie 2 — Autorización Multi-Rol y GraphQL en Entornos Business / Multi-Tenant
En plataformas endurecidas, los fallos clásicos de inyección son raros; las recompensas altas están en **asimetrías de permisos sobre grafos de objetos**:
- **Asimetría Query vs. Mutation / UI vs. GraphQL directo (`ARCH-GRAPHQL-VIEWER-04`):** la interfaz web oculta el botón o la query filtra por `viewer`, pero una mutación GraphQL hermana, endpoint por lotes (*batch*) o versión móvil legacy acepta un `asset_id`, `ad_account_id`, `page_id`, `workspace_id` o `org_id` secundario validando solo sesión activa (`viewer != null`) sin comprobar rol sobre ese objeto secundario.
- **Permisos residuales tras revocación (`ARCH-STATE-REVOCATION-05`):** invitar a `Test Account B` a un activo de `Test Account A` -> `B` crea un token, borrador programado, webhook, integración OAuth o suscripción -> `A` elimina a `B` -> verificar si `B` conserva capacidad de lectura o mutación a través del recurso derivado.

### Superficie 3 — Flujos Cross-App, OAuth/SSO, WebViews y Puentes `postMessage`
- **Diferenciales de validación en `redirect_uri` y orígenes (`ARCH-CROSS-ORIGIN-BRIDGE-07`):** discrepancias de parser URL, coincidencias de prefijo/subcadena en orígenes confiables, pérdida o falta de ligadura de `state`/PKCE al enlazar cuentas entre dominios/apps de la misma familia, y puentes JS expuestos en WebViews móviles.

### Superficie 4 — Asistentes de IA, Conectores RAG y Fronteras de Memoria
- Cruza siempre con `modules/llm-ai-security.md`: inyección indirecta desde contenido externo no confiable (documentos, mensajes, previews web) que fuerza invocación de herramientas con efecto de estado o filtración de contexto privado entre sesiones/usuarios (`ARCH-AI-TOOL-BOUNDARY-08`).

---

## 3. Pipeline Operativo Ejecutable v2.0 (6 Fases + Motores Deterministas)

### Fase A — Arranque en 1 Comando (`bounty quickstart`), Threat Model y Diff-Audit
1. Lee `SECURITY.md` y extrae las **promesas explícitas de seguridad** del proyecto.
2. Lanza `bounty quickstart` (o directamente `/meta-hunt <repo>` en OpenCode) para inicializar `bounty.db` con Safe-Harbor, ejecutar de golpe los **7 sensores estáticos** (hotspots no fuzzeados, variantes sin guardia, overflows/memoria C++/Rust/Go, taint AST Python, operaciones GraphQL/Relay `doc_id`, manifiestos móviles/WebViews/`postMessage` y regresiones en `git diff`) y generar las tajadas por subagente (`WORKSPACE_BRIEF.md` + `shards/hunter_w*.md`):
   ```bash
   python -B ~/.config/opencode/skills/trazer/trazer.py bounty quickstart --workspace ./meta-hunt --repo <ruta_repo_local> --preset meta-whitehat --workers 3
   python -B ~/.config/opencode/skills/trazer/trazer.py sys-audit scan <ruta_repo_local> --top 25
   ```

### Fase B — Escaneo Determinista de Superficie, Clientes y Taint (`source_auditor` + `taint_tracer` + `client_surface_auditor`)
Filtra miles de archivos hasta los puntos calientes reales y verifica alcanzabilidad sin middlewares previos:
```bash
python -B trazer.py audit-src surface <ruta_repo_local> --top 20
python -B trazer.py taint taint-py <ruta_repo_local>
python -B trazer.py taint callchain <ruta_repo_local> --sink <funcion_o_archivo:linea>
python -B trazer.py client-audit scan <ruta_repo_local>
```

### Fase C — Caza Automática de Variantes y Memoria de Arquetipos
1. Detecta funciones/resolvers hermanos donde el equipo aplicó una guardia de seguridad en la mayoría de pares pero la olvidó en un outlier (soporta AST en Python y bloques en Rust/Go/C++/TS/Java/PHP, ignorando comentarios `# TODO`):
   ```bash
   python -B trazer.py audit-src variants <ruta_repo_local> --auto
   python -B trazer.py audit-src variants <ruta_repo_local> --guard "check_permission|validate_bounds"
   ```
2. Cruza las señales observadas contra la memoria de arquetipos y **trampas de falsos positivos**:
   ```bash
   python -B trazer.py memory match --signals "<sinks_y_keywords>" --lang <lenguaje>
   ```
3. Si el repositorio es grande (>50k LOC), particiona el trabajo en subagentes paralelos aislados (`ops/multi-agent-bounty.md`):
   ```bash
   python -B trazer.py bounty shard --db ./bounty.db --program meta-target --repo <ruta_repo_local> --workers 4
   ```

### Fase D — Propuesta + Refutación Adversarial Obligatoria en 2 Agentes
1. **Agente Investigador (`hunter_w1`):** registra la hipótesis con traza cerrada hasta `archivo:línea`:
   ```bash
   python -B trazer.py bounty propose --db ./bounty.db --program meta-target --agent hunter_w1 \
     --title "<título preciso>" --asset <repo> --commit <sha> \
     --promise "<invariante explícita violada>" --source "<entrada no confiable>" \
     --sink "<ruta/archivo:línea>" --trace "Paso 1|Paso 2|Paso 3"
   ```
2. **Agente Verificador Escéptico (`verifier_skeptic` != `hunter_w1`):** intenta refutar la traza revisando middlewares aguas arriba, tipos, `SECURITY.md` y auto-impacto. SQLite rechaza por `CHECK` cualquier intento de que el mismo agente valide su propio hallazgo:
   ```bash
   python -B trazer.py bounty challenge --db ./bounty.db --claim <CLM-ID> --verifier verifier_skeptic \
     --upstream-check "<middlewares/validadores revisados>" --threat-model-ok 1 --not-self-impact 1 \
     --verdict SURVIVED --notes "<por qué ninguna capa previa bloquea el flujo>"
   ```

### Fase E — Validación Multi-Rol en Apps Vivas (cuando el target es Web / API / GraphQL / Relay)
1. Extrae mutaciones GraphQL, `doc_id` persistidos de Relay e identificadores secundarios (`business_id`, `ad_account_id`, `page_id`, `pixel_id`, `workspace_id`) desde bundles JS o esquemas locales:
   ```bash
   python -B trazer.py graphql extract <ruta_bundles_o_repo>
   ```
2. Construye la matriz `(Cuenta Test A propietaria, Cuenta Test A rol menor, Cuenta Test B externa, Cuenta Test B revocada)` usando `resources/scripts/http_workbench.py` (`diff`) y evalúa las respuestas JSON `200 OK` con `python -B trazer.py graphql eval-diff --owner a.json --challenger b.json --kind mutation` para distinguir denegaciones reales de fugas parciales de campos.

### Fase F — Control Negativo R39, Scaffolder Unitario, Deduplicación y Exportación Bloqueada
1. Genera la plantilla de test unitario dual (`control_*_healthy` vs `issue_*_invariant_break`) y ejecuta el control anti-duplicados local + verificación de PRs/GHSA upstream:
   ```bash
   python -B ~/.config/opencode/skills/trazer/trazer.py diff-audit scaffold-test --lang rust --name <slug> --out ./repro_test.rs
   python -B ~/.config/opencode/skills/trazer/trazer.py audit-src dedup <ruta_repo_local> --query "<palabras_clave_técnicas>" --online
   ```
2. Ejecuta dos casos lado a lado en el harness local (`control_*` sano vs `issue_*` vulnerable) y sella la prueba diferencial (SQLite bloquea `prove` si el claim no está en `SURVIVED` o si ambos hashes coinciden):
   ```bash
   python -B trazer.py bounty prove --db ./bounty.db --claim <CLM-ID> \
     --pos-cmd "<cmd_caso_vulnerable>" --pos-out "<salida_real_vulnerable>" \
     --neg-cmd "<cmd_control_sano>" --neg-out "<salida_real_control>" \
     --dedup CLEAR_LOCAL --no-pii 1 --patch "<diff_mínimo_en_raíz>"
   python -B trazer.py bounty report --db ./bounty.db --claim <CLM-ID> --out ./submission-report.md
   ```

---

## 4. Checklist Final Anti-Rechazo (Meta Whitehat / VRP)

- [ ] Asset y versión/commit explícitamente **in-scope** según las reglas vigentes del programa.
- [ ] Promesa de seguridad violada dentro del *threat model* oficial (cero `FP-TRUSTED-CALLER-02`, cero `FP-SELF-IMPACT-01`).
- [ ] Refutación adversarial superada por un agente independiente (`SURVIVED` en `bounty_challenges`).
- [ ] Reproducción mínima ejecutable + **control negativo R39** con hashes distintos (`PROVEN` en `bounty_claims`).
- [ ] Deduplicación verificada el mismo día (`audit-src dedup` + GHSA + PRs abiertos + issues recientes).
- [ ] Parche mínimo en causa raíz incluido y cero datos de usuarios reales en logs o capturas.
