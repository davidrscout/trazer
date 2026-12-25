# MULTI-AGENT BOUNTY SWARM — Arquitectura de Enjambre y Refutación Adversarial (v2.0)

> **Propósito:** Escalar Trazer horizontalmente sobre repositorios grandes (100k–2M+ LOC) y programas exigentes como **Meta Bug Bounty (`whitehat`)** o **Google OSS VRP** sin diluir la ventana de contexto ni permitir falsos positivos por sesgo de confirmación.

---

## 1. Por qué 4 roles separados superan a 1 agente monolítico

Cuando un mismo agente LLM propone una hipótesis y escribe el reporte:
1. Sufre **sesgo de confirmación** (ignora middlewares aguas arriba o restricciones del `SECURITY.md` para "ganar" el hallazgo).
2. Pierde atención al cargar decenas de archivos irrelevantes en la misma conversación.

Trazer v2.0 resuelve ambos problemas mediante un grafo de **4 roles desacoplados** coordinados por un ledger SQLite WAL (`bounty.db` vía `resources/scripts/bounty_pipeline.py`) con invariantes forzadas en el motor de base de datos:

```mermaid
flowchart LR
    M["1. Mapper / Coordinator<br/>(audit-src + diff-hunt<br/>+ bounty shard)"] --> H1["2a. Hunter W1<br/>(SKILL-LITE + Slice 1)"]
    M --> H2["2b. Hunter W2<br/>(SKILL-LITE + Slice 2)"]
    M --> HN["2c. Hunter WN<br/>(SKILL-LITE + Slice N)"]
    H1 -- "bounty propose" --> V["3. Skeptical Verifier<br/>(verifier != proposer<br/>SQLite CHECK enforced)"]
    H2 -- "bounty propose" --> V
    HN -- "bounty propose" --> V
    V -- "SURVIVED" --> P["4. Reproducer &amp; Dedup<br/>(R39 Control vs Issue<br/>+ bounty report)"]
    V -. "REFUTED" .-> G["Descartado + FP Memory"]
```

---

## 2. Contrato operativo de cada rol

### Rol 1 — Coordinador / Mapper (1 instancia)
- Inicializa el programa con reglas Safe Harbor (`allow_active_scans = 0`, `require_isolated_test_accounts = 1`):
  `python -B trazer.py bounty init --db ./bounty.db --program meta-target --preset meta-whitehat --scope <repo>`
- Ejecuta sensores deterministas locales antes de lanzar subagentes:
  - `python -B trazer.py diff-hunt <repo> --limit 40`
  - `python -B trazer.py audit-src surface <repo> --top 24`
  - `python -B trazer.py audit-src variants <repo> --auto`
- Particiona los hotspots y variantes en `N` tajadas disjuntas:
  `python -B trazer.py bounty shard --db ./bounty.db --program meta-target --repo <repo> --workers 3`
- Lanza un subagente por cada `Shard Brief` generado. Ningún Hunter pisa los archivos de otro.

### Rol 2 — Sharded Hunters (`hunter_w1` .. `hunter_wN`, en paralelo)
- Cargan únicamente `SKILL-LITE.md` + `modules/bug-bounty-source.md` + su `Shard Brief`.
- Consultan `python -B trazer.py memory match --signals "<sinks>" --lang <lang>` para activar arquetipos relevantes y conocer las trampas de falso positivo (`FP-*`) típicas de ese stack.
- Para cada vulnerabilidad candidata exigen traza completa:
  `entrada_no_confiable -> transformaciones -> sumidero (archivo:línea)` + promesa violada.
- Registran solo candidatos con traza cerrada mediante `python -B trazer.py bounty propose --agent hunter_wX ...`.

### Rol 3 — Verificador Adversarial Escéptico (`verifier_skeptic`, contexto limpio)
- **Incentivo inverso:** su éxito se mide por **tumbar hipótesis falsas** antes de que lleguen a reproducción.
- Arranca sin el historial de razonamiento del Hunter; lee únicamente el registro `CLM-*` y el código fuente real.
- Verifica obligatoriamente 3 puertas antes de emitir veredicto en `bounty challenge`:
  1. **Guardias aguas arriba (`upstream_guards_checked`):** ¿hay un middleware, router, política `EntPrivacy`, límite de tipos o validador previo que bloquee la entrada antes del sumidero?
  2. **Modelo de amenazas (`threat_model_aligned = 1`):** ¿la entrada proviene realmente de un actor no confiable según `SECURITY.md`, o exige control de CLI local / configuración privilegiada (`FP-TRUSTED-CALLER-02`)?
  3. **Impacto cruzado real (`not_self_impact = 1`):** ¿cruza una frontera entre usuarios/tenants/privilegios o afecta disponibilidad global sin requerir auto-ataque (`FP-SELF-IMPACT-01`)?
- **Compatibilidad OpenCode (`verificador` sin permisos bash/edit):** cuando el subagente verificador opera en modo solo-lectura (`bash: deny`), devuelve su dictamen estructurado al coordinador/ejecutor, quien lo registra literalmente en `bounty challenge --verifier verificador_adv ...`.
- **Garantía en SQLite:** `CHECK(verifier_agent <> proposer_agent)`, `novelty_angle` (puerta anti-duplicado privado) y `TRIGGER trg_bounty_challenge_gate` bloquean en base de datos cualquier intento de auto-aprobación o `SURVIVED` superficial.

### Rol 4 — Reproductor R39 y Puerta Anti-Duplicados
- Solo opera sobre claims en estado `SURVIVED` (`TRIGGER trg_bounty_proof_requires_survived` bloquea cualquier `prove` prematuro).
- Ejecuta `python -B trazer.py audit-src dedup <repo> --query "<keywords>"` y verifica GHSA/PRs/issues abiertos en upstream.
- Construye un test mínimo aislado (sin alterar el código bajo prueba) con **dos ejecuciones verificables**:
  - **Caso vulnerable (`positive_test_cmd`):** demuestra la violación de la invariante.
  - **Control negativo sano (`negative_control_cmd`):** misma ruta con parámetro dentro de invariante o cuenta sin el vector, demostrando comportamiento normal (`CHECK(positive_output_sha256 <> negative_output_sha256)`).
- Registra `bounty prove` + parche mínimo en raíz y exporta el informe listo para envío con `bounty report`.
