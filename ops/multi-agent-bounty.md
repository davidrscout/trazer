# MULTI-AGENT AUDIT SWARM — Arquitectura Universal de Enjambre y Refutación Adversarial (v2.3)

> **Propósito:** Escalar Trazer horizontalmente sobre cualquier repositorio o aplicación (proyectos personales, monolitos SaaS, librerías OSS o programas externos de 10k–2M+ LOC) sin saturar la ventana de contexto ni permitir falsos positivos por sesgo de confirmación.

---

## 1. Por qué 4 roles separados superan a 1 agente monolítico

Cuando un mismo agente LLM propone una hipótesis y redacta la conclusión:
1. Sufre **sesgo de confirmación** (pasa por alto middlewares aguas arriba o asunciones de diseño para dar su idea por buena).
2. Pierde atención al mezclar decenas de archivos irrelevantes en la misma sesión.

Trazer v2.3 resuelve ambos problemas mediante un grafo de **4 roles desacoplados** coordinados por SQLite WAL (`bounty.db` vía `resources/scripts/bounty_pipeline.py`) con invariantes forzadas en el motor de base de datos:

```mermaid
flowchart LR
    M["1. Mapper / Coordinator<br/>(audit quickstart<br/>7 static sensors + shards)"] --> H1["2a. Hunter W1<br/>(SKILL-LITE + Slice 1)"]
    M --> H2["2b. Hunter W2<br/>(SKILL-LITE + Slice 2)"]
    M --> HN["2c. Hunter WN<br/>(SKILL-LITE + Slice N)"]
    H1 -- "audit propose" --> V["3. Skeptical Verifier<br/>(verifier != proposer<br/>SQLite CHECK enforced)"]
    H2 -- "audit propose" --> V
    HN -- "audit propose" --> V
    V -- "SURVIVED" --> P["4. Reproducer &amp; Closer<br/>(R39 Control vs Issue<br/>+ report / root-cause fix)"]
    V -. "REFUTED" .-> G["Descartado + FP Memory"]
```

---

## 2. Contrato operativo de cada rol

### Rol 1 — Coordinador / Mapper (1 instancia)
- Elige automáticamente el perfil según el prompt inicial del usuario (`standard` por defecto para proyectos propios/locales con `allow_active_scans = 1`, `lab` para entornos de pentest, o `restricted` con `allow_active_scans = 0` para alcances externos de terceros):
  `python -B ~/.config/opencode/skills/trazer/trazer.py audit quickstart --workspace ./audit-ws --repo <repo> --preset standard --workers 3`
- `quickstart` ejecuta automáticamente los 7 sensores deterministas (`surface`, `variants`, `sys-audit`, `taint`, `graphql`, `client-audit`, `diff-audit`) y reparte el repositorio en `N` tajadas disjuntas (`shards/hunter_w*.md`).
- Lanza un subagente por cada `Shard Brief`. Ningún Hunter pisa los archivos de otro.

### Rol 2 — Sharded Hunters (`hunter_w1` .. `hunter_wN`, en paralelo)
- Cargan únicamente `SKILL-LITE.md` + `modules/bug-bounty-source.md` + su `Shard Brief`.
- Consultan `python -B ~/.config/opencode/skills/trazer/trazer.py memory match --signals "<sinks>" --lang <lang>` para activar arquetipos relevantes y conocer las trampas de falso positivo (`FP-*`) de ese stack.
- Para cada vulnerabilidad candidata exigen traza completa:
  `entrada_no_confiable -> transformaciones -> sumidero (archivo:línea)` + invariante violada.
- Registran solo candidatos con traza cerrada mediante `trazer.py audit propose --agent hunter_wX ...`.

### Rol 3 — Verificador Adversarial Escéptico (`verifier_skeptic`, contexto limpio)
- **Incentivo inverso:** su éxito se mide por **tumbar hipótesis falsas** antes de gastar tiempo en PoCs o parches erróneos.
- Arranca sin el historial de razonamiento del Hunter; lee únicamente el registro `CLM-*` y el código fuente real.
- Verifica obligatoriamente 3 puertas antes de emitir veredicto en `audit challenge`:
  1. **Guardias aguas arriba (`upstream_guards_checked`):** ¿hay un middleware, router, política de permisos, límite de tipos o validador previo que bloquee la entrada antes del sumidero?
  2. **Modelo de amenazas (`threat_model_aligned = 1`):** ¿la entrada proviene realmente de un actor no confiable, o exige control privilegiado local (`FP-TRUSTED-CALLER-02`)?
  3. **Impacto real (`not_self_impact = 1`):** ¿cruza una frontera real de seguridad o disponibilidad sin requerir auto-ataque (`FP-SELF-IMPACT-01`)?
- **Compatibilidad OpenCode (`verificador` sin permisos bash/edit):** cuando el subagente verificador opera en modo solo-lectura (`bash: deny`), devuelve su dictamen estructurado al coordinador, quien lo registra literalmente en `audit challenge --verifier verificador_adv ...`.
- **Garantía en SQLite:** `CHECK(verifier_agent <> proposer_agent)`, `novelty_angle` y `TRIGGER trg_bounty_challenge_gate` bloquean en base de datos cualquier auto-aprobación o `SURVIVED` superficial.

### Rol 4 — Reproductor R39 y Cierre (Reporte o Parche Verificado)
- Solo opera sobre claims en estado `SURVIVED` (`TRIGGER trg_bounty_proof_requires_survived` bloquea cualquier `prove` prematuro).
- Construye y ejecuta una reproducción mínima sobre el código real del proyecto (`executes_real_target_code = 1`) con **dos ejecuciones verificables**:
  - **Caso vulnerable (`positive_test_cmd`):** demuestra el fallo real.
  - **Control negativo sano (`negative_control_cmd`):** misma ruta con entrada válida o rol sin el vector, demostrando comportamiento normal (`CHECK(positive_output_sha256 <> negative_output_sha256)`).
- En repositorios públicos/externos verifica duplicados con `audit-src dedup --online`.
- Registra `audit prove`, exporta el informe con `audit report` y —si el objetivo es un proyecto propio y el usuario pidió corregirlo— aplica el parche mínimo en causa raíz y vuelve a pasar el test.
