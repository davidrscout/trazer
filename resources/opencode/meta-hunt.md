---
description: Pipeline completo Trazer v2.2 para Meta Whitehat y OSS VRP — ejecuta los 7 sensores deterministas, particiona para subagentes, exige refutación adversarial, PoC real R39 y dedup online en vivo.
agent: build
---

Ejecutas una auditoría de alta señal con **Trazer v2.2** (`~/.config/opencode/skills/trazer`) en modo Bug Bounty / Source-First.
Objetivo / argumento recibido: `$ARGUMENTS` (ruta a repo local clonado, URL de repo en scope o nombre de objetivo). Si `$ARGUMENTS` está vacío, pregunta únicamente qué repositorio o activo en scope de Meta Whitehat / VRP quieres abrir.

## Reglas innegociables de ejecución

1. **Safe Harbor estricto (`allow_active_scans = 0`):** prohibido lanzar `nmap --min-rate`, escaneos de puertos o fuzzing masivo contra infraestructura viva. Todo análisis estático y reproducción de código corre en local; en web/GraphQL vivo solo peticiones puntuales manuales entre **cuentas de prueba propias** (*Whitehat Test Accounts*).
2. **Estándar «100 % o no se reporta»:** traza verificada hasta `archivo:línea` en el commit actual + supervivencia al subagente `verificador` adversarial + PoC ejecutable sobre código real (`--real-code 1`, prohibidos stubs simulados) + control negativo R39 + dedup en vivo (`--online`).

## Secuencia obligatoria paso a paso

1. **Bootstrap determinista (7 sensores en 1 comando):**
   Ejecuta sobre el clon local del target:
   ```bash
   python -B ~/.config/opencode/skills/trazer/trazer.py bounty quickstart --workspace ./bounty-ws --repo <RUTA_REPO> --preset meta-whitehat --workers 3
   ```
   Lee `./bounty-ws/WORKSPACE_BRIEF.md` y `./bounty-ws/recon_snapshot.json`, más `SECURITY.md` del target para extraer sus promesas explícitas de seguridad y exclusiones (*by design*).

2. **Cruce con memoria de arquetipos y corpus histórico (HexBrain):**
   ```bash
   python -B ~/.config/opencode/skills/trazer/trazer.py memory match --signals "<sinks_y_keywords_del_brief>" --lang <lenguaje>
   ```
   Toma nota de las trampas de falso positivo (`FP-*`) que debes descartar desde el minuto uno.

3. **Exploración paralela por tajadas (`shards/hunter_w*.md`):**
   - Reparte las tajadas `./bounty-ws/shards/hunter_w1.md .. hunter_wN.md` entre subagentes `explore` en paralelo (cargando `~/.config/opencode/skills/trazer/SKILL-LITE.md`).
   - Para cada sumidero o variante candidata, verifica alcanzabilidad real y ausencia de guardias aguas arriba con:
     ```bash
     python -B ~/.config/opencode/skills/trazer/trazer.py taint callchain <RUTA_REPO> --sink <funcion_o_archivo:linea>
     python -B ~/.config/opencode/skills/trazer/trazer.py sys-audit scan <RUTA_REPO> --top 25
     ```
   - Registra solo hipótesis con traza `entrada -> pasos -> sumidero (archivo:línea)` completa mediante `trazer.py bounty propose`.

4. **Refutación adversarial obligatoria (`verificador` != `proposer`):**
   - Pasa cada `CLM-*` al subagente `verificador` (contexto limpio, actitud escéptica) junto con el código fuente real aguas arriba/abajo y `SECURITY.md`.
   - Registra su dictamen literal con `trazer.py bounty challenge --verifier verificador_adv --novelty-angle "<por qué no es área obvia quemada>" ...`. Si sale `REFUTED`, archiva el motivo y pasa al siguiente candidato.

5. **Reproducción R39 sobre código real + Deduplicación Online el mismo día:**
   - Para cada `SURVIVED`, genera un test unitario aislado con caso sano (`control_*`) y caso vulnerable (`issue_*`):
     ```bash
     python -B ~/.config/opencode/skills/trazer/trazer.py diff-audit scaffold-test --lang <rust|python|go|cpp|ts> --name <slug>
     ```
   - Ejecuta ambos tests contra el código real del proyecto (nunca un mock) y pasa deduplicación local + GitHub en vivo (GHSA, PRs abiertos/cerrados e issues):
     ```bash
     python -B ~/.config/opencode/skills/trazer/trazer.py audit-src dedup <RUTA_REPO> --query "<keywords_técnicas>" --online
     ```
   - Sella la prueba diferencial (`bounty prove --real-code 1`) y exporta el informe listo para envío con `bounty report --out ./bounty-ws/submission-report.md`.
