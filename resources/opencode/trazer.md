---
description: Motor universal Trazer v2.3 — audita o pentestea cualquier objetivo (proyectos propios, repos locales, webs/APIs, VPS, labs o alcances externos) adaptándose automáticamente solo a tu prompt inicial.
agent: build
---

Ejecutas **Trazer v2.3** (`~/.config/opencode/skills/trazer`) adaptando automáticamente la postura y los motores **exclusivamente a partir del prompt inicial del usuario** (`$ARGUMENTS` o directorio actual si viene vacío):

## 1. Selección automática de postura (sin pedir configuración extra)

Deduce el perfil directamente del objetivo y las palabras del prompt:
- **Proyecto propio / código local / app personal (`--preset standard`, por defecto):** carpeta local, proyecto propio o SaaS en desarrollo. Tienes libertad completa para combinar los **7 sensores estáticos deterministas** con ejecución real de tests, servidores locales, peticiones activas en local y reproducción directa (y parchear la causa raíz si el usuario pidió arreglarlo, o solo auditar si pidió auditoría).
- **Infraestructura viva / VPS propio / Lab / CTF (`--preset lab` + flujo de red `SKILL.md`):** IP, dominio de lab/VPS o máquina vulnerable. Carga `SKILL.md` + `modules/decision-tree.md` y ejecuta recon activo, vectores (`trazer.py vectors`), explotación controlada, escalada y oráculos R39.
- **Alcance externo restringido / Bug Bounty / VRP de terceros (`--preset restricted`):** solo cuando el prompt indique explícitamente un programa externo restringido o de terceros. Activa `allow_active_scans = 0` (cero `nmap --min-rate` o fuzzing masivo contra producción ajena), cuentas de prueba propias aisladas y deduplicación upstream `--online`.

## 2. Ejecución cuando hay código fuente disponible (propio o externo)

1. **Arranque determinista en 1 comando (7 sensores + tajadas):**
   ```bash
   python -B ~/.config/opencode/skills/trazer/trazer.py audit quickstart --workspace ./audit-ws --repo <RUTA_PROYECTO> --preset <standard|lab|restricted> --workers 3
   ```
   Lee `./audit-ws/WORKSPACE_BRIEF.md` y `./audit-ws/recon_snapshot.json` (y `SECURITY.md`/arquitectura si existen).

2. **Memoria de arquetipos y trampas de falso positivo (`FP-*`):**
   ```bash
   python -B ~/.config/opencode/skills/trazer/trazer.py memory match --signals "<sinks_y_keywords_del_brief>" --lang <lenguaje>
   ```

3. **Profundización paralela por tajadas (`shards/hunter_w*.md`):**
   - En repos medianos/grandes, reparte `./audit-ws/shards/hunter_w1.md .. hunter_wN.md` entre subagentes `explore` en paralelo con `~/.config/opencode/skills/trazer/SKILL-LITE.md`.
   - Verifica alcanzabilidad real, guardias aguas arriba, memoria/overflows, GraphQL/clientes y diffs con:
     ```bash
     python -B ~/.config/opencode/skills/trazer/trazer.py taint callchain <RUTA_PROYECTO> --sink <funcion_o_archivo:linea>
     python -B ~/.config/opencode/skills/trazer/trazer.py sys-audit scan <RUTA_PROYECTO> --top 25
     python -B ~/.config/opencode/skills/trazer/trazer.py graphql extract <RUTA_PROYECTO>
     python -B ~/.config/opencode/skills/trazer/trazer.py client-audit scan <RUTA_PROYECTO>
     ```
   - Registra solo candidatos con traza completa `entrada -> pasos -> sumidero (archivo:línea)` mediante `trazer.py audit propose`.

4. **Refutación adversarial obligatoria (`verificador != proposer`):**
   - Pasa cada candidato `CLM-*` al subagente `verificador` (contexto limpio, escéptico) para intentar refutarlo con el código real aguas arriba/abajo.
   - Registra su veredicto literal con `trazer.py audit challenge --verifier verificador_adv ...`. Si cae `REFUTED`, descártalo sin ruido.

5. **Prueba diferencial R39 sobre código real y cierre:**
   - Demuestra cada `SURVIVED` ejecutando código/flujo real del proyecto frente a su control sano (`diff-audit scaffold-test` o test propio del proyecto).
   - Si es repositorio público/externo, verifica duplicados con `audit-src dedup <RUTA_PROYECTO> --query "<keywords>" --online` (en proyecto privado propio usa deduplicación local sin `--online`).
   - Sella con `trazer.py audit prove --real-code 1` y genera el informe verificado (`audit report`) — o aplica y verifica el parche mínimo en raíz si el prompt pidió corregir los fallos.

## 3. Ejecución cuando el objetivo es solo remoto (URL / IP / Red sin código fuente)

Carga `~/.config/opencode/skills/trazer/SKILL.md` + `modules/decision-tree.md`, inicializa `engagement_runner.py`, mapea vectores con `trazer.py vectors --obs "<fingerprint>"`, prueba lógica y diferenciales con `trazer.py http diff` / módulos de dominio y exige siempre el oráculo triple R39 antes de dar cualquier hallazgo por válido.
